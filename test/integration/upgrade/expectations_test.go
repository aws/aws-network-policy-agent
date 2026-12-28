package upgrade

import (
	"fmt"
	"sort"
	"strings"
)

// The agent's node-wide map pins (pin prefix "global" under the maps directory).
var (
	// Defined in the events binary. Recreated only when it changes.
	eventsMapPins = []string{"global_aws_conntrack_map", "global_policy_events"}
	// Defined in tc.shared.bpf.o. Agents before it existed do not create or use
	// them, but leave them pinned after a rollback.
	sharedMapPins = []string{"global_aws_tc_config", "global_aws_tcp_reset_pending", "global_policy_events_drop_count_map"}
)

// nodeState is what is pinned on a node plus the eBPF binaries installed there.
type nodeState struct {
	pinState
	Binaries map[string]string // .bpf.o file name -> sha256
}

// binaryChanges records which installed eBPF binaries differ between two
// agents, using the grouping the agent itself applies.
type binaryChanges struct {
	ingress, egress, events, shared bool
}

func (c binaryChanges) any() bool { return c.ingress || c.egress || c.events || c.shared }

func (c binaryChanges) String() string {
	if !c.any() {
		return "none"
	}
	var parts []string
	if c.events {
		parts = append(parts, "events")
	}
	if c.shared {
		parts = append(parts, "shared")
	}
	if c.ingress {
		parts = append(parts, "ingress")
	}
	if c.egress {
		parts = append(parts, "egress")
	}
	return strings.Join(parts, ", ")
}

// diffBinaries compares the installed binaries before and after a transition.
// A file present on only one side counts as changed, as it does for the agent,
// which compares against an empty read when its host copy is missing. A changed
// file the test does not know is an error, so a binary added to the agent later
// fails here until the test learns what changing it reloads.
func diffBinaries(before, after map[string]string) (binaryChanges, error) {
	var c binaryChanges
	var unknown []string
	names := map[string]struct{}{}
	for n := range before {
		names[n] = struct{}{}
	}
	for n := range after {
		names[n] = struct{}{}
	}
	for n := range names {
		b, inBefore := before[n]
		a, inAfter := after[n]
		if inBefore && inAfter && a == b {
			continue
		}
		switch {
		case strings.Contains(n, "events"):
			c.events = true
		case strings.Contains(n, "shared"):
			c.shared = true
		case strings.Contains(n, "ingress"):
			c.ingress = true
		case strings.Contains(n, "egress"):
			c.egress = true
		default:
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return c, fmt.Errorf("changed eBPF binaries the test does not classify: %s", strings.Join(unknown, ", "))
	}
	// The TC programs reference the global maps defined in the events binary,
	// and the node-wide maps defined in the shared binary. A change to either
	// recreates those maps, so every TC program is reloaded against them.
	if c.events || c.shared {
		c.ingress, c.egress = true, true
	}
	return c, nil
}

// pickBinary returns the installed binary whose change the agent treats as a
// change of group ("ingress", "egress", "shared" or "events"). The ct-deny
// ingress variant is installed under the regular ingress name, so there is one
// candidate per family; the first by name is used.
func pickBinary(binaries map[string]string, group string) (string, error) {
	var names []string
	for n := range binaries {
		if strings.Contains(n, group) && !strings.Contains(n, "ctdeny") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no installed %s binary among %d eBPF binaries", group, len(binaries))
	}
	sort.Strings(names)
	return names[0], nil
}

// progDirection returns "ingress" or "egress" for a program pin name such as
// "podid_handle_ingress", or "" if it is neither.
func progDirection(pinName string) string {
	switch {
	case strings.HasSuffix(pinName, "_ingress"):
		return "ingress"
	case strings.HasSuffix(pinName, "_egress"):
		return "egress"
	}
	return ""
}

// reloads is what a transition must reload. Anything not reloaded must keep
// its kernel ID.
type reloads struct {
	ingress, egress bool
	eventsMaps      bool
	sharedMaps      bool
	// The shared maps the new agent's programs reference. Only these are
	// checked: an agent that predates tc.shared.bpf.o neither uses nor removes
	// the pins an earlier agent left.
	usedSharedMaps []string
}

func (r reloads) String() string {
	return fmt.Sprintf("ingress=%t egress=%t eventsMaps=%t sharedMaps=%t (used: %s)",
		r.ingress, r.egress, r.eventsMaps, r.sharedMaps, strings.Join(r.usedSharedMaps, ", "))
}

// expectedReloads mirrors the agent's startup decision (initBPFState and
// loadTCSharedMaps in pkg/ebpf/bpf_client.go): the shared maps are recreated
// when the events or shared binary changed or a shared map pin was missing,
// and recreating them reloads both directions' programs.
func expectedReloads(before, after nodeState, podID string, changes binaryChanges) reloads {
	r := reloads{ingress: changes.ingress, egress: changes.egress, eventsMaps: changes.events}

	referenced := map[int]bool{}
	for _, dir := range []string{"ingress", "egress"} {
		for _, id := range after.Progs[progPin(podID, dir)].MapIDs {
			referenced[id] = true
		}
	}
	pinCreated := false
	for _, pin := range sharedMapPins {
		id, ok := after.Maps[pin]
		if !ok || !referenced[id] {
			continue
		}
		r.usedSharedMaps = append(r.usedSharedMaps, pin)
		if _, existed := before.Maps[pin]; !existed {
			pinCreated = true
		}
	}
	if len(r.usedSharedMaps) > 0 && (changes.events || changes.shared || pinCreated) {
		r.sharedMaps = true
		r.ingress, r.egress = true, true
	}
	return r
}

func progPin(podID, direction string) string { return podID + "_handle_" + direction }

// validateBPFState checks the workload pod's programs and per-pod maps, and the
// node-wide maps, against the reloads the transition requires. It returns one
// message per mismatch. Other pods' pins are ignored: the agent only reloads
// attached programs, and pods can come and go during a transition.
func validateBPFState(before, after nodeState, podID string, changes binaryChanges) (reloads, []string) {
	r := expectedReloads(before, after, podID, changes)
	var bad []string
	check := func(kind, name string, oldID, newID int, reload bool) {
		switch {
		case reload && newID == oldID:
			bad = append(bad, fmt.Sprintf("%s %s should be reloaded but kept ID %d", kind, name, oldID))
		case !reload && newID != oldID:
			bad = append(bad, fmt.Sprintf("%s %s should be kept but changed ID %d -> %d", kind, name, oldID, newID))
		}
	}

	reloadDir := map[string]bool{"ingress": r.ingress, "egress": r.egress}
	for _, dir := range []string{"ingress", "egress"} {
		pin := progPin(podID, dir)
		b, inBefore := before.Progs[pin]
		a, inAfter := after.Progs[pin]
		if !inBefore || !inAfter {
			bad = append(bad, fmt.Sprintf("program %s missing (before: %t, after: %t)", pin, inBefore, inAfter))
			continue
		}
		check("program", pin, b.ID, a.ID, reloadDir[dir])
	}

	// Per-pod maps are only checked where the direction's programs are kept:
	// whether a program reload keeps them is not part of what this test pins down.
	prefix := podID + "_"
	for pin, oldID := range before.Maps {
		if !strings.HasPrefix(pin, prefix) {
			continue
		}
		suffix := strings.TrimPrefix(pin, prefix)
		reloaded := r.ingress || r.egress
		switch {
		case strings.Contains(suffix, "ingress"):
			reloaded = r.ingress
		case strings.Contains(suffix, "egress"):
			reloaded = r.egress
		}
		if reloaded {
			continue
		}
		newID, ok := after.Maps[pin]
		if !ok {
			bad = append(bad, fmt.Sprintf("per-pod map %s should be kept but is gone", pin))
			continue
		}
		check("per-pod map", pin, oldID, newID, false)
	}

	for _, pin := range eventsMapPins {
		oldID, inBefore := before.Maps[pin]
		newID, inAfter := after.Maps[pin]
		if !inBefore || !inAfter {
			bad = append(bad, fmt.Sprintf("global map %s missing (before: %t, after: %t)", pin, inBefore, inAfter))
			continue
		}
		check("global map", pin, oldID, newID, r.eventsMaps)
	}

	for _, pin := range r.usedSharedMaps {
		oldID, existed := before.Maps[pin]
		if !existed {
			// Created by this transition, which expectedReloads already counts
			// as a reload.
			continue
		}
		check("shared map", pin, oldID, after.Maps[pin], r.sharedMaps)
	}
	return r, bad
}

// parseSHA256Sums parses sha256sum output ("<hash>  <file>" per line).
func parseSHA256Sums(output string) (map[string]string, error) {
	sums := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != 64 {
			return nil, fmt.Errorf("unexpected sha256sum line %q", line)
		}
		sums[strings.TrimPrefix(fields[1], "*")] = fields[0]
	}
	return sums, nil
}
