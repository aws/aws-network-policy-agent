package upgrade

import (
	"strings"
	"testing"
)

// Plain Go tests for the helpers that decide the expectations. They need no
// cluster: run with `go test ./test/integration/upgrade -run 'TestDiffBinaries|TestParseSHA256Sums|TestImageListSet|TestProgDirection|TestPickBinary|TestValidateBPFState|TestParsePinProbeOutput'`.

func TestDiffBinaries(t *testing.T) {
	base := map[string]string{
		"tc.v4ingress.bpf.o": "aa",
		"tc.v4egress.bpf.o":  "bb",
		"v4events.bpf.o":     "cc",
		"tc.shared.bpf.o":    "ee",
	}
	with := func(name, hash string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		if hash == "" {
			delete(m, name)
		} else {
			m[name] = hash
		}
		return m
	}

	tests := []struct {
		name  string
		after map[string]string
		want  binaryChanges
	}{
		{"nothing changed", base, binaryChanges{}},
		{"ingress only", with("tc.v4ingress.bpf.o", "xx"), binaryChanges{ingress: true}},
		{"egress only", with("tc.v4egress.bpf.o", "xx"), binaryChanges{egress: true}},
		{"events reloads everything", with("v4events.bpf.o", "xx"), binaryChanges{ingress: true, egress: true, events: true}},
		{"shared reloads both directions", with("tc.shared.bpf.o", "xx"), binaryChanges{ingress: true, egress: true, shared: true}},
		{"shared on one side only counts as changed", with("tc.shared.bpf.o", ""), binaryChanges{ingress: true, egress: true, shared: true}},
		{"missing file counts as changed", with("tc.v4egress.bpf.o", ""), binaryChanges{egress: true}},
		{"new file counts as changed", with("tc.v6ingress.bpf.o", "dd"), binaryChanges{ingress: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := diffBinaries(base, tt.after)
			if err != nil {
				t.Fatalf("diffBinaries() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("diffBinaries() = %+v, want %+v", got, tt.want)
			}
		})
	}

	t.Run("unknown changed binary is an error", func(t *testing.T) {
		if _, err := diffBinaries(base, with("tc.future.bpf.o", "ff")); err == nil {
			t.Error("diffBinaries() accepted a changed binary it cannot classify")
		}
	})
	t.Run("unknown unchanged binary is fine", func(t *testing.T) {
		b := with("tc.future.bpf.o", "ff")
		if _, err := diffBinaries(b, b); err != nil {
			t.Errorf("diffBinaries() error = %v", err)
		}
	})
}

func TestParseSHA256Sums(t *testing.T) {
	h1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	out := h1 + "  tc.v4ingress.bpf.o\n" + h2 + " *v4events.bpf.o\n\n"

	got, err := parseSHA256Sums(out)
	if err != nil {
		t.Fatalf("parseSHA256Sums() error = %v", err)
	}
	if len(got) != 2 || got["tc.v4ingress.bpf.o"] != h1 || got["v4events.bpf.o"] != h2 {
		t.Errorf("parseSHA256Sums() = %v", got)
	}

	if _, err := parseSHA256Sums("sha256sum: *.bpf.o: No such file or directory"); err == nil {
		t.Error("parseSHA256Sums() accepted an error message as output")
	}
	if _, err := parseSHA256Sums("0123abcd  tc.v4ingress.bpf.o"); err == nil {
		t.Error("parseSHA256Sums() accepted a short hash")
	}
}

// ids describes a node's pins for TestValidateBPFState. Zero map IDs leave the
// pin out.
type ids struct {
	ing, eg            int // workload programs
	ct, pe             int // events maps
	cfg, rst, drop     int // shared maps
	ingMap, egMap      int // workload per-pod maps
	progsSkipShared    bool
	otherProg          int
	otherPodMapChanged int
}

const testPodID = "upgrade0@upgrade-test"

func (i ids) state() nodeState {
	maps := map[string]int{}
	set := func(pin string, id int) {
		if id != 0 {
			maps[pin] = id
		}
	}
	set("global_aws_conntrack_map", i.ct)
	set("global_policy_events", i.pe)
	set("global_aws_tc_config", i.cfg)
	set("global_aws_tcp_reset_pending", i.rst)
	set("global_policy_events_drop_count_map", i.drop)
	set(testPodID+"_ingress_map", i.ingMap)
	set(testPodID+"_egress_map", i.egMap)
	set("other@ns_ingress_map", 900+i.otherPodMapChanged)

	progMaps := func(perPod int) []int {
		m := []int{i.ct, i.pe, perPod}
		if !i.progsSkipShared {
			m = append(m, i.cfg, i.rst, i.drop)
		}
		return m
	}
	return nodeState{pinState: pinState{
		Progs: map[string]pinnedObject{
			progPin(testPodID, "ingress"):  {ID: i.ing, MapIDs: progMaps(i.ingMap)},
			progPin(testPodID, "egress"):   {ID: i.eg, MapIDs: progMaps(i.egMap)},
			progPin("other@ns", "ingress"): {ID: 800 + i.otherProg},
		},
		Maps: maps,
	}}
}

func TestValidateBPFState(t *testing.T) {
	before := ids{ing: 10, eg: 11, ct: 1, pe: 2, cfg: 3, rst: 4, drop: 5, ingMap: 100, egMap: 101}
	with := func(f func(*ids)) ids {
		i := before
		f(&i)
		return i
	}
	none := binaryChanges{}
	ingressOnly := binaryChanges{ingress: true}
	events := binaryChanges{ingress: true, egress: true, events: true}
	shared := binaryChanges{ingress: true, egress: true, shared: true}

	reloadAll := func(i *ids) { i.ing, i.eg, i.ingMap, i.egMap = 20, 21, 200, 201 }
	newShared := func(i *ids) { i.cfg, i.rst, i.drop = 33, 34, 35 }
	newEvents := func(i *ids) { i.ct, i.pe = 31, 32 }

	tests := []struct {
		name          string
		before, after ids
		changes       binaryChanges
		wantBad       bool
	}{
		{"nothing changed, all kept", before, before, none, false},
		{"nothing changed, ingress program reloaded", before, with(func(i *ids) { i.ing = 20 }), none, true},
		{"nothing changed, per-pod map recreated", before, with(func(i *ids) { i.egMap = 201 }), none, true},
		{"nothing changed, shared map recreated", before, with(newShared), none, true},

		{"ingress only, ingress reloaded", before, with(func(i *ids) { i.ing, i.ingMap = 20, 200 }), ingressOnly, false},
		{"ingress only, ingress program kept", before, before, ingressOnly, true},
		{"ingress only, egress reloaded instead", before, with(func(i *ids) { i.eg = 21 }), ingressOnly, true},
		{"ingress only, egress per-pod map recreated", before,
			with(func(i *ids) { i.ing, i.egMap = 20, 201 }), ingressOnly, true},
		{"ingress only, events maps recreated", before,
			with(func(i *ids) { i.ing = 20; newEvents(i) }), ingressOnly, true},
		{"ingress only, shared maps recreated", before,
			with(func(i *ids) { i.ing = 20; newShared(i) }), ingressOnly, true},

		{"events, everything reloaded", before,
			with(func(i *ids) { reloadAll(i); newEvents(i); newShared(i) }), events, false},
		{"events, events maps kept", before, with(func(i *ids) { reloadAll(i); newShared(i) }), events, true},
		{"events, shared maps kept", before, with(func(i *ids) { reloadAll(i); newEvents(i) }), events, true},

		{"shared, programs and shared maps reloaded", before,
			with(func(i *ids) { reloadAll(i); newShared(i) }), shared, false},
		{"shared, events maps recreated too", before,
			with(func(i *ids) { reloadAll(i); newShared(i); newEvents(i) }), shared, true},
		{"shared, egress program kept", before,
			with(func(i *ids) { reloadAll(i); i.eg = 11; newShared(i) }), shared, true},

		// An agent with a shared map its predecessor did not have creates it,
		// which reloads every program and the other shared maps.
		{"shared pin created, everything shared reloaded",
			with(func(i *ids) { i.drop = 0; i.progsSkipShared = true }),
			with(func(i *ids) { reloadAll(i); newShared(i) }), ingressOnly, false},
		{"shared pin created, egress program kept",
			with(func(i *ids) { i.drop = 0; i.progsSkipShared = true }),
			with(func(i *ids) { reloadAll(i); i.eg = 11; newShared(i) }), ingressOnly, true},

		// Rolling back to an agent that predates the shared maps: its programs
		// do not reference them, so their pins are not checked.
		{"rollback to agent without shared maps", before,
			with(func(i *ids) { reloadAll(i); i.progsSkipShared = true; i.drop = 0 }),
			binaryChanges{ingress: true, egress: true}, false},

		{"workload program missing after", before, with(func(i *ids) { i.eg = 0 }), none, true},
		{"events map missing after", before, with(func(i *ids) { i.pe = 0 }), none, true},
		{"another pod's pins changing is ignored", before,
			with(func(i *ids) { i.otherProg, i.otherPodMapChanged = 1, 1 }), none, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, after := tt.before.state(), tt.after.state()
			if tt.after.eg == 0 {
				delete(after.Progs, progPin(testPodID, "egress"))
			}
			r, bad := validateBPFState(before, after, testPodID, tt.changes)
			if gotBad := len(bad) > 0; gotBad != tt.wantBad {
				t.Errorf("mismatches = %q (expected reloads: %s), want mismatches: %t", bad, r, tt.wantBad)
			}
		})
	}
}

func TestParsePinProbeOutput(t *testing.T) {
	out := `{"id": 7, "map_ids": [1, 2], "kind": "prog", "pin": "a@ns_handle_ingress"}
{"id": 1, "kind": "map", "pin": "global_aws_conntrack_map"}
{"summary": true, "errors": [], "vanished": ["b@ns_handle_egress"]}
`
	s, err := parsePinProbeOutput(out)
	if err != nil {
		t.Fatalf("parsePinProbeOutput() error = %v", err)
	}
	if p := s.Progs["a@ns_handle_ingress"]; p.ID != 7 || len(p.MapIDs) != 2 {
		t.Errorf("program = %+v", p)
	}
	if s.Maps["global_aws_conntrack_map"] != 1 {
		t.Errorf("maps = %v", s.Maps)
	}

	for name, bad := range map[string]string{
		"no summary":      `{"id": 1, "kind": "map", "pin": "x"}`,
		"probe errors":    `{"summary": true, "errors": ["/sys/fs/bpf/x: Permission denied"]}`,
		"traceback":       "Traceback (most recent call last):",
		"unexpected kind": `{"id": 1, "kind": "link", "pin": "x"}` + "\n" + `{"summary": true}`,
	} {
		if _, err := parsePinProbeOutput(bad); err == nil {
			t.Errorf("%s: parsePinProbeOutput() accepted %q", name, bad)
		}
	}
}

func TestImageListSet(t *testing.T) {
	var l imageList
	for _, v := range []string{"repo:a,repo:b", " repo:c ", "repo:d,,"} {
		if err := l.Set(v); err != nil {
			t.Fatalf("Set(%q) error = %v", v, err)
		}
	}
	want := []string{"repo:a", "repo:b", "repo:c", "repo:d"}
	if strings.Join(l, " ") != strings.Join(want, " ") {
		t.Errorf("imageList = %q, want %q", []string(l), want)
	}
}

func TestPickBinary(t *testing.T) {
	bins := map[string]string{
		"tc.v4ingress.bpf.o": "a", "tc.v4egress.bpf.o": "b", "v4events.bpf.o": "c", "tc.shared.bpf.o": "d",
		"tc.v6ingress.bpf.o": "e",
	}
	for group, want := range map[string]string{
		"ingress": "tc.v4ingress.bpf.o", "egress": "tc.v4egress.bpf.o", "events": "v4events.bpf.o", "shared": "tc.shared.bpf.o",
	} {
		got, err := pickBinary(bins, group)
		if err != nil || got != want {
			t.Errorf("pickBinary(%q) = %q, %v; want %q", group, got, err, want)
		}
		// A byte appended to it must classify as the same group.
		after := map[string]string{}
		for k, v := range bins {
			after[k] = v
		}
		after[got] = "changed"
		c, err := diffBinaries(bins, after)
		if err != nil || !c.any() {
			t.Errorf("diffBinaries after changing %s = %+v, %v", got, c, err)
		}
	}
	if _, err := pickBinary(map[string]string{"tc.v4egress.bpf.o": "b"}, "shared"); err == nil {
		t.Error("pickBinary() found a shared binary where there is none")
	}
	if got, _ := pickBinary(map[string]string{"tc.v4ingress.bpf.o": "a", "tc.v4ingress.ctdeny.bpf.o": "z"}, "ingress"); got != "tc.v4ingress.bpf.o" {
		t.Errorf("pickBinary() = %q, want the regular ingress binary", got)
	}
}

func TestProgDirection(t *testing.T) {
	for pin, want := range map[string]string{
		"coredns-5d78c9869d@kube-system_handle_ingress": "ingress",
		"coredns-5d78c9869d@kube-system_handle_egress":  "egress",
		"something_else": "",
	} {
		if got := progDirection(pin); got != want {
			t.Errorf("progDirection(%q) = %q, want %q", pin, got, want)
		}
	}
}
