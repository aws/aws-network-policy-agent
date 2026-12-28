package fwruleprocessor

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	corev1 "k8s.io/api/core/v1"
)

func log() logger.Logger {
	return logger.Get()
}

var (
	CATCH_ALL_PROTOCOL            corev1.Protocol = "ANY_IP_PROTOCOL"
	DENY_ALL_PROTOCOL             corev1.Protocol = "RESERVED_IP_PROTOCOL_NUMBER"
	BASELINE_TIER_PRIORITY_OFFSET int             = 2000 // Baseline cluster policy rules will have priority offset of 2000
)

type EbpfFirewallRules struct {
	Priority   int
	Action     v1alpha1.ClusterNetworkPolicyRuleAction
	DomainName string
	IPCidr     v1alpha1.NetworkAddress
	Except     []v1alpha1.NetworkAddress
	L4Info     []v1alpha1.Port
}

type FirewallRuleProcessor struct {
	// Primary IP of the node
	nodeIP   string
	hostMask string
	// Flag to track the IPv6 mode
	enableIPv6 bool
}

func NewFirewallRuleProcessor(nodeIP string, hostMask string, enableIPv6 bool) *FirewallRuleProcessor {
	fwrp := &FirewallRuleProcessor{
		nodeIP:     nodeIP,
		hostMask:   hostMask,
		enableIPv6: enableIPv6,
	}
	return fwrp
}

// computeMapEntriesFromEndpointRules generates a map of IP prefix keys to encoded L4 rules that will
// be used to update ebpf maps
//
// How it works:
//   1. A default allow-all entry is added for the node IP to ensure local node traffic is always permitted.
//   2. The list of firewall rules is sorted by prefix length in ascending order. This is crucial for
//      handling overlapping CIDRs because longest-prefix matches win in LPM TRIE.
//   3. Each rule is normalized:
//        - Ensures all entries contain a /mask (using hostMask if omitted).
//        - Filters out IPv4 rules in IPv6 clusters and vice versa.
//        - For rules without any L4 port info, a catch-all rule is inserted to match all traffic.
//   4. For any rule whose CIDR is more specific (e.g., /24) and falls within a broader one (e.g., /16),
//      we check existing rules in the map to see if it matches a prior CIDR. If it does and is not part of
//      that CIDR's "except" list, we inherit the broader rule's ports into the current one.
//      This ensures that the specific CIDR behaves consistently with the broader scope's intent.
//   5. We then handle all `except` CIDRs at the end.
//        - If not already in the map, each `except` CIDR is added explicitly. It keeps the ports of other
//          rules that cover the whole except range, and gets a deny-all L4 entry only when none do.
//        - This ensures specific excluded IP ranges override broader allow rules correctly in the LPM match tree.
//   6. Finally, all CIDRs are encoded into trie keys and their corresponding merged/derived L4 info is encoded
//      into the values, forming the output map.

func (f *FirewallRuleProcessor) ComputeMapEntriesFromEndpointRules(firewallRules []EbpfFirewallRules) (map[string][]byte, error) {

	firewallMap := make(map[string][]byte)
	cidrsMap := make(map[string]EbpfFirewallRules)
	exceptCidrs := make(map[string]struct{})
	// nonHostCIDRs maps a canonical non-host CIDR to the list of individual rules
	// that contributed to it. We keep the contributions separate (rather than a
	// single merged rule) so that each rule's Except list stays paired with the
	// exact ports that rule allowed. This matters when two rules canonicalize to
	// the same CIDR (e.g. 10.0.0.0/8 and 10.161.0.0/8): one rule's except must not
	// suppress another rule's ports when a narrower CIDR inherits coverage.
	nonHostCIDRs := make(map[string][]cidrContribution)
	containmentTrie := newCIDRTrie()

	//Traffic from the local node should always be allowed. Add NodeIP by default to map entries.
	_, mapKey, _ := net.ParseCIDR(f.nodeIP + f.hostMask)
	key := utils.ComputeTrieKey(*mapKey, f.enableIPv6)
	value := utils.ComputeTrieValue([]v1alpha1.Port{}, true, false)
	firewallMap[string(key)] = value

	// Canonicalize each CIDR (mask off host bits) before sorting and before it is
	// used as the cidrsMap key. A rule expressed with host bits set - e.g.
	// 10.161.0.0/8, which a /8 mask reduces to the network 10.0.0.0/8 - would
	// otherwise be keyed by its raw string and treated as distinct from
	// 10.0.0.0/8. Their L4 (port) sets would never be merged, and because both
	// encode to the identical LPM trie key, the final map write silently
	// overwrites one with the other in Go's randomized map-iteration order,
	// producing non-deterministic port enforcement across reconciliations.
	// It must happen before the sort: an IPv4-mapped IPv6 CIDR such as
	// ::ffff:10.0.0.0/104 canonicalizes to 10.0.0.0/8, and sorting on the raw
	// /104 would place it after narrower rules.
	for i := range firewallRules {
		if !strings.Contains(string(firewallRules[i].IPCidr), "/") {
			firewallRules[i].IPCidr += v1alpha1.NetworkAddress(f.hostMask)
		}
		if _, ipNet, err := net.ParseCIDR(string(firewallRules[i].IPCidr)); err == nil {
			firewallRules[i].IPCidr = v1alpha1.NetworkAddress(ipNet.String())
		}
	}

	//Sort the rules
	sortFirewallRulesByPrefixLength(firewallRules, f.hostMask)

	for _, firewallRule := range firewallRules {
		var cidrL4Info []v1alpha1.Port

		// Drop a rule whose CIDR can't be parsed before its excepts are tracked,
		// so it adds no deny entries of its own.
		if _, _, err := net.ParseCIDR(string(firewallRule.IPCidr)); err != nil {
			log().Errorf("Skipping rule %s: not a valid CIDR: %v", firewallRule.IPCidr, err)
			continue
		}

		if f.shouldSkipRule(string(firewallRule.IPCidr)) {
			continue
		}

		// Track this rule's except CIDRs to handle later. A rule whose except
		// can't be parsed is dropped whole, so a malformed except removes an
		// allow instead of allowing the range it was meant to deny.
		excepts, err := f.canonicalizeExcepts(firewallRule.Except)
		if err != nil {
			log().Errorf("Skipping rule %s: %v", firewallRule.IPCidr, err)
			continue
		}
		firewallRule.Except = excepts
		for _, exceptCidr := range firewallRule.Except {
			exceptCidrs[string(exceptCidr)] = struct{}{}
		}

		// If no L4 specified add catch all entry
		if len(firewallRule.L4Info) == 0 {
			log().Debugf("No L4 specified. Add Catch all entry CIDR: %s", string(firewallRule.IPCidr))
			addCatchAllL4Entry(&firewallRule)
		}

		// Capture this rule's own ports/except before any merging so the
		// contribution we record for inheritance keeps its Except paired with
		// exactly the ports this rule allowed.
		contribution := newCIDRContribution(firewallRule)

		if existingFirewallRuleInfo, ok := cidrsMap[string(firewallRule.IPCidr)]; ok {
			// Two rules canonicalize to the same CIDR. The broad CIDR's own entry
			// allows the union of both port sets. We intentionally do NOT union
			// the Except lists here: an except expresses "this rule does not cover
			// that sub-range", and that statement belongs only to the rule it came
			// from. Unioning excepts would let one rule's except suppress another
			// rule's ports when a narrower CIDR inherits coverage (issue #743),
			// which fails OPEN in some cases and OVER-restricts in others. Each
			// rule's (ports, except) pair is kept separately in nonHostCIDRs.
			firewallRule.L4Info = append(firewallRule.L4Info, existingFirewallRuleInfo.L4Info...)
		} else {
			cidrL4Info = checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(string(firewallRule.IPCidr), containmentTrie, nonHostCIDRs)
			if len(cidrL4Info) > 0 {
				firewallRule.L4Info = append(firewallRule.L4Info, cidrL4Info...)
			}
		}
		cidrsMap[string(firewallRule.IPCidr)] = firewallRule
		if utils.IsNonHostCIDR(string(firewallRule.IPCidr)) {
			_, alreadyInTrie := nonHostCIDRs[string(firewallRule.IPCidr)]
			// Append this rule as a distinct contribution rather than overwriting,
			// so every rule that shares this canonical CIDR keeps its own except
			// scope for inheritance decisions.
			nonHostCIDRs[string(firewallRule.IPCidr)] = append(nonHostCIDRs[string(firewallRule.IPCidr)], contribution)
			if !alreadyInTrie {
				containmentTrie.insert(string(firewallRule.IPCidr))
			}
		}
	}

	// Go through except CIDRs and append DENY all rule to the L4 info
	for canonicalExcept := range exceptCidrs {
		if _, ok := cidrsMap[canonicalExcept]; !ok {
			exceptFirewall := EbpfFirewallRules{
				IPCidr: v1alpha1.NetworkAddress(canonicalExcept),
				Except: []v1alpha1.NetworkAddress{},
				L4Info: []v1alpha1.Port{},
			}
			// An except only removes the ports of the rule that declared it. Other
			// rules covering the whole except range still allow their ports there
			// (issue #743), so carry those over and deny-all only when none remain.
			if inherited := checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(canonicalExcept, containmentTrie, nonHostCIDRs); len(inherited) > 0 {
				exceptFirewall.L4Info = append(exceptFirewall.L4Info, inherited...)
			} else {
				addDenyAllL4Entry(&exceptFirewall)
			}
			cidrsMap[canonicalExcept] = exceptFirewall
		}
	}

	for key, value := range cidrsMap {
		log().Debugf("Updating Map with IP Key: %s", string(key))
		_, firewallMapKey, _ := net.ParseCIDR(string(key))
		// Key format: Prefix length (4 bytes) followed by 4/16byte IP address
		firewallKey := utils.ComputeTrieKey(*firewallMapKey, f.enableIPv6)

		if len(value.L4Info) != 0 {
			value.L4Info = mergeDuplicateL4Info(value.L4Info)
		}
		firewallMap[string(firewallKey)] = utils.ComputeTrieValue(value.L4Info, false, false)
	}

	return firewallMap, nil
}

// canonicalizeExcepts returns the except CIDRs that can be encoded in this
// cluster's trie, each in its canonical map-key form. It always returns a new
// slice, so callers never write into the caller's (possibly cached) array.
// It returns an error if any except can't be parsed.
func (f *FirewallRuleProcessor) canonicalizeExcepts(excepts []v1alpha1.NetworkAddress) ([]v1alpha1.NetworkAddress, error) {
	out := make([]v1alpha1.NetworkAddress, 0, len(excepts))
	for _, except := range excepts {
		canonical, ok, err := f.canonicalizeExcept(string(except))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, v1alpha1.NetworkAddress(canonical))
		}
	}
	return out, nil
}

// canonicalizeExcept masks an except CIDR and checks it against the cluster
// family. It returns ok=false for an except of the other family, and an error
// if the except can't be parsed.
func (f *FirewallRuleProcessor) canonicalizeExcept(cidr string) (string, bool, error) {
	if !strings.Contains(cidr, "/") {
		// A bare address is a single host of its own family.
		if strings.Contains(cidr, ":") {
			cidr += "/128"
		} else {
			cidr += "/32"
		}
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", false, fmt.Errorf("except %q is not a valid CIDR: %v", cidr, err)
	}
	addr, _ := netip.AddrFromSlice(ipNet.IP)
	ones, _ := ipNet.Mask.Size()

	switch {
	case !f.enableIPv6 && (addr.Is4() || addr.Is4In6()):
		// IPv4 cluster: a native or IPv4-mapped except is an IPv4 range, keyed by its IPv4 text.
		return ipNet.String(), true, nil
	case f.enableIPv6 && addr.Is4In6():
		// IPv6 cluster: keep the 16-byte form and the original mask. ipNet.String()
		// would print IPv4 text with an IPv4 prefix length, which collides with native keys.
		return netip.PrefixFrom(addr, ones).String(), true, nil
	case f.enableIPv6 && addr.Is6() && !addr.Is4In6():
		// IPv6 cluster: a native IPv6 except is keyed by its canonical text.
		return ipNet.String(), true, nil
	}
	// The other family can't narrow a rule of this cluster's family, so skipping it is safe.
	log().Debugf("Skipping except CIDR %s: address family does not match the cluster", cidr)
	return "", false, nil
}

// sorting Firewall Rules in Ascending Order of Prefix length
// SliceStable is used so that rules sharing the same prefix length retain a
// deterministic relative order; this keeps the L4-info inheritance in
// checkAndDeriveL4InfoFromAnyMatchingCIDRs stable across runs.
func sortFirewallRulesByPrefixLength(rules []EbpfFirewallRules, prefixLenStr string) {
	sort.SliceStable(rules, func(i, j int) bool {

		prefixSplit := strings.Split(prefixLenStr, "/")
		prefixLen, _ := strconv.Atoi(prefixSplit[1])
		prefixLenIp1 := prefixLen
		prefixLenIp2 := prefixLen

		if strings.Contains(string(rules[i].IPCidr), "/") {
			prefixIp1 := strings.Split(string(rules[i].IPCidr), "/")
			prefixLenIp1, _ = strconv.Atoi(prefixIp1[1])

		}

		if strings.Contains(string(rules[j].IPCidr), "/") {

			prefixIp2 := strings.Split(string(rules[j].IPCidr), "/")
			prefixLenIp2, _ = strconv.Atoi(prefixIp2[1])
		}

		return prefixLenIp1 < prefixLenIp2
	})
}

func addCatchAllL4Entry(firewallRule *EbpfFirewallRules) {
	catchAllL4Entry := v1alpha1.Port{
		Protocol: &CATCH_ALL_PROTOCOL,
	}
	firewallRule.L4Info = append(firewallRule.L4Info, catchAllL4Entry)
}

func addDenyAllL4Entry(firewallRule *EbpfFirewallRules) {
	denyAllL4Entry := v1alpha1.Port{
		Protocol: &DENY_ALL_PROTOCOL,
	}
	firewallRule.L4Info = append(firewallRule.L4Info, denyAllL4Entry)
}

// cidrContribution is one ipBlock rule's share of a canonical CIDR: the ports it
// allows and its except ranges. The excepts are put in a prefix trie once, when
// the rule is recorded, so checking a target against them is a single trie walk
// rather than a scan of the rule's except list.
type cidrContribution struct {
	L4Info []v1alpha1.Port
	// Excepts holds the rule's except prefixes, or is nil when it has none.
	Excepts *cidrTrie
}

// newCIDRContribution captures the rule's own ports and indexes its except
// list. An except that does not parse is left out, as it was when the lookup
// skipped entries that failed to parse.
func newCIDRContribution(rule EbpfFirewallRules) cidrContribution {
	contribution := cidrContribution{L4Info: rule.L4Info}
	if len(rule.Except) > 0 {
		contribution.Excepts = newCIDRTrie()
		for _, except := range rule.Except {
			contribution.Excepts.insert(string(except))
		}
	}
	return contribution
}

// inExcept reports whether one of the contribution's excepts covers all of
// target. An except that covers only part of target does not remove the
// rule's ports from the rest of it; that part gets its own entry in the except
// pass, and longest-prefix match picks it.
func (c cidrContribution) inExcept(target *net.IPNet) bool {
	if c.Excepts == nil {
		return false
	}
	return c.Excepts.coversCIDR(target)
}

// checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie returns the ports a narrower CIDR
// should inherit from every broader non-host CIDR that contains it.
//
// Each broader CIDR may have been built from several ipBlock rules that
// canonicalize to the same key. Those rules are kept as separate contributions
// in nonHostCIDRs, and each contribution's Except list is evaluated on its own:
// a contribution's ports are inherited only when the target is NOT inside that
// contribution's except. This keeps an except scoped to the rule it came from,
// so one rule excepting a sub-range cannot suppress a different rule's ports for
// the same canonical CIDR (issue #743).
func checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(firewallRule string,
	trie *cidrTrie, nonHostCIDRs map[string][]cidrContribution) []v1alpha1.Port {
	var matchingCIDRL4Info []v1alpha1.Port

	_, ipToCheck, err := net.ParseCIDR(firewallRule)
	if err != nil || ipToCheck == nil {
		return matchingCIDRL4Info
	}

	containingKeys := trie.findContainingKeys(ipToCheck.IP)
	targetOnes, _ := ipToCheck.Mask.Size()

	for _, cidrKey := range containingKeys {
		contributions, ok := nonHostCIDRs[cidrKey]
		if !ok {
			continue
		}
		// Only CIDRs at least as broad as the target cover all of it. During the
		// main pass rules are sorted by prefix length, so this always holds; the
		// except pass runs after every rule is in the trie and needs the guard so
		// a narrower rule (e.g. a /24 at the start of an excepted /16) does not
		// spread its ports across the whole except range.
		if _, keyNet, err := net.ParseCIDR(cidrKey); err == nil {
			if keyOnes, _ := keyNet.Mask.Size(); keyOnes > targetOnes {
				continue
			}
		}
		for _, cidrFirewallInfo := range contributions {
			if !cidrFirewallInfo.inExcept(ipToCheck) {
				matchingCIDRL4Info = append(matchingCIDRL4Info, cidrFirewallInfo.L4Info...)
			}
		}
	}
	return matchingCIDRL4Info
}

func mergeDuplicateL4Info(ports []v1alpha1.Port) []v1alpha1.Port {
	type portKey struct {
		protocol string
		port     int
		endPort  int
	}
	uniquePorts := make(map[portKey]v1alpha1.Port, len(ports))
	result := make([]v1alpha1.Port, 0, len(ports))

	for _, p := range ports {

		pk := portKey{}

		if p.Port != nil {
			pk.port = int(*p.Port)
		}

		if p.EndPort != nil {
			pk.endPort = int(*p.EndPort)
		}
		if p.Protocol != nil {
			pk.protocol = string(*p.Protocol)
		}

		if _, ok := uniquePorts[pk]; ok {
			continue
		} else {
			uniquePorts[pk] = p
		}
	}

	for _, port := range uniquePorts {
		result = append(result, port)
	}

	// Map iteration order is random. ComputeTrieValue keeps the first 24
	// entries, so an unsorted list encodes a different port set on every
	// reconcile once a CIDR has more than 24 unique ports.
	sort.Slice(result, func(i, j int) bool {
		return portLess(result[i], result[j])
	})

	return result
}

// portLess orders L4 entries by protocol, port, then endPort. Nil fields sort
// as zero, matching the key mergeDuplicateL4Info uses to deduplicate.
func portLess(a, b v1alpha1.Port) bool {
	var ap, bp string
	if a.Protocol != nil {
		ap = string(*a.Protocol)
	}
	if b.Protocol != nil {
		bp = string(*b.Protocol)
	}
	if ap != bp {
		return ap < bp
	}

	var aport, bport int32
	if a.Port != nil {
		aport = *a.Port
	}
	if b.Port != nil {
		bport = *b.Port
	}
	if aport != bport {
		return aport < bport
	}

	var aend, bend int32
	if a.EndPort != nil {
		aend = *a.EndPort
	}
	if b.EndPort != nil {
		bend = *b.EndPort
	}
	return aend < bend
}

func (f *FirewallRuleProcessor) ComputeClusterPolicyMapEntriesFromEndpointRules(firewallRules []EbpfFirewallRules) (map[string][]byte, error) {
	firewallMap := make(map[string][]byte)
	cidrL4Rules := make(map[string][]utils.L4Rule)
	processedCIDRs := newCIDRTrie()

	// Traffic from the local node should always be allowed. Add NodeIP by default to map entries.
	// This ensures kubelet liveness/readiness probes are never blocked by cluster network policies.
	_, mapKey, _ := net.ParseCIDR(f.nodeIP + f.hostMask)
	key := utils.ComputeTrieKey(*mapKey, f.enableIPv6)
	nodeIPL4Rule := []utils.L4Rule{
		{
			Action:   "Accept",
			Priority: 0, // Highest priority — node-IP allow must not be overridden
		},
	}
	value := utils.ComputeTrieValueForCPE(nodeIPL4Rule)
	firewallMap[string(key)] = value

	// Step 1: Sort by CIDR length
	f.sortByCIDRLength(firewallRules)

	// Step 2-3: Process each CIDR and handle overlaps
	for _, rule := range firewallRules {

		cidr := f.normalizeCIDR(string(rule.IPCidr))
		if f.shouldSkipRule(cidr) {
			continue
		}

		// Find the most specific overlapping CIDR
		overlappingCIDR := f.findMostSpecificOverlap(cidr, processedCIDRs)

		// Copy L4 rules from overlapping CIDR if found
		// A CIDR that was already processed (same CIDR in several rules) already holds its own rules;
		// copying them onto itself would double the list on every repeat.
		if overlappingCIDR != "" && overlappingCIDR != cidr {
			cidrL4Rules[cidr] = append(cidrL4Rules[cidr], cidrL4Rules[overlappingCIDR]...)
		}

		// If this current rule doesn't have any port/protocol, the rule is not specific to any port/protocol
		if len(rule.L4Info) == 0 {
			log().Info("cluster policy endpoint rule processsing: No rule for port so adding catch all ports")
			cidrL4Rules[cidr] = append(cidrL4Rules[cidr], utils.L4Rule{
				Action:   rule.Action,
				Priority: rule.Priority,
			})
		}

		// Add current rule's L4 info
		for _, port := range rule.L4Info {
			l4Rule := utils.L4Rule{
				L4PortProtocolInfo: port,
				Action:             rule.Action,
				Priority:           rule.Priority,
			}
			cidrL4Rules[cidr] = append(cidrL4Rules[cidr], l4Rule)
		}
		processedCIDRs.insert(cidr)
	}

	// Step 4: Resolve conflicts and create final map entries
	for cidr, l4Rules := range cidrL4Rules {
		log().Debugf("cluster policy firewall rule processing complete: CIDR: %+v, Rules Count: %d", cidr, len(l4Rules))
		resolvedL4Rules := f.removeDuplicateL4Rules(l4Rules)

		_, firewallMapKey, _ := net.ParseCIDR(cidr)
		firewallKey := utils.ComputeTrieKey(*firewallMapKey, f.enableIPv6)

		firewallValue := utils.ComputeTrieValueForCPE(resolvedL4Rules)
		firewallMap[string(firewallKey)] = firewallValue
	}

	return firewallMap, nil
}

func (f *FirewallRuleProcessor) normalizeCIDR(cidr string) string {
	if !strings.Contains(cidr, "/") {
		cidr = cidr + f.hostMask
	}
	if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
		return ipNet.String()
	}
	return cidr
}

func (f *FirewallRuleProcessor) shouldSkipRule(cidr string) bool {
	if utils.IsNodeIP(f.nodeIP, cidr) {
		return true
	}
	isIPv6CIDR := isIPv6(cidr)
	if f.enableIPv6 && !isIPv6CIDR {
		log().Debugf("Skipping ipv4 rule in ipv6 cluster CIDR: %s", cidr)
		return true
	}
	if !f.enableIPv6 && isIPv6CIDR {
		log().Debugf("Skipping ipv6 rule in ipv4 cluster CIDR: %s", cidr)
		return true
	}
	return false
}

func (f *FirewallRuleProcessor) sortByCIDRLength(rules []EbpfFirewallRules) {
	sort.SliceStable(rules, func(i, j int) bool {
		cidrI := f.normalizeCIDR(string(rules[i].IPCidr))
		cidrJ := f.normalizeCIDR(string(rules[j].IPCidr))

		prefixI := f.getPrefixLength(cidrI)
		prefixJ := f.getPrefixLength(cidrJ)

		return prefixI < prefixJ // Bigger to smaller (/16 before /32)
	})
}

func (f *FirewallRuleProcessor) getPrefixLength(cidr string) int {
	parts := strings.Split(cidr, "/")
	if len(parts) != 2 {
		return 32 // Default for IPv4
	}
	prefixLen, _ := strconv.Atoi(parts[1])
	return prefixLen
}

// Rules are processed in ascending prefix length, so the last containing key
// matches the previous reverse scan. Canonicalization makes equal-length matches identical.
func (f *FirewallRuleProcessor) findMostSpecificOverlap(currentCIDR string, processedCIDRs *cidrTrie) string {
	_, currentNet, _ := net.ParseCIDR(currentCIDR)
	keys := processedCIDRs.findContainingKeys(currentNet.IP)
	if len(keys) == 0 {
		return ""
	}
	return keys[len(keys)-1]
}

func (f *FirewallRuleProcessor) removeDuplicateL4Rules(l4Rules []utils.L4Rule) []utils.L4Rule {

	uniquePorts := make(map[string]utils.L4Rule)
	var result []utils.L4Rule
	var key string

	for _, p := range l4Rules {

		portKey := 0
		endPortKey := 0

		if p.L4PortProtocolInfo.Port != nil {
			portKey = int(*p.L4PortProtocolInfo.Port)
		}

		if p.L4PortProtocolInfo.EndPort != nil {
			endPortKey = int(*p.L4PortProtocolInfo.EndPort)
		}

		if utils.IsL4RuleEmpty(p) {
			// An empty L4 rule is a catch-all: ComputeTrieValueForCPE evaluates it
			// with protocol ANY, so it must not share a key with an explicit
			// protocol-less rule (which defaults to TCP) or deduplication could
			// drop it and remove an intended deny for non-TCP traffic.
			key = fmt.Sprintf("%s-%d-%d-%d-%s", "ANY", portKey, endPortKey, p.Priority, p.Action)
		} else if p.L4PortProtocolInfo.Protocol == nil {
			key = fmt.Sprintf("%s-%d-%d-%d-%s", "TCP", portKey, endPortKey, p.Priority, p.Action)
		} else {
			// Dereference the pointer so equal protocols share a key regardless of
			// pointer identity; %v on a *corev1.Protocol alone prints its address.
			key = fmt.Sprintf("%v-%d-%d-%d-%s", *p.L4PortProtocolInfo.Protocol, portKey, endPortKey, p.Priority, p.Action)
		}

		if _, ok := uniquePorts[key]; ok {
			continue
		} else {
			uniquePorts[key] = p
		}
	}

	for _, rule := range uniquePorts {
		result = append(result, rule)
	}

	return result
}

// isIPv6 returns true if the given CIDR or IP address is IPv6.
func isIPv6(cidr string) bool {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		ip = net.ParseIP(cidr)
	}
	return ip != nil && ip.To4() == nil
}
