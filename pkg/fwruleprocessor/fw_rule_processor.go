package fwruleprocessor

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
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

// parsedFirewallRule carries a rule together with its CIDR parsed once, so the
// rest of the compilation never re-parses strings.
type parsedFirewallRule struct {
	EbpfFirewallRules
	prefix netip.Prefix // canonical: host bits masked, IPv4-mapped unmapped
}

type FirewallRuleProcessor struct {
	// Primary IP of the node
	nodeIP   netip.Addr
	nodeKey  string
	nodeErr  error
	hostMask string
	// Flag to track the IPv6 mode
	enableIPv6 bool
}

func NewFirewallRuleProcessor(nodeIP string, hostMask string, enableIPv6 bool) *FirewallRuleProcessor {
	address, err := netip.ParseAddr(nodeIP)
	var nodeKey string
	if err == nil {
		var prefix netip.Prefix
		prefix, err = parsePrefix(nodeIP + hostMask)
		if err == nil {
			nodeKey = string(utils.ComputeTrieKeyFromPrefix(prefix.Masked(), enableIPv6))
		}
	}
	fwrp := &FirewallRuleProcessor{
		nodeIP:     address,
		nodeKey:    nodeKey,
		nodeErr:    err,
		hostMask:   hostMask,
		enableIPv6: enableIPv6,
	}
	return fwrp
}

// ComputeMapEntriesFromEndpointRules compiles NetworkPolicy rules into LPM entries.
// Broader prefixes are processed first so narrower entries inherit the applicable
// ports. Each rule's exceptions exclude only that rule's contribution.
func (f *FirewallRuleProcessor) ComputeMapEntriesFromEndpointRules(firewallRules []EbpfFirewallRules) (map[string][]byte, error) {

	firewallMap := make(map[string][]byte)
	cidrsMap := make(map[netip.Prefix][]v1alpha1.Port)
	exceptCidrs := make(map[netip.Prefix]struct{})
	nonHostCIDRs := make(map[netip.Prefix][]cidrContribution)
	containmentTrie := newCIDRTrie()

	//Traffic from the local node should always be allowed. Add NodeIP by default to map entries.
	if f.nodeErr != nil {
		return nil, fmt.Errorf("parse node CIDR: %w", f.nodeErr)
	}
	value := utils.ComputeTrieValue([]v1alpha1.Port{}, true, false)
	firewallMap[f.nodeKey] = value

	// NetworkPolicy rules only grant access; invalid rules contribute no ports.
	rules, _ := f.parseRules(firewallRules)
	sortFirewallRulesByPrefixLength(rules)

	for _, firewallRule := range rules {
		if f.shouldSkipRule(firewallRule.prefix) {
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
		for _, exceptCidr := range excepts {
			exceptCidrs[exceptCidr] = struct{}{}
		}

		// If no L4 specified add catch all entry
		if len(firewallRule.L4Info) == 0 {
			log().Debugf("No L4 specified. Add Catch all entry CIDR: %s", firewallRule.prefix)
			addCatchAllL4Entry(&firewallRule.EbpfFirewallRules)
		}

		prefix := firewallRule.prefix
		ports := firewallRule.L4Info
		inherited, seen := cidrsMap[prefix]
		if !seen {
			inherited = checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(prefix, containmentTrie, nonHostCIDRs)
		}
		cidrsMap[prefix] = append(slices.Clip(ports), inherited...)
		if prefix.Bits() < prefix.Addr().BitLen() {
			nonHostCIDRs[prefix] = append(nonHostCIDRs[prefix], newCIDRContribution(ports, excepts))
			if !seen {
				containmentTrie.insert(prefix)
			}
		}
	}

	for except := range exceptCidrs {
		if _, ok := cidrsMap[except]; ok {
			continue
		}
		// Other rules can still allow ports throughout this rule's except range.
		ports := checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(except, containmentTrie, nonHostCIDRs)
		if len(ports) == 0 {
			ports = []v1alpha1.Port{{Protocol: &DENY_ALL_PROTOCOL}}
		}
		cidrsMap[except] = ports
	}

	for prefix, ports := range cidrsMap {
		log().Debugf("Updating Map with IP Key: %s", prefix)
		key := utils.ComputeTrieKeyFromPrefix(prefix, f.enableIPv6)
		firewallMap[string(key)] = utils.ComputeTrieValue(mergeDuplicateL4Info(ports), false, false)
	}

	return firewallMap, nil
}

// canonicalizeExcepts returns the except CIDRs that can be encoded in this
// cluster's trie, each parsed into its canonical map-key form. It never writes
// into the caller's (possibly cached) array. It returns an error if any except
// can't be parsed.
func (f *FirewallRuleProcessor) canonicalizeExcepts(excepts []v1alpha1.NetworkAddress) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(excepts))
	for _, except := range excepts {
		canonical, ok, err := f.canonicalizeExcept(string(except))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, canonical)
		}
	}
	return out, nil
}

// canonicalizeExcept masks an except CIDR and checks it against the cluster
// family. It returns ok=false for an except of the other family, and an error
// if the except can't be parsed.
func (f *FirewallRuleProcessor) canonicalizeExcept(cidr string) (netip.Prefix, bool, error) {
	if !strings.Contains(cidr, "/") {
		// A bare address is a single host of its own family.
		if strings.Contains(cidr, ":") {
			cidr += "/128"
		} else {
			cidr += "/32"
		}
	}
	prefix, err := parsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, false, fmt.Errorf("except %q is not a valid CIDR: %v", cidr, err)
	}
	// The family check must use the masked address: masking a v4-mapped except
	// shorter than /96 (e.g. ::ffff:10.1.2.3/80) zeroes the ffff marker, so the
	// except denotes a native IPv6 range, not an IPv4 one.
	masked := prefix.Masked()
	addr := masked.Addr()

	switch {
	case !f.enableIPv6 && (addr.Is4() || addr.Is4In6()):
		// IPv4 cluster: a native or IPv4-mapped except is an IPv4 range, keyed in IPv4 form.
		return canonicalPrefix(masked), true, nil
	case f.enableIPv6 && addr.Is6():
		// IPv6 trie keys keep all 16 bytes, including the IPv4-mapped prefix.
		return masked, true, nil
	}
	// The other family can't narrow a rule of this cluster's family, so skipping it is safe.
	log().Debugf("Skipping except CIDR %s: address family does not match the cluster", cidr)
	return netip.Prefix{}, false, nil
}

// sorting Firewall Rules in Ascending Order of canonical prefix length.
// A stable sort is used so that rules sharing the same prefix length retain a
// deterministic relative order; this keeps the L4-info inheritance in
// checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie stable across runs.
func sortFirewallRulesByPrefixLength(rules []parsedFirewallRule) {
	slices.SortStableFunc(rules, func(a, b parsedFirewallRule) int {
		return cmp.Compare(a.prefix.Bits(), b.prefix.Bits())
	})
}

func addCatchAllL4Entry(firewallRule *EbpfFirewallRules) {
	catchAllL4Entry := v1alpha1.Port{
		Protocol: &CATCH_ALL_PROTOCOL,
	}
	firewallRule.L4Info = append(slices.Clip(firewallRule.L4Info), catchAllL4Entry)
}

// cidrContribution keeps a rule's exceptions paired with its own ports.
type cidrContribution struct {
	L4Info  []v1alpha1.Port
	Excepts *cidrTrie
}

func newCIDRContribution(ports []v1alpha1.Port, excepts []netip.Prefix) cidrContribution {
	contribution := cidrContribution{L4Info: ports}
	if len(excepts) > 0 {
		contribution.Excepts = newCIDRTrie()
		for _, except := range excepts {
			contribution.Excepts.insert(except)
		}
	}
	return contribution
}

func checkAndDeriveL4InfoFromAnyMatchingCIDRsTrie(target netip.Prefix,
	trie *cidrTrie, nonHostCIDRs map[netip.Prefix][]cidrContribution) []v1alpha1.Port {
	var ports []v1alpha1.Port
	target = canonicalPrefix(target)
	for _, prefix := range trie.findContainingKeys(target.Addr()) {
		// During the except pass a narrower prefix can share the target's first address.
		if prefix.Bits() > target.Bits() {
			continue
		}
		for _, contribution := range nonHostCIDRs[prefix] {
			if contribution.Excepts == nil || !contribution.Excepts.coversCIDR(target) {
				ports = append(ports, contribution.L4Info...)
			}
		}
	}
	return ports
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

	return result
}

func (f *FirewallRuleProcessor) ComputeClusterPolicyMapEntriesFromEndpointRules(firewallRules []EbpfFirewallRules) (map[string][]byte, error) {
	firewallMap := make(map[string][]byte)
	cidrL4Rules := make(map[netip.Prefix][]utils.L4Rule)
	processedCIDRs := newCIDRTrie()

	// Traffic from the local node should always be allowed. Add NodeIP by default to map entries.
	// This ensures kubelet liveness/readiness probes are never blocked by cluster network policies.
	if f.nodeErr != nil {
		return nil, fmt.Errorf("parse node CIDR: %w", f.nodeErr)
	}
	nodeIPL4Rule := []utils.L4Rule{
		{
			Action:   "Accept",
			Priority: 0, // Highest priority — node-IP allow must not be overridden
		},
	}
	value := utils.ComputeTrieValueForCPE(nodeIPL4Rule)
	firewallMap[f.nodeKey] = value

	// Step 1: Sort by CIDR length
	rules, err := f.parseRules(firewallRules)
	if err != nil {
		return nil, err
	}
	sortFirewallRulesByPrefixLength(rules)

	// Step 2-3: Process each CIDR and handle overlaps
	for _, rule := range rules {

		cidr := rule.prefix
		if f.shouldSkipRule(cidr) {
			continue
		}

		// Find the most specific overlapping CIDR
		overlappingCIDR := findMostSpecificOverlap(cidr, processedCIDRs)

		// Copy L4 rules from overlapping CIDR if found
		// A CIDR that was already processed (same CIDR in several rules) already holds its own rules;
		// copying them onto itself would double the list on every repeat.
		if overlappingCIDR.IsValid() && overlappingCIDR != cidr {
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

		firewallKey := utils.ComputeTrieKeyFromPrefix(cidr, f.enableIPv6)

		firewallValue := utils.ComputeTrieValueForCPE(resolvedL4Rules)
		firewallMap[string(firewallKey)] = firewallValue
	}

	return firewallMap, nil
}

// parseRules returns valid rules and any malformed cluster-policy deny that would
// make a partial refresh unsafe. NetworkPolicy has no deny action.
func (f *FirewallRuleProcessor) parseRules(rules []EbpfFirewallRules) ([]parsedFirewallRule, error) {
	parsed := make([]parsedFirewallRule, 0, len(rules))
	var denyErr error
	for _, rule := range rules {
		cidr := string(rule.IPCidr)
		if !strings.Contains(cidr, "/") {
			mask := f.hostMask
			if f.enableIPv6 && !strings.Contains(cidr, ":") {
				mask = "/32" // A bare IPv4 peer is valid and will be filtered by family.
			}
			cidr += mask
		}
		prefix, err := parsePrefix(cidr)
		if err != nil {
			if rule.Action == v1alpha1.ClusterNetworkPolicyRuleActionDeny && denyErr == nil {
				denyErr = fmt.Errorf("invalid cluster policy Deny CIDR %q: %w", rule.IPCidr, err)
			}
			log().Errorf("Skipping rule %s: not a valid CIDR: %v", rule.IPCidr, err)
			continue
		}
		parsed = append(parsed, parsedFirewallRule{
			EbpfFirewallRules: rule,
			prefix:            canonicalPrefix(prefix),
		})
	}
	return parsed, denyErr
}

func parsePrefix(cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err == nil {
		return prefix, nil
	}
	// Keep spellings accepted by net.ParseCIDR, such as zero-padded prefix lengths.
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return netip.Prefix{}, err
	}
	address, _ := netip.AddrFromSlice(network.IP)
	bits, _ := network.Mask.Size()
	return netip.PrefixFrom(address, bits), nil
}

func canonicalPrefix(prefix netip.Prefix) netip.Prefix {
	prefix = prefix.Masked()
	// Match net.IPNet.String's IPv4-mapped CIDR normalization.
	if prefix.Addr().Is4In6() {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix
}

func (f *FirewallRuleProcessor) shouldSkipRule(cidr netip.Prefix) bool {
	if f.nodeIP.Unmap() == cidr.Addr() {
		return true
	}
	isIPv6CIDR := cidr.Addr().Is6()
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

func findMostSpecificOverlap(current netip.Prefix, processed *cidrTrie) netip.Prefix {
	keys := processed.findContainingKeys(current.Addr())
	if len(keys) == 0 {
		return netip.Prefix{}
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
