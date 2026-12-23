package fwruleprocessor

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
)

func TestParsedCIDRMatchesLegacyKey(t *testing.T) {
	for _, cidr := range []string{
		"10.161.0.7/8", "192.168.1.7/32", "0.0.0.0/0",
		"2001:db8:abcd::7/32", "2001:db8::7/128", "::/0",
		"::ffff:10.161.0.7/104", "::ffff:10.0.0.7/128", "::ffff:10.0.0.7/80",
		"10.1.2.3/024", "2001:db8::/064",
	} {
		t.Run(cidr, func(t *testing.T) {
			_, legacy, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatal(err)
			}
			prefix, err := parsePrefix(cidr)
			if err != nil {
				t.Fatal(err)
			}
			prefix = canonicalPrefix(prefix)
			if prefix.String() != legacy.String() {
				t.Fatalf("canonical CIDR = %s, want %s", prefix, legacy)
			}
			// The compiler historically reparsed IPNet.String before encoding.
			_, legacy, _ = net.ParseCIDR(legacy.String())
			for _, ipv6 := range []bool{false, true} {
				if got, want := utils.ComputeTrieKeyFromPrefix(prefix, ipv6), utils.ComputeTrieKey(*legacy, ipv6); !bytes.Equal(got, want) {
					t.Fatalf("IPv6=%t: key = %x, want %x", ipv6, got, want)
				}
			}
		})
	}
	processor := NewFirewallRuleProcessor("192.168.1.1", "/32", false)
	rules, err := processor.parseRules([]EbpfFirewallRules{{IPCidr: "10.0.0.7"}, {IPCidr: "::ffff:10.0.0.7/104"}})
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].prefix.String() != "10.0.0.7/32" || rules[1].prefix.String() != "10.0.0.0/8" {
		t.Fatalf("bare-IP default or IPv4-mapped canonicalization changed: %+v", rules)
	}
}

func TestCompilationAcceptsLegacyPrefixLengths(t *testing.T) {
	processor := NewFirewallRuleProcessor("192.168.1.1", "/032", false)
	standard := NewFirewallRuleProcessor("192.168.1.1", "/32", false)
	for _, tc := range []struct {
		name    string
		compile func(*FirewallRuleProcessor, []EbpfFirewallRules) (map[string][]byte, error)
		entries int
	}{
		{"NetworkPolicy", (*FirewallRuleProcessor).ComputeMapEntriesFromEndpointRules, 3},
		{"ClusterNetworkPolicy", (*FirewallRuleProcessor).ComputeClusterPolicyMapEntriesFromEndpointRules, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.compile(processor, []EbpfFirewallRules{{
				IPCidr: "10.1.2.3/024", Except: []v1alpha1.NetworkAddress{"10.1.2.128/025"},
				Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept,
			}})
			if err != nil {
				t.Fatal(err)
			}
			want, err := tc.compile(standard, []EbpfFirewallRules{{
				IPCidr: "10.1.2.3/24", Except: []v1alpha1.NetworkAddress{"10.1.2.128/25"},
				Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept,
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.entries || !maps.EqualFunc(got, want, bytes.Equal) {
				t.Fatalf("padded prefixes produced %x, want %d entries matching %x", got, tc.entries, want)
			}
		})
	}
}

func TestIPv6CompilationSkipsBareIPv4(t *testing.T) {
	processor := NewFirewallRuleProcessor("2001:db8::1", "/128", true)
	for name, compile := range map[string]func([]EbpfFirewallRules) (map[string][]byte, error){
		"NetworkPolicy":        processor.ComputeMapEntriesFromEndpointRules,
		"ClusterNetworkPolicy": processor.ComputeClusterPolicyMapEntriesFromEndpointRules,
	} {
		t.Run(name, func(t *testing.T) {
			validRules := []EbpfFirewallRules{
				{IPCidr: "10.2.0.0/16"},
				{IPCidr: "2001:db8:1::/64"},
				{IPCidr: "2001:db8:1::7/128"},
			}
			want, err := compile(slices.Clone(validRules))
			if err != nil {
				t.Fatal(err)
			}
			for _, cidr := range []string{"10.1.2.3", "010.0.0.0/8", "10.0.0.0/33", "fd00::/129", "invalid"} {
				t.Run(cidr, func(t *testing.T) {
					rules := append([]EbpfFirewallRules{{
						IPCidr: v1alpha1.NetworkAddress(cidr),
						Except: []v1alpha1.NetworkAddress{"ignored-invalid-exception"},
					}}, validRules...)
					got, err := compile(rules)
					if err != nil {
						t.Fatal(err)
					}
					if !maps.EqualFunc(got, want, bytes.Equal) {
						t.Fatalf("skipped rule changed valid IPv6 entries: got %v, want %v", got, want)
					}
					// The caller's slice must not be reordered or rewritten.
					if cidr == "10.1.2.3" && rules[0].IPCidr != "10.1.2.3" {
						t.Fatalf("caller's rule slice was modified: %v", rules)
					}
				})
			}
		})
	}
}

func TestClusterPolicyCompilationDropsUnparseableAllowCIDRs(t *testing.T) {
	processor := NewFirewallRuleProcessor("192.168.1.1", "/32", false)
	_, node, _ := net.ParseCIDR("192.168.1.1/32")
	nodeKey := string(utils.ComputeTrieKey(*node, false))
	for _, cidr := range []string{"10.0.0.0/33", "fd00::/129", "invalid"} {
		t.Run(cidr, func(t *testing.T) {
			got, err := processor.ComputeClusterPolicyMapEntriesFromEndpointRules([]EbpfFirewallRules{{IPCidr: v1alpha1.NetworkAddress(cidr), Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept}})
			if err != nil {
				t.Fatalf("unparseable CIDR must be dropped, not fail compilation: %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("entries = %v, want only the node allow entry", got)
			}
			if _, ok := got[nodeKey]; !ok {
				t.Fatal("node allow entry missing")
			}
		})
	}
}

func TestClusterPolicyCompilationRejectsMalformedDeny(t *testing.T) {
	for _, tc := range []struct {
		node, mask        string
		ipv6              bool
		peer, otherFamily v1alpha1.NetworkAddress
	}{
		{"192.0.2.1", "/32", false, "192.0.2.7", "2001:db8::7/128"},
		{"2001:db8::1", "/128", true, "2001:db8::7", "192.0.2.7"},
	} {
		t.Run(tc.node, func(t *testing.T) {
			f := NewFirewallRuleProcessor(tc.node, tc.mask, tc.ipv6)
			valid := []EbpfFirewallRules{
				{IPCidr: tc.peer, Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept},
				{IPCidr: tc.otherFamily, Action: v1alpha1.ClusterNetworkPolicyRuleActionDeny},
			}
			got, err := f.ComputeClusterPolicyMapEntriesFromEndpointRules(valid)
			if err != nil || len(got) != 2 {
				t.Fatalf("valid and other-family rules: got %d entries, err %v", len(got), err)
			}
			got, err = f.ComputeClusterPolicyMapEntriesFromEndpointRules(append(valid, EbpfFirewallRules{
				IPCidr: "malformed", Action: v1alpha1.ClusterNetworkPolicyRuleActionDeny,
			}))
			if err == nil || got != nil {
				t.Fatalf("malformed deny must reject the whole direction: got %v, err %v", got, err)
			}
		})
	}
}

func TestCompilationRejectsInvalidNodeCIDRs(t *testing.T) {
	for _, tt := range []struct {
		node string
		mask string
		ipv6 bool
	}{
		{"invalid", "/32", false},
		{"192.168.1.1", "/33", false},
		{"2001:db8::1", "/129", true},
	} {
		t.Run(tt.node+tt.mask, func(t *testing.T) {
			processor := NewFirewallRuleProcessor(tt.node, tt.mask, tt.ipv6)
			for name, compile := range map[string]func([]EbpfFirewallRules) (map[string][]byte, error){
				"NetworkPolicy":        processor.ComputeMapEntriesFromEndpointRules,
				"ClusterNetworkPolicy": processor.ComputeClusterPolicyMapEntriesFromEndpointRules,
			} {
				t.Run(name, func(t *testing.T) {
					got, err := compile(nil)
					if err == nil || got != nil {
						t.Fatalf("invalid node CIDR must fail compilation: entries=%v, error=%v", got, err)
					}
				})
			}
		})
	}
}

// legacyCanonicalizeExcept is the except handling as it was before firewall
// rule compilation was keyed by netip.Prefix, copied from that revision and
// kept as a reference oracle. net.ParseCIDR returns the already-masked network
// address in ipNet.IP, so this version decided the address family on the
// masked form as a side effect of the API.
func legacyCanonicalizeExcept(cidr string, enableIPv6 bool) (string, bool, error) {
	if !strings.Contains(cidr, "/") {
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
	case !enableIPv6 && (addr.Is4() || addr.Is4In6()):
		return ipNet.String(), true, nil
	case enableIPv6 && addr.Is4In6():
		return netip.PrefixFrom(addr, ones).String(), true, nil
	case enableIPv6 && addr.Is6() && !addr.Is4In6():
		return ipNet.String(), true, nil
	}
	return "", false, nil
}

// TestCanonicalizeExceptMatchesLegacy differentially checks the netip-based
// except handling against the previous net.ParseCIDR-based implementation
// across both cluster families, every prefix length, bare addresses and
// malformed input: both must make the same accept/reject/error decision, and
// accepted excepts must encode to the same BPF key. This pins down semantics
// the old API provided implicitly (such as masking before the family check)
// that a type-level refactor can silently drop.
func TestCanonicalizeExceptMatchesLegacy(t *testing.T) {
	bases := []string{
		"10.0.0.0", "10.161.255.255", "0.0.0.0", "255.255.255.255", "192.168.1.5",
		"::ffff:10.1.2.3", "::ffff:0:0", "::ffff:255.255.255.255",
		"2001:db8::1", "::", "::1", "fe80::1", "ff02::2",
	}
	inputs := []string{"", "not-a-cidr", "/24", "10.0.0.0/", "300.1.2.3/8", "10.1.2.3/024", "2001:db8::/064"}
	for _, base := range bases {
		inputs = append(inputs, base) // bare address
		for mask := range 129 {
			inputs = append(inputs, fmt.Sprintf("%s/%d", base, mask))
		}
	}

	for _, enableIPv6 := range []bool{false, true} {
		f := &FirewallRuleProcessor{enableIPv6: enableIPv6}
		for _, input := range inputs {
			wantStr, wantOK, wantErr := legacyCanonicalizeExcept(input, enableIPv6)
			gotPrefix, gotOK, gotErr := f.canonicalizeExcept(input)

			if (gotErr != nil) != (wantErr != nil) || gotOK != wantOK {
				t.Fatalf("ipv6=%v except %q: got (ok=%v, err=%v), legacy (ok=%v, err=%v)",
					enableIPv6, input, gotOK, gotErr, wantOK, wantErr)
			}
			if !gotOK {
				continue
			}

			_, wantNet, err := net.ParseCIDR(wantStr)
			if err != nil {
				t.Fatalf("ipv6=%v except %q: legacy result %q does not re-parse: %v", enableIPv6, input, wantStr, err)
			}
			wantKey := utils.ComputeTrieKey(*wantNet, enableIPv6)
			gotKey := utils.ComputeTrieKeyFromPrefix(gotPrefix, enableIPv6)
			if !bytes.Equal(wantKey, gotKey) {
				t.Fatalf("ipv6=%v except %q: key %x (prefix %s), legacy key %x (%q)",
					enableIPv6, input, gotKey, gotPrefix, wantKey, wantStr)
			}

			// Independent invariants, not derived from the legacy oracle: an
			// accepted except is masked and belongs to the cluster's family.
			if gotPrefix != gotPrefix.Masked() {
				t.Fatalf("ipv6=%v except %q: accepted prefix %s has host bits set", enableIPv6, input, gotPrefix)
			}
			if !enableIPv6 && !gotPrefix.Addr().Is4() {
				t.Fatalf("ipv6=%v except %q: accepted non-IPv4 prefix %s in an IPv4 cluster", enableIPv6, input, gotPrefix)
			}
			if enableIPv6 && !gotPrefix.Addr().Is6() {
				t.Fatalf("ipv6=%v except %q: accepted non-IPv6 prefix %s in an IPv6 cluster", enableIPv6, input, gotPrefix)
			}
		}
	}
}
