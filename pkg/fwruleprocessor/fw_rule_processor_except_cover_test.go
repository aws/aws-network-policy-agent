package fwruleprocessor

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
)

// allowsTCP resolves ip against a decoded firewall map by longest-prefix match,
// as the BPF LPM trie does, and reports whether that entry allows TCP port.
func allowsTCP(t *testing.T, decoded map[string]string, ip string, port int) bool {
	t.Helper()
	addr := netip.MustParseAddr(ip)
	best, bestLen := "", -1
	for key, entries := range decoded {
		prefix := netip.MustParsePrefix(key)
		if prefix.Contains(addr) && prefix.Bits() > bestLen {
			best, bestLen = entries, prefix.Bits()
		}
	}
	if bestLen < 0 {
		t.Fatalf("no entry matches %s", ip)
	}
	for _, entry := range strings.Split(best, ",") {
		if entry == "any" || entry == fmt.Sprintf("tcp/%d", port) {
			return true
		}
	}
	return false
}

// TestComputeMapEntries_ExceptMustCoverWholeTarget covers excepts that share a
// target's network address but are narrower than the target. Such an except
// removes the rule's ports only from its own range, so the rest of the target
// keeps them. The first case goes through the main pass, where a narrower rule
// inherits from a broader one. The second goes through the except pass, where
// an except entry inherits from other rules on the same canonical CIDR.
func TestComputeMapEntries_ExceptMustCoverWholeTarget(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	tcp := func(port int32) []v1alpha1.Port {
		return []v1alpha1.Port{{Protocol: &protocolTCP, Port: &port}}
	}
	type probe struct {
		ip      string
		port    int
		allowed bool
	}
	const node = "10.255.0.1"
	tests := []struct {
		name   string
		rules  []EbpfFirewallRules
		want   map[string]string
		probes []probe
	}{
		{
			name: "narrower rule starting inside a broader rule's except",
			rules: []EbpfFirewallRules{
				{IPCidr: "10.0.0.0/24", Except: []v1alpha1.NetworkAddress{"10.0.0.80/30"}},
				{IPCidr: "10.0.0.64/26", L4Info: tcp(22)},
				{IPCidr: "10.0.0.80/28", L4Info: tcp(80)},
			},
			want: map[string]string{
				node + "/32":   "any",
				"10.0.0.0/24":  "any",
				"10.0.0.64/26": "any,tcp/22",
				"10.0.0.80/28": "any,tcp/22,tcp/80",
				"10.0.0.80/30": "tcp/22,tcp/80",
			},
			probes: []probe{
				{"10.0.0.83", 443, false},
				{"10.0.0.84", 443, true},
				{"10.0.0.83", 80, true},
				{"10.0.0.83", 22, true},
			},
		},
		{
			name: "except entry inheriting from a rule with a narrower except",
			rules: []EbpfFirewallRules{
				{IPCidr: "10.0.0.0/8", L4Info: tcp(80), Except: []v1alpha1.NetworkAddress{"10.1.0.0/24"}},
				{IPCidr: "10.0.0.0/8", L4Info: tcp(443), Except: []v1alpha1.NetworkAddress{"10.1.0.0/16"}},
			},
			want: map[string]string{
				node + "/32":  "any",
				"10.0.0.0/8":  "tcp/443,tcp/80",
				"10.1.0.0/16": "tcp/80",
				"10.1.0.0/24": "deny",
			},
			probes: []probe{
				{"10.1.0.255", 80, false},
				{"10.1.1.0", 80, true},
				{"10.1.1.0", 443, false},
				{"10.2.0.1", 443, true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Map iteration order is random; repeat so an order-dependent result shows up.
			for i := 0; i < 20; i++ {
				rules := append([]EbpfFirewallRules(nil), tt.rules...)
				got, err := NewFirewallRuleProcessor(node, "/32", false).ComputeMapEntriesFromEndpointRules(rules)
				if err != nil {
					t.Fatalf("iteration %d: unexpected error: %v", i, err)
				}
				decoded := decodeFirewallMap(t, got)
				if !assert.Equal(t, tt.want, decoded, "iteration %d", i) {
					return
				}
				for _, p := range tt.probes {
					assert.Equal(t, p.allowed, allowsTCP(t, decoded, p.ip, p.port), "tcp/%d to %s", p.port, p.ip)
				}
			}
		})
	}
}

func TestCIDRTrie_CoversCIDR(t *testing.T) {
	trie := newCIDRTrie()
	trie.insert("10.0.0.80/30")
	trie.insert("10.1.0.0/16")
	trie.insert("2001:db8::/64")
	tests := []struct {
		target string
		want   bool
	}{
		{"10.0.0.80/30", true},
		{"10.0.0.82/31", true},
		{"10.0.0.83/32", true},
		{"10.0.0.80/28", false},
		{"10.0.0.84/32", false},
		{"10.1.2.0/24", true},
		{"10.0.0.0/8", false},
		{"::ffff:10.1.2.0/120", true},
		{"2001:db8::5/128", true},
		{"2001:db8::/48", false},
	}
	for _, tt := range tests {
		_, target, err := net.ParseCIDR(tt.target)
		if err != nil {
			t.Fatalf("parse %s: %v", tt.target, err)
		}
		assert.Equal(t, tt.want, trie.coversCIDR(target), tt.target)
	}
	assert.False(t, trie.coversCIDR(nil))
}
