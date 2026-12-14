package fwruleprocessor

import (
	"fmt"
	"slices"
	"testing"

	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	corev1 "k8s.io/api/core/v1"
)

// peerPodRules builds the shape the controller hands to compilation for a
// policy whose peer is a podSelector/namespaceSelector: the control plane
// resolves the selector to one /32 rule per peer pod.
func peerPodRules(n int, port int32) []EbpfFirewallRules {
	rules := make([]EbpfFirewallRules, 0, n)
	for i := range n {
		rules = append(rules, EbpfFirewallRules{
			IPCidr: v1alpha1.NetworkAddress(fmt.Sprintf("10.1.%d.%d/32", i/250, i%250+1)),
			L4Info: []v1alpha1.Port{{Protocol: new(corev1.ProtocolTCP), Port: new(port)}},
			Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept,
		})
	}
	return rules
}

// BenchmarkFirewallRuleCompilation uses selector-expanded peer hosts for both
// policy kinds. Only NetworkPolicy supports ipBlock exceptions.
func BenchmarkFirewallRuleCompilation(b *testing.B) {
	logger.New("error", "/dev/null", 200, 1)
	processor := NewFirewallRuleProcessor("192.168.1.1", "/32", false)
	networkPolicy := processor.ComputeMapEntriesFromEndpointRules
	clusterPolicy := processor.ComputeClusterPolicyMapEntriesFromEndpointRules
	peers := peerPodRules(300, 80)
	parent := EbpfFirewallRules{
		IPCidr: "0.0.0.0/0",
		L4Info: []v1alpha1.Port{{Protocol: new(corev1.ProtocolTCP), Port: new(int32(443))}},
		Action: v1alpha1.ClusterNetworkPolicyRuleActionAccept,
	}
	withExcepts := parent
	withExcepts.Except = hostExcepts(6600)

	for _, tc := range []struct {
		name    string
		compile func([]EbpfFirewallRules) (map[string][]byte, error)
		rules   []EbpfFirewallRules
	}{
		{"NetworkPolicy/peer-pods-300", networkPolicy, peers},
		{"NetworkPolicy/large-except-6600", networkPolicy, []EbpfFirewallRules{withExcepts}},
		{"NetworkPolicy/large-except-6600-with-peers", networkPolicy, append(slices.Clone(peers), withExcepts)},
		{"ClusterNetworkPolicy/peer-pods-300", clusterPolicy, peers},
		{"ClusterNetworkPolicy/peer-pods-300-with-parent", clusterPolicy, append(slices.Clone(peers), parent)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := tc.compile(slices.Clone(tc.rules)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
