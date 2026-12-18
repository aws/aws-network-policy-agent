package controllers

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// After an agent restart the pod-to-policy index is empty and PolicyEndpoints are reconciled one
// at a time. Each write for a pod must carry the rules of every policy selecting it, not only
// the policies reconciled so far.
func TestRestart_FirstPassNeverWritesPartialRuleSet(t *testing.T) {
	cases := []struct {
		name        string
		slices      []sliceSpec
		wantIngress map[string][]string
		wantEgress  map[string][]string
	}{
		{
			name: "three policies select one pod",
			slices: []sliceSpec{
				{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.1.0/24")}},
				{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.2.0/24")}},
				{name: "np-3-aaaaa", parent: "np-3", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.3.0/24")}},
			},
			wantIngress: map[string][]string{"web-aaa": {"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}},
		},
		{
			name: "ingress and egress policies overlap on two pods",
			slices: []sliceSpec{
				{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1"), localPod("api-aaa", "10.1.1.2")}, ingress: []ruleRef{allow("10.0.1.0/24")}},
				{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, egress: []ruleRef{allow("10.0.2.0/24")}},
				{name: "np-3-aaaaa", parent: "np-3", pods: []podRef{localPod("web-aaa", "10.1.1.1"), localPod("api-aaa", "10.1.1.2")}, egress: []ruleRef{allow("10.0.3.0/24")}},
			},
			wantIngress: map[string][]string{"web-aaa": {"10.0.1.0/24"}, "api-aaa": {"10.0.1.0/24"}},
			wantEgress:  map[string][]string{"web-aaa": {"10.0.2.0/24", "10.0.3.0/24"}, "api-aaa": {"10.0.3.0/24"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPEFixture(t)
			fx.setSlices(tc.slices...)
			for _, s := range tc.slices {
				require.NoError(t, fx.reconcileEvent(s.name))
				for pod, want := range tc.wantIngress {
					if got, written := fx.bpf.IngressByIdentifier[identifierOf(pod)]; written {
						assert.ElementsMatch(t, want, cidrsOf(got), "ingress rules of %s after reconciling %s", pod, s.name)
					}
				}
				for pod, want := range tc.wantEgress {
					if got, written := fx.bpf.EgressByIdentifier[identifierOf(pod)]; written {
						assert.ElementsMatch(t, want, cidrsOf(got), "egress rules of %s after reconciling %s", pod, s.name)
					}
				}
			}
			for pod, want := range tc.wantIngress {
				got := cidrsOf(fx.bpf.IngressByIdentifier[identifierOf(pod)])
				slices.Sort(got)
				assert.Equal(t, want, got, "final ingress rules of %s", pod)
			}
		})
	}
}
