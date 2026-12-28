package controllers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The seed records which local pods each policy selects, so a policy that is deleted, or stops
// selecting a pod, before its own first reconcile still has that pod cleaned up.
func TestSeed_PolicyChangeBeforeItsFirstReconcileRemovesItsRules(t *testing.T) {
	np1 := sliceSpec{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.1.0/24")}}
	np2 := sliceSpec{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.2.0/24")}}
	deselected := np2
	deselected.pods = nil

	cases := []struct {
		name   string
		change func(fx *peFixture)
	}{
		{"policy deleted", func(fx *peFixture) { fx.deleteSlice(np2.name) }},
		{"policy stops selecting the pod", func(fx *peFixture) { fx.setSlices(np1, deselected) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPEFixture(t)
			fx.setSlices(np1, np2)
			require.NoError(t, fx.reconcileEvent(np1.name))
			tc.change(fx)
			require.NoError(t, fx.reconcileEvent(np2.name))

			got := fx.bpf.IngressByIdentifier[identifierOf("web-aaa")]
			assert.ElementsMatch(t, []string{"10.0.1.0/24"}, cidrsOf(got), "rules of web-aaa right after np-2's event")

			require.NoError(t, fx.reconcileEvent(np1.name))
			got = fx.bpf.IngressByIdentifier[identifierOf("web-aaa")]
			assert.ElementsMatch(t, []string{"10.0.1.0/24"}, cidrsOf(got), "rules of web-aaa after np-1 reconciles again")
		})
	}
}

// A pod in the seed snapshot that its policy no longer selects at the policy's first reconcile is
// cleaned up, as it is in steady state.
func TestSeed_PodDeselectedBeforeItsPolicyFirstReconcileIsCleanedUp(t *testing.T) {
	both := sliceSpec{name: "np-1-aaaaa", parent: "np-1",
		pods:    []podRef{localPod("web-aaa", "10.1.1.1"), localPod("api-aaa", "10.1.1.2")},
		ingress: []ruleRef{allow("10.0.1.0/24")}}
	webOnly := both
	webOnly.pods = []podRef{localPod("web-aaa", "10.1.1.1")}
	other := sliceSpec{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.2.0/24")}}

	fx := newPEFixture(t)
	fx.setSlices(both, other)
	// np-2 reconciles first and seeds the index while np-1 still selects both pods.
	require.NoError(t, fx.reconcileEvent(other.name))
	fx.setSlices(webOnly, other)
	require.NoError(t, fx.reconcileEvent(both.name))

	fx.assertRulesCleared(identifierOf("api-aaa"))
	assert.ElementsMatch(t, []string{"10.0.1.0/24", "10.0.2.0/24"}, cidrsOf(fx.bpf.IngressByIdentifier[identifierOf("web-aaa")]))
}
