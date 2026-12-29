package controllers

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	policyendpoint "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	mock_client "github.com/aws/aws-network-policy-agent/mocks/controller-runtime/client"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	npatypes "github.com/aws/aws-network-policy-agent/pkg/types"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/golang/mock/gomock"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestPolicyEndpointReconcile(t *testing.T) {
	namespace := "my-namespace"
	p1N1 := policyendpoint.PodEndpoint{
		HostIP:    "1.1.1.1",
		PodIP:     "10.1.1.1",
		Name:      "deployment1rs-1",
		Namespace: namespace,
	}
	p2N1 := policyendpoint.PodEndpoint{
		HostIP:    "1.1.1.1",
		PodIP:     "10.1.1.2",
		Name:      "deployment1rs-2",
		Namespace: namespace,
	}

	nodeIp := "1.1.1.1"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	t.Run("Reconcile call for Create PolicyEndpoint with PodEndpoint local to Node", func(t *testing.T) {
		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := NewPolicyEndpointsReconciler(mockClient, nodeIp, &ebpf.MockBpfClient{})

		policyEndpoint := getPolicyEndpoint("allow-all-egress", "my-namespace", []policyendpoint.PodEndpoint{p1N1, p2N1})

		mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{
			Name:      policyEndpoint.GetName(),
			Namespace: policyEndpoint.GetNamespace(),
		}, gomock.Any(), gomock.Any()).DoAndReturn(
			func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
				*currentPE = policyEndpoint
				return nil
			},
		).AnyTimes()

		mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
			func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
				*list = policyendpoint.PolicyEndpointList{
					Items: []policyendpoint.PolicyEndpoint{policyEndpoint},
				}
				return nil
			},
		).AnyTimes()

		_, err := policyEndpointReconciler.Reconcile(context.TODO(), peRequestOf(&policyEndpoint))

		assert.Nil(t, err)
		val, ok := policyEndpointReconciler.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier("allow-all-egress", "my-namespace"))
		assert.True(t, ok)
		assert.True(t, lo.Contains(val.([]string), "deployment1rs@my-namespace"))

		val, ok = policyEndpointReconciler.podIdentifierToPolicyEndpointMap.Load("deployment1rs@my-namespace")
		assert.True(t, ok)
		assert.Contains(t, val.([]utils.PolicyEndpointRef), utils.PolicyEndpointRef{Name: "allow-all-egress-abcd", Parent: "allow-all-egress"})

		val, ok = policyEndpointReconciler.policyEndpointSelectorMap.Load(peRequestOf(&policyEndpoint))
		assert.True(t, ok)
		assert.Equal(t, 2, len(val.([]npatypes.Pod)))
	})

	t.Run("Reconcile for Create and Delete PE", func(t *testing.T) {
		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := NewPolicyEndpointsReconciler(mockClient, nodeIp, &ebpf.MockBpfClient{})

		policyEndpoint := getPolicyEndpoint("allow-all-egress", "my-namespace", []policyendpoint.PodEndpoint{p1N1, p2N1})

		mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{
			Name:      policyEndpoint.GetName(),
			Namespace: policyEndpoint.GetNamespace(),
		}, gomock.Any(), gomock.Any()).DoAndReturn(
			func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
				*currentPE = policyEndpoint
				return nil
			},
		).MaxTimes(3)

		// The first reconcile seeds the pod index with one cluster-wide List.
		mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
			func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
				*list = policyendpoint.PolicyEndpointList{
					Items: []policyendpoint.PolicyEndpoint{policyEndpoint},
				}
				return nil
			},
		).Times(1)

		mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
			func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
				*list = policyendpoint.PolicyEndpointList{
					Items: []policyendpoint.PolicyEndpoint{policyEndpoint},
				}
				return nil
			},
		).MaxTimes(1)

		_, err := policyEndpointReconciler.Reconcile(context.TODO(), peRequestOf(&policyEndpoint))

		assert.Nil(t, err)
		val, ok := policyEndpointReconciler.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier("allow-all-egress", "my-namespace"))
		assert.True(t, ok)
		assert.True(t, lo.Contains(val.([]string), "deployment1rs@my-namespace"))

		val, ok = policyEndpointReconciler.podIdentifierToPolicyEndpointMap.Load("deployment1rs@my-namespace")
		assert.True(t, ok)
		assert.Contains(t, val.([]utils.PolicyEndpointRef), utils.PolicyEndpointRef{Name: "allow-all-egress-abcd", Parent: "allow-all-egress"})

		val, ok = policyEndpointReconciler.policyEndpointSelectorMap.Load(peRequestOf(&policyEndpoint))
		assert.True(t, ok)
		assert.Equal(t, 2, len(val.([]npatypes.Pod)))

		mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{
			Name:      policyEndpoint.GetName(),
			Namespace: policyEndpoint.GetNamespace(),
		}, gomock.Any(), gomock.Any()).DoAndReturn(
			func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
				return apierrors.NewNotFound(schema.GroupResource{Group: networking.SchemeGroupVersion.Group, Resource: ""}, "")
			},
		).AnyTimes()

		mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
			func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
				*list = policyendpoint.PolicyEndpointList{}
				return nil
			},
		).AnyTimes()

		_, err = policyEndpointReconciler.Reconcile(context.TODO(), peRequestOf(&policyEndpoint))
		assert.Nil(t, err)
		assert.Equal(t, 0, sizeOfSyncMap(&policyEndpointReconciler.networkPolicyToPodIdentifierMap))
		assert.Equal(t, 0, sizeOfSyncMap(&policyEndpointReconciler.podIdentifierToPolicyEndpointMap))
		assert.Equal(t, 0, sizeOfSyncMap(&policyEndpointReconciler.policyEndpointSelectorMap))

	})
}

func getPolicyEndpoint(npName string, namespace string, podEndpoints []policyendpoint.PodEndpoint) policyendpoint.PolicyEndpoint {
	return policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      npName + "-abcd",
			Namespace: namespace,
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector:          &metav1.LabelSelector{},
			PodSelectorEndpoints: podEndpoints,
			PolicyRef: policyendpoint.PolicyReference{
				Name:      npName,
				Namespace: namespace,
			},
			Egress: []policyendpoint.EndpointInfo{},
		},
	}
}

func sizeOfSyncMap(m *sync.Map) int {
	count := 0
	m.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

// TestPolicyEndpointNonLocalPodIdentifierChurn is a regression test for the
// podIdentifierToPolicyEndpointMap memory leak. A NetworkPolicy selects pods
// across the cluster; on any given node only some are local. Non-local pods are
// registered into podIdentifierToPolicyEndpointMap cluster-wide. If those pods
// churn with names that stay unique after stripping the final dash-segment
// (e.g. a fresh Job per task with a UUID in the name), each produces a distinct
// podIdentifier. Before the fix, networkPolicyToPodIdentifierMap only tracked
// local identifiers, so churned non-local identifiers were never diffed out and
// podIdentifierToPolicyEndpointMap grew without bound. This test churns the
// non-local pods and asserts both maps stay bounded, while the live local pod
// and the live non-local sibling are retained (preserving the strict-mode
// fast-path lookup).
func TestPolicyEndpointNonLocalPodIdentifierChurn(t *testing.T) {
	namespace := "my-namespace"
	nodeIp := "1.1.1.1"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	// A local pod that always stays alive (keeps the PE reconciling and its
	// identifier permanently active).
	localPod := policyendpoint.PodEndpoint{
		HostIP:    policyendpoint.NetworkAddress(nodeIp),
		PodIP:     "10.1.1.1",
		Name:      "deployment1rs-1",
		Namespace: namespace,
	}
	// A non-local sibling that also stays alive (its identifier must be retained
	// so the strict-mode fast path can still find it).
	stableRemotePod := policyendpoint.PodEndpoint{
		HostIP:    "2.2.2.2",
		PodIP:     "10.2.2.2",
		Name:      "deployment2rs-1",
		Namespace: namespace,
	}

	localIdentifier := utils.GetPodIdentifier(localPod.Name, localPod.Namespace)
	stableRemoteIdentifier := utils.GetPodIdentifier(stableRemotePod.Name, stableRemotePod.Namespace)

	mockClient := mock_client.NewMockClient(ctrl)
	r := NewPolicyEndpointsReconciler(mockClient, nodeIp, &ebpf.MockBpfClient{})

	// currentPE holds the PE the mock returns; each churn round rewrites its
	// PodSelectorEndpoints to swap in a freshly-named non-local Job pod.
	var currentPE policyendpoint.PolicyEndpoint

	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*pe = currentPE
			return nil
		},
	).AnyTimes()

	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{currentPE}}
			return nil
		},
	).AnyTimes()

	churnRounds := 50
	for i := 0; i < churnRounds; i++ {
		// Each round: a brand-new non-local Job pod whose identifier is unique
		// (name stays unique after stripping the final dash-segment).
		churnPod := policyendpoint.PodEndpoint{
			HostIP:    "3.3.3.3",
			PodIP:     "10.3.3.3",
			Name:      fmt.Sprintf("task-uuid%d-abcd", i),
			Namespace: namespace,
		}
		currentPE = getPolicyEndpoint("allow-all-egress", namespace,
			[]policyendpoint.PodEndpoint{localPod, stableRemotePod, churnPod})

		_, err := r.Reconcile(context.TODO(), peRequestOf(&currentPE))
		assert.Nil(t, err)
	}

	// podIdentifierToPolicyEndpointMap must NOT accumulate one entry per churned
	// Job. Only the live identifiers should remain: local + stable remote + the
	// single most-recent churn pod.
	assert.Equal(t, 3, sizeOfSyncMap(&r.podIdentifierToPolicyEndpointMap),
		"podIdentifierToPolicyEndpointMap leaked churned non-local identifiers")

	// The live local and live non-local sibling identifiers must be retained.
	_, ok := r.podIdentifierToPolicyEndpointMap.Load(localIdentifier)
	assert.True(t, ok, "local identifier should be retained")
	_, ok = r.podIdentifierToPolicyEndpointMap.Load(stableRemoteIdentifier)
	assert.True(t, ok, "stable non-local sibling identifier should be retained (strict-mode fast path)")

	// networkPolicyToPodIdentifierMap now tracks the cluster-wide set; it must be
	// a single NP entry holding exactly the 3 live identifiers, not churn history.
	val, ok := r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier("allow-all-egress", "my-namespace"))
	assert.True(t, ok)
	assert.Equal(t, 3, len(val.([]string)),
		"networkPolicyToPodIdentifierMap should track only currently-selected identifiers")
}

func TestPolicyEndpointReconcile_StaleDeletedPodDoesNotBlockLiveProgramming(t *testing.T) {
	const (
		namespace  = "my-namespace"
		nodeIP     = "1.1.1.1"
		policyName = "allow-all-egress"
	)

	deletedEndpoint := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.1", Name: "task-uuid1-abcd", Namespace: namespace}
	liveEndpoint := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.2", Name: "deployment2rs-1", Namespace: namespace}
	deletedIdentifier := utils.GetPodIdentifier(deletedEndpoint.Name, namespace)
	liveIdentifier := utils.GetPodIdentifier(liveEndpoint.Name, namespace)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{PodIdentifiersWithoutBPFContext: map[string]bool{deletedIdentifier: true}}
	r := NewPolicyEndpointsReconciler(mockClient, nodeIP, mockBpf)

	currentPE := getPolicyEndpoint(policyName, namespace, []policyendpoint.PodEndpoint{deletedEndpoint})
	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*pe = currentPE
			return nil
		},
	).AnyTimes()
	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{currentPE}}
			return nil
		},
	).AnyTimes()

	req := peRequestOf(&currentPE)
	_, err := r.Reconcile(context.Background(), req)
	assert.NoError(t, err)

	mockBpf.CallLog = nil
	currentPE = getPolicyEndpoint(policyName, namespace, []policyendpoint.PodEndpoint{liveEndpoint})
	_, err = r.Reconcile(context.Background(), req)
	assert.NoError(t, err, "a torn-down stale pod must not fail cleanup or block live programming")

	_, found := r.podIdentifierToPolicyEndpointMap.Load(deletedIdentifier)
	assert.False(t, found, "the stale deleted identifier must be removed from MAP1")
	_, found = r.podIdentifierToPolicyEndpointMap.Load(liveIdentifier)
	assert.True(t, found, "the current live identifier must remain in MAP1")
	currentSnapshot, found := r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(policyName, namespace))
	assert.True(t, found)
	assert.ElementsMatch(t, []string{liveIdentifier}, currentSnapshot.([]string))
	assert.Contains(t, mockBpf.CallLog, "AttacheBPFProbes", "the current live pod must still be programmed")
}

func TestPolicyEndpointReconcile_LiveDeselectionPurgesMapsAndRestoresBaseline(t *testing.T) {
	const (
		namespace  = "my-namespace"
		nodeIP     = "1.1.1.1"
		policyName = "allow-all-egress"
	)

	previousEndpoint := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.1", Name: "deployment1rs-1", Namespace: namespace}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, nodeIP, mockBpf)

	currentPE := getPolicyEndpoint(policyName, namespace, []policyendpoint.PodEndpoint{previousEndpoint})
	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*pe = currentPE
			return nil
		},
	).AnyTimes()
	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{currentPE}}
			return nil
		},
	).AnyTimes()

	req := peRequestOf(&currentPE)
	_, err := r.Reconcile(context.Background(), req)
	assert.NoError(t, err)

	mockBpf.CallLog = nil
	currentPE = getPolicyEndpoint(policyName, namespace, nil)
	_, err = r.Reconcile(context.Background(), req)
	assert.NoError(t, err)
	assert.Equal(t, 0, sizeOfSyncMap(&r.podIdentifierToPolicyEndpointMap))
	assert.Equal(t, 0, sizeOfSyncMap(&r.networkPolicyToPodIdentifierMap))
	assert.Equal(t, 0, sizeOfSyncMap(&r.policyEndpointSelectorMap))
	assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps", "the still-live deselected pod must have its rules cleared")
	assert.Contains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps", "the still-live deselected pod must be restored to baseline")
}

func TestPolicyEndpointReconcile_DeletingOneNPKeepsOtherNPMappings(t *testing.T) {
	const (
		namespace       = "my-namespace"
		nodeIP          = "1.1.1.1"
		deletedPolicy   = "policy-a"
		survivingPolicy = "policy-b"
	)

	deletedPEName := deletedPolicy + "-abcd"
	survivingPE := getPolicyEndpoint(survivingPolicy, namespace, nil)
	survivingPE.Spec.Ingress = []policyendpoint.EndpointInfo{{CIDR: "10.0.0.0/8"}}
	targetPod := npatypes.Pod{NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace}, PodIP: "10.1.1.1"}
	podIdentifier := utils.GetPodIdentifier(targetPod.Name, namespace)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, nodeIP, mockBpf)

	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			switch key.Name {
			case deletedPEName:
				return apierrors.NewNotFound(schema.GroupResource{Group: networking.SchemeGroupVersion.Group, Resource: "policyendpoints"}, key.Name)
			case survivingPE.Name:
				*pe = survivingPE
				return nil
			default:
				return fmt.Errorf("unexpected PolicyEndpoint get: %s", key)
			}
		},
	).AnyTimes()
	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{survivingPE}}
			return nil
		},
	).AnyTimes()

	deletedReq := EndpointRequest{Endpoint: types.NamespacedName{Name: deletedPEName, Namespace: namespace}, Parent: deletedPolicy}
	r.podIdentifierToPolicyEndpointMap.Store(podIdentifier, []utils.PolicyEndpointRef{
		{Name: deletedPEName, Parent: deletedPolicy}, {Name: survivingPE.Name, Parent: survivingPolicy}})
	r.networkPolicyToPodIdentifierMap.Store(utils.GetNetworkPolicyIdentifier(deletedPolicy, namespace), []string{podIdentifier})
	r.policyEndpointSelectorMap.Store(deletedReq, []npatypes.Pod{targetPod})

	_, err := r.Reconcile(context.Background(), deletedReq)
	assert.NoError(t, err)

	mappedPEs, found := r.podIdentifierToPolicyEndpointMap.Load(podIdentifier)
	assert.True(t, found, "MAP1 key must survive while another NP still selects the identifier")
	assert.Equal(t, refsOf(survivingPolicy, survivingPE.Name), mappedPEs.([]utils.PolicyEndpointRef))
	_, found = r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(deletedPolicy, namespace))
	assert.False(t, found, "the deleted policy's MAP3 snapshot must be removed")
	_, found = r.policyEndpointSelectorMap.Load(deletedReq)
	assert.False(t, found, "the deleted PE's MAP2 entry must be removed")
	assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps", "cleanup must reapply the surviving policy's rules")
	assert.Contains(t, mockBpf.LastIngressRules, fwrp.EbpfFirewallRules{IPCidr: "10.0.0.0/8"})
}

func TestPolicyEndpointReconcile_DeletingShardReconcilesSameParentMappings(t *testing.T) {
	const (
		namespace  = "my-namespace"
		nodeIP     = "1.1.1.1"
		policyName = "policy-a"
	)

	deletedPEName := policyName + "-s1"
	survivingPEName := policyName + "-s2"
	podEndpoint := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.1", Name: "deployment1rs-1", Namespace: namespace}
	targetPod := npatypes.Pod{NamespacedName: types.NamespacedName{Name: podEndpoint.Name, Namespace: namespace}, PodIP: podEndpoint.PodIP}
	podIdentifier := utils.GetPodIdentifier(podEndpoint.Name, namespace)

	tests := []struct {
		name                  string
		survivingPodEndpoints []policyendpoint.PodEndpoint
		wantMAP1              []string
		wantMAP3              bool
		wantBaselineRestore   bool
	}{
		{
			// The identifier stays selected via the surviving shard, so it never goes stale
			// and deriveTargetPodsForParentNP's purge never visits it. The per-pod scrub at
			// the end of cleanUpPolicyEndpoint is what reclaims the deleted shard's name
			// here: it matches resourceName exactly, off the delete event, and runs over the
			// selector map's full prior pod set rather than only the deselected pods.
			name:                  "surviving shard still selects identifier reclaims deleted shard name",
			survivingPodEndpoints: []policyendpoint.PodEndpoint{podEndpoint},
			wantMAP1:              []string{survivingPEName},
			wantMAP3:              true,
		},
		{
			name:                "no surviving shard selects identifier purges parent and cleans pod",
			wantMAP1:            nil,
			wantMAP3:            false,
			wantBaselineRestore: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockClient := mock_client.NewMockClient(ctrl)
			mockBpf := &ebpf.MockBpfClient{}
			r := NewPolicyEndpointsReconciler(mockClient, nodeIP, mockBpf)
			survivingPE := getPolicyEndpoint(policyName, namespace, tt.survivingPodEndpoints)
			survivingPE.Name = survivingPEName

			mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
					switch key.Name {
					case deletedPEName:
						return apierrors.NewNotFound(schema.GroupResource{Group: networking.SchemeGroupVersion.Group, Resource: "policyendpoints"}, key.Name)
					case survivingPEName:
						*pe = survivingPE
						return nil
					default:
						return fmt.Errorf("unexpected PolicyEndpoint get: %s", key)
					}
				},
			).AnyTimes()
			mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
				func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
					*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{survivingPE}}
					return nil
				},
			).AnyTimes()

			deletedReq := EndpointRequest{Endpoint: types.NamespacedName{Name: deletedPEName, Namespace: namespace}, Parent: policyName}
			r.podIdentifierToPolicyEndpointMap.Store(podIdentifier, refsOf(policyName, deletedPEName, survivingPEName))
			r.networkPolicyToPodIdentifierMap.Store(utils.GetNetworkPolicyIdentifier(policyName, namespace), []string{podIdentifier})
			r.policyEndpointSelectorMap.Store(deletedReq, []npatypes.Pod{targetPod})

			_, err := r.Reconcile(context.Background(), deletedReq)
			assert.NoError(t, err)

			mappedPEs, found := r.podIdentifierToPolicyEndpointMap.Load(podIdentifier)
			if len(tt.wantMAP1) == 0 {
				assert.False(t, found)
			} else {
				assert.True(t, found)
				assert.ElementsMatch(t, tt.wantMAP1, refNames(mappedPEs.([]utils.PolicyEndpointRef)))
			}

			_, found = r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(policyName, namespace))
			assert.Equal(t, tt.wantMAP3, found)
			if tt.wantBaselineRestore {
				assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps")
				assert.Contains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps")
			}
		})
	}
}

func TestDeriveTargetPodsForParentNP_StaleIdentifierIsPurgedAndSelectedForCleanup(t *testing.T) {
	const (
		namespace  = "my-namespace"
		nodeIP     = "1.1.1.1"
		policyName = "allow-all-egress"
	)

	previousEndpoint := policyendpoint.PodEndpoint{
		HostIP:    nodeIP,
		PodIP:     "10.1.1.1",
		Name:      "deployment1rs-1",
		Namespace: namespace,
	}
	previousTarget := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: previousEndpoint.Name, Namespace: namespace},
		PodIP:          previousEndpoint.PodIP,
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	r := NewPolicyEndpointsReconciler(mockClient, nodeIP, &ebpf.MockBpfClient{})

	// The first reconcile records the prior local target in MAP2 and its identifier in
	// MAP1/MAP3. The current PE then stops selecting that pod.
	currentPE := getPolicyEndpoint(policyName, namespace, []policyendpoint.PodEndpoint{previousEndpoint})
	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*pe = currentPE
			return nil
		},
	).AnyTimes()
	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{currentPE}}
			return nil
		},
	).AnyTimes()

	_, err := r.Reconcile(context.Background(), peRequestOf(&currentPE))
	assert.NoError(t, err)

	previousIdentifier := utils.GetPodIdentifier(previousEndpoint.Name, namespace)
	_, tracked := r.podIdentifierToPolicyEndpointMap.Load(previousIdentifier)
	assert.True(t, tracked, "the initial reconcile must register the selected identifier in MAP1")
	_, tracked = r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(policyName, namespace))
	assert.True(t, tracked, "the initial reconcile must record the identifier in MAP3")

	currentPE = getPolicyEndpoint(policyName, namespace, nil)
	targetPods, podIdentifiers, podsToBeCleanedUp, parentPEList, clusterWidePodIdentifiers, err := r.deriveTargetPodsForParentNP(
		context.Background(), policyName, namespace, currentPE.Name)
	assert.NoError(t, err)
	assert.Empty(t, targetPods)
	assert.Empty(t, podIdentifiers)
	assert.Equal(t, []npatypes.Pod{previousTarget}, podsToBeCleanedUp)
	assert.Equal(t, []string{currentPE.Name}, parentPEList)
	assert.Empty(t, clusterWidePodIdentifiers)

	_, tracked = r.podIdentifierToPolicyEndpointMap.Load(previousIdentifier)
	assert.False(t, tracked, "the stale identifier must be removed from MAP1 before cleanup")
}

func TestSameNamedNetworkPoliciesInDifferentNamespacesRemainIndependent(t *testing.T) {
	const (
		policyName = "default-deny"
		namespaceA = "team-a"
		namespaceB = "team-b"
		nodeIP     = "1.1.1.1"
	)

	podA := policyendpoint.PodEndpoint{
		HostIP:    "2.2.2.2",
		PodIP:     "10.2.1.1",
		Name:      "workload-a-1",
		Namespace: namespaceA,
	}
	podB := policyendpoint.PodEndpoint{
		HostIP:    "3.3.3.3",
		PodIP:     "10.3.1.1",
		Name:      "workload-b-1",
		Namespace: namespaceB,
	}

	policyEndpointA := getPolicyEndpoint(policyName, namespaceA, []policyendpoint.PodEndpoint{podA})
	policyEndpointA.Name = policyName + "-aaaa"
	policyEndpointB := getPolicyEndpoint(policyName, namespaceB, []policyendpoint.PodEndpoint{podB})
	policyEndpointB.Name = policyName + "-bbbb"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	r := NewPolicyEndpointsReconciler(mockClient, nodeIP, &ebpf.MockBpfClient{})

	mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			switch key {
			case types.NamespacedName{Name: policyEndpointA.Name, Namespace: namespaceA}:
				*currentPE = policyEndpointA
			case types.NamespacedName{Name: policyEndpointB.Name, Namespace: namespaceB}:
				*currentPE = policyEndpointB
			default:
				return fmt.Errorf("unexpected PolicyEndpoint get: %s", key)
			}
			return nil
		},
	).AnyTimes()

	mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
		func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
			listOpts := (&client.ListOptions{}).ApplyOptions(opts)
			switch listOpts.Namespace {
			case "":
				*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{policyEndpointA, policyEndpointB}}
			case namespaceA:
				*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{policyEndpointA}}
			case namespaceB:
				*list = policyendpoint.PolicyEndpointList{Items: []policyendpoint.PolicyEndpoint{policyEndpointB}}
			default:
				return fmt.Errorf("unexpected PolicyEndpoint list namespace: %s", listOpts.Namespace)
			}
			return nil
		},
	).AnyTimes()

	for _, pe := range []policyendpoint.PolicyEndpoint{policyEndpointA, policyEndpointB} {
		_, err := r.Reconcile(context.Background(), peRequestOf(&pe))
		assert.NoError(t, err)
	}

	for _, want := range []struct {
		namespace     string
		podIdentifier string
		peName        string
	}{
		{namespace: namespaceA, podIdentifier: utils.GetPodIdentifier(podA.Name, podA.Namespace), peName: policyEndpointA.Name},
		{namespace: namespaceB, podIdentifier: utils.GetPodIdentifier(podB.Name, podB.Namespace), peName: policyEndpointB.Name},
	} {
		snapshot, ok := r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(policyName, want.namespace))
		assert.True(t, ok, "missing reverse snapshot for namespace %s", want.namespace)
		if ok {
			assert.ElementsMatch(t, []string{want.podIdentifier}, snapshot.([]string))
		}

		policyEndpoints, ok := r.podIdentifierToPolicyEndpointMap.Load(want.podIdentifier)
		assert.True(t, ok, "missing forward mapping for namespace %s", want.namespace)
		if ok {
			assert.Contains(t, refNames(policyEndpoints.([]utils.PolicyEndpointRef)), want.peName)
		}
	}

	assert.Equal(t, 2, sizeOfSyncMap(&r.networkPolicyToPodIdentifierMap))
	assert.Equal(t, 2, sizeOfSyncMap(&r.podIdentifierToPolicyEndpointMap))
}

func TestDeriveIngressAndEgressFirewallRules(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	protocolUDP := corev1.ProtocolUDP
	var port80 int32 = 80

	type policyendpointGetCall struct {
		peRef types.NamespacedName
		pe    *policyendpoint.PolicyEndpoint
		err   error
	}

	type want struct {
		ingressRules      []fwrp.EbpfFirewallRules
		egressRules       []fwrp.EbpfFirewallRules
		isIngressIsolated bool
		isEgressIsolated  bool
	}

	ingressAndEgressPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR: "1.1.1.1/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolTCP,
						},
					},
				},
			},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR: "2.2.2.2/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolUDP,
						},
					},
				},
			},
		},
	}

	ingressRulesOnlyPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR: "1.1.1.1/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolTCP,
						},
					},
				},
			},
		},
	}

	egressRulesOnlyPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR: "2.2.2.2/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolUDP,
						},
					},
				},
			},
		},
	}

	denyAll_ingress_policy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "denyAll",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "denyAll",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
			},
		},
	}

	denyAll_egress_policy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "denyAll",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "denyAll",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeEgress,
			},
		},
	}

	tests := []struct {
		name                  string
		podIdentifier         string
		resourceNamespace     string
		policyEndpointName    string
		policyendpointGetCall []policyendpointGetCall
		want                  want
		wantErr               error
	}{
		{
			name:               "Ingress and Egress Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "foo",
						Namespace: "bar",
					},
					pe: &ingressAndEgressPolicy,
				},
			},
			want: want{
				ingressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "1.1.1.1/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolTCP,
								Port:     &port80,
							},
						},
					},
				},
				egressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "2.2.2.2/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolUDP,
								Port:     &port80,
							},
						},
					},
				},
				isIngressIsolated: false,
				isEgressIsolated:  false,
			},
			wantErr: nil,
		},

		{
			name:               "Ingress Only Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "foo",
						Namespace: "bar",
					},
					pe: &ingressRulesOnlyPolicy,
				},
			},
			want: want{
				ingressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "1.1.1.1/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolTCP,
								Port:     &port80,
							},
						},
					},
				},
				isIngressIsolated: false,
				isEgressIsolated:  true,
			},
			wantErr: nil,
		},

		{
			name:               "Egress Only Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "foo",
						Namespace: "bar",
					},
					pe: &egressRulesOnlyPolicy,
				},
			},
			want: want{
				egressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "2.2.2.2/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolUDP,
								Port:     &port80,
							},
						},
					},
				},
				isIngressIsolated: true,
				isEgressIsolated:  false,
			},
			wantErr: nil,
		},

		{
			name:               "Deny All Ingress",
			podIdentifier:      "denyAll-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "denyAll",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "denyAll",
						Namespace: "bar",
					},
					pe: &denyAll_ingress_policy,
				},
			},
			want: want{
				isIngressIsolated: true,
				isEgressIsolated:  false,
			},
			wantErr: nil,
		},

		{
			name:               "Deny All Egress",
			podIdentifier:      "denyAll-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "denyAll",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "denyAll",
						Namespace: "bar",
					},
					pe: &denyAll_egress_policy,
				},
			},
			want: want{
				isIngressIsolated: false,
				isEgressIsolated:  true,
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := NewPolicyEndpointsReconciler(mockClient, "", nil)
		parent := ""
		for _, call := range tt.policyendpointGetCall {
			if call.pe != nil {
				parent = call.pe.Spec.PolicyRef.Name
			}
		}
		policyEndpointReconciler.podIdentifierToPolicyEndpointMap.Store(tt.podIdentifier,
			[]utils.PolicyEndpointRef{{Name: tt.policyEndpointName, Parent: parent}})
		for _, item := range tt.policyendpointGetCall {
			call := item
			mockClient.EXPECT().Get(gomock.Any(), call.peRef, gomock.Any(), gomock.Any()).DoAndReturn(
				func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
					if call.pe != nil {
						*currentPE = *call.pe
					}
					return call.err
				},
			).AnyTimes()
		}

		t.Run(tt.name, func(t *testing.T) {
			gotIngressRules, gotEgressRules, gotIsIngressIsolated, gotIsEgressIsolated, gotError := policyEndpointReconciler.deriveIngressAndEgressFirewallRules(context.Background(),
				tt.podIdentifier, tt.resourceNamespace, tt.policyEndpointName, false)
			assert.Equal(t, tt.want.ingressRules, gotIngressRules)
			assert.Equal(t, tt.want.egressRules, gotEgressRules)
			assert.Equal(t, tt.want.isIngressIsolated, gotIsIngressIsolated)
			assert.Equal(t, tt.want.isEgressIsolated, gotIsEgressIsolated)
			assert.Equal(t, tt.wantErr, gotError)
		})
	}
}

func TestDeriveTargetPods(t *testing.T) {
	type want struct {
		activePods        []npatypes.Pod
		podsToBeCleanedUp []npatypes.Pod
	}

	samplePolicyEndpoint := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "1.1.1.1",
					PodIP:     "10.1.1.1",
					Name:      "foo1",
					Namespace: "bar",
				},
			},
		},
	}

	noMatchingPods := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "2.2.2.1",
					PodIP:     "10.1.1.1",
					Name:      "foo1",
					Namespace: "bar",
				},
			},
		},
	}

	policyEndpointUpdate := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "1.1.1.1",
					PodIP:     "10.1.1.1",
					Name:      "foo2",
					Namespace: "bar",
				},
			},
		},
	}

	samplePods := []types.NamespacedName{
		{
			Name:      "foo1",
			Namespace: "bar",
		},
	}

	ipv6NodePolicyEndpoint := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "2001:db8::1",
					PodIP:     "2001:db8::2",
					Name:      "foo1",
					Namespace: "bar",
				},
			},
		},
	}

	hostNetworkPolicyEndpoint := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "1.1.1.1",
					PodIP:     "1.1.1.1", // PodIP == HostIP indicates hostNetwork pod
					Name:      "hostnetwork-pod",
					Namespace: "bar",
				},
			},
		},
	}

	mixedPolicyEndpoint := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo-abcde",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodSelectorEndpoints: []policyendpoint.PodEndpoint{
				{
					HostIP:    "1.1.1.1",
					PodIP:     "10.1.1.1",
					Name:      "regular-pod",
					Namespace: "bar",
				},
				{
					HostIP:    "1.1.1.1",
					PodIP:     "1.1.1.1", // hostNetwork pod
					Name:      "hostnetwork-pod",
					Namespace: "bar",
				},
			},
		},
	}

	tests := []struct {
		name           string
		policyendpoint policyendpoint.PolicyEndpoint
		parentPEList   []string
		currentPods    []types.NamespacedName //Current set of active pods against this policy
		nodeIP         string                 //Default: 1.1.1.1
		want           want
	}{
		{
			name:           "Matching Local pods",
			policyendpoint: samplePolicyEndpoint,
			parentPEList:   []string{samplePolicyEndpoint.Name},
			want: want{
				activePods: []npatypes.Pod{
					{
						NamespacedName: types.NamespacedName{
							Name:      "foo1",
							Namespace: "bar",
						},
						PodIP: "10.1.1.1",
					},
				},
			},
		},
		{
			name:           "No Matching Local pods",
			policyendpoint: noMatchingPods,
			want:           want{},
		},
		{
			name:           "Derive Old pods to be cleaned up",
			policyendpoint: policyEndpointUpdate,
			parentPEList:   []string{policyEndpointUpdate.Name},
			currentPods:    samplePods,
			want: want{
				activePods: []npatypes.Pod{
					{
						NamespacedName: types.NamespacedName{
							Name:      "foo2",
							Namespace: "bar",
						},
						PodIP: "10.1.1.1",
					},
				},
			},
		},
		{
			name:           "Matching Local pods on IPv6 node",
			policyendpoint: ipv6NodePolicyEndpoint,
			parentPEList:   []string{ipv6NodePolicyEndpoint.Name},
			nodeIP:         "2001:db8:0:0:0:0:0:1",
			want: want{
				activePods: []npatypes.Pod{
					{
						NamespacedName: types.NamespacedName{
							Name:      "foo1",
							Namespace: "bar",
						},
						PodIP: "2001:db8::2",
					},
				},
			},
		},
		{
			name:           "Exclude hostNetwork pod (PodIP == HostIP)",
			policyendpoint: hostNetworkPolicyEndpoint,
			parentPEList:   []string{hostNetworkPolicyEndpoint.Name},
			want: want{
				activePods: nil,
			},
		},
		{
			name:           "Mixed regular and hostNetwork pods",
			policyendpoint: mixedPolicyEndpoint,
			parentPEList:   []string{mixedPolicyEndpoint.Name},
			want: want{
				activePods: []npatypes.Pod{
					{
						NamespacedName: types.NamespacedName{
							Name:      "regular-pod",
							Namespace: "bar",
						},
						PodIP: "10.1.1.1",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := PolicyEndpointsReconciler{
			k8sClient: mockClient,
			nodeIP:    tt.nodeIP,
		}
		if tt.nodeIP == "" {
			policyEndpointReconciler.nodeIP = "1.1.1.1"
		}

		if tt.currentPods != nil {
			policyEndpointReconciler.policyEndpointSelectorMap.Store(peRequestOf(&tt.policyendpoint), tt.currentPods)
		}

		t.Run(tt.name, func(t *testing.T) {
			gotActivePods, _, _ := policyEndpointReconciler.deriveTargetPods(context.Background(),
				&tt.policyendpoint, tt.policyendpoint.Spec.PolicyRef.Name, tt.parentPEList)
			assert.Equal(t, tt.want.activePods, gotActivePods)
		})
	}
}

func TestDeriveDefaultPodIsolation(t *testing.T) {
	type want struct {
		isIngressIsolated bool
		isEgressIsolated  bool
	}

	ingressIsolated := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
			},
		},
	}

	egressIsolated := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeEgress,
			},
		},
	}

	ingressAndEgressIsolated := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
		},
	}

	tests := []struct {
		name             string
		policyendpoint   policyendpoint.PolicyEndpoint
		ingressRuleCount int
		egressRuleCount  int
		want             want
	}{
		{
			name:             "Ingress Isolated",
			policyendpoint:   ingressIsolated,
			ingressRuleCount: 0,
			egressRuleCount:  0,
			want: want{
				isIngressIsolated: true,
				isEgressIsolated:  false,
			},
		},

		{
			name:             "Egress Isolated",
			policyendpoint:   egressIsolated,
			ingressRuleCount: 0,
			egressRuleCount:  0,
			want: want{
				isIngressIsolated: false,
				isEgressIsolated:  true,
			},
		},

		{
			name:             "Ingress and Egress Isolated",
			policyendpoint:   ingressAndEgressIsolated,
			ingressRuleCount: 0,
			egressRuleCount:  0,
			want: want{
				isIngressIsolated: true,
				isEgressIsolated:  true,
			},
		},
	}

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := PolicyEndpointsReconciler{
			k8sClient: mockClient,
		}

		t.Run(tt.name, func(t *testing.T) {
			gotIsIngressIsolated, gotIsEgressIsolated := policyEndpointReconciler.deriveDefaultPodIsolation(
				&tt.policyendpoint, tt.ingressRuleCount, tt.egressRuleCount)
			assert.Equal(t, tt.want.isIngressIsolated, gotIsIngressIsolated)
			assert.Equal(t, tt.want.isEgressIsolated, gotIsEgressIsolated)
		})
	}
}

func TestArePoliciesAvailableInLocalCache(t *testing.T) {
	tests := []struct {
		name               string
		podIdentifier      string
		policyEndpointName []string
		want               bool
	}{
		{name: "Active policies present against the PodIdentifier", podIdentifier: "foo-bar",
			policyEndpointName: []string{"foo", "bar"}, want: true},
		{name: "No Active policies present against the PodIdentifier", podIdentifier: "foo-bar"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policyEndpointReconciler := NewPolicyEndpointsReconciler(nil, "", nil)
			policyEndpointReconciler.podIdentifierToPolicyEndpointMap.Store(tt.podIdentifier, refsOf("np", tt.policyEndpointName...))
			assert.Equal(t, tt.want, policyEndpointReconciler.ArePoliciesAvailableInLocalCache(tt.podIdentifier))
		})
	}
}

// seedFixture returns a fixture with two policies selecting one pod and a seed held in its List.
func seedFixture(t *testing.T) (fx *peFixture, release func(), seedDone <-chan error) {
	fx = newPEFixture(t)
	fx.setSlices(
		sliceSpec{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.1.0/24")}},
		sliceSpec{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.2.0/24")}},
	)
	hold := make(chan struct{})
	fx.listHook = func() { <-hold }
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)
	done := make(chan error, 1)
	go func() { done <- fx.reconcileEvent("np-1-aaaaa") }()
	require.Eventually(t, func() bool { return fx.r.seeding.Load() != nil }, 5*time.Second, time.Millisecond)
	return fx, release, done
}

// WaitForIndexSeed waits only while a seed is running, never past its bound or the context, and
// never for a seed that has not started.
func TestWaitForIndexSeed(t *testing.T) {
	const bound = 5 * time.Second
	tests := []struct {
		name       string
		run        func(t *testing.T) (seeded bool, elapsed time.Duration)
		wantSeeded bool
		minWait    time.Duration
		maxWait    time.Duration
	}{
		{name: "no seed running and none done: no wait", maxWait: time.Second, run: func(t *testing.T) (bool, time.Duration) {
			r := NewPolicyEndpointsReconciler(nil, "", nil)
			start := time.Now()
			return r.WaitForIndexSeed(context.Background(), bound), time.Since(start)
		}},
		{name: "already seeded: no wait", wantSeeded: true, maxWait: time.Second, run: func(t *testing.T) (bool, time.Duration) {
			r := NewPolicyEndpointsReconciler(nil, "", nil)
			r.indexSeeded.Store(true)
			start := time.Now()
			return r.WaitForIndexSeed(context.Background(), bound), time.Since(start)
		}},
		{name: "seed running then finishes: waits for it", wantSeeded: true, minWait: 100 * time.Millisecond, maxWait: time.Second,
			run: func(t *testing.T) (bool, time.Duration) {
				fx, release, done := seedFixture(t)
				time.AfterFunc(100*time.Millisecond, release)
				start := time.Now()
				seeded := fx.r.WaitForIndexSeed(context.Background(), bound)
				elapsed := time.Since(start)
				require.NoError(t, <-done)
				return seeded, elapsed
			}},
		{name: "seed outlasts the bound: gives up at the bound", minWait: 100 * time.Millisecond, maxWait: time.Second,
			run: func(t *testing.T) (bool, time.Duration) {
				fx, release, done := seedFixture(t)
				start := time.Now()
				seeded := fx.r.WaitForIndexSeed(context.Background(), 100*time.Millisecond)
				elapsed := time.Since(start)
				release()
				require.NoError(t, <-done)
				return seeded, elapsed
			}},
		{name: "context ends first: returns at once", minWait: 50 * time.Millisecond, maxWait: time.Second,
			run: func(t *testing.T) (bool, time.Duration) {
				fx, release, done := seedFixture(t)
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer cancel()
				start := time.Now()
				seeded := fx.r.WaitForIndexSeed(ctx, bound)
				elapsed := time.Since(start)
				release()
				require.NoError(t, <-done)
				return seeded, elapsed
			}},
		{name: "seed List fails: waiter is released, index stays unseeded", maxWait: time.Second,
			run: func(t *testing.T) (bool, time.Duration) {
				fx, release, done := seedFixture(t)
				fx.listErr = errors.New("cache not ready")
				time.AfterFunc(50*time.Millisecond, release)
				start := time.Now()
				seeded := fx.r.WaitForIndexSeed(context.Background(), bound)
				elapsed := time.Since(start)
				require.Error(t, <-done)
				assert.Nil(t, fx.r.seeding.Load(), "a failed seed must not leave a waiter target behind")
				return seeded, elapsed
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seeded, elapsed := tt.run(t)
			assert.Equal(t, tt.wantSeeded, seeded)
			assert.GreaterOrEqual(t, elapsed, tt.minWait)
			assert.Less(t, elapsed, tt.maxWait)
		})
	}
}

// Before the first reconcile, after a failed seed and after a good one, the CNI path reads the
// index as main does: empty until the seed has run, then every policy of the pod.
func TestArePoliciesAvailable_FollowsSeed(t *testing.T) {
	fx := newPEFixture(t)
	fx.setSlices(
		sliceSpec{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.1.0/24")}},
		sliceSpec{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.2.0/24")}},
	)
	id := identifierOf("web-aaa")
	assert.False(t, fx.r.ArePoliciesAvailableInLocalCache(id), "before the first reconcile")

	fx.listErr = errors.New("cache not ready")
	require.Error(t, fx.reconcileEvent("np-1-aaaaa"))
	assert.False(t, fx.r.ArePoliciesAvailableInLocalCache(id), "after a failed seed")
	assert.Empty(t, fx.bpf.IngressByIdentifier, "a failed seed writes nothing")

	fx.listErr = nil
	require.NoError(t, fx.reconcileEvent("np-1-aaaaa"))
	assert.True(t, fx.r.WaitForIndexSeed(context.Background(), time.Second))
	assert.True(t, fx.r.ArePoliciesAvailableInLocalCache(id), "after the seed")
	ingress, _, _, _, err := fx.r.DeriveFireWallRulesPerPodIdentifier(id, fixtureNamespace)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"10.0.1.0/24", "10.0.2.0/24"}, cidrsOf(ingress))
}

func TestDeriveFireWallRulesPerPodIdentifier(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	protocolUDP := corev1.ProtocolUDP
	var port80 int32 = 80

	type policyendpointGetCall struct {
		peRef types.NamespacedName
		pe    *policyendpoint.PolicyEndpoint
		err   error
	}

	type want struct {
		ingressRules []fwrp.EbpfFirewallRules
		egressRules  []fwrp.EbpfFirewallRules
		ingressState int
		egressState  int
	}

	ingressAndEgressPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR: "1.1.1.1/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolTCP,
						},
					},
				},
			},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR: "2.2.2.2/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolUDP,
						},
					},
				},
			},
		},
	}

	ingressRulesOnlyPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR: "1.1.1.1/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolTCP,
						},
					},
				},
			},
		},
	}

	egressRulesOnlyPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "foo",
			Namespace: "bar",
		},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef: policyendpoint.PolicyReference{
				Name:      "foo",
				Namespace: "bar",
			},
			PodIsolation: []networking.PolicyType{
				networking.PolicyTypeIngress,
				networking.PolicyTypeEgress,
			},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR: "2.2.2.2/32",
					Ports: []policyendpoint.Port{
						{
							Port:     &port80,
							Protocol: &protocolUDP,
						},
					},
				},
			},
		},
	}

	// ingressOnlyNP simulates policyTypes: [Ingress] only — isEgressIsolated = false,
	// which is the condition that triggered the Baseline bypass bug.
	ingressOnlyNP := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "foo", Namespace: "bar"},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector:  &metav1.LabelSelector{},
			PolicyRef:    policyendpoint.PolicyReference{Name: "foo", Namespace: "bar"},
			PodIsolation: []networking.PolicyType{networking.PolicyTypeIngress},
			Ingress: []policyendpoint.EndpointInfo{
				{CIDR: "1.1.1.1/32", Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolTCP}}},
			},
		},
	}
	egressOnlyNP := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "foo", Namespace: "bar"},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector:  &metav1.LabelSelector{},
			PolicyRef:    policyendpoint.PolicyReference{Name: "foo", Namespace: "bar"},
			PodIsolation: []networking.PolicyType{networking.PolicyTypeEgress},
			Egress: []policyendpoint.EndpointInfo{
				{CIDR: "2.2.2.2/32", Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolUDP}}},
			},
		},
	}

	tests := []struct {
		name                  string
		podIdentifier         string
		resourceNamespace     string
		policyEndpointName    string
		policyendpointGetCall []policyendpointGetCall
		want                  want
		wantErr               error
	}{
		{
			name:               "Ingress and Egress Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{
						Name:      "foo",
						Namespace: "bar",
					},
					pe: &ingressAndEgressPolicy,
				},
			},
			want: want{
				ingressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "1.1.1.1/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolTCP,
								Port:     &port80,
							},
						},
					},
				},
				egressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "2.2.2.2/32",
						L4Info: []policyendpoint.Port{
							{
								Protocol: &protocolUDP,
								Port:     &port80,
							},
						},
					},
				},
				ingressState: ebpf.POLICIES_APPLIED,
				egressState:  ebpf.POLICIES_APPLIED,
			},
			wantErr: nil,
		},
		{
			name:               "Ingress Only Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{Name: "foo", Namespace: "bar"},
					pe:    &ingressRulesOnlyPolicy,
				},
			},
			want: want{
				ingressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "1.1.1.1/32",
						L4Info: []policyendpoint.Port{{Protocol: &protocolTCP, Port: &port80}},
					},
				},
				// PodIsolation: [Ingress, Egress] — both isolated; both POLICIES_APPLIED.
				ingressState: ebpf.POLICIES_APPLIED,
				egressState:  ebpf.POLICIES_APPLIED,
			},
			wantErr: nil,
		},
		{
			name:               "Egress Only Policy",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{Name: "foo", Namespace: "bar"},
					pe:    &egressRulesOnlyPolicy,
				},
			},
			want: want{
				egressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "2.2.2.2/32",
						L4Info: []policyendpoint.Port{{Protocol: &protocolUDP, Port: &port80}},
					},
				},
				// PodIsolation: [Ingress, Egress] — both isolated; both POLICIES_APPLIED.
				ingressState: ebpf.POLICIES_APPLIED,
				egressState:  ebpf.POLICIES_APPLIED,
			},
			wantErr: nil,
		},
		{
			// Regression: an ingress-only NP (policyTypes: [Ingress]) must NOT
			// bypass a Baseline deny-egress CNP. The egress direction gets DEFAULT_ALLOW state
			// (no catch-all entry) so the eBPF namespace tier returns PASS and the Baseline
			// tier can still apply its deny.
			name:               "Ingress-only NP policyTypes:[Ingress] — egress must use DEFAULT_ALLOW not POLICIES_APPLIED",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{Name: "foo", Namespace: "bar"},
					pe:    &ingressOnlyNP,
				},
			},
			want: want{
				ingressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "1.1.1.1/32",
						L4Info: []policyendpoint.Port{{Protocol: &protocolTCP, Port: &port80}},
					},
				},
				egressRules:  nil,
				ingressState: ebpf.POLICIES_APPLIED,
				egressState:  ebpf.DEFAULT_ALLOW,
			},
			wantErr: nil,
		},
		{
			// Symmetric regression: an egress-only NP must not bypass a Baseline deny-ingress CNP.
			name:               "Egress-only NP policyTypes:[Egress] — ingress must use DEFAULT_ALLOW not POLICIES_APPLIED",
			podIdentifier:      "foo-bar",
			resourceNamespace:  "bar",
			policyEndpointName: "foo",
			policyendpointGetCall: []policyendpointGetCall{
				{
					peRef: types.NamespacedName{Name: "foo", Namespace: "bar"},
					pe:    &egressOnlyNP,
				},
			},
			want: want{
				ingressRules: nil,
				egressRules: []fwrp.EbpfFirewallRules{
					{
						IPCidr: "2.2.2.2/32",
						L4Info: []policyendpoint.Port{{Protocol: &protocolUDP, Port: &port80}},
					},
				},
				ingressState: ebpf.DEFAULT_ALLOW,
				egressState:  ebpf.POLICIES_APPLIED,
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mock_client.NewMockClient(ctrl)
		policyEndpointReconciler := NewPolicyEndpointsReconciler(mockClient, "", nil)
		parent := ""
		for _, call := range tt.policyendpointGetCall {
			if call.pe != nil {
				parent = call.pe.Spec.PolicyRef.Name
			}
		}
		policyEndpointReconciler.podIdentifierToPolicyEndpointMap.Store(tt.podIdentifier,
			[]utils.PolicyEndpointRef{{Name: tt.policyEndpointName, Parent: parent}})
		for _, item := range tt.policyendpointGetCall {
			call := item
			mockClient.EXPECT().Get(gomock.Any(), call.peRef, gomock.Any(), gomock.Any()).DoAndReturn(
				func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
					if call.pe != nil {
						*currentPE = *call.pe
					}
					return call.err
				},
			).AnyTimes()
		}

		t.Run(tt.name, func(t *testing.T) {
			gotIngressRules, gotEgressRules, gotIngressState, gotEgressState, gotError := policyEndpointReconciler.DeriveFireWallRulesPerPodIdentifier(tt.podIdentifier, tt.resourceNamespace)
			assert.Equal(t, tt.want.ingressRules, gotIngressRules)
			assert.Equal(t, tt.want.egressRules, gotEgressRules)
			assert.Equal(t, tt.want.ingressState, gotIngressState)
			assert.Equal(t, tt.want.egressState, gotEgressState)
			assert.Equal(t, tt.wantErr, gotError)
		})
	}
}

// failClosedTestCase is the table row for fail-closed tests of the bpf-map update wrappers.
type failClosedTestCase struct {
	name           string   // human-readable test case name
	ruleMapErr     error    // error injected on the bpf-client rule-map write; nil = succeed
	podStateErr    error    // error injected on the bpf-client pod-state write; nil = succeed
	createEntryErr error    // error injected on the bpf-client createIfNotExists seed; nil = succeed
	wantErr        error    // expected error, matched with errors.Is; nil = no error
	wantCalls      []string // expected ordered sequence of bpf-client method names
}

// runFailClosedTable runs each case as a subtest. invoke wires the variant-specific mock field, builds the reconciler, and calls the function under test.
func runFailClosedTable(t *testing.T, tests []failClosedTestCase, invoke func(mock *ebpf.MockBpfClient, tt failClosedTestCase) error) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &ebpf.MockBpfClient{
				UpdatePodStateEbpfMapsErr:             tt.podStateErr,
				CreatePodStateEbpfEntryIfNotExistsErr: tt.createEntryErr,
			}
			err := invoke(mock, tt)

			if tt.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantCalls, mock.CallLog)
		})
	}
}

// TestUpdateeBPFMaps_FailClosed verifies that updateeBPFMaps surfaces
// errors from the bpf client and short-circuits the pod-state write when
// the rule-map write fails. wantCalls asserts both the set and the order
// of bpf-client calls.
func TestUpdateeBPFMaps_FailClosed(t *testing.T) {
	ruleMapErr := errors.New("rule map write failed")
	podStateErr := errors.New("pod state write failed")
	createEntryErr := errors.New("create entry failed")

	tests := []failClosedTestCase{
		{
			// Both directions are meant to be enforced, so the failure pins both to
			// POLICIES_APPLIED (one call), seeds the cluster-policy key so the dataplane
			// does not drop as ERROR_TIER, and still surfaces the error.
			name:       "rule-map failure pins POLICIES_APPLIED and surfaces",
			ruleMapErr: ruleMapErr,
			wantErr:    ruleMapErr,
			wantCalls:  []string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
		},
		{
			name:        "pod-state failure surfaces",
			podStateErr: podStateErr,
			wantErr:     podStateErr,
			wantCalls:   []string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps"},
		},
		{
			name:           "createIfNotExists seed failure surfaces",
			createEntryErr: createEntryErr,
			wantErr:        createEntryErr,
			// Equal states: single UpdatePodStateEbpfMaps call.
			wantCalls: []string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
		},
		{
			name: "happy path returns nil and runs the full sequence",
			// Equal states: single UpdatePodStateEbpfMaps call.
			wantCalls: []string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
		},
	}

	runFailClosedTable(t, tests, func(mock *ebpf.MockBpfClient, tt failClosedTestCase) error {
		mock.UpdateEbpfMapsErr = tt.ruleMapErr
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		return r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.POLICIES_APPLIED, ebpf.POLICIES_APPLIED)
	})

	// Asymmetric states (ingress-only NP): one UpdatePodStateEbpfMaps call writes both
	// directions after the rule refresh so they share one policy generation.
	t.Run("asymmetric states share one pod-state generation", func(t *testing.T) {
		mock := &ebpf.MockBpfClient{}
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		err := r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.POLICIES_APPLIED, ebpf.DEFAULT_ALLOW)
		assert.NoError(t, err)
		assert.Equal(t,
			[]string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
			mock.CallLog)
		assert.Equal(t, ebpf.POLICIES_APPLIED, mock.LastIngressPodState)
		assert.Equal(t, ebpf.DEFAULT_ALLOW, mock.LastEgressPodState)
	})

	// A failed rule refresh may leave a partial rule set in the map. The direction that is
	// meant to be enforced is pinned to POLICIES_APPLIED so lookup misses deny until the
	// requeue succeeds; the direction without rules is not written.
	t.Run("rule-map failure pins only the enforced direction", func(t *testing.T) {
		mock := &ebpf.MockBpfClient{UpdateEbpfMapsErr: ruleMapErr}
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		err := r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.DEFAULT_ALLOW, ebpf.POLICIES_APPLIED)
		assert.ErrorIs(t, err, ruleMapErr)
		assert.Equal(t, []string{"UpdateEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"}, mock.CallLog)
		k := ebpf.PodStateKey{PodIdentifier: "test-pod-id", MapKey: ebpf.POD_STATE_MAP_KEY}
		assert.NotContains(t, mock.IngressPodStateByIdentifier, k, "the direction without rules is left as it was")
		assert.Equal(t, ebpf.POLICIES_APPLIED, mock.EgressPodStateByIdentifier[k], "the enforced direction fails closed")
	})

	// No direction to pin, but the cluster-policy key is still seeded so a pod whose programs
	// this reconcile attached is not left dropping everything as ERROR_TIER.
	t.Run("rule-map failure with no enforced direction writes no pod_state", func(t *testing.T) {
		mock := &ebpf.MockBpfClient{UpdateEbpfMapsErr: ruleMapErr}
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		err := r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.DEFAULT_ALLOW, ebpf.DEFAULT_ALLOW)
		assert.ErrorIs(t, err, ruleMapErr)
		assert.Equal(t, []string{"UpdateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"}, mock.CallLog)
	})

	t.Run("pin failure is joined with the refresh error", func(t *testing.T) {
		pinErr := errors.New("pin failed")
		mock := &ebpf.MockBpfClient{UpdateEbpfMapsErr: ruleMapErr, UpdatePodStateEbpfMapsErr: pinErr}
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		err := r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.POLICIES_APPLIED, ebpf.POLICIES_APPLIED)
		assert.ErrorIs(t, err, ruleMapErr)
		assert.ErrorIs(t, err, pinErr)
	})

	t.Run("cluster-key seed failure on the pin path is joined with the refresh error", func(t *testing.T) {
		seedErr := errors.New("seed failed")
		mock := &ebpf.MockBpfClient{UpdateEbpfMapsErr: ruleMapErr, CreatePodStateEbpfEntryIfNotExistsErr: seedErr}
		r := &PolicyEndpointsReconciler{ebpfClient: mock}
		err := r.updateeBPFMaps("test-pod-id", nil, nil, ebpf.POLICIES_APPLIED, ebpf.POLICIES_APPLIED)
		assert.ErrorIs(t, err, ruleMapErr)
		assert.ErrorIs(t, err, seedErr)
	})
}

// TestUpdateClusterPolicyBPFMaps_FailClosed mirrors TestUpdateeBPFMaps_FailClosed
// for the ClusterPolicyEndpointsReconciler path: a cluster-policy rule-map
// failure must short-circuit before pod-state runs, and either failure must
// surface to the caller.
func TestUpdateClusterPolicyBPFMaps_FailClosed(t *testing.T) {
	ruleMapErr := errors.New("cluster rule map write failed")
	podStateErr := errors.New("cluster pod state write failed")
	createEntryErr := errors.New("cluster create entry failed")

	tests := []failClosedTestCase{
		{
			name:       "cluster rule-map failure short-circuits before pod-state",
			ruleMapErr: ruleMapErr,
			wantErr:    ruleMapErr,
			wantCalls:  []string{"UpdateClusterPolicyEbpfMaps"},
		},
		{
			name:        "cluster pod-state failure surfaces",
			podStateErr: podStateErr,
			wantErr:     podStateErr,
			wantCalls:   []string{"UpdateClusterPolicyEbpfMaps", "UpdatePodStateEbpfMaps"},
		},
		{
			name:           "createIfNotExists seed failure surfaces",
			createEntryErr: createEntryErr,
			wantErr:        createEntryErr,
			// Equal states (both DEFAULT_ALLOW): single UpdatePodStateEbpfMaps call.
			wantCalls: []string{"UpdateClusterPolicyEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
		},
		{
			name: "happy path returns nil and runs the full sequence",
			// Equal states (both DEFAULT_ALLOW): single UpdatePodStateEbpfMaps call.
			wantCalls: []string{"UpdateClusterPolicyEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
		},
	}

	runFailClosedTable(t, tests, func(mock *ebpf.MockBpfClient, tt failClosedTestCase) error {
		mock.UpdateClusterPolicyEbpfMapsErr = tt.ruleMapErr
		r := &ClusterPolicyEndpointsReconciler{ebpfClient: mock}
		return r.updateClusterPolicyBPFMaps("test-pod-id", nil, nil)
	})

	// Asymmetric states (ingress-only Admin CNP): one UpdatePodStateEbpfMaps call writes
	// both directions so they share one policy generation.
	t.Run("asymmetric states share one cp pod-state generation", func(t *testing.T) {
		mock := &ebpf.MockBpfClient{}
		r := &ClusterPolicyEndpointsReconciler{ebpfClient: mock}
		ingressRules := []fwrp.EbpfFirewallRules{{IPCidr: "192.168.1.0/24"}}
		err := r.updateClusterPolicyBPFMaps("test-pod-id", ingressRules, nil)
		assert.NoError(t, err)
		assert.Equal(t,
			[]string{"UpdateClusterPolicyEbpfMaps", "UpdatePodStateEbpfMaps", "CreatePodStateEbpfEntryIfNotExists"},
			mock.CallLog)
		k := ebpf.PodStateKey{PodIdentifier: "test-pod-id", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
		assert.Equal(t, ebpf.POLICIES_APPLIED, mock.IngressCpPodStateByIdentifier[k])
		assert.Equal(t, ebpf.DEFAULT_ALLOW, mock.EgressCpPodStateByIdentifier[k])
	})
}

// After cleaning up one of N ingress-only NPs that select a pod, the egress direction has
// no rules and no isolation. It must be left at DEFAULT_ALLOW with an empty egress map, not
// POLICIES_APPLIED (deny-all) and not a 0.0.0.0/0 catch-all (which would short-circuit the
// Baseline tier), so a Baseline egress deny still applies.
func TestCleanupPod_IngressOnlyUsesDefaultAllowForEgress(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	var port80 int32 = 80

	namespace := "my-namespace"
	podIdentifier := "deployment1rs@my-namespace"
	cleanedUpPE := "ingress-1-abcd"
	remainingPE := "ingress-2-abcd"

	remainingPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: remainingPE, Namespace: namespace},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef:   policyendpoint.PolicyReference{Name: "ingress-2", Namespace: namespace},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR:  "10.0.0.0/24",
					Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolTCP}},
				},
			},
		},
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)
	r.podIdentifierToPolicyEndpointMap.Store(podIdentifier, refsOf(remainingPolicy.Spec.PolicyRef.Name, remainingPE))

	mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{Name: remainingPE, Namespace: namespace}, gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*currentPE = remainingPolicy
			return nil
		},
	).AnyTimes()

	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, cleanedUpPE, true)
	assert.NoError(t, err)

	catchAll := fwrp.EbpfFirewallRules{IPCidr: "0.0.0.0/0"}
	// No catch-all written to the egress map: DEFAULT_ALLOW pod_state lets the
	// Baseline tier evaluate instead of locking in an ALLOW at the namespace tier.
	assert.NotContains(t, mockBpf.LastEgressRules, catchAll)
	assert.NotContains(t, mockBpf.LastIngressRules, catchAll)
	assert.NotEmpty(t, mockBpf.LastIngressRules)
	// The egress direction must be DEFAULT_ALLOW, not POLICIES_APPLIED.
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpf.LastEgressPodState)
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpf.LastIngressPodState)
}

// Symmetric regression: an egress-only remaining NP must not add
// a catch-all to ingress. The ingress direction gets DEFAULT_ALLOW pod_state.
func TestCleanupPod_EgressOnlyUsesDefaultAllowForIngress(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	var port80 int32 = 80

	namespace := "my-namespace"
	podIdentifier := "deployment1rs@my-namespace"
	cleanedUpPE := "egress-1-abcd"
	remainingPE := "egress-2-abcd"

	remainingPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: remainingPE, Namespace: namespace},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef:   policyendpoint.PolicyReference{Name: "egress-2", Namespace: namespace},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR:  "10.0.0.0/24",
					Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolTCP}},
				},
			},
		},
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)
	r.podIdentifierToPolicyEndpointMap.Store(podIdentifier, refsOf(remainingPolicy.Spec.PolicyRef.Name, remainingPE))

	mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{Name: remainingPE, Namespace: namespace}, gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*currentPE = remainingPolicy
			return nil
		},
	).AnyTimes()

	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, cleanedUpPE, true)
	assert.NoError(t, err)

	catchAll := fwrp.EbpfFirewallRules{IPCidr: "0.0.0.0/0"}
	assert.NotContains(t, mockBpf.LastIngressRules, catchAll)
	assert.NotContains(t, mockBpf.LastEgressRules, catchAll)
	assert.NotEmpty(t, mockBpf.LastEgressRules)
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpf.LastIngressPodState)
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpf.LastEgressPodState)
}

// When the remaining PolicyEndpoint has BOTH ingress and egress rules,
// neither side should get a 0.0.0.0/0 catch-all appended on cleanup —
// the existing rule sets are non-empty so the dataplane will not drop traffic.
func TestCleanupPod_BothDirectionsActiveNoCatchAll(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	var port80 int32 = 80

	namespace := "my-namespace"
	podIdentifier := "deployment1rs@my-namespace"
	cleanedUpPE := "ingress-1-abcd"
	remainingPE := "mixed-2-abcd"

	remainingPolicy := policyendpoint.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: remainingPE, Namespace: namespace},
		Spec: policyendpoint.PolicyEndpointSpec{
			PodSelector: &metav1.LabelSelector{},
			PolicyRef:   policyendpoint.PolicyReference{Name: "mixed-2", Namespace: namespace},
			Ingress: []policyendpoint.EndpointInfo{
				{
					CIDR:  "10.0.0.0/24",
					Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolTCP}},
				},
			},
			Egress: []policyendpoint.EndpointInfo{
				{
					CIDR:  "10.0.1.0/24",
					Ports: []policyendpoint.Port{{Port: &port80, Protocol: &protocolTCP}},
				},
			},
		},
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)
	r.podIdentifierToPolicyEndpointMap.Store(podIdentifier, refsOf(remainingPolicy.Spec.PolicyRef.Name, remainingPE))

	mockClient.EXPECT().Get(gomock.Any(), types.NamespacedName{Name: remainingPE, Namespace: namespace}, gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, key types.NamespacedName, currentPE *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
			*currentPE = remainingPolicy
			return nil
		},
	).AnyTimes()

	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, cleanedUpPE, true)
	assert.NoError(t, err)

	catchAll := fwrp.EbpfFirewallRules{IPCidr: "0.0.0.0/0"}
	assert.NotContains(t, mockBpf.LastIngressRules, catchAll)
	assert.NotContains(t, mockBpf.LastEgressRules, catchAll)
	assert.NotEmpty(t, mockBpf.LastIngressRules)
	assert.NotEmpty(t, mockBpf.LastEgressRules)
}

// When a pod's identifier is absent from podIdentifierToPolicyEndpointMap AND its BPF
// context is already gone (the pod was deleted, CNI DEL tore down its probes), cleanupPod
// must be a no-op: it must NOT attempt any eBPF map writes (which would fail with
// "no bpf context registered" and fail the reconcile, delaying policy programming for live
// pods). Regression test for the high-churn deleted-pod race.
func TestCleanupPod_PodAlreadyTornDownSkipsWrites(t *testing.T) {
	namespace := "my-namespace"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	podIdentifier := utils.GetPodIdentifier("task-uuid1-abcd", namespace)
	// HasBPFContext is false when CNI DEL has already removed this identifier's
	// eBPF context.
	mockBpf := &ebpf.MockBpfClient{
		PodIdentifiersWithoutBPFContext: map[string]bool{podIdentifier: true},
	}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)

	// Note: podIdentifierToPolicyEndpointMap intentionally has NO entry for this pod
	// (stale pruning already removed it before cleanupPod runs).
	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "task-uuid1-abcd", Namespace: namespace},
		PodIP:          "10.3.3.3",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, "some-pe-abcd", true)
	assert.NoError(t, err)

	// No eBPF map writes should have been attempted.
	assert.NotContains(t, mockBpf.CallLog, "UpdateEbpfMaps")
	assert.NotContains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps")
}

// When a pod's identifier is absent from podIdentifierToPolicyEndpointMap but its BPF
// context is still registered (the pod is alive and was merely deselected from its last
// policy), cleanupPod must restore the baseline pod_state via eBPF map writes.
func TestCleanupPod_DeselectedLivePodRestoresBaseline(t *testing.T) {
	namespace := "my-namespace"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	// A default mock (empty PodIdentifiersWithoutBPFContext) reports HasBPFContext=true,
	// simulating a live pod whose probes are still attached.
	mockBpf := &ebpf.MockBpfClient{}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)

	// No entry in podIdentifierToPolicyEndpointMap -> no policy tracks this pod anymore,
	// but the pod is still alive (context registered) so baseline must be restored.
	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, "some-pe-abcd", true)
	assert.NoError(t, err)

	// Baseline restore writes the maps (updateeBPFMaps -> UpdateEbpfMaps + UpdatePodStateEbpfMaps).
	assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps")
	assert.Contains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps")
	assert.Equal(t, DEFAULT_ALLOW, mockBpf.LastPodState, "standard mode must restore DEFAULT_ALLOW")
}

// Same deselected-live-pod path as above, but in strict mode the baseline is DEFAULT_DENY, not
// DEFAULT_ALLOW. Restoring the wrong baseline would silently flip a strict-mode pod from
// isolated to wide open, so the mode-dependent branch is covered on its own.
func TestCleanupPod_DeselectedLivePodRestoresStrictModeBaseline(t *testing.T) {
	namespace := "my-namespace"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	mockBpf := &ebpf.MockBpfClient{NetworkPolicyMode: string(utils.Strict)}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)

	// No entry in podIdentifierToPolicyEndpointMap, context still registered -> restore runs.
	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, "some-pe-abcd", true)
	assert.NoError(t, err)

	assert.Contains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps")
	assert.Equal(t, DEFAULT_DENY, mockBpf.LastPodState, "strict mode must restore DEFAULT_DENY")
}

// A failed baseline restore is surfaced so the reconcile requeues. The caller commits
// policyEndpointSelectorMap / networkPolicyToPodIdentifierMap only after cleanup succeeds, so
// returning the error keeps those maps at their previous values and the requeued reconcile
// derives this pod again and retries. Swallowing it would leave a deselected live pod enforcing
// a policy that no longer selects it, with no later reconcile to correct it.
func TestCleanupPod_BaselineRestoreFailureRequeues(t *testing.T) {
	namespace := "my-namespace"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mock_client.NewMockClient(ctrl)
	// Context registered (mock default), so the restore is attempted - but the map write fails.
	mockBpf := &ebpf.MockBpfClient{
		UpdateEbpfMapsErr: errors.New("map update failed"),
	}
	r := NewPolicyEndpointsReconciler(mockClient, "1.1.1.1", mockBpf)

	targetPod := npatypes.Pod{
		NamespacedName: types.NamespacedName{Name: "deployment1rs-1", Namespace: namespace},
		PodIP:          "10.1.1.1",
	}

	_, err := r.cleanupPod(context.Background(), targetPod, "some-pe-abcd", true)
	assert.Error(t, err, "a failed baseline restore must requeue so the restore is retried")

	// The restore was genuinely attempted - this is not the already-torn-down skip path.
	assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps")
}

func TestPolicyEndpointReconcile_IgnoresPodsOutsideItsNamespace(t *testing.T) {
	const (
		nodeIP    = "1.1.1.1"
		podNS     = "team-a"
		otherNS   = "team-b"
		ownRule   = "10.0.0.5/32"
		otherRule = "198.51.100.7/32"
	)
	pod := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.10", Name: "web-6d4b75cb6d-zzzzz", Namespace: podNS}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	remotePod := policyendpoint.PodEndpoint{HostIP: "2.2.2.2", PodIP: "10.2.1.10", Name: "api-7f9c8b6d5-yyyyy", Namespace: podNS}
	remoteIdentifier := utils.GetPodIdentifier(remotePod.Name, remotePod.Namespace)
	peNamespacePod := policyendpoint.PodEndpoint{HostIP: nodeIP, PodIP: "10.1.1.20", Name: "worker-5c7d9f8b4-xxxxx", Namespace: otherNS}
	peNamespaceIdentifier := utils.GetPodIdentifier(peNamespacePod.Name, peNamespacePod.Namespace)

	ownPE := getPolicyEndpoint("allow-client", podNS, []policyendpoint.PodEndpoint{pod})
	ownPE.Spec.PodIsolation = []networking.PolicyType{networking.PolicyTypeIngress}
	ownPE.Spec.Ingress = []policyendpoint.EndpointInfo{{CIDR: ownRule}}

	for _, tc := range []struct {
		name      string
		endpoints []policyendpoint.PodEndpoint
		ingress   []policyendpoint.EndpointInfo
		isolate   []networking.PolicyType
		// pod in the PolicyEndpoint's namespace expected to be programmed
		wantProgrammed string
	}{
		{name: "entry with rules", endpoints: []policyendpoint.PodEndpoint{pod},
			ingress: []policyendpoint.EndpointInfo{{CIDR: otherRule}}, isolate: []networking.PolicyType{networking.PolicyTypeIngress}},
		{name: "entry with isolation only", endpoints: []policyendpoint.PodEndpoint{pod},
			isolate: []networking.PolicyType{networking.PolicyTypeIngress, networking.PolicyTypeEgress}},
		{name: "entry for a pod on another node", endpoints: []policyendpoint.PodEndpoint{remotePod},
			ingress: []policyendpoint.EndpointInfo{{CIDR: otherRule}}, isolate: []networking.PolicyType{networking.PolicyTypeIngress}},
		{name: "entries followed by a same-namespace pod", endpoints: []policyendpoint.PodEndpoint{pod, remotePod, peNamespacePod},
			ingress: []policyendpoint.EndpointInfo{{CIDR: otherRule}}, isolate: []networking.PolicyType{networking.PolicyTypeIngress},
			wantProgrammed: peNamespaceIdentifier},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otherPE := getPolicyEndpoint("other-policy", otherNS, tc.endpoints)
			otherPE.Spec.PodIsolation = tc.isolate
			otherPE.Spec.Ingress = tc.ingress

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			mockClient := mock_client.NewMockClient(ctrl)
			mockBpf := &ebpf.MockBpfClient{}
			r := NewPolicyEndpointsReconciler(mockClient, nodeIP, mockBpf)

			otherExists := true
			byKey := func(key types.NamespacedName) (policyendpoint.PolicyEndpoint, bool) {
				switch key {
				case types.NamespacedName{Name: ownPE.Name, Namespace: podNS}:
					return ownPE, true
				case types.NamespacedName{Name: otherPE.Name, Namespace: otherNS}:
					return otherPE, otherExists
				}
				return policyendpoint.PolicyEndpoint{}, false
			}
			mockClient.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(ctx context.Context, key types.NamespacedName, pe *policyendpoint.PolicyEndpoint, opts ...client.GetOption) error {
					got, ok := byKey(key)
					if !ok {
						return apierrors.NewNotFound(schema.GroupResource{Resource: "policyendpoints"}, key.Name)
					}
					*pe = got
					return nil
				},
			).AnyTimes()
			mockClient.EXPECT().List(gomock.Any(), gomock.AssignableToTypeOf(&policyendpoint.PolicyEndpointList{}), gomock.Any()).DoAndReturn(
				func(ctx context.Context, list *policyendpoint.PolicyEndpointList, opts ...client.ListOption) error {
					*list = policyendpoint.PolicyEndpointList{}
					switch (&client.ListOptions{}).ApplyOptions(opts).Namespace {
					case podNS:
						list.Items = []policyendpoint.PolicyEndpoint{ownPE}
					case otherNS:
						if otherExists {
							list.Items = []policyendpoint.PolicyEndpoint{otherPE}
						}
					}
					return nil
				},
			).AnyTimes()

			reconcile := func(pe policyendpoint.PolicyEndpoint) {
				_, err := r.Reconcile(context.Background(), peRequestOf(&pe))
				assert.NoError(t, err)
			}
			wantOwnRules := []fwrp.EbpfFirewallRules{{IPCidr: ownRule}}
			assertUnchanged := func(when string) {
				t.Helper()
				assert.Equal(t, wantOwnRules, mockBpf.IngressByIdentifier[podIdentifier], "ingress rules %s", when)
				pes, _ := r.podIdentifierToPolicyEndpointMap.Load(podIdentifier)
				assert.Equal(t, []utils.PolicyEndpointRef{{Name: ownPE.Name, Parent: ownPE.Spec.PolicyRef.Name}}, pes, "policy mapping %s", when)
				_, remoteTracked := r.podIdentifierToPolicyEndpointMap.Load(remoteIdentifier)
				assert.False(t, remoteTracked, "remote identifier must not be mapped %s", when)
				assert.False(t, r.ArePoliciesAvailableInLocalCache(remoteIdentifier), "remote identifier must report no policies %s", when)
			}

			reconcile(ownPE)
			assertUnchanged("after its own policy")

			mockBpf.CallLog = nil
			reconcile(otherPE)
			assertUnchanged("after a PolicyEndpoint in another namespace listed it")
			for id := range mockBpf.IngressByIdentifier {
				if id != podIdentifier && id != tc.wantProgrammed {
					t.Errorf("unexpected identifier programmed: %s", id)
				}
			}
			if tc.wantProgrammed != "" {
				assert.Equal(t, []fwrp.EbpfFirewallRules{{IPCidr: otherRule}}, mockBpf.IngressByIdentifier[tc.wantProgrammed],
					"same-namespace pod listed after the ignored entry must be programmed")
				pes, _ := r.podIdentifierToPolicyEndpointMap.Load(tc.wantProgrammed)
				assert.Equal(t, []utils.PolicyEndpointRef{{Name: otherPE.Name, Parent: otherPE.Spec.PolicyRef.Name}}, pes)
			} else {
				assert.NotContains(t, mockBpf.CallLog, "UpdateEbpfMaps", "an ignored entry must not program any maps")
				_, tracked := r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier("other-policy", otherNS))
				assert.False(t, tracked, "the other-namespace PolicyEndpoint must not track the pod")
			}

			otherExists = false
			delete(mockBpf.IngressByIdentifier, tc.wantProgrammed)
			mockBpf.CallLog = nil
			reconcile(otherPE)
			assertUnchanged("after the other PolicyEndpoint was deleted")
			if tc.wantProgrammed != "" {
				assert.False(t, r.ArePoliciesAvailableInLocalCache(tc.wantProgrammed),
					"same-namespace pod must have no policies once its PolicyEndpoint is deleted")
				assert.Equal(t, DEFAULT_ALLOW, mockBpf.PodStateByIdentifier[ebpf.PodStateKey{PodIdentifier: tc.wantProgrammed, MapKey: ebpf.POD_STATE_MAP_KEY}],
					"same-namespace pod must be returned to baseline")
			} else {
				assert.NotContains(t, mockBpf.CallLog, "UpdatePodStateEbpfMaps", "deleting the other PolicyEndpoint must not touch the pod")
			}

			delete(mockBpf.IngressByIdentifier, podIdentifier)
			mockBpf.CallLog = nil
			reconcile(ownPE)
			assert.Contains(t, mockBpf.CallLog, "UpdateEbpfMaps", "its own policy must reprogram the pod")
			assertUnchanged("after its own policy reconciled again")
		})
	}
}

// A CNI reader that waits for the seed before it reads must never see a pod with fewer policies
// than the cache holds, however long the seed takes. Run under -race.
func TestArePoliciesAvailable_NeverPartialWhileSeeding(t *testing.T) {
	const policies = 2000
	specs := make([]sliceSpec, policies)
	for i := range specs {
		parent := fmt.Sprintf("np-%04d", i)
		specs[i] = sliceSpec{name: parent + "-aaaaa", parent: parent,
			pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.0.0/24")}}
	}
	fx := newPEFixture(t)
	fx.setSlices(specs...)
	id := identifierOf("web-aaa")

	done := make(chan error, 1)
	go func() { done <- fx.reconcileEvent(specs[0].name) }()
	require.Eventually(t, func() bool { return fx.r.seeding.Load() != nil || fx.r.indexSeeded.Load() }, 5*time.Second, 10*time.Microsecond)
	partial, reads := 0, 0
	for finished := false; !finished; {
		select {
		case err := <-done:
			require.NoError(t, err)
			finished = true
		default:
		}
		fx.r.WaitForIndexSeed(context.Background(), 10*time.Second)
		if fx.r.ArePoliciesAvailableInLocalCache(id) {
			reads++
			if refs := fx.identifierRefs(id); len(refs) != policies {
				partial++
			}
		}
		runtime.Gosched()
	}
	assert.Zero(t, partial, "reads saw a partly filled index")
	assert.Positive(t, reads)
	assert.Len(t, fx.identifierRefs(id), policies)
}
