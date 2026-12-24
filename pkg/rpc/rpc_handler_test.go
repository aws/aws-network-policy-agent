// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//     http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package rpc

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/aws/amazon-vpc-cni-k8s/rpc"
	policyk8sawsv1 "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/controllers"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	networking "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestRunRPCHandler_NoExistingSocket(t *testing.T) {
	testSocketPath := "/tmp/test-rpc-handler.sock"
	defer os.Remove(testSocketPath)

	errCh, err := RunRPCHandler(nil, nil, testSocketPath)
	assert.Nil(t, err)
	assert.NotNil(t, errCh)
}

func TestRunRPCHandler_StaleSocketCleanup(t *testing.T) {
	testSocketPath := "/tmp/temp-rpc-handler.sock"

	// Create a stale socket file
	file, err := os.Create(testSocketPath)
	if err != nil {
		t.Fatalf("Failed to create stale socket file: %v", err)
	}
	file.Close()
	defer os.Remove(testSocketPath)

	errCh, err := RunRPCHandler(nil, nil, testSocketPath)
	assert.Nil(t, err)
	assert.NotNil(t, errCh)
}

func TestEnforceNpToPod_AttachesAsConfirmedLive(t *testing.T) {
	mockBpfClient := &ebpf.MockBpfClient{}
	reconciler := controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)

	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: clusterReconciler,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.NoError(t, err)
	assert.True(t, resp.Success)

	// A CNI ADD proves the pod exists, so its attach must clear any stale
	// deleted-pod marker under the identifier lock instead of being skipped.
	assert.Equal(t, "AttacheBPFProbes", mockBpfClient.CallLog[0])
	assert.True(t, mockBpfClient.LastAttachPodConfirmedLive)
}

func TestEnforceNpToPod_NilClusterPolicyReconciler_ReturnsError(t *testing.T) {
	mockBpfClient := &ebpf.MockBpfClient{}
	reconciler := controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)

	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: nil,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.Error(t, err)
	assert.False(t, resp.Success)
	assert.Empty(t, mockBpfClient.CallLog)
}

func TestEnforceNpToPod_NilClusterPolicyEBPFClient_ReturnsError(t *testing.T) {
	mockBpfClient := &ebpf.MockBpfClient{}
	reconciler := controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)
	// clusterReconciler with nil eBPF client
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", nil)

	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: clusterReconciler,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.Error(t, err)
	assert.False(t, resp.Success)
	assert.Empty(t, mockBpfClient.CallLog)
}

func TestEnforceNpToPod_OneReconcilerReady_ReturnsError(t *testing.T) {
	// Reverse case: clusterPolicyReconciler is ready but policyReconciler is nil
	mockBpfClient := &ebpf.MockBpfClient{}
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)

	s := &server{
		policyReconciler:        nil,
		clusterPolicyReconciler: clusterReconciler,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.Error(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, err.Error(), "One of the policy reconcilers is not ready")
	assert.Empty(t, mockBpfClient.CallLog)
}

func TestEnforceNpToPod_BothReconcilersNil_ReturnsSuccess(t *testing.T) {
	s := &server{
		policyReconciler:        nil,
		clusterPolicyReconciler: nil,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.NoError(t, err)
	assert.True(t, resp.Success)
}

func TestEnforceNpToPod_NoPolicies_UpdatesBothPodStateMaps(t *testing.T) {
	mockBpfClient := &ebpf.MockBpfClient{}
	reconciler := controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)

	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: clusterReconciler,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	assert.NoError(t, err)
	assert.True(t, resp.Success)

	// With no policies and AttacheBPFProbes reporting no first pod,
	// the "no active policies" branch fires and calls UpdatePodStateEbpfMaps twice:
	// once for POD_STATE_MAP_KEY and once for CLUSTER_POLICY_POD_STATE_MAP_KEY
	updateCount := 0
	for _, call := range mockBpfClient.CallLog {
		if call == "UpdatePodStateEbpfMaps" {
			updateCount++
		}
	}
	assert.Equal(t, 2, updateCount, "should update both pod state map and cluster policy pod state map")
}

// TestEnforceNpToPod_FailsClosedOnPodStateError verifies that EnforceNpToPod
// returns an error rather than a success reply when the pod-state map write
// fails on the no-cached-policies path that seeds default-allow/default-deny.
// Both reconcilers are wired so the readiness check passes and execution
// reaches UpdatePodStateEbpfMaps.
func TestEnforceNpToPod_FailsClosedOnPodStateError(t *testing.T) {
	injected := errors.New("simulated pod state write failure")
	mockBpfClient := &ebpf.MockBpfClient{
		UpdatePodStateEbpfMapsErr: injected,
	}
	reconciler := controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)

	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: clusterReconciler,
	}

	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-abc123",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})

	assert.ErrorIs(t, err, injected)
	assert.Nil(t, resp, "rpc must not return a success reply when the pod-state write fails")
}

// reconcilerWithCachedPolicy returns a PolicyEndpoints reconciler whose local
// cache knows an egress policy for the "nginx" podIdentifier in "default",
// populated the same way production does it: by reconciling a PolicyEndpoint
// that selects a pod of that identifier on this node.
func reconcilerWithCachedPolicy(t *testing.T, ebpfClient *ebpf.MockBpfClient) *controllers.PolicyEndpointsReconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	assert.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	pe := &policyk8sawsv1.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "np-x-abcde", Namespace: "default"},
		Spec: policyk8sawsv1.PolicyEndpointSpec{
			PolicyRef:    policyk8sawsv1.PolicyReference{Name: "np-x", Namespace: "default"},
			PodIsolation: []networking.PolicyType{networking.PolicyTypeEgress},
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.EndpointInfo{{CIDR: "10.1.0.0/16"}},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pe).Build()
	reconciler := controllers.NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", ebpfClient)
	_, err := reconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: pe.Name, Namespace: pe.Namespace}, Parent: pe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	assert.True(t, reconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: policy cached")
	return reconciler
}

// When AttacheBPFProbes reports the first pod of the identifier, the CNI ADD
// programs its freshly loaded maps and marks the pod POLICIES_APPLIED; later
// pods share maps that are already programmed.
func TestEnforceNpToPod_CachedPolicies_ProgramsMapsOnlyForFirstPod(t *testing.T) {
	for _, tt := range []struct {
		name        string
		firstPod    bool
		wantProgram bool
	}{
		{name: "first pod of the identifier", firstPod: true, wantProgram: true},
		{name: "later pod of the identifier", firstPod: false, wantProgram: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mockBpfClient := &ebpf.MockBpfClient{}
			reconciler := reconcilerWithCachedPolicy(t, mockBpfClient)
			mockBpfClient.Reset()
			mockBpfClient.AttachFirstPodInPodIdentifier = tt.firstPod
			s := &server{
				policyReconciler:        reconciler,
				clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
			}

			resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
				K8S_POD_NAME:        "nginx-new456",
				K8S_POD_NAMESPACE:   "default",
				NETWORK_POLICY_MODE: "standard",
				InterfaceCount:      1,
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.True(t, resp.Success)

			if !tt.wantProgram {
				assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
				assert.Empty(t, mockBpfClient.PodStateByIdentifier)
				return
			}
			assert.Contains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
			assert.Equal(t, []fwrp.EbpfFirewallRules{{IPCidr: "10.1.0.0/16"}}, mockBpfClient.LastEgressRules)
			// Egress-only policy: only the egress direction is POLICIES_APPLIED.
			nsKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
			cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
			assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressPodStateByIdentifier[nsKey])
			assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpfClient.EgressPodStateByIdentifier[nsKey])
			assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[cpKey])
			assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressCpPodStateByIdentifier[cpKey])
		})
	}
}

// Only a cluster policy selects the pod: the ADD must still program the cluster
// policy maps and mark the cluster-policy key POLICIES_APPLIED, while the
// namespaced-policy key goes to the mode default.
func TestEnforceNpToPod_CachedClusterPolicyOnly_ProgramsClusterPolicyMaps(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	cpe := &policyk8sawsv1.ClusterPolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-abcde"},
		Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
			PolicyRef: policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
			Tier:      policyk8sawsv1.AdminTier,
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.1.0.0/16", Action: "Deny"}},
		},
	}
	mockBpfClient := &ebpf.MockBpfClient{}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cpe).Build()
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
	_, err := clusterReconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: cpe.Name}, Parent: cpe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	require.True(t, clusterReconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: cluster policy cached")

	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
		clusterPolicyReconciler: clusterReconciler,
	}
	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-new456",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "standard",
		InterfaceCount:      1,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.Success)
	assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
	assert.Contains(t, mockBpfClient.CallLog, "UpdateClusterPolicyEbpfMaps")
	// No namespaced policy: both namespace directions take the mode default.
	nsKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressPodStateByIdentifier[nsKey])
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressPodStateByIdentifier[nsKey])
	// The CPE has egress rules but no ingress rules.
	cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[cpKey])
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpfClient.EgressCpPodStateByIdentifier[cpKey])
}

// Direction-aware pod state tests: verify that the CNI RPC path sets per-direction
// pod_state correctly so an absent direction does not bypass the Baseline tier.

func reconcilerWithCachedIngressOnlyPolicy(t *testing.T, ebpfClient *ebpf.MockBpfClient) *controllers.PolicyEndpointsReconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	assert.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	pe := &policyk8sawsv1.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "np-y-abcde", Namespace: "default"},
		Spec: policyk8sawsv1.PolicyEndpointSpec{
			PolicyRef:    policyk8sawsv1.PolicyReference{Name: "np-y", Namespace: "default"},
			PodIsolation: []networking.PolicyType{networking.PolicyTypeIngress},
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Ingress: []policyk8sawsv1.EndpointInfo{{CIDR: "10.2.0.0/16"}},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pe).Build()
	reconciler := controllers.NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", ebpfClient)
	_, err := reconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: pe.Name, Namespace: pe.Namespace}, Parent: pe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	assert.True(t, reconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: policy cached")
	return reconciler
}

// The non-isolated direction of a pod that a NetworkPolicy selects for the other direction is
// DEFAULT_ALLOW in both modes. The NetworkPolicy has no opinion on that direction, so the
// namespace tier passes and the Baseline tier decides; strict mode's DEFAULT_DENY is only for
// pods no policy selects at all. The strict rows pin that decision, since it is the one case
// where the per-direction state differs from the mode default.
func TestEnforceNpToPod_CachedPolicies_DirectionAwarePodState(t *testing.T) {
	nsKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
	cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}

	for _, tc := range []struct {
		name        string
		cached      func(*testing.T, *ebpf.MockBpfClient) *controllers.PolicyEndpointsReconciler
		wantIngress int
		wantEgress  int
	}{
		{"ingress-only NP", reconcilerWithCachedIngressOnlyPolicy, ebpf.POLICIES_APPLIED, ebpf.DEFAULT_ALLOW},
		{"egress-only NP", reconcilerWithCachedPolicy, ebpf.DEFAULT_ALLOW, ebpf.POLICIES_APPLIED},
	} {
		for _, mode := range []string{"standard", "strict"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				mockBpfClient := &ebpf.MockBpfClient{}
				reconciler := tc.cached(t, mockBpfClient)
				mockBpfClient.Reset()
				mockBpfClient.AttachFirstPodInPodIdentifier = true
				s := &server{
					policyReconciler:        reconciler,
					clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
				}
				resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
					K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
					NETWORK_POLICY_MODE: mode, InterfaceCount: 1,
				})
				require.NoError(t, err)
				require.True(t, resp.Success)
				assert.Equal(t, tc.wantIngress, mockBpfClient.IngressPodStateByIdentifier[nsKey], "ingress")
				assert.Equal(t, tc.wantEgress, mockBpfClient.EgressPodStateByIdentifier[nsKey], "egress")
				// No cluster policy is cached: both cluster-policy directions are DEFAULT_ALLOW.
				assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[cpKey], "cp ingress")
				assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressCpPodStateByIdentifier[cpKey], "cp egress")
			})
		}
	}
}

// Only a cluster policy selects the pod, in strict mode: no NetworkPolicy selects it in either
// direction, so both namespace directions take the mode default DEFAULT_DENY, while the
// cluster-policy key is POLICIES_APPLIED only for the direction that has rules.
func TestEnforceNpToPod_CachedClusterPolicyOnly_StrictMode(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	cpe := &policyk8sawsv1.ClusterPolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-abcde"},
		Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
			PolicyRef: policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
			Tier:      policyk8sawsv1.AdminTier,
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.1.0.0/16", Action: "Deny"}},
		},
	}
	mockBpfClient := &ebpf.MockBpfClient{}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cpe).Build()
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
	_, err := clusterReconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: cpe.Name}, Parent: cpe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	require.True(t, clusterReconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: cluster policy cached")

	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
		clusterPolicyReconciler: clusterReconciler,
	}
	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
		NETWORK_POLICY_MODE: "strict", InterfaceCount: 1,
	})
	require.NoError(t, err)
	require.True(t, resp.Success)
	assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
	assert.Contains(t, mockBpfClient.CallLog, "UpdateClusterPolicyEbpfMaps")
	nsKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_DENY, mockBpfClient.IngressPodStateByIdentifier[nsKey], "ns ingress")
	assert.Equal(t, ebpf.DEFAULT_DENY, mockBpfClient.EgressPodStateByIdentifier[nsKey], "ns egress")
	cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[cpKey], "cp ingress")
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpfClient.EgressCpPodStateByIdentifier[cpKey], "cp egress")
}

// A derive failure on the first pod of an identifier must still seed pod_state, so that a pod
// sharing the identifier in the window before kubelet's DEL (which skips programming because the
// programs are already loaded) is not left with no entry, which the dataplane drops. The seed
// is POLICIES_APPLIED in both modes: the cache says policies select the pod, and an empty map
// under POLICIES_APPLIED fails closed, where the standard-mode default would allow everything.
func TestEnforceNpToPod_DeriveFailure_SeedsPoliciesApplied(t *testing.T) {
	for _, tt := range []struct {
		mode string
		want int
	}{
		{mode: "standard", want: ebpf.POLICIES_APPLIED},
		{mode: "strict", want: ebpf.POLICIES_APPLIED},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
			pe := &policyk8sawsv1.PolicyEndpoint{
				ObjectMeta: metav1.ObjectMeta{Name: "np-x-abcde", Namespace: "default"},
				Spec: policyk8sawsv1.PolicyEndpointSpec{
					PolicyRef:    policyk8sawsv1.PolicyReference{Name: "np-x", Namespace: "default"},
					PodIsolation: []networking.PolicyType{networking.PolicyTypeEgress},
					PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
						{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
					},
					Egress: []policyk8sawsv1.EndpointInfo{{CIDR: "10.1.0.0/16"}},
				},
			}
			failGet := false
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pe).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if failGet {
							return errors.New("transient apiserver error")
						}
						return c.Get(ctx, key, obj, opts...)
					},
				}).Build()
			mockBpfClient := &ebpf.MockBpfClient{}
			reconciler := controllers.NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
			_, err := reconciler.Reconcile(context.Background(), controllers.EndpointRequest{
				Endpoint: types.NamespacedName{Name: pe.Name, Namespace: pe.Namespace}, Parent: pe.Spec.PolicyRef.Name})
			require.NoError(t, err)
			require.True(t, reconciler.ArePoliciesAvailableInLocalCache("nginx@default"))

			failGet = true
			mockBpfClient.Reset()
			mockBpfClient.AttachFirstPodInPodIdentifier = true
			s := &server{
				policyReconciler:        reconciler,
				clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
			}
			_, err = s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
				K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
				NETWORK_POLICY_MODE: tt.mode, InterfaceCount: 1,
			})
			require.Error(t, err)
			assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps", "no rules may be written on a derive failure")
			assert.Equal(t, map[ebpf.PodStateKey]int{
				{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}:                tt.want,
				{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}: ebpf.DEFAULT_ALLOW,
			}, mockBpfClient.PodStateByIdentifier)
		})
	}
}

// When the namespaced rules derive and land in the maps but the cluster-policy derive then
// fails, the seed must keep the namespace states already derived. Falling back to the mode
// default would put DEFAULT_ALLOW over a populated rule map in standard mode, so every trie
// miss in the isolated direction would be allowed instead of denied.
func TestEnforceNpToPod_ClusterDeriveFailure_KeepsDerivedNamespaceState(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	cpe := &policyk8sawsv1.ClusterPolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-abcde"},
		Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
			PolicyRef: policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
			Tier:      policyk8sawsv1.AdminTier,
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.1.0.0/16", Action: "Deny"}},
		},
	}
	failGet := false
	cpeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cpe).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if failGet {
					return errors.New("transient apiserver error")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()
	mockBpfClient := &ebpf.MockBpfClient{}
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(cpeClient, "10.0.0.1", mockBpfClient)
	_, err := clusterReconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: cpe.Name}, Parent: cpe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	require.True(t, clusterReconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: cluster policy cached")

	// Egress-only namespaced policy: ingress DEFAULT_ALLOW, egress POLICIES_APPLIED.
	reconciler := reconcilerWithCachedPolicy(t, mockBpfClient)

	failGet = true
	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: clusterReconciler,
	}
	_, err = s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
		NETWORK_POLICY_MODE: "standard", InterfaceCount: 1,
	})
	require.Error(t, err)
	assert.Contains(t, mockBpfClient.CallLog, "UpdateEbpfMaps", "namespace rules were written before the cluster derive failed")
	assert.NotContains(t, mockBpfClient.CallLog, "UpdateClusterPolicyEbpfMaps")

	nsKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressPodStateByIdentifier[nsKey])
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpfClient.EgressPodStateByIdentifier[nsKey],
		"the egress direction has rules in the map; the seed must not relax it to the mode default")
	cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[cpKey])
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressCpPodStateByIdentifier[cpKey])
}

// A CNI ADD for an identifier whose only recorded PolicyEndpoint is being deleted writes what a
// programming pass would: no live PolicyEndpoint applies, so both directions get the baseline,
// which in strict mode is deny, over empty maps.
func TestEnforceNpToPod_StrictModeBaselineWhenTheOnlyPolicyEndpointIsBeingDeleted(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	pe := &policyk8sawsv1.PolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "np-x-abcde", Namespace: "default", Finalizers: []string{"example.com/hold"}},
		Spec: policyk8sawsv1.PolicyEndpointSpec{
			PolicyRef:    policyk8sawsv1.PolicyReference{Name: "np-x", Namespace: "default"},
			PodIsolation: []networking.PolicyType{networking.PolicyTypeEgress},
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.EndpointInfo{{CIDR: "10.1.0.0/16"}},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pe).Build()
	mockBpfClient := &ebpf.MockBpfClient{NetworkPolicyMode: "strict"}
	reconciler := controllers.NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
	_, err := reconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: pe.Name, Namespace: pe.Namespace}, Parent: pe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	// The deletion starts; stage 1 has not reconciled it, so the PolicyEndpoint is still recorded.
	require.NoError(t, k8sClient.Delete(context.Background(), pe))
	require.True(t, reconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: still recorded")

	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        reconciler,
		clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
	}
	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME:        "nginx-new456",
		K8S_POD_NAMESPACE:   "default",
		NETWORK_POLICY_MODE: "strict",
		InterfaceCount:      1,
	})
	require.NoError(t, err)
	require.True(t, resp.Success)
	assert.Empty(t, mockBpfClient.LastIngressRules, "the deleting PolicyEndpoint's rules are not written")
	assert.Empty(t, mockBpfClient.LastEgressRules, "the deleting PolicyEndpoint's rules are not written")
	k := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_DENY, mockBpfClient.IngressPodStateByIdentifier[k], "ingress")
	assert.Equal(t, ebpf.DEFAULT_DENY, mockBpfClient.EgressPodStateByIdentifier[k], "egress")
}

// The cluster-policy half of the same lookup: with the only recorded ClusterPolicyEndpoint being
// deleted, a CNI ADD writes no cluster rules and leaves the cluster-policy key DEFAULT_ALLOW.
func TestEnforceNpToPod_NoClusterRulesWhenTheOnlyClusterPolicyEndpointIsBeingDeleted(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	cpe := &policyk8sawsv1.ClusterPolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-abcde", Finalizers: []string{"example.com/hold"}},
		Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
			PolicyRef: policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
			Tier:      policyk8sawsv1.AdminTier,
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Egress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.1.0.0/16", Action: "Deny"}},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cpe).Build()
	mockBpfClient := &ebpf.MockBpfClient{}
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
	_, err := clusterReconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: cpe.Name}, Parent: cpe.Spec.PolicyRef.Name})
	require.NoError(t, err)
	require.NoError(t, k8sClient.Delete(context.Background(), cpe))
	require.True(t, clusterReconciler.ArePoliciesAvailableInLocalCache("nginx@default"), "precondition: still recorded")

	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
		clusterPolicyReconciler: clusterReconciler,
	}
	resp, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
		NETWORK_POLICY_MODE: "standard", InterfaceCount: 1,
	})
	require.NoError(t, err)
	require.True(t, resp.Success)
	assert.Empty(t, mockBpfClient.LastClusterPolicyEgressRules, "the deleting ClusterPolicyEndpoint's Deny is not written")
	k := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.IngressCpPodStateByIdentifier[k], "ingress")
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressCpPodStateByIdentifier[k], "egress")
}

// A cluster policy with only ingress rules: a CNI ADD marks the cluster-policy key's ingress
// POLICIES_APPLIED and leaves egress DEFAULT_ALLOW, as a programming pass does.
func TestEnforceNpToPod_CachedClusterPolicyOnly_IngressRules(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	cpe := &policyk8sawsv1.ClusterPolicyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-abcde"},
		Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
			PolicyRef: policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
			Tier:      policyk8sawsv1.AdminTier,
			PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
				{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.1"},
			},
			Ingress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.1.0.0/16", Action: "Deny"}},
		},
	}
	mockBpfClient := &ebpf.MockBpfClient{}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cpe).Build()
	clusterReconciler := controllers.NewClusterPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
	_, err := clusterReconciler.Reconcile(context.Background(), controllers.EndpointRequest{
		Endpoint: types.NamespacedName{Name: cpe.Name}, Parent: cpe.Spec.PolicyRef.Name})
	require.NoError(t, err)

	mockBpfClient.Reset()
	mockBpfClient.AttachFirstPodInPodIdentifier = true
	s := &server{
		policyReconciler:        controllers.NewPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient),
		clusterPolicyReconciler: clusterReconciler,
	}
	_, err = s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
		K8S_POD_NAME: "nginx-new456", K8S_POD_NAMESPACE: "default",
		NETWORK_POLICY_MODE: "standard", InterfaceCount: 1,
	})
	require.NoError(t, err)
	cpKey := ebpf.PodStateKey{PodIdentifier: "nginx@default", MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	assert.Equal(t, ebpf.POLICIES_APPLIED, mockBpfClient.IngressCpPodStateByIdentifier[cpKey], "ingress")
	assert.Equal(t, ebpf.DEFAULT_ALLOW, mockBpfClient.EgressCpPodStateByIdentifier[cpKey], "egress")
}
