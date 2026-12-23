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
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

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

// newSeedTestReconciler returns a reconciler over two PolicyEndpoints that select the pod identifier
// "nginx@default" on another node. With hold set, its first List (the seed's) blocks until hold closes.
func newSeedTestReconciler(t *testing.T, hold, entered chan struct{}, mockBpfClient *ebpf.MockBpfClient) *controllers.PolicyEndpointsReconciler {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	var pes []client.Object
	for _, n := range []string{"np-1", "np-2"} {
		pes = append(pes, &policyk8sawsv1.PolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: n + "-abcde", Namespace: "default"},
			Spec: policyk8sawsv1.PolicyEndpointSpec{
				PolicyRef: policyk8sawsv1.PolicyReference{Name: n, Namespace: "default"},
				PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{
					{Name: "nginx-old123", Namespace: "default", PodIP: "10.0.0.5", HostIP: "10.0.0.9"},
				},
				Egress: []policyk8sawsv1.EndpointInfo{{CIDR: policyk8sawsv1.NetworkAddress("10.1." + n[3:] + ".0/24")}},
			},
		})
	}
	var once sync.Once
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pes...).
		WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, o ...client.ListOption) error {
			once.Do(func() {
				if hold != nil {
					close(entered)
					<-hold
				}
			})
			return c.List(ctx, l, o...)
		}}).Build()
	return controllers.NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", mockBpfClient)
}

// Every cell of the restart-window table: strict and standard mode, a pod attaching before the
// index seed, during it and after it, selected by two policies or by none. An ADD during the seed
// waits for it and then gets the full rules; before it, or when no seed runs, it does not wait and
// gets what main gives (the mode default); after it, it gets the full rules without waiting.
func TestEnforceNpToPod_IndexSeed(t *testing.T) {
	newReconciler := newSeedTestReconciler
	seedRequest := controllers.EndpointRequest{Endpoint: types.NamespacedName{Name: "np-1-abcde", Namespace: "default"}, Parent: "np-1"}

	for _, mode := range []struct {
		name  string
		state int
	}{{"standard", ebpf.DEFAULT_ALLOW}, {"strict", ebpf.DEFAULT_DENY}} {
		for _, phase := range []string{"before", "during", "after"} {
			for _, selected := range []bool{true, false} {
				podName, podID := "nginx-new111", "nginx@default"
				if !selected {
					podName, podID = "other-new111", "other@default"
				}
				t.Run(fmt.Sprintf("%s/%s the seed/selected=%t", mode.name, phase, selected), func(t *testing.T) {
					mockBpfClient := &ebpf.MockBpfClient{AttachFirstPodInPodIdentifier: true, NetworkPolicyMode: mode.name}
					var hold, entered chan struct{}
					if phase == "during" {
						hold, entered = make(chan struct{}), make(chan struct{})
					}
					reconciler := newReconciler(t, hold, entered, mockBpfClient)
					s := &server{policyReconciler: reconciler,
						clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)}
					enforce := func() error {
						_, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
							K8S_POD_NAME: podName, K8S_POD_NAMESPACE: "default", NETWORK_POLICY_MODE: mode.name, InterfaceCount: 1})
						return err
					}

					seedDone := make(chan error, 1)
					switch phase {
					case "after":
						_, err := reconciler.Reconcile(context.Background(), seedRequest)
						require.NoError(t, err)
						mockBpfClient.Reset()
					case "during":
						go func() { _, err := reconciler.Reconcile(context.Background(), seedRequest); seedDone <- err }()
						<-entered
					}

					start := time.Now()
					addDone := make(chan error, 1)
					go func() { addDone <- enforce() }()
					if phase == "during" {
						select {
						case <-addDone:
							t.Fatal("the ADD did not wait for the running seed")
						case <-time.After(200 * time.Millisecond):
						}
						close(hold)
						require.NoError(t, <-seedDone)
					}
					require.NoError(t, <-addDone)
					if phase != "during" {
						assert.Less(t, time.Since(start), 500*time.Millisecond, "the ADD must not wait")
					}

					nsKey := ebpf.PodStateKey{PodIdentifier: podID, MapKey: ebpf.POD_STATE_MAP_KEY}
					fullRules := selected && phase != "before"
					if !fullRules {
						assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
						assert.Equal(t, mode.state, mockBpfClient.IngressPodStateByIdentifier[nsKey])
						assert.Equal(t, mode.state, mockBpfClient.EgressPodStateByIdentifier[nsKey])
						return
					}
					assert.Contains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
					var cidrs []string
					for _, r := range mockBpfClient.LastEgressRules {
						cidrs = append(cidrs, string(r.IPCidr))
					}
					assert.ElementsMatch(t, []string{"10.1.1.0/24", "10.1.2.0/24"}, cidrs)
				})
			}
		}
	}
}

// A pod that is not the first of its identifier on the node reads the index too: with no policies
// known it would write the mode default over the maps its siblings share. During a seed it waits
// instead and then leaves the shared maps alone.
func TestEnforceNpToPod_NonFirstPodDuringIndexSeed(t *testing.T) {
	for _, mode := range []string{"standard", "strict"} {
		t.Run(mode, func(t *testing.T) {
			hold, entered := make(chan struct{}), make(chan struct{})
			mockBpfClient := &ebpf.MockBpfClient{AttachFirstPodInPodIdentifier: false, NetworkPolicyMode: mode}
			reconciler := newSeedTestReconciler(t, hold, entered, mockBpfClient)
			s := &server{policyReconciler: reconciler,
				clusterPolicyReconciler: controllers.NewClusterPolicyEndpointsReconciler(nil, "10.0.0.1", mockBpfClient)}
			seedDone := make(chan error, 1)
			go func() {
				_, err := reconciler.Reconcile(context.Background(), controllers.EndpointRequest{
					Endpoint: types.NamespacedName{Name: "np-1-abcde", Namespace: "default"}, Parent: "np-1"})
				seedDone <- err
			}()
			<-entered
			addDone := make(chan error, 1)
			go func() {
				_, err := s.EnforceNpToPod(context.Background(), &rpc.EnforceNpRequest{
					K8S_POD_NAME: "nginx-new222", K8S_POD_NAMESPACE: "default", NETWORK_POLICY_MODE: mode, InterfaceCount: 1})
				addDone <- err
			}()
			select {
			case <-addDone:
				t.Fatal("the ADD did not wait for the running seed")
			case <-time.After(200 * time.Millisecond):
			}
			close(hold)
			require.NoError(t, <-seedDone)
			require.NoError(t, <-addDone)
			assert.NotContains(t, mockBpfClient.CallLog, "UpdatePodStateEbpfMaps", "the shared pod_state must not be overwritten with the default")
			assert.NotContains(t, mockBpfClient.CallLog, "UpdateEbpfMaps")
		})
	}
}
