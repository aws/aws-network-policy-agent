package controllers

import (
	"context"
	"fmt"
	"testing"

	policyk8sawsv1 "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// BenchmarkPolicyEndpointsForPodIdentifier measures the per-CNI-ADD cost of the
// selector lookup: one Pod list plus one PolicyEndpoint list in the namespace,
// then a selector match per PolicyEndpoint. The fake client copies objects on
// List, so it overstates the cost of the informer cache, which is read with
// UnsafeDisableDeepCopy in production.
func BenchmarkPolicyEndpointsForPodIdentifier(b *testing.B) {
	for _, pods := range []int{110, 250} {
		for _, pes := range []int{10, 100, 1000} {
			for _, enabled := range []bool{false, true} {
				b.Run(fmt.Sprintf("pods=%d/pes=%d/matching=%t", pods, pes, enabled), func(b *testing.B) {
					benchSelectorLookup(b, pods, pes, enabled)
				})
			}
		}
	}
}

func benchSelectorLookup(b *testing.B, pods, pes int, enabled bool) {
	scheme := runtime.NewScheme()
	require.NoError(b, clientgoscheme.AddToScheme(scheme))
	require.NoError(b, policyk8sawsv1.AddToScheme(scheme))

	var objs []client.Object
	for i := 0; i < pods; i++ {
		objs = append(objs, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("pod-%d", i), Namespace: selTestNamespace,
			Labels: map[string]string{"app": fmt.Sprintf("app-%d", i%20), "tier": "web"},
		}})
	}
	// The pod under test is "probe"; a quarter of the PolicyEndpoints select it.
	objs = append(objs, selTestPod("probe", map[string]string{"app": "probe", "tier": "web"}))
	for i := 0; i < pes; i++ {
		sel := &metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("app-%d", i%20)}}
		if i%4 == 0 {
			sel = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "probe"}}
		}
		objs = append(objs, &policyk8sawsv1.PolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("pe-%d", i), Namespace: selTestNamespace},
			Spec: policyk8sawsv1.PolicyEndpointSpec{
				PodSelector:  sel,
				PolicyRef:    policyk8sawsv1.PolicyReference{Name: fmt.Sprintf("np-%d", i), Namespace: selTestNamespace},
				PodIsolation: []networking.PolicyType{networking.PolicyTypeEgress},
			},
		})
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()

	r := NewPolicyEndpointsReconciler(k8sClient, "10.0.0.1", &ebpf.MockBpfClient{}, false)
	if enabled {
		r.EnablePodSelectorMatching(nil)
	}
	r.podIdentifierToPolicyEndpointMap.Store(selTestPodIdentifier, []utils.PolicyEndpointRef{{Name: "pe-1", Parent: "np-1"}})

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.policyEndpointsForPodIdentifier(ctx, selTestPodIdentifier, selTestNamespace, nil)
	}
}
