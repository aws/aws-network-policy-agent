package controllers

import (
	"context"
	"slices"
	"testing"
	"time"

	policyk8sawsv1 "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/config"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// TestPipeline_Envtest runs both stages as the agent wires them, SetupWithManager included, so
// the programming controller's pre-built queue, its workers and its lack of watches are
// exercised against a real API server rather than the tests' synchronous drain.
func TestPipeline_Envtest(t *testing.T) {
	cfg, direct, scheme := startAPIServer(t)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:     scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{SkipNameValidation: ptr.To(true)},
	})
	require.NoError(t, err)
	// The client reports an attach that creates an identifier's programs, as the real one does.
	bpf := &ebpf.MockBpfClient{ReportFirstAttach: true}
	pe := NewPolicyEndpointsReconciler(mgr.GetClient(), fixtureNodeIP, bpf)
	cpe := NewClusterPolicyEndpointsReconciler(mgr.GetClient(), fixtureNodeIP, bpf)
	require.NoError(t, pe.SetupWithManager(context.Background(), mgr))
	require.NoError(t, cpe.SetupWithManager(context.Background(), mgr))
	LinkProgrammers(pe, cpe)

	// Queued before the manager starts: the programming queue exists from construction, so
	// adding to it must neither block nor lose the identifier.
	early := utils.GetPodIdentifier("early-aaa", envtestNamespace)
	bpf.AttachIdentifier(early)
	pe.programQueue.Add(early)
	cpe.programQueue.Add(early)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Each controller runs one worker in each stage. This checks only the counts; what one
	// programming worker does during a rollout is
	// TestProgramIdentifier_RolloutIntervalIsWrittenOnlyByAPassInsideIt.
	workers := func(controller string) float64 {
		families, err := crmetrics.Registry.Gather()
		require.NoError(t, err)
		for _, f := range families {
			if f.GetName() != "controller_runtime_max_concurrent_reconciles" {
				continue
			}
			for _, m := range f.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == "controller" && l.GetValue() == controller {
						return m.GetGauge().GetValue()
					}
				}
			}
		}
		return 0
	}
	require.Eventually(t, func() bool {
		return workers(policyEndpointProgrammerName) != 0 && workers(clusterPolicyEndpointProgrammerName) != 0
	}, 30*time.Second, 100*time.Millisecond, "the programming controllers start")
	require.Equal(t, 1.0, workers(policyEndpointProgrammerName))
	require.Equal(t, 1.0, workers(clusterPolicyEndpointProgrammerName))
	require.Equal(t, 1.0, workers("policyendpoint"))
	require.Equal(t, 1.0, workers("clusterpolicyendpoint"))

	web := utils.GetPodIdentifier("web-aaa", envtestNamespace)
	ingressCIDRs := func(id string) []string {
		ingress, _, _, _, _, _ := bpf.Snapshot(id)
		cidrs := cidrsOf(ingress)
		slices.Sort(cidrs)
		return cidrs
	}
	clusterRules := func(id string) []string {
		_, _, clusterIngress, _, _, _ := bpf.Snapshot(id)
		return actionCIDRsOf(clusterIngress)
	}
	// podState reports key's ingress and egress states, and whether both have been written.
	podState := func(id string, key int) (int, int, bool) {
		_, _, _, _, ingressStates, egressStates := bpf.Snapshot(id)
		ingress, ingressOK := ingressStates[key]
		egress, egressOK := egressStates[key]
		return ingress, egress, ingressOK && egressOK
	}

	require.Eventually(t, func() bool {
		_, _, programmed := podState(early, ebpf.POD_STATE_MAP_KEY)
		_, _, clusterProgrammed := podState(early, ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY)
		return programmed && clusterProgrammed
	}, envtestWait, 50*time.Millisecond, "an identifier queued before start is programmed once the workers run")

	require.NoError(t, direct.Create(context.Background(), envtestPE("np-1-aaaaa", "np-1", "web-aaa", "192.168.90.1/32", "10.1.1.1")))
	require.Eventually(t, func() bool {
		return slices.Equal(ingressCIDRs(web), []string{"192.168.90.1/32"})
	}, envtestWait, 50*time.Millisecond, "a new policy is programmed through both stages")

	require.NoError(t, direct.Create(context.Background(), envtestPE("np-2-aaaaa", "np-2", "web-aaa", "192.168.90.2/32", "10.1.1.1")))
	require.Eventually(t, func() bool {
		return slices.Equal(ingressCIDRs(web), []string{"192.168.90.1/32", "192.168.90.2/32"})
	}, envtestWait, 50*time.Millisecond, "a second policy selecting the same pod is unioned in")

	require.NoError(t, direct.Create(context.Background(), envtestCPE("cnp-1-aaaaa", "cnp-1", "web-aaa", "192.168.91.1/32", "10.1.1.1")))
	require.Eventually(t, func() bool {
		return slices.Equal(clusterRules(web), []string{"Deny 192.168.91.1/32"})
	}, envtestWait, 50*time.Millisecond, "a cluster policy is programmed through its own stages")

	require.NoError(t, direct.Delete(context.Background(), envtestPE("np-1-aaaaa", "np-1", "", "", "")))
	require.NoError(t, direct.Delete(context.Background(), envtestPE("np-2-aaaaa", "np-2", "", "", "")))
	require.Eventually(t, func() bool {
		ingress, egress, ok := podState(web, ebpf.POD_STATE_MAP_KEY)
		return len(ingressCIDRs(web)) == 0 && ok && ingress == DEFAULT_ALLOW && egress == DEFAULT_ALLOW
	}, envtestWait, 50*time.Millisecond, "deleting both policies returns the pod to its baseline")
	require.Equal(t, []string{"Deny 192.168.91.1/32"}, clusterRules(web), "the cluster policy is untouched")

	require.NoError(t, direct.Delete(context.Background(), &policyk8sawsv1.ClusterPolicyEndpoint{ObjectMeta: envtestCPE("cnp-1-aaaaa", "", "", "", "").ObjectMeta}))
	require.Eventually(t, func() bool {
		ingress, egress, ok := podState(web, ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY)
		return len(clusterRules(web)) == 0 && ok && ingress == ebpf.DEFAULT_ALLOW && egress == ebpf.DEFAULT_ALLOW
	}, envtestWait, 50*time.Millisecond, "deleting the cluster policy clears its rules")

	// A cluster policy that selects db only through a replica on another node queues nothing
	// here. When the network policy pass creates db's programs, it queues the cluster policy
	// programmer, which writes the Deny.
	db := utils.GetPodIdentifier("db-aaa", envtestNamespace)
	remoteOnly := envtestCPE("cnp-2-aaaaa", "cnp-2", "db-bbb", "192.168.91.2/32", "10.1.2.2")
	remoteOnly.Spec.PodSelectorEndpoints[0].HostIP = fixtureRemoteIP
	require.NoError(t, direct.Create(context.Background(), remoteOnly))
	require.Eventually(t, func() bool { return cpe.ArePoliciesAvailableInLocalCache(db) },
		envtestWait, 50*time.Millisecond, "the cluster policy is recorded for db")
	require.False(t, bpf.HasBPFContext(db))
	require.NoError(t, direct.Create(context.Background(), envtestPE("np-3-aaaaa", "np-3", "db-aaa", "192.168.90.3/32", "10.1.1.3")))
	require.Eventually(t, func() bool {
		return slices.Equal(ingressCIDRs(db), []string{"192.168.90.3/32"}) &&
			slices.Equal(clusterRules(db), []string{"Deny 192.168.91.2/32"})
	}, envtestWait, 50*time.Millisecond, "the linked cluster policy programmer writes the Deny to the new programs")
}
