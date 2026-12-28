package controllers

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
)

// histSampleCount reads the cumulative sample count of a package-level
// histogram. Tests assert on before/after deltas so they stay independent of
// execution order and -count=N reruns; do not add t.Parallel() to tests that
// share these histograms.
func histSampleCount(t *testing.T, h prometheus.Histogram) uint64 {
	t.Helper()
	m := &dto.Metric{}
	assert.NoError(t, h.Write(m))
	return m.GetHistogram().GetSampleCount()
}

func triggerAnnotations(triggerTime string) map[string]string {
	if triggerTime == "" {
		return nil
	}
	return map[string]string{LastChangeTriggerTimeAnnotation: triggerTime}
}

func TestChangeTriggerTime(t *testing.T) {
	now := time.Now()
	startedAt := now.Add(-1 * time.Hour)
	fresh := now.Add(-2 * time.Second).UTC().Format(time.RFC3339Nano)
	fresher := now.Add(-1 * time.Second).UTC().Format(time.RFC3339Nano)
	beforeStart := now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)
	pe1 := EndpointRequest{Endpoint: types.NamespacedName{Name: "pe-1", Namespace: "ns"}, Parent: "np"}
	pe2 := EndpointRequest{Endpoint: types.NamespacedName{Name: "pe-2", Namespace: "ns"}, Parent: "np"}
	pe1UnderOtherParent := EndpointRequest{Endpoint: pe1.Endpoint, Parent: "other-np"}

	type call struct {
		req         EndpointRequest
		triggerTime string
	}
	tests := []struct {
		name     string
		calls    []call
		consumed int
	}{
		{name: "no annotations", calls: []call{{pe1, ""}}, consumed: 0},
		{name: "unparseable annotation", calls: []call{{pe1, "not-a-timestamp"}}, consumed: 0},
		{name: "annotation predates agent start (restart guard)", calls: []call{{pe1, beforeStart}}, consumed: 0},
		{name: "fresh annotation consumed once", calls: []call{{pe1, fresh}}, consumed: 1},
		{
			name:     "repeat reconcile with unchanged annotation is skipped (issue #644)",
			calls:    []call{{pe1, fresh}, {pe1, fresh}, {pe1, fresh}},
			consumed: 1,
		},
		{
			name:     "changed annotation consumed again",
			calls:    []call{{pe1, fresh}, {pe1, fresh}, {pe1, fresher}},
			consumed: 2,
		},
		{
			name:     "same annotation on different PEs consumed per PE",
			calls:    []call{{pe1, fresh}, {pe2, fresh}},
			consumed: 2,
		},
		{
			name:     "a name that moves to another parent is consumed again",
			calls:    []call{{pe1, fresh}, {pe1UnderOtherParent, fresh}},
			consumed: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var consumedTimes sync.Map
			consumed := 0
			for _, c := range tt.calls {
				if _, ok := changeTriggerTime(triggerAnnotations(c.triggerTime), startedAt, c.req, &consumedTimes); ok {
					consumed++
				}
			}
			assert.Equal(t, tt.consumed, consumed)
		})
	}
}

func newTestLatencyTracker() (*programmingLatencyTracker, prometheus.Histogram) {
	histogram := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "test_programming_latency_seconds"})
	return newProgrammingLatencyTracker(histogram), histogram
}

// pass runs one programming pass for podIdentifier that lands its changes.
func pass(tracker *programmingLatencyTracker, podIdentifier string, wrote bool) {
	tracker.begin(podIdentifier)
	tracker.finish(podIdentifier, true, wrote)
}

func TestProgrammingLatencyTracker(t *testing.T) {
	triggeredAt := time.Now().Add(-2 * time.Second)

	t.Run("each identifier's pass records a sample", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(triggeredAt, []string{"a@ns", "b@ns"})

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(1), histSampleCount(t, histogram))
		pass(tracker, "b@ns", true)
		assert.Equal(t, uint64(2), histSampleCount(t, histogram))

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(2), histSampleCount(t, histogram), "a pass with nothing waiting records nothing")
		assert.Empty(t, tracker.waiting, "nothing is left waiting")
	})

	t.Run("a pass that does not land leaves its changes for the next pass", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(triggeredAt, []string{"a@ns"})

		for i := 0; i < 2; i++ {
			tracker.begin("a@ns")
			tracker.finish("a@ns", false, false)
		}
		assert.Equal(t, uint64(0), histSampleCount(t, histogram))

		pass(tracker, "a@ns", true)
		require.Equal(t, uint64(1), histSampleCount(t, histogram))
		assert.GreaterOrEqual(t, histSampleSum(t, histogram), 2.0, "the sample covers the time since the trigger, retries included")
	})

	t.Run("a pass that wrote nothing consumes its changes without a sample", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(triggeredAt, []string{"a@ns"})

		pass(tracker, "a@ns", false)
		assert.Equal(t, uint64(0), histSampleCount(t, histogram))
		assert.Empty(t, tracker.waiting)
	})

	t.Run("a change tracked during a pass waits for the next pass", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.begin("a@ns")
		tracker.track(triggeredAt, []string{"a@ns"})
		tracker.finish("a@ns", true, true)
		assert.Equal(t, uint64(0), histSampleCount(t, histogram), "the pass began before the change was queued")

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(1), histSampleCount(t, histogram))
	})

	t.Run("a change tracked during a pass that does not land joins the waiting ones", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(triggeredAt, []string{"a@ns"})
		tracker.begin("a@ns")
		tracker.track(triggeredAt.Add(time.Second), []string{"a@ns"})
		tracker.finish("a@ns", false, false)

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(1), histSampleCount(t, histogram))
		assert.GreaterOrEqual(t, histSampleSum(t, histogram), 2.0, "measured from the older change")
	})

	t.Run("changes waiting on one identifier take one sample from the oldest", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(triggeredAt.Add(time.Second), []string{"a@ns"})
		tracker.track(triggeredAt, []string{"a@ns"})

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(1), histSampleCount(t, histogram))
		assert.GreaterOrEqual(t, histSampleSum(t, histogram), 2.0)
	})

	t.Run("an identifier that never lands holds one entry", func(t *testing.T) {
		tracker, _ := newTestLatencyTracker()
		for i := 0; i < 1000; i++ {
			tracker.track(triggeredAt.Add(time.Duration(i)*time.Millisecond), []string{"stuck@ns"})
			tracker.begin("stuck@ns")
			tracker.finish("stuck@ns", false, false)
		}
		require.Len(t, tracker.waiting, 1)
		assert.Equal(t, triggeredAt, tracker.waiting["stuck@ns"].oldest, "it keeps only the oldest trigger")
	})

	t.Run("negative latency (clock skew) is skipped", func(t *testing.T) {
		tracker, histogram := newTestLatencyTracker()
		tracker.track(time.Now().Add(time.Hour), []string{"a@ns"})

		pass(tracker, "a@ns", true)
		assert.Equal(t, uint64(0), histSampleCount(t, histogram))
		assert.Empty(t, tracker.waiting, "a skewed change is still consumed")
	})
}

// A reconcile for a slice that no longer belongs to the requested parent forgets the trigger
// time consumed under that parent, so a recreated slice is observed again, and leaves the
// entry under the slice's new parent alone.
func TestReconcile_DepartingSliceForgetsItsTriggerTime(t *testing.T) {
	fx := newPEFixture(t)
	// After the reconciler started, or the restart guard ignores it.
	fresh := time.Now().UTC().Format(time.RFC3339Nano)
	fx.setSlices(sliceSpec{name: "np-1-aaaaa", parent: "beta",
		pods:    []podRef{localPod("web-aaa", "10.1.1.1")},
		ingress: []ruleRef{allow("192.168.90.1/32")}})
	pe := fx.store["np-1-aaaaa"]
	pe.Annotations = triggerAnnotations(fresh)
	fx.store["np-1-aaaaa"] = pe

	alpha, beta := fx.request("np-1-aaaaa", "alpha"), fx.request("np-1-aaaaa", "beta")
	fx.r.lastObservedTriggerTimes.Store(alpha, fresh)

	before := histSampleCount(t, policyProgrammingLatency)
	require.NoError(t, fx.reconcileUnder("np-1-aaaaa", "beta"))
	assert.Equal(t, uint64(1), histSampleCount(t, policyProgrammingLatency)-before)

	require.NoError(t, fx.reconcileUnder("np-1-aaaaa", "alpha"))
	_, tracked := fx.r.lastObservedTriggerTimes.Load(alpha)
	assert.False(t, tracked, "the departed parent's entry must be forgotten")
	_, tracked = fx.r.lastObservedTriggerTimes.Load(beta)
	assert.True(t, tracked, "the new parent's entry must survive the old parent's reconcile")

	require.NoError(t, fx.reconcileUnder("np-1-aaaaa", "beta"))
	assert.Equal(t, uint64(1), histSampleCount(t, policyProgrammingLatency)-before, "a resync does not re-observe")
}

// inlineQueue runs an identifier's pass inside Add, as a worker idle when stage 1 queues it might.
type inlineQueue struct {
	priorityqueue.PriorityQueue[string]
	program func(context.Context, string) error
}

func (q inlineQueue) Add(podIdentifier string) { _ = q.program(context.TODO(), podIdentifier) }

// Stage 1 tracks a change before it queues the identifiers, so a pass that runs at once still
// lands it and takes its samples.
func TestReconcile_ChangeIsTrackedBeforeItsIdentifiersAreQueued(t *testing.T) {
	web := identifierOf("web-aaa")
	t.Run("network policy", func(t *testing.T) {
		fx := newPEFixture(t)
		fx.r.programQueue = inlineQueue{fx.r.programQueue, fx.r.programIdentifier}
		fx.setSlices(sliceSpec{name: "np-1-aaaaa", parent: "np-1",
			pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("192.168.90.1/32")}})
		pe := fx.store["np-1-aaaaa"]
		pe.Annotations = triggerAnnotations(time.Now().Format(time.RFC3339Nano))
		fx.store["np-1-aaaaa"] = pe
		e2e, setup := histSampleCount(t, policyProgrammingLatency), setupSampleCount(t, "np-1-aaaaa")

		require.NoError(t, fx.r.reconcile(context.TODO(), fx.request("np-1-aaaaa", "np-1")))
		require.Equal(t, []string{"192.168.90.1/32"}, fx.ingressCIDRs(web), "the pass ran inside Add")
		assert.Equal(t, uint64(1), histSampleCount(t, policyProgrammingLatency)-e2e, "E2E sample")
		assert.Equal(t, uint64(1), setupSampleCount(t, "np-1-aaaaa")-setup, "setup sample")
		assert.Empty(t, fx.r.programmingLatency.waiting)
	})

	t.Run("cluster network policy", func(t *testing.T) {
		fx := newCPEFixture(t)
		fx.r.programQueue = inlineQueue{fx.r.programQueue, fx.r.programIdentifier}
		fx.setSlices(sliceSpec{name: "cnp-1-aaaaa", parent: "cnp-1",
			pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{deny("192.168.90.1/32")}})
		cpe := fx.store["cnp-1-aaaaa"]
		cpe.Annotations = triggerAnnotations(time.Now().Format(time.RFC3339Nano))
		fx.store["cnp-1-aaaaa"] = cpe
		e2e := histSampleCount(t, clusterPolicyProgrammingLatency)

		require.NoError(t, fx.r.reconcile(context.TODO(), cpeRequest("cnp-1-aaaaa", "cnp-1")))
		require.Equal(t, []string{"Deny 192.168.90.1/32"}, fx.clusterPolicyRules(web), "the pass ran inside Add")
		assert.Equal(t, uint64(1), histSampleCount(t, clusterPolicyProgrammingLatency)-e2e, "E2E sample")
		assert.Empty(t, fx.r.programmingLatency.waiting)
	})
}

// A deleted ClusterPolicyEndpoint forgets its consumed trigger time, so the entries do not
// outlive the slices.
func TestReconcileClusterPolicyEndpoint_DeletedSliceForgetsItsTriggerTime(t *testing.T) {
	fx := newCPEFixture(t)
	fx.setSlices(sliceSpec{name: "cnp-1-aaaaa", parent: "cnp-1",
		pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{deny("192.168.90.1/32")}})
	cpe := fx.store["cnp-1-aaaaa"]
	cpe.Annotations = triggerAnnotations(time.Now().UTC().Format(time.RFC3339Nano))
	fx.store["cnp-1-aaaaa"] = cpe
	req := cpeRequest("cnp-1-aaaaa", "cnp-1")

	require.NoError(t, fx.reconcile("cnp-1-aaaaa"))
	_, tracked := fx.r.lastObservedTriggerTimes.Load(req)
	require.True(t, tracked)

	fx.deleteSlice("cnp-1-aaaaa")
	require.NoError(t, fx.reconcileDeleted("cnp-1-aaaaa"))
	_, tracked = fx.r.lastObservedTriggerTimes.Load(req)
	assert.False(t, tracked)
}

func histSampleSum(t *testing.T, h prometheus.Histogram) float64 {
	t.Helper()
	m := &dto.Metric{}
	require.NoError(t, h.Write(m))
	return m.GetHistogram().GetSampleSum()
}

// The E2E sample is per identifier: each pass that programs an identifier records the time since
// the oldest change it was waiting on, without waiting for the change's other identifiers.
func TestReconcile_E2ESamplePerIdentifierProgrammed(t *testing.T) {
	web, api := identifierOf("web-aaa"), identifierOf("api-aaa")
	pods := []podRef{localPod("web-aaa", "10.1.1.1"), localPod("api-aaa", "10.1.1.2")}
	t.Run("network policy", func(t *testing.T) {
		fx := newPEFixture(t)
		fx.setSlices(sliceSpec{name: "np-1-aaaaa", parent: "np-1", pods: pods, ingress: []ruleRef{allow("192.168.90.1/32")}})
		pe := fx.store["np-1-aaaaa"]
		pe.Annotations = triggerAnnotations(time.Now().Format(time.RFC3339Nano))
		fx.store["np-1-aaaaa"] = pe
		before := histSampleCount(t, policyProgrammingLatency)

		require.NoError(t, fx.r.reconcile(context.TODO(), fx.request("np-1-aaaaa", "np-1")))
		require.NoError(t, fx.r.programIdentifier(context.TODO(), web))
		assert.Equal(t, uint64(1), histSampleCount(t, policyProgrammingLatency)-before, "web is programmed")
		require.NoError(t, fx.r.programIdentifier(context.TODO(), api))
		assert.Equal(t, uint64(2), histSampleCount(t, policyProgrammingLatency)-before, "api is programmed")
	})

	t.Run("cluster network policy", func(t *testing.T) {
		fx := newCPEFixture(t)
		fx.setSlices(sliceSpec{name: "cnp-1-aaaaa", parent: "cnp-1", pods: pods, ingress: []ruleRef{deny("192.168.90.1/32")}})
		cpe := fx.store["cnp-1-aaaaa"]
		cpe.Annotations = triggerAnnotations(time.Now().Format(time.RFC3339Nano))
		fx.store["cnp-1-aaaaa"] = cpe
		before := histSampleCount(t, clusterPolicyProgrammingLatency)

		require.NoError(t, fx.r.reconcile(context.TODO(), cpeRequest("cnp-1-aaaaa", "cnp-1")))
		require.NoError(t, fx.r.programIdentifier(context.TODO(), web))
		assert.Equal(t, uint64(1), histSampleCount(t, clusterPolicyProgrammingLatency)-before, "web is programmed")
		require.NoError(t, fx.r.programIdentifier(context.TODO(), api))
		assert.Equal(t, uint64(2), histSampleCount(t, clusterPolicyProgrammingLatency)-before, "api is programmed")
	})
}

// Changes coalesced into one pass take one sample, measured from the oldest of them.
func TestReconcile_ChangesWaitingOnOneIdentifierTakeOneSampleFromTheOldest(t *testing.T) {
	web := identifierOf("web-aaa")
	fx := newPEFixture(t)
	fx.r.trackerStartTime = time.Now().Add(-time.Hour)
	fx.setSlices(
		sliceSpec{name: "np-1-aaaaa", parent: "np-1", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("192.168.90.1/32")}},
		sliceSpec{name: "np-2-aaaaa", parent: "np-2", pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("192.168.90.2/32")}})
	for name, age := range map[string]time.Duration{"np-1-aaaaa": 20 * time.Second, "np-2-aaaaa": 10 * time.Second} {
		pe := fx.store[name]
		pe.Annotations = triggerAnnotations(time.Now().Add(-age).Format(time.RFC3339Nano))
		fx.store[name] = pe
	}
	count, sum := histSampleCount(t, policyProgrammingLatency), histSampleSum(t, policyProgrammingLatency)

	require.NoError(t, fx.r.reconcile(context.TODO(), fx.request("np-1-aaaaa", "np-1")))
	require.NoError(t, fx.r.reconcile(context.TODO(), fx.request("np-2-aaaaa", "np-2")))
	require.NoError(t, fx.r.programIdentifier(context.TODO(), web))
	assert.Equal(t, uint64(1), histSampleCount(t, policyProgrammingLatency)-count, "one pass, one sample")
	assert.GreaterOrEqual(t, histSampleSum(t, policyProgrammingLatency)-sum, 20.0, "measured from the older change")
}
