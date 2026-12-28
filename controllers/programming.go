package controllers

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	npatypes "github.com/aws/aws-network-policy-agent/pkg/types"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/samber/lo"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// Policy enforcement runs in two stages.
//
// Stage 1 is the (slice, parent) reconcile. It runs on a single worker, recomputes what the
// parent policy selects from its live slices, records that in the reconciler's maps, and queues
// every pod identifier whose eBPF maps may have changed. It never touches eBPF state.
//
// Stage 2 programs one pod identifier at a time: it attaches probes for the identifier's
// selected pods on this node, then rewrites the identifier's maps from the recorded state and
// the informer cache as they are when the pass runs. The queue never hands one identifier to two
// workers at once, and reprocesses an identifier queued while it was being processed, so the
// last pass for an identifier always reads the newest state. A failed pass is retried with
// backoff until one succeeds.

const (
	policyEndpointProgrammerName        = "policyendpoint-programmer"
	clusterPolicyEndpointProgrammerName = "clusterpolicyendpoint-programmer"

	programmingRetryBaseDelay = 5 * time.Millisecond
	programmingRetryMaxDelay  = 30 * time.Second

	// programmingWorkerCount is the number of stage-2 workers per controller; it isn't
	// configurable. More would be safe, but with a backlog one worker reaches an identifier later,
	// so its pass more often reads both of a rollout's updates. That narrows the rollout interval
	// (see identifiersToProgram) without closing it.
	programmingWorkerCount = 1

	// stageOneWorkerCount is the number of (slice, parent) workers of each controller. Stage 1
	// must run on one: a reconcile reads and rewrites a policy's recorded state in steps that are
	// not atomic, so two reconciles of one policy at once would each work from the other's half.
	stageOneWorkerCount = 1
)

// NewReconcilers builds the two policy reconcilers together, so that each one's programming pass
// can queue an identifier on the other's programmer when its attach creates the identifier's
// programs. The rule maps of both policy types are new then, and the other controller may have
// nothing queued for the identifier: one whose policies select it only on other nodes does not
// queue it.
func NewReconcilers(k8sClient client.Client, nodeIP string, ebpfClient ebpf.BpfClient) (
	*PolicyEndpointsReconciler, *ClusterPolicyEndpointsReconciler) {
	pe := newPolicyEndpointsReconciler(k8sClient, nodeIP, ebpfClient)
	cpe := newClusterPolicyEndpointsReconciler(k8sClient, nodeIP, ebpfClient)
	pe.queuePeer = cpe.programQueue.Add
	cpe.queuePeer = pe.programQueue.Add
	return pe, cpe
}

// QueueProgramming queues podIdentifier for a programming pass.
func (r *PolicyEndpointsReconciler) QueueProgramming(podIdentifier string) {
	r.programQueue.Add(podIdentifier)
}

// QueueProgramming queues podIdentifier for a programming pass.
func (r *ClusterPolicyEndpointsReconciler) QueueProgramming(podIdentifier string) {
	r.programQueue.Add(podIdentifier)
}

// newProgrammingQueue returns a stage-2 queue. It exists from construction, so adding to it never
// blocks, even before the manager starts the programming workers.
func newProgrammingQueue(name string) priorityqueue.PriorityQueue[string] {
	return priorityqueue.New[string](name, func(o *priorityqueue.Opts[string]) {
		o.RateLimiter = workqueue.NewTypedItemExponentialFailureRateLimiter[string](
			programmingRetryBaseDelay, programmingRetryMaxDelay)
	})
}

// setupProgrammer registers the stage-2 controller that runs program on the identifiers in queue.
func setupProgrammer(mgr ctrl.Manager, name string, queue priorityqueue.PriorityQueue[string],
	program func(context.Context, string) error) error {
	_, err := controller.NewTyped[string](name, mgr, controller.TypedOptions[string]{
		Reconciler: reconcile.TypedFunc[string](func(ctx context.Context, podIdentifier string) (reconcile.Result, error) {
			return reconcile.Result{}, program(ctx, podIdentifier)
		}),
		MaxConcurrentReconciles: programmingWorkerCount,
		NewQueue: func(string, workqueue.TypedRateLimiter[string]) workqueue.TypedRateLimitingInterface[string] {
			return queue
		},
	})
	return err
}

// identifiersToProgram returns the identifiers a policy's reconcile must queue, so that each one's
// maps follow the policy's live slices:
//   - The ones it selects pods of on this node, and the ones whose pods here it selected before.
//     These are queued whether or not they have programs here: a pass that finds none writes
//     nothing, and leaving one out because it has no programs yet would race a pass whose first
//     attach is creating them.
//   - The ones it selects only through replicas on other nodes, if they have programs here: its
//     rules reach this node's replicas through the maps they share. A pass that is creating an
//     identifier's programs while this reconcile runs reads the identifier's policies after its
//     attach, so it writes this reconcile's change.
//   - The ones it stopped selecting (stale) only through replicas on other nodes, if they have
//     programs here, but only once the policy has no live slices. While it is live, a rollout
//     may be between NPC dropping the last old replica and listing the new pod here, so the
//     replicas here keep its rules, as on main, until the identifier is next written.
func identifiersToProgram(ebpfClient ebpf.BpfClient, selected map[string]bool, stale []string,
	localPods, priorLocalPods map[string][]npatypes.Pod, policyLive bool) []string {
	podIdentifiers := make([]string, 0, len(localPods)+len(priorLocalPods))
	for podIdentifier := range localPods {
		podIdentifiers = append(podIdentifiers, podIdentifier)
	}
	for podIdentifier := range priorLocalPods {
		podIdentifiers = append(podIdentifiers, podIdentifier)
	}
	withPrograms := func(podIdentifier string) {
		if _, ok := localPods[podIdentifier]; !ok && ebpfClient.HasBPFContext(podIdentifier) {
			podIdentifiers = append(podIdentifiers, podIdentifier)
		}
	}
	for podIdentifier := range selected {
		withPrograms(podIdentifier)
	}
	if !policyLive {
		for _, podIdentifier := range stale {
			withPrograms(podIdentifier)
		}
	}
	slices.Sort(podIdentifiers)
	return slices.Compact(podIdentifiers)
}

func queueIdentifiers(queue priorityqueue.PriorityQueue[string], podIdentifiers []string) {
	for _, podIdentifier := range podIdentifiers {
		queue.Add(podIdentifier)
	}
}

// localPodsOf returns the pods of podIdentifier on this node that the given policies select,
// from each policy's entry in localPodsByPolicy (map[string][]npatypes.Pod per policy key).
func localPodsOf(localPodsByPolicy *sync.Map, podIdentifier string, policyKeys []string) []npatypes.Pod {
	var pods []npatypes.Pod
	for _, key := range lo.Uniq(policyKeys) {
		if v, ok := localPodsByPolicy.Load(key); ok {
			pods = append(pods, v.(map[string][]npatypes.Pod)[podIdentifier]...)
		}
	}
	return uniquePods(pods)
}

// uniquePods dedupes on identity rather than the whole struct: a StatefulSet pod keeps its name
// across recreation but not its address, so two slices can list it with different IPs.
func uniquePods(pods []npatypes.Pod) []npatypes.Pod {
	return lo.UniqBy(pods, func(pod npatypes.Pod) types.NamespacedName { return pod.NamespacedName })
}

// programmingPass is what one programming pass for an identifier did.
type programmingPass struct {
	// wrote is true when the identifier's maps were written.
	wrote bool
	// skipped is the number of pods whose attach cannot be retried into success.
	skipped int
}

// changeTriggerTime returns the last-change-trigger-time annotation NPC set on a policy endpoint,
// if it is newer than startedAt and was not already consumed for req, and marks it consumed.
// Each value is consumed once, so a resync or relist of an unchanged endpoint never re-observes it.
func changeTriggerTime(annotations map[string]string, startedAt time.Time, req EndpointRequest,
	consumed *sync.Map) (time.Time, bool) {
	triggerTimeStr := annotations[LastChangeTriggerTimeAnnotation]
	if triggerTimeStr == "" {
		return time.Time{}, false
	}
	triggerTime, err := time.Parse(time.RFC3339Nano, triggerTimeStr)
	if err != nil {
		log().Debugf("Failed to parse %s annotation: %v", LastChangeTriggerTimeAnnotation, err)
		return time.Time{}, false
	}
	if !triggerTime.After(startedAt) {
		return time.Time{}, false
	}
	if prev, ok := consumed.Load(req); ok && prev.(string) == triggerTimeStr {
		return time.Time{}, false
	}
	consumed.Store(req, triggerTimeStr)
	return triggerTime, true
}

// programmingLatencyTracker records the E2E sample: each pass that programs an identifier records
// the time since the oldest policy change waiting on it, so changes coalesced into one pass take
// one sample. It holds two timestamps per identifier with a change waiting or a pass running.
type programmingLatencyTracker struct {
	histogram prometheus.Observer
	now       func() time.Time

	mu      sync.Mutex
	waiting map[string]*waitingChanges
}

// waitingChanges holds the trigger time of the oldest change waiting on an identifier. A change
// tracked while a pass runs waits in next for the following pass, since the running pass may have
// read the state from before it.
type waitingChanges struct {
	oldest  time.Time
	next    time.Time
	passing bool
}

func newProgrammingLatencyTracker(histogram prometheus.Observer) *programmingLatencyTracker {
	return &programmingLatencyTracker{histogram: histogram, now: time.Now, waiting: map[string]*waitingChanges{}}
}

// track records a policy change triggered at triggeredAt that queued podIdentifiers. It must run
// before they are queued, so a pass cannot run before the change is waiting on it.
func (t *programmingLatencyTracker) track(triggeredAt time.Time, podIdentifiers []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, podIdentifier := range podIdentifiers {
		w := t.waiting[podIdentifier]
		if w == nil {
			w = &waitingChanges{}
			t.waiting[podIdentifier] = w
		}
		if w.passing {
			w.next = earliest(w.next, triggeredAt)
		} else {
			w.oldest = earliest(w.oldest, triggeredAt)
		}
	}
}

// begin marks a pass for podIdentifier as running.
func (t *programmingLatencyTracker) begin(podIdentifier string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w := t.waiting[podIdentifier]; w != nil {
		w.passing = true
		return
	}
	t.waiting[podIdentifier] = &waitingChanges{passing: true}
}

// finish ends the pass begin marked. A pass that landed the changes waiting before it began
// records a sample if it wrote maps. One that did not land them, because it failed or skipped
// every attach, leaves them for the next pass.
func (t *programmingLatencyTracker) finish(podIdentifier string, landed, wrote bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.waiting[podIdentifier]
	if w == nil {
		return
	}
	w.passing = false
	if landed {
		if wrote && !w.oldest.IsZero() {
			t.observeE2E(t.now().Sub(w.oldest))
		}
		w.oldest = w.next
	} else {
		w.oldest = earliest(w.oldest, w.next)
	}
	w.next = time.Time{}
	if w.oldest.IsZero() {
		delete(t.waiting, podIdentifier)
	}
}

// earliest returns the earlier of a and b, where the zero time means none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func (t *programmingLatencyTracker) observeE2E(latency time.Duration) {
	if latency < 0 {
		// Clock skew between NPC (control plane) and this node
		log().Debugf("Skipping negative E2E policy programming latency %.3fs", latency.Seconds())
		return
	}
	t.histogram.Observe(latency.Seconds())
}
