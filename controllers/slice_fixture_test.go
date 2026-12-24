package controllers

import (
	"context"
	"sort"
	"testing"

	policyk8sawsv1 "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	mock_client "github.com/aws/aws-network-policy-agent/mocks/controller-runtime/client"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Shared fixtures for the multi-slice suites. A PolicyEndpoint / ClusterPolicyEndpoint
// is one "slice" of its parent policy: the controller bin-packs pods, ingress rules and
// egress rules across as many slices as the endpoint chunk size requires, so a single
// parent policy routinely produces several, and one podIdentifier can be named by
// slices of several different parents.
//
// Tests declare the slices that exist in the API server, reconcile to reach steady
// state, then mutate the slices and reconcile again. Driving the maps through real
// reconciles rather than seeding them by hand keeps the fixtures honest about the
// reconciler's own bookkeeping.

const (
	fixtureNodeIP    = "192.168.70.108"
	fixtureRemoteIP  = "192.168.70.200"
	fixtureNamespace = "np-target"
)

// podRef is one entry of a slice's PodSelectorEndpoints. An empty node means the
// fixture's own node, so tests only name a node when they need the pod to be remote.
type podRef struct {
	name string
	ip   string
	node string
}

func localPod(name, ip string) podRef  { return podRef{name: name, ip: ip} }
func remotePod(name, ip string) podRef { return podRef{name: name, ip: ip, node: fixtureRemoteIP} }

// ruleRef is one ingress or egress entry. Action applies to cluster policies only;
// namespaced NetworkPolicy rules are allow-only.
type ruleRef struct {
	cidr       string
	action     string
	domainName string
}

func allow(cidr string) ruleRef { return ruleRef{cidr: cidr, action: "Accept"} }
func deny(cidr string) ruleRef  { return ruleRef{cidr: cidr, action: "Deny"} }

// domainEgress is an egress entry that names a DomainName with no CIDR, as NPC emits for an
// FQDN peer. The eBPF dataplane here is CIDR-based, so the controller skips these.
func domainEgress(domain string) ruleRef {
	return ruleRef{domainName: domain, action: "Allow"}
}

// emptyEgress is a malformed egress entry with neither CIDR nor DomainName set.
func emptyEgress() ruleRef { return ruleRef{action: "Allow"} }

// sliceSpec declares one PolicyEndpoint or ClusterPolicyEndpoint.
type sliceSpec struct {
	name      string
	parent    string
	namespace string
	pods      []podRef
	ingress   []ruleRef
	egress    []ruleRef
	tier      policyk8sawsv1.Tier
	priority  int32
}

func (s sliceSpec) tierOrDefault() policyk8sawsv1.Tier {
	if s.tier == "" {
		return policyk8sawsv1.AdminTier
	}
	return s.tier
}

func (s sliceSpec) namespaceOrDefault() string {
	if s.namespace == "" {
		return fixtureNamespace
	}
	return s.namespace
}

func (s sliceSpec) podEndpoints() []policyk8sawsv1.PodEndpoint {
	eps := make([]policyk8sawsv1.PodEndpoint, 0, len(s.pods))
	for _, p := range s.pods {
		host := p.node
		if host == "" {
			host = fixtureNodeIP
		}
		eps = append(eps, policyk8sawsv1.PodEndpoint{
			Name:      p.name,
			Namespace: s.namespaceOrDefault(),
			PodIP:     policyk8sawsv1.NetworkAddress(p.ip),
			HostIP:    policyk8sawsv1.NetworkAddress(host),
		})
	}
	return eps
}

// generatedSliceName models GenerateName for "<policy>-": the base is cut to 58 characters
// before the 5-character suffix is appended.
func generatedSliceName(policy, suffix string) string {
	base := policy + "-"
	if len(base) > 58 {
		base = base[:58]
	}
	return base + suffix
}

// longPolicyNames returns two distinct 58-character policy names that differ only in their
// last character, so their slice names differ only right before the generated suffix.
func longPolicyNames() (string, string) {
	return "payments-api-allow-ingress-from-frontend-and-monitoring-v2",
		"payments-api-allow-ingress-from-frontend-and-monitoring-v3"
}

func identifierOf(podName string) string {
	return utils.GetPodIdentifier(podName, fixtureNamespace)
}

func cidrsOf(rules []fwrp.EbpfFirewallRules) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, string(r.IPCidr))
	}
	return out
}

// actionCIDRsOf renders cluster-policy rules as "<Action> <CIDR>". Comparing CIDRs alone
// cannot tell a Deny from an Accept, which is the whole verdict.
func actionCIDRsOf(rules []fwrp.EbpfFirewallRules) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, string(r.Action)+" "+string(r.IPCidr))
	}
	return out
}

func prioritiesOf(rules []fwrp.EbpfFirewallRules) []int {
	out := make([]int, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Priority)
	}
	return out
}

// ---------------------------------------------------------------------------
// ClusterPolicyEndpoint fixture
// ---------------------------------------------------------------------------

type cpeFixture struct {
	t      *testing.T
	r      *ClusterPolicyEndpointsReconciler
	client client.Client
	bpf    *ebpf.MockBpfClient
	store  map[string]policyk8sawsv1.ClusterPolicyEndpoint
	// sliceParents outlives store so a deleted slice's last parent is still known
	sliceParents map[string]string
	// getErr makes Get fail for the named CPEs, modelling an API error while deriving rules.
	getErr map[string]error
}

func newCPEFixture(t *testing.T) *cpeFixture {
	t.Helper()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mock_client.NewMockClient(ctrl)
	fx := &cpeFixture{
		t:            t,
		bpf:          &ebpf.MockBpfClient{},
		store:        map[string]policyk8sawsv1.ClusterPolicyEndpoint{},
		sliceParents: map[string]string{},
	}
	fx.client = mockClient
	fx.r = newTestClusterPolicyEndpointsReconciler(t, mockClient, fixtureNodeIP, fx.bpf)

	mockClient.EXPECT().
		List(gomock.Any(), gomock.AssignableToTypeOf(&policyk8sawsv1.ClusterPolicyEndpointList{}), gomock.Any()).
		DoAndReturn(func(_ context.Context, list *policyk8sawsv1.ClusterPolicyEndpointList, _ ...client.ListOption) error {
			list.Items = nil
			for _, cpe := range fx.store {
				list.Items = append(list.Items, cpe)
			}
			return nil
		}).AnyTimes()

	mockClient.EXPECT().
		Get(gomock.Any(), gomock.Any(), gomock.AssignableToTypeOf(&policyk8sawsv1.ClusterPolicyEndpoint{}), gomock.Any()).
		DoAndReturn(func(_ context.Context, key types.NamespacedName, obj *policyk8sawsv1.ClusterPolicyEndpoint, _ ...client.GetOption) error {
			if err := fx.getErr[key.Name]; err != nil {
				return err
			}
			cpe, ok := fx.store[key.Name]
			if !ok {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "clusterpolicyendpoints"}, key.Name)
			}
			*obj = cpe
			return nil
		}).AnyTimes()

	return fx
}

// setSlices replaces the set of ClusterPolicyEndpoints the API server holds.
func (fx *cpeFixture) setSlices(specs ...sliceSpec) {
	fx.store = map[string]policyk8sawsv1.ClusterPolicyEndpoint{}
	for _, s := range specs {
		fx.sliceParents[s.name] = s.parent
		ingress := make([]policyk8sawsv1.ClusterEndpointInfo, 0, len(s.ingress))
		for _, r := range s.ingress {
			ingress = append(ingress, policyk8sawsv1.ClusterEndpointInfo{
				CIDR:   policyk8sawsv1.NetworkAddress(r.cidr),
				Action: policyk8sawsv1.ClusterNetworkPolicyRuleAction(r.action),
			})
		}
		egress := make([]policyk8sawsv1.ClusterEndpointInfo, 0, len(s.egress))
		for _, r := range s.egress {
			egress = append(egress, policyk8sawsv1.ClusterEndpointInfo{
				CIDR:       policyk8sawsv1.NetworkAddress(r.cidr),
				DomainName: policyk8sawsv1.DomainName(r.domainName),
				Action:     policyk8sawsv1.ClusterNetworkPolicyRuleAction(r.action),
			})
		}
		fx.store[s.name] = policyk8sawsv1.ClusterPolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: s.name},
			Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
				PolicyRef:            policyk8sawsv1.ClusterPolicyReference{Name: s.parent},
				Tier:                 s.tierOrDefault(),
				Priority:             s.priority,
				PodSelectorEndpoints: s.podEndpoints(),
				Ingress:              ingress,
				Egress:               egress,
			},
		}
	}
}

// deleteSlice removes one slice from the API server without reconciling, so the caller
// can drive the delete flow explicitly via reconcileDeleted.
func (fx *cpeFixture) deleteSlice(name string) {
	delete(fx.store, name)
}

// markDeleting sets a DeletionTimestamp on a slice that is still listed, modelling a delete
// held open by a finalizer, so the next reconcile takes the cleanup path.
func (fx *cpeFixture) markDeleting(name string) {
	fx.t.Helper()
	cpe, ok := fx.store[name]
	require.True(fx.t, ok, "markDeleting: %s is not in the store", name)
	now := metav1.Now()
	cpe.DeletionTimestamp = &now
	fx.store[name] = cpe
}

// reconcileAll reconciles every slice currently present, which is how the agent reaches
// steady state after a restart or a policy create.
func (fx *cpeFixture) reconcileAll() {
	fx.t.Helper()
	for _, name := range fx.sliceNames() {
		require.NoError(fx.t, fx.reconcile(name), "steady-state reconcile of %s", name)
	}
}

func (fx *cpeFixture) sliceNames() []string {
	names := make([]string, 0, len(fx.store))
	for name := range fx.store {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (fx *cpeFixture) identifierSlices(podIdentifier string) []string {
	return refNames(fx.identifierRefs(podIdentifier))
}

func (fx *cpeFixture) identifierRefs(podIdentifier string) []utils.PolicyEndpointRef {
	v, ok := fx.r.podIdentifierToClusterPolicyEndpointMap.Load(podIdentifier)
	if !ok {
		return nil
	}
	return v.([]utils.PolicyEndpointRef)
}

// parentIdentifiers reports the identifiers the reconciler believes the parent policy
// still selects locally. An empty slice and a deleted policy both clear the eBPF rules, so
// this is what distinguishes them.
func (fx *cpeFixture) parentIdentifiers(parent string) ([]string, bool) {
	v, ok := fx.r.clusterNetworkPolicyToPodIdentifierMap.Load(parent)
	if !ok {
		return nil, false
	}
	return v.([]string), true
}

func (fx *cpeFixture) reconcile(name string) error {
	return fx.reconcileUnder(name, fx.store[name].Spec.PolicyRef.Name)
}

// reconcileDeleted reconciles a slice that is gone from the API server, or, after
// markDeleting, one whose deletion is in progress.
func (fx *cpeFixture) reconcileDeleted(name string) error { return fx.reconcileEvent(name) }

// reconcileEvent reconciles a slice under its last parent through the entry point a watch event uses.
func (fx *cpeFixture) reconcileEvent(name string) error {
	return fx.reconcileUnder(name, fx.sliceParents[name])
}

func (fx *cpeFixture) reconcileUnder(name, parent string) error {
	return fx.r.reconcileAndProgram(context.TODO(), cpeRequest(name, parent))
}

func cpeRequest(name, parent string) EndpointRequest {
	return EndpointRequest{Endpoint: types.NamespacedName{Name: name}, Parent: parent}
}

// detachContext models the identifier's last local pod leaving the node: DeleteBPFProbes
// tears the probes down once the program FD is no longer shared, so later map writes for
// that identifier have no context to write to.
func (fx *cpeFixture) detachContext(podIdentifiers ...string) {
	if fx.bpf.PodIdentifiersWithoutBPFContext == nil {
		fx.bpf.PodIdentifiersWithoutBPFContext = map[string]bool{}
	}
	for _, id := range podIdentifiers {
		fx.bpf.PodIdentifiersWithoutBPFContext[id] = true
	}
}

func (fx *cpeFixture) reset() { fx.bpf.Reset() }

func (fx *cpeFixture) clusterPolicyRules(podIdentifier string) []string {
	return actionCIDRsOf(fx.bpf.ClusterPolicyIngressByIdentifier[podIdentifier])
}

func (fx *cpeFixture) clusterPolicyEgressRules(podIdentifier string) []string {
	return actionCIDRsOf(fx.bpf.ClusterPolicyEgressByIdentifier[podIdentifier])
}

func (fx *cpeFixture) clusterPolicyPriorities(podIdentifier string) []int {
	return prioritiesOf(fx.bpf.ClusterPolicyIngressByIdentifier[podIdentifier])
}

// assertClusterPolicyRulesCleared requires that the identifier's map was written with an
// empty rule set. An absent key means nothing was ever written, which is a different
// outcome and must not pass as "cleared".
func (fx *cpeFixture) assertClusterPolicyRulesCleared(podIdentifier string) {
	fx.t.Helper()
	rules, written := fx.bpf.ClusterPolicyIngressByIdentifier[podIdentifier]
	require.True(fx.t, written, "expected a map write clearing %s, got no write at all", podIdentifier)
	assert.Empty(fx.t, rules, "the identifier's rules must be cleared, not retained")
}

func (fx *cpeFixture) clusterPolicyState(podIdentifier string) (int, bool) {
	k := ebpf.PodStateKey{PodIdentifier: podIdentifier, MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	state, ok := fx.bpf.IngressCpPodStateByIdentifier[k]
	return state, ok
}

func (fx *cpeFixture) clusterPolicyEgressState(podIdentifier string) (int, bool) {
	k := ebpf.PodStateKey{PodIdentifier: podIdentifier, MapKey: ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY}
	state, ok := fx.bpf.EgressCpPodStateByIdentifier[k]
	return state, ok
}

// assertNoContextError fails on any reconcile error, and names the case of a write to an
// identifier whose probes are detached ("no bpf context registered") so it is easy to spot.
func assertNoContextError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	assert.NotContains(t, err.Error(), "no bpf context registered",
		"cleanup of an identifier with detached probes must be a no-op, not an error")
	assert.NoError(t, err, "unexpected reconcile error")
}

func (fx *cpeFixture) assertIdentifierAbsent(podIdentifier string) {
	fx.t.Helper()
	_, ok := fx.r.podIdentifierToClusterPolicyEndpointMap.Load(podIdentifier)
	assert.False(fx.t, ok, "podIdentifierToClusterPolicyEndpointMap must not retain %s", podIdentifier)
}

// ---------------------------------------------------------------------------
// PolicyEndpoint fixture
// ---------------------------------------------------------------------------

type peFixture struct {
	t      *testing.T
	r      *PolicyEndpointsReconciler
	client client.Client
	bpf    *ebpf.MockBpfClient
	// store is the API server's contents; sliceNamespaces outlives it so a slice's
	// namespace is still resolvable after deleteSlice removes the object.
	store           map[string]policyk8sawsv1.PolicyEndpoint
	sliceNamespaces map[string]string
	// getErr makes Get fail for the named PEs, modelling an API error while deriving rules.
	getErr       map[string]error
	sliceParents map[string]string
}

func newPEFixture(t *testing.T) *peFixture {
	t.Helper()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mock_client.NewMockClient(ctrl)
	fx := &peFixture{
		t:               t,
		bpf:             &ebpf.MockBpfClient{},
		store:           map[string]policyk8sawsv1.PolicyEndpoint{},
		sliceNamespaces: map[string]string{},
		sliceParents:    map[string]string{},
	}
	fx.client = mockClient
	fx.r = newTestPolicyEndpointsReconciler(t, mockClient, fixtureNodeIP, fx.bpf)

	mockClient.EXPECT().
		List(gomock.Any(), gomock.AssignableToTypeOf(&policyk8sawsv1.PolicyEndpointList{}), gomock.Any()).
		DoAndReturn(func(_ context.Context, list *policyk8sawsv1.PolicyEndpointList, opts ...client.ListOption) error {
			listOpts := &client.ListOptions{}
			for _, o := range opts {
				o.ApplyToList(listOpts)
			}
			list.Items = nil
			for _, name := range fx.sliceNames() {
				pe := fx.store[name]
				if listOpts.Namespace != "" && pe.Namespace != listOpts.Namespace {
					continue
				}
				list.Items = append(list.Items, pe)
			}
			return nil
		}).AnyTimes()

	mockClient.EXPECT().
		Get(gomock.Any(), gomock.Any(), gomock.AssignableToTypeOf(&policyk8sawsv1.PolicyEndpoint{}), gomock.Any()).
		DoAndReturn(func(_ context.Context, key types.NamespacedName, obj *policyk8sawsv1.PolicyEndpoint, _ ...client.GetOption) error {
			if err := fx.getErr[key.Name]; err != nil {
				return err
			}
			pe, ok := fx.store[key.Name]
			if !ok || pe.Namespace != key.Namespace {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "policyendpoints"}, key.Name)
			}
			*obj = pe
			return nil
		}).AnyTimes()

	return fx
}

func (fx *peFixture) setSlices(specs ...sliceSpec) {
	fx.store = map[string]policyk8sawsv1.PolicyEndpoint{}
	for _, s := range specs {
		fx.sliceNamespaces[s.name] = s.namespaceOrDefault()
		fx.sliceParents[s.name] = s.parent
		ingress := make([]policyk8sawsv1.EndpointInfo, 0, len(s.ingress))
		for _, r := range s.ingress {
			ingress = append(ingress, policyk8sawsv1.EndpointInfo{CIDR: policyk8sawsv1.NetworkAddress(r.cidr)})
		}
		egress := make([]policyk8sawsv1.EndpointInfo, 0, len(s.egress))
		for _, r := range s.egress {
			egress = append(egress, policyk8sawsv1.EndpointInfo{CIDR: policyk8sawsv1.NetworkAddress(r.cidr)})
		}
		fx.store[s.name] = policyk8sawsv1.PolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: s.name, Namespace: s.namespaceOrDefault()},
			Spec: policyk8sawsv1.PolicyEndpointSpec{
				PolicyRef:            policyk8sawsv1.PolicyReference{Name: s.parent, Namespace: s.namespaceOrDefault()},
				PodSelectorEndpoints: s.podEndpoints(),
				Ingress:              ingress,
				Egress:               egress,
			},
		}
	}
}

func (fx *peFixture) deleteSlice(name string) {
	delete(fx.store, name)
}

// markDeleting sets a DeletionTimestamp on a slice that is still listed, modelling a delete
// held open by a finalizer, so the next reconcile takes the cleanup path.
func (fx *peFixture) markDeleting(name string) {
	fx.t.Helper()
	pe, ok := fx.store[name]
	require.True(fx.t, ok, "markDeleting: %s is not in the store", name)
	now := metav1.Now()
	pe.DeletionTimestamp = &now
	fx.store[name] = pe
}

func (fx *peFixture) reconcileAll() {
	fx.t.Helper()
	for _, name := range fx.sliceNames() {
		require.NoError(fx.t, fx.reconcile(name), "steady-state reconcile of %s", name)
	}
}

func (fx *peFixture) sliceNames() []string {
	names := make([]string, 0, len(fx.store))
	for name := range fx.store {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (fx *peFixture) identifierSlices(podIdentifier string) []string {
	return refNames(fx.identifierRefs(podIdentifier))
}

func (fx *peFixture) identifierRefs(podIdentifier string) []utils.PolicyEndpointRef {
	v, ok := fx.r.podIdentifierToPolicyEndpointMap.Load(podIdentifier)
	if !ok {
		return nil
	}
	return v.([]utils.PolicyEndpointRef)
}

// assertRulesCleared requires an actual map write with an empty rule set, since an absent
// key means nothing was written at all.
func (fx *peFixture) assertRulesCleared(podIdentifier string) {
	fx.t.Helper()
	rules, written := fx.bpf.IngressByIdentifier[podIdentifier]
	require.True(fx.t, written, "expected a map write clearing %s, got no write at all", podIdentifier)
	assert.Empty(fx.t, rules, "the identifier's rules must be cleared, not retained")
}

func (fx *peFixture) reconcile(name string) error {
	return fx.reconcileUnder(name, fx.store[name].Spec.PolicyRef.Name)
}

func (fx *peFixture) reconcileDeleted(name string) error { return fx.reconcileEvent(name) }

// reconcileEvent reconciles a slice under its last parent through the entry point a watch event uses.
func (fx *peFixture) reconcileEvent(name string) error {
	return fx.reconcileUnder(name, fx.sliceParents[name])
}

func (fx *peFixture) reconcileUnder(name, parent string) error {
	return fx.r.reconcileAndProgram(context.TODO(), fx.request(name, parent))
}

func (fx *peFixture) request(name, parent string) EndpointRequest {
	return EndpointRequest{Endpoint: types.NamespacedName{Name: name, Namespace: fx.sliceNamespaces[name]}, Parent: parent}
}

// identifierIn is the identifier for a pod in a namespace other than the fixture default.
func identifierIn(podName, namespace string) string {
	return utils.GetPodIdentifier(podName, namespace)
}

func (fx *peFixture) detachContext(podIdentifiers ...string) {
	if fx.bpf.PodIdentifiersWithoutBPFContext == nil {
		fx.bpf.PodIdentifiersWithoutBPFContext = map[string]bool{}
	}
	for _, id := range podIdentifiers {
		fx.bpf.PodIdentifiersWithoutBPFContext[id] = true
	}
}

func (fx *peFixture) reset() { fx.bpf.Reset() }

func peRequestOf(pe *policyk8sawsv1.PolicyEndpoint) EndpointRequest {
	return EndpointRequest{Endpoint: types.NamespacedName{Name: pe.Name, Namespace: pe.Namespace}, Parent: pe.Spec.PolicyRef.Name}
}

func refNames(refs []utils.PolicyEndpointRef) []string {
	if refs == nil {
		return nil
	}
	names := make([]string, 0, len(refs))
	for _, ref := range refs {
		names = append(names, ref.Name)
	}
	return names
}

// refsOf builds the sorted entries a reconcile of parent records for the given slice names
func refsOf(parent string, names ...string) []utils.PolicyEndpointRef {
	refs := make([]utils.PolicyEndpointRef, 0, len(names))
	for _, name := range names {
		refs = append(refs, utils.PolicyEndpointRef{Name: name, Parent: parent})
	}
	return refs
}

func (fx *peFixture) ingressCIDRs(podIdentifier string) []string {
	return cidrsOf(fx.bpf.IngressByIdentifier[podIdentifier])
}

func (fx *peFixture) egressCIDRs(podIdentifier string) []string {
	return cidrsOf(fx.bpf.EgressByIdentifier[podIdentifier])
}

// podState returns the ingress pod_state, or else the last write or seed of either direction.
// assertPodStates checks both directions.
func (fx *peFixture) podState(podIdentifier string) (int, bool) {
	k := ebpf.PodStateKey{PodIdentifier: podIdentifier, MapKey: ebpf.POD_STATE_MAP_KEY}
	if state, ok := fx.bpf.IngressPodStateByIdentifier[k]; ok {
		return state, true
	}
	state, ok := fx.bpf.PodStateByIdentifier[k]
	return state, ok
}

// assertPodStates checks podIdentifier's ingress and egress pod_state.
func (fx *peFixture) assertPodStates(podIdentifier string, ingress, egress int) {
	fx.t.Helper()
	k := ebpf.PodStateKey{PodIdentifier: podIdentifier, MapKey: ebpf.POD_STATE_MAP_KEY}
	gotIngress, ingressOK := fx.bpf.IngressPodStateByIdentifier[k]
	gotEgress, egressOK := fx.bpf.EgressPodStateByIdentifier[k]
	require.True(fx.t, ingressOK && egressOK, "pod_state of %s is not written in both directions", podIdentifier)
	assert.Equal(fx.t, []int{ingress, egress}, []int{gotIngress, gotEgress}, "pod_state of %s (ingress, egress)", podIdentifier)
}

// podStateActive returns POLICIES_APPLIED if any direction is POLICIES_APPLIED, so tests
// that only care whether the pod has active policies can check without picking a direction.
func (fx *peFixture) podStateActive(podIdentifier string) (int, bool) {
	k := ebpf.PodStateKey{PodIdentifier: podIdentifier, MapKey: ebpf.POD_STATE_MAP_KEY}
	iState, iOK := fx.bpf.IngressPodStateByIdentifier[k]
	eState, eOK := fx.bpf.EgressPodStateByIdentifier[k]
	if iOK && eOK {
		if iState == ebpf.POLICIES_APPLIED || eState == ebpf.POLICIES_APPLIED {
			return ebpf.POLICIES_APPLIED, true
		}
		if iState < eState {
			return iState, true
		}
		return eState, true
	}
	return fx.podState(podIdentifier)
}

// clusterTierState reads the cluster-policy half of the pod-state map. The namespaced
// reconciler only ever seeds this key, so it is what distinguishes "left alone" from
// "overwritten by the namespaced tier".
func (fx *peFixture) clusterTierState(podIdentifier string) (int, bool) {
	state, ok := fx.bpf.PodStateByIdentifier[ebpf.PodStateKey{
		PodIdentifier: podIdentifier,
		MapKey:        ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY,
	}]
	return state, ok
}

// parentIdentifiers reports the identifiers the reconciler believes the parent NetworkPolicy
// still selects cluster-wide. Mirrors cpeFixture.parentIdentifiers; the namespaced map is
// keyed by name and namespace, since two namespaces may hold same-named policies.
func (fx *peFixture) parentIdentifiers(parent, namespace string) ([]string, bool) {
	v, ok := fx.r.networkPolicyToPodIdentifierMap.Load(utils.GetNetworkPolicyIdentifier(parent, namespace))
	if !ok {
		return nil, false
	}
	return v.([]string), true
}

func (fx *peFixture) assertIdentifierAbsent(podIdentifier string) {
	fx.t.Helper()
	_, ok := fx.r.podIdentifierToPolicyEndpointMap.Load(podIdentifier)
	assert.False(fx.t, ok, "podIdentifierToPolicyEndpointMap must not retain %s", podIdentifier)
}
