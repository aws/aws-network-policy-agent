package ebpf

import (
	"fmt"
	"sync"

	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"k8s.io/apimachinery/pkg/types"
)

// NewMockBpfClient is an exported helper for tests that returns a mock implementation of BpfClient.
// This function is intended for use in tests in other packages.
func NewMockBpfClient() *bpfClient {
	return &bpfClient{
		policyEndpointeBPFContext:       new(sync.Map),
		ingressPodToProgMap:             new(sync.Map),
		egressPodToProgMap:              new(sync.Map),
		ingressProgToPodsMap:            new(sync.Map),
		egressProgToPodsMap:             new(sync.Map),
		globalMaps:                      new(sync.Map),
		hostMask:                        "/32",
		ingressInMemoryMap:              new(sync.Map),
		egressInMemoryMap:               new(sync.Map),
		clusterPolicyIngressInMemoryMap: new(sync.Map),
		clusterPolicyEgressInMemoryMap:  new(sync.Map),
	}
}

type MockBpfClient struct {
	// AttacheBPFProbes returns this as "first pod of the identifier on this node"
	AttachFirstPodInPodIdentifier bool
	// podConfirmedLive passed to the most recent AttacheBPFProbes call
	LastAttachPodConfirmedLive bool

	CallLog []string

	// Injected errors for failure-path tests. Zero values preserve the
	// original success-path behavior, so existing tests continue to pass.
	UpdateEbpfMapsErr                     error
	UpdateClusterPolicyEbpfMapsErr        error
	UpdatePodStateEbpfMapsErr             error
	CreatePodStateEbpfEntryIfNotExistsErr error
	AttacheBPFProbesErr                   error

	// Captured args from the most recent UpdateEbpfMaps call.
	LastIngressRules []fwrp.EbpfFirewallRules
	LastEgressRules  []fwrp.EbpfFirewallRules

	// Captured args from the most recent UpdatePodStateEbpfMaps call, so tests can assert
	// which baseline (DEFAULT_ALLOW vs DEFAULT_DENY) was programmed.
	LastPodStateKey int
	LastPodState    int

	// Per-direction pod states from the most recent POD_STATE_MAP_KEY writes.
	// Updated each time UpdatePodStateEbpfMaps is called with updateIngress/updateEgress true.
	LastIngressPodState int
	LastEgressPodState  int

	// Captured args from the most recent UpdateClusterPolicyEbpfMaps call, so tests can
	// assert that the rules were actually cleared and not just that the call happened.
	LastClusterPolicyIngressRules []fwrp.EbpfFirewallRules
	LastClusterPolicyEgressRules  []fwrp.EbpfFirewallRules

	// podIdentifiers whose probes are detached: HasBPFContext reports false for them and
	// every map write for them fails, as with the real client.
	PodIdentifiersWithoutBPFContext map[string]bool

	// Pods already deleted on the node. AttacheBPFProbes skips them, as production does;
	// attaching any other pod registers its identifier's context.
	DeletedPods map[types.NamespacedName]bool

	// Empty means "standard".
	NetworkPolicyMode string

	// Per-identifier failures for UpdateClusterPolicyEbpfMaps, so a test can make one pod
	// identifier's map writes fail every time while every other identifier succeeds. The
	// call is logged in CallLog but its rules are not recorded.
	UpdateClusterPolicyEbpfMapsErrFor map[string]error

	// Per-identifier failures for UpdateEbpfMaps (the namespaced path), mirroring
	// UpdateClusterPolicyEbpfMapsErrFor. Lets a test fail one identifier's namespaced map
	// writes while every other identifier succeeds.
	UpdateEbpfMapsErrFor map[string]error

	// Per-pod failures for AttacheBPFProbes. Keyed by pod rather than by identifier,
	// since GetPodIdentifier strips the last name segment: replicas of one workload share
	// an identifier and its maps, so a test needs to fail a single replica's attach while
	// its co-located siblings succeed.
	AttacheBPFProbesErrFor map[types.NamespacedName]error

	// Pods whose attach succeeded, so a test can assert the attach loop did not stop at
	// the first failure.
	AttachedPods map[types.NamespacedName]bool

	// Per-identifier call records. The Last* fields above retain only the most recent
	// call, which cannot distinguish outcomes when one reconcile programs several
	// identifiers.
	ClusterPolicyIngressByIdentifier map[string][]fwrp.EbpfFirewallRules
	ClusterPolicyEgressByIdentifier  map[string][]fwrp.EbpfFirewallRules
	IngressByIdentifier              map[string][]fwrp.EbpfFirewallRules
	EgressByIdentifier               map[string][]fwrp.EbpfFirewallRules
	PodStateByIdentifier             map[PodStateKey]int
	// Per-direction pod state maps. Separated so tests can assert which direction
	// got which state without overwriting each other (the same mapKey is used for both).
	IngressPodStateByIdentifier   map[PodStateKey]int
	EgressPodStateByIdentifier    map[PodStateKey]int
	IngressCpPodStateByIdentifier map[PodStateKey]int
	EgressCpPodStateByIdentifier  map[PodStateKey]int

	// Entries the eBPF map already holds, which survive Reset because they model map
	// contents rather than recorded calls. CreatePodStateEbpfEntryIfNotExists uses
	// BPF_NOEXIST, so it must not overwrite one.
	podStateSeeded map[PodStateKey]bool
}

// PodStateKey identifies one entry of the pod-state map. POD_STATE_MAP_KEY holds the
// namespaced-policy verdict and CLUSTER_POLICY_POD_STATE_MAP_KEY the cluster-policy one,
// so one identifier has an independent state under each.
type PodStateKey struct {
	PodIdentifier string
	MapKey        int
}

// Reset clears every recorded call so a test can establish steady state through a first
// reconcile and then assert only on what a later reconcile did.
func (m *MockBpfClient) Reset() {
	m.CallLog = nil
	m.LastAttachPodConfirmedLive = false
	m.AttachedPods = nil
	m.LastIngressRules = nil
	m.LastEgressRules = nil
	m.LastIngressPodState = 0
	m.LastEgressPodState = 0
	m.IngressPodStateByIdentifier = nil
	m.EgressPodStateByIdentifier = nil
	m.IngressCpPodStateByIdentifier = nil
	m.EgressCpPodStateByIdentifier = nil
	m.LastClusterPolicyIngressRules = nil
	m.LastClusterPolicyEgressRules = nil
	m.ClusterPolicyIngressByIdentifier = nil
	m.ClusterPolicyEgressByIdentifier = nil
	m.IngressByIdentifier = nil
	m.EgressByIdentifier = nil
	m.PodStateByIdentifier = nil
}

func recordRules(dst *map[string][]fwrp.EbpfFirewallRules, podIdentifier string, rules []fwrp.EbpfFirewallRules) {
	if *dst == nil {
		*dst = map[string][]fwrp.EbpfFirewallRules{}
	}
	(*dst)[podIdentifier] = rules

}

func (m *MockBpfClient) AttacheBPFProbes(pod types.NamespacedName, podIdentifier string, numInterfaces int, podConfirmedLive bool) (bool, error) {
	m.CallLog = append(m.CallLog, "AttacheBPFProbes")
	m.LastAttachPodConfirmedLive = podConfirmedLive
	if m.AttacheBPFProbesErr != nil {
		return false, m.AttacheBPFProbesErr
	}
	// A CNI ADD proves the pod exists and clears its deleted-pod marker, as production does.
	if podConfirmedLive {
		delete(m.DeletedPods, pod)
	}
	// Production skips the attach for a deleted pod.
	if m.DeletedPods[pod] {
		return false, nil
	}
	if err := m.AttacheBPFProbesErrFor[pod]; err != nil {
		return false, err
	}
	// A pod attaching to an identifier whose probes were torn down gets fresh maps.
	if m.PodIdentifiersWithoutBPFContext[podIdentifier] {
		m.ForgetIdentifier(podIdentifier)
	}
	if m.AttachedPods == nil {
		m.AttachedPods = map[types.NamespacedName]bool{}
	}
	m.AttachedPods[pod] = true
	return m.AttachFirstPodInPodIdentifier, nil
}

func (m *MockBpfClient) DeleteBPFProbes(pod types.NamespacedName, podIdentifier string) error {
	m.CallLog = append(m.CallLog, "DeleteBPFProbes")
	return nil
}

// ForgetIdentifier models an identifier coming back to the node with fresh maps: it
// registers the context again and drops seeded and recorded pod state, while recorded rule
// writes are kept. AttacheBPFProbes calls it when a pod attaches to a torn-down identifier.
// DeleteBPFProbes does not tear anything down, because the mock has no notion of a shared
// program FD, so tests decide when an identifier really went away.
func (m *MockBpfClient) ForgetIdentifier(podIdentifier string) {
	delete(m.PodIdentifiersWithoutBPFContext, podIdentifier)
	for k := range m.podStateSeeded {
		if k.PodIdentifier == podIdentifier {
			delete(m.podStateSeeded, k)
		}
	}
	for k := range m.PodStateByIdentifier {
		if k.PodIdentifier == podIdentifier {
			delete(m.PodStateByIdentifier, k)
		}
	}
	for k := range m.IngressPodStateByIdentifier {
		if k.PodIdentifier == podIdentifier {
			delete(m.IngressPodStateByIdentifier, k)
		}
	}
	for k := range m.EgressPodStateByIdentifier {
		if k.PodIdentifier == podIdentifier {
			delete(m.EgressPodStateByIdentifier, k)
		}
	}
	for k := range m.IngressCpPodStateByIdentifier {
		if k.PodIdentifier == podIdentifier {
			delete(m.IngressCpPodStateByIdentifier, k)
		}
	}
	for k := range m.EgressCpPodStateByIdentifier {
		if k.PodIdentifier == podIdentifier {
			delete(m.EgressCpPodStateByIdentifier, k)
		}
	}
}

func (m *MockBpfClient) UpdateEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules, egressFirewallRules []fwrp.EbpfFirewallRules) error {
	m.CallLog = append(m.CallLog, "UpdateEbpfMaps")
	if err := m.contextErr(podIdentifier); err != nil {
		return err
	}
	if err := m.UpdateEbpfMapsErrFor[podIdentifier]; err != nil {
		return err
	}
	if m.UpdateEbpfMapsErr != nil {
		return m.UpdateEbpfMapsErr
	}
	m.LastIngressRules = ingressFirewallRules
	m.LastEgressRules = egressFirewallRules
	recordRules(&m.IngressByIdentifier, podIdentifier, ingressFirewallRules)
	recordRules(&m.EgressByIdentifier, podIdentifier, egressFirewallRules)
	return nil
}

func (m *MockBpfClient) UpdateClusterPolicyEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules, egressFirewallRules []fwrp.EbpfFirewallRules) error {
	m.CallLog = append(m.CallLog, "UpdateClusterPolicyEbpfMaps")
	if err := m.contextErr(podIdentifier); err != nil {
		return err
	}
	if err := m.UpdateClusterPolicyEbpfMapsErrFor[podIdentifier]; err != nil {
		return err
	}
	if m.UpdateClusterPolicyEbpfMapsErr != nil {
		return m.UpdateClusterPolicyEbpfMapsErr
	}
	m.LastClusterPolicyIngressRules = ingressFirewallRules
	m.LastClusterPolicyEgressRules = egressFirewallRules
	recordRules(&m.ClusterPolicyIngressByIdentifier, podIdentifier, ingressFirewallRules)
	recordRules(&m.ClusterPolicyEgressByIdentifier, podIdentifier, egressFirewallRules)
	return nil
}

func (m *MockBpfClient) UpdatePodStateEbpfMaps(podIdentifier string, key int, state int, updateIngress bool, updateEgress bool) error {
	m.CallLog = append(m.CallLog, "UpdatePodStateEbpfMaps")
	if err := m.contextErr(podIdentifier); err != nil {
		return err
	}
	if m.UpdatePodStateEbpfMapsErr != nil {
		return m.UpdatePodStateEbpfMapsErr
	}
	m.recordPodState(podIdentifier, key, state)
	k := PodStateKey{PodIdentifier: podIdentifier, MapKey: key}
	if key == POD_STATE_MAP_KEY {
		if updateIngress {
			m.LastIngressPodState = state
			if m.IngressPodStateByIdentifier == nil {
				m.IngressPodStateByIdentifier = map[PodStateKey]int{}
			}
			m.IngressPodStateByIdentifier[k] = state
		}
		if updateEgress {
			m.LastEgressPodState = state
			if m.EgressPodStateByIdentifier == nil {
				m.EgressPodStateByIdentifier = map[PodStateKey]int{}
			}
			m.EgressPodStateByIdentifier[k] = state
		}
	}
	if key == CLUSTER_POLICY_POD_STATE_MAP_KEY {
		if updateIngress {
			if m.IngressCpPodStateByIdentifier == nil {
				m.IngressCpPodStateByIdentifier = map[PodStateKey]int{}
			}
			m.IngressCpPodStateByIdentifier[k] = state
		}
		if updateEgress {
			if m.EgressCpPodStateByIdentifier == nil {
				m.EgressCpPodStateByIdentifier = map[PodStateKey]int{}
			}
			m.EgressCpPodStateByIdentifier[k] = state
		}
	}
	return nil

}

func (m *MockBpfClient) ReAttachEbpfProbes() error {
	m.CallLog = append(m.CallLog, "ReAttachEbpfProbes")
	return nil
}

func (m *MockBpfClient) GetNetworkPolicyMode() string {
	if m.NetworkPolicyMode == "" {
		return "standard"
	}
	return m.NetworkPolicyMode
}

func (m *MockBpfClient) CreatePodStateEbpfEntryIfNotExists(podIdentifier string, key int, state int) error {
	m.CallLog = append(m.CallLog, "CreatePodStateEbpfEntryIfNotExists")
	if err := m.contextErr(podIdentifier); err != nil {
		return err
	}
	if m.CreatePodStateEbpfEntryIfNotExistsErr != nil {
		return m.CreatePodStateEbpfEntryIfNotExistsErr
	}
	if !m.podStateSeeded[PodStateKey{PodIdentifier: podIdentifier, MapKey: key}] {
		m.recordPodState(podIdentifier, key, state)
	}
	return nil
}

func (m *MockBpfClient) HasBPFContext(podIdentifier string) bool {
	return !m.PodIdentifiersWithoutBPFContext[podIdentifier]
}

func (m *MockBpfClient) recordPodState(podIdentifier string, key int, state int) {
	if m.PodStateByIdentifier == nil {
		m.PodStateByIdentifier = map[PodStateKey]int{}
	}
	if m.podStateSeeded == nil {
		m.podStateSeeded = map[PodStateKey]bool{}
	}
	k := PodStateKey{PodIdentifier: podIdentifier, MapKey: key}
	m.PodStateByIdentifier[k] = state
	m.podStateSeeded[k] = true
	// LastPodState tracks the pod-state map write (POD_STATE_MAP_KEY) that carries the
	// policy verdict. The cluster-policy seed (CLUSTER_POLICY_POD_STATE_MAP_KEY) is always
	// DEFAULT_ALLOW and must not clobber the verdict the caller asserts on.
	if key == POD_STATE_MAP_KEY {
		m.LastPodStateKey = key
		m.LastPodState = state
	}
}

// contextErr fails a map write for an identifier whose probes are detached, as the real
// client's context lookup does.
func (m *MockBpfClient) contextErr(podIdentifier string) error {
	if m.PodIdentifiersWithoutBPFContext[podIdentifier] {
		return fmt.Errorf("no bpf context registered for pod %s", podIdentifier)
	}
	return nil
}
