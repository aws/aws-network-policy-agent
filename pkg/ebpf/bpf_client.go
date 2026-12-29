package ebpf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"sync"
	"time"
	"unsafe"

	corev1 "k8s.io/api/core/v1"

	"github.com/aws/amazon-vpc-cni-k8s/pkg/ipamd/datastore"
	goebpfbtf "github.com/aws/aws-ebpf-sdk-go/pkg/btf"
	goelf "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser"
	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	goebpfmetrics "github.com/aws/aws-ebpf-sdk-go/pkg/metrics"
	goebpfprogs "github.com/aws/aws-ebpf-sdk-go/pkg/progs"
	"github.com/aws/aws-ebpf-sdk-go/pkg/tc"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf/conntrack"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf/events"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/aws/aws-network-policy-agent/pkg/utils/cp"
	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	TC_INGRESS_BINARY          = "tc.v4ingress.bpf.o"
	TC_EGRESS_BINARY           = "tc.v4egress.bpf.o"
	TC_V6_INGRESS_BINARY       = "tc.v6ingress.bpf.o"
	TC_V6_EGRESS_BINARY        = "tc.v6egress.bpf.o"
	EVENTS_BINARY              = "v4events.bpf.o"
	EVENTS_V6_BINARY           = "v6events.bpf.o"
	AWS_CONNTRACK_MAP          = "aws_conntrack_map"
	AWS_EVENTS_MAP             = "policy_events"
	EKS_CLI_BINARY             = "aws-eks-na-cli"
	EKS_V6_CLI_BINARY          = "aws-eks-na-cli-v6"
	hostBinaryPath             = "/host/opt/cni/bin/"
	IPv4_HOST_MASK             = "/32"
	IPv6_HOST_MASK             = "/128"
	CONNTRACK_MAP_PIN_PATH     = "/sys/fs/bpf/globals/aws/maps/global_aws_conntrack_map"
	POLICY_EVENTS_MAP_PIN_PATH = "/sys/fs/bpf/globals/aws/maps/global_policy_events"
	// Values of struct tc_config.policy_event_scope; must match the datapath
	// (POLICY_EVENT_SCOPE_DENY in pkg/ebpf/c/policy_events.h).
	POLICY_EVENT_SCOPE_ALL           uint32          = 0
	POLICY_EVENT_SCOPE_DENY          uint32          = 1
	CATCH_ALL_PROTOCOL               corev1.Protocol = "ANY_IP_PROTOCOL"
	POD_VETH_PREFIX                                  = "eni"
	POLICIES_APPLIED                                 = 0
	DEFAULT_ALLOW                                    = 1
	DEFAULT_DENY                                     = 2
	POD_STATE_MAP_KEY                                = 0
	CLUSTER_POLICY_POD_STATE_MAP_KEY                 = 1
	BRANCH_ENI_VETH_PREFIX                           = "vlan"
	INTERFACE_COUNT_UNKNOWN                          = -1 // Used when caller doesn't know interface count
	INTERFACE_COUNT_DEFAULT                          = 1  // Default single interface
	IPAM_JSON_PATH                                   = "/var/run/aws-node/ipam.json"
	deletedPodsMinAge                                = 5 * time.Minute

	// TC_INGRESS_CT_DENY_BINARY and TC_V6_INGRESS_CT_DENY_BINARY are ingress
	// binaries that also shorten the kernel conntrack entry of denied TCP
	// connections. They call nf_conntrack kfuncs, so need kernel 6.0+.
	TC_INGRESS_CT_DENY_BINARY    = "tc.v4ingress.ctdeny.bpf.o"
	TC_V6_INGRESS_CT_DENY_BINARY = "tc.v6ingress.ctdeny.bpf.o"
)

// TC_SHARED_BINARY defines node-wide maps the TC programs share. See
// pkg/ebpf/c/tc_shared.h for why they are not in the events binary.
const (
	TC_SHARED_BINARY      = "tc.shared.bpf.o"
	TC_CONFIG_MAP         = "aws_tc_config"
	TCP_RESET_PENDING_MAP = "aws_tcp_reset_pending"
)

// The shared maps' pin paths, built the way the SDK pins node-wide maps
// (<globalMapsPinPrefix>_<name> under the maps directory). recoverBPFState and
// tcSharedMapsPinned look the maps up by these paths after a restart.
var (
	TC_CONFIG_MAP_PIN_PATH         = utils.BPF_MAPS_PIN_PATH_DIRECTORY + globalMapsPinPrefix + "_" + TC_CONFIG_MAP
	TCP_RESET_PENDING_MAP_PIN_PATH = utils.BPF_MAPS_PIN_PATH_DIRECTORY + globalMapsPinPrefix + "_" + TCP_RESET_PENDING_MAP
)

// ErrProbeAttachSkipped marks a probe attach that could not be performed yet
// and will not succeed on retry without new input. Reconcilers log it and move
// on; CNI ADD must keep failing on it, since there a skip means the pod comes
// up with no policy.
var ErrProbeAttachSkipped = errors.New("skipping probe attach")

// ctDenyKfuncs are the kernel functions the ct-deny ingress binaries call.
var ctDenyKfuncs = []string{"bpf_skb_ct_lookup", "bpf_ct_change_timeout", "bpf_ct_release"}

// checkKfuncs reports whether the running kernel has the given kfuncs. Tests
// replace it to fake the kernel.
var checkKfuncs = goebpfbtf.CheckKfuncs

func log() logger.Logger {
	return logger.Get()
}

var (
	sdkAPILatency = prometheus.NewSummaryVec(
		prometheus.SummaryOpts{
			Name: "awsnodeagent_aws_ebpf_sdk_latency_ms",
			Help: "eBPF SDK API call latency in ms",
		},
		[]string{"api", "error"},
	)

	sdkAPIErr = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "awsnodeagent_aws_ebpfsdk_error_count",
			Help: "The number of times eBPF SDK returns an error",
		},
		[]string{"fn"},
	)

	// The SDK retries BPF_PROG_LOAD on EAGAIN (verifier interrupted by a pending
	// signal) transparently, so successful retries are
	// invisible to sdkAPIErr. These CounterFuncs read the SDK's process-wide
	// atomic counters so the race stays observable on the agent's /metrics.
	sdkProgLoadEAGAINRetries = prometheus.NewCounterFunc(
		prometheus.CounterOpts{
			Name: "awsnodeagent_aws_ebpfsdk_prog_load_eagain_retries_total",
			Help: "Cumulative BPF_PROG_LOAD attempts retried by the SDK after the verifier returned EAGAIN",
		},
		func() float64 { return float64(goebpfmetrics.ProgLoadEAGAINRetries()) },
	)

	sdkProgLoadEAGAINExhausted = prometheus.NewCounterFunc(
		prometheus.CounterOpts{
			Name: "awsnodeagent_aws_ebpfsdk_prog_load_eagain_exhausted_total",
			Help: "Cumulative BPF_PROG_LOAD calls that exhausted all SDK retries on EAGAIN and were left unattached (enforcement gaps)",
		},
		func() float64 { return float64(goebpfmetrics.ProgLoadEAGAINExhausted()) },
	)

	prometheusRegistered = false
)

type pod_state struct {
	state      uint8
	_          [3]byte
	generation uint32
}

func msSince(start time.Time) float64 {
	return float64(time.Since(start)) / float64(time.Millisecond)
}

func prometheusRegister() {
	if !prometheusRegistered {
		metrics.Registry.MustRegister(sdkAPILatency)
		metrics.Registry.MustRegister(sdkAPIErr)
		metrics.Registry.MustRegister(sdkProgLoadEAGAINRetries)
		metrics.Registry.MustRegister(sdkProgLoadEAGAINExhausted)
		prometheusRegistered = true
	}
}

type BpfClient interface {
	// AttacheBPFProbes reports whether podIdentifier had no complete program set
	// before this attach, decided under the identifier lock, so the caller must
	// program its maps. podConfirmedLive is true for a CNI ADD: the
	// pod is known to exist, so a deleted-pod marker for its name is cleared
	// instead of skipping the attach.
	AttacheBPFProbes(pod types.NamespacedName, podIdentifier string, numInterfaces int, podConfirmedLive bool) (bool, error)
	DeleteBPFProbes(pod types.NamespacedName, podIdentifier string) error
	UpdateClusterPolicyEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules, egressFirewallRules []fwrp.EbpfFirewallRules) error
	UpdateEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules, egressFirewallRules []fwrp.EbpfFirewallRules) error
	UpdatePodStateEbpfMaps(podIdentifier string, key int, ingressState int, egressState int, updateIngress bool, updateEgress bool) error
	ReAttachEbpfProbes() error
	GetNetworkPolicyMode() string
	CreatePodStateEbpfEntryIfNotExists(podIdentifier string, key int, state int) error
	HasBPFContext(podIdentifier string) bool
}

type BPFContext struct {
	ingressPgmInfo   goelf.BpfData
	egressPgmInfo    goelf.BpfData
	conntrackMapInfo goebpfmaps.BpfMap
}

// policyEventDatapathScope returns the value to write to the policy events
// scope map and the startup log line. ACCEPT events are skipped in the
// datapath when --enable-policy-event-logs=deny-only is set, or when nothing in the
// agent consumes them (the log level is above debug).
func policyEventDatapathScope(denyOnly, acceptConsumed bool) (uint32, string) {
	switch {
	case denyOnly:
		return POLICY_EVENT_SCOPE_DENY, "Policy event logs scope: deny (ACCEPT events are not emitted)"
	case !acceptConsumed:
		return POLICY_EVENT_SCOPE_DENY, "Policy event logs scope: all (ACCEPT events are not emitted: log level is above debug)"
	default:
		return POLICY_EVENT_SCOPE_ALL, "Policy event logs scope: all"
	}
}

func NewBpfClient(ctx context.Context, nodeIP string, enablePolicyEventLogs, enableCloudWatchLogs bool,
	enableIPv6 bool, conntrackTTL int, conntrackTableSize int, networkPolicyMode string, isMultiNICEnabled bool, logLevel string,
	enableTCPResetOnDeny bool, policyEventsDenyOnly bool) (*bpfClient, error) {
	var conntrackMap goebpfmaps.BpfMap

	ebpfClient := &bpfClient{
		// Maps PolicyEndpoint resource to it's eBPF context
		policyEndpointeBPFContext:                    new(sync.Map),
		ingressPodToProgMap:                          new(sync.Map),
		egressPodToProgMap:                           new(sync.Map),
		globalMaps:                                   new(sync.Map),
		ingressProgToPodsMap:                         new(sync.Map),
		egressProgToPodsMap:                          new(sync.Map),
		podNameToInterfaceCount:                      new(sync.Map),
		networkPolicyMode:                            networkPolicyMode,
		isMultiNICEnabled:                            isMultiNICEnabled,
		ingressInMemoryMap:                           new(sync.Map),
		egressInMemoryMap:                            new(sync.Map),
		ingressProgramEgressInMemoryMap:              new(sync.Map),
		egressProgramIngressInMemoryMap:              new(sync.Map),
		clusterPolicyIngressInMemoryMap:              new(sync.Map),
		clusterPolicyEgressInMemoryMap:               new(sync.Map),
		clusterPolicyIngressProgramEgressInMemoryMap: new(sync.Map),
		clusterPolicyEgressProgramIngressInMemoryMap: new(sync.Map),
		deletedPods:                                  new(sync.Map),
	}
	ingressBinary, egressBinary, eventsBinary,
		cliBinary, hostMask := TC_INGRESS_BINARY, TC_EGRESS_BINARY, EVENTS_BINARY, EKS_CLI_BINARY, IPv4_HOST_MASK
	if enableIPv6 {
		ingressBinary, egressBinary, eventsBinary,
			cliBinary, hostMask = TC_V6_INGRESS_BINARY, TC_V6_EGRESS_BINARY, EVENTS_V6_BINARY, EKS_V6_CLI_BINARY, IPv6_HOST_MASK
	}
	isConntrackMapPresent, isPolicyEventsMapPresent := false, false
	var err error

	ebpfClient.bpfSDKClient = goelf.New(goelf.Config{NamespacedMaps: utils.NamespacedBPFMaps})
	ebpfClient.bpfTCClient = tc.New([]string{POD_VETH_PREFIX, BRANCH_ENI_VETH_PREFIX})

	ebpfClient.fwRuleProcessor = fwrp.NewFirewallRuleProcessor(nodeIP, hostMask, enableIPv6)

	//Set RLIMIT
	err = ebpfClient.bpfSDKClient.IncreaseRlimit()
	if err != nil {
		//No need to error out from here. We should be good to proceed.
		log().Errorf("Failed to increase RLIMIT on the node but moving forward %v", err)
	}

	// Use the ingress binary that also shortens the kernel conntrack entry of
	// denied connections if the kernel supports it and it loads here. The
	// choice is made once, before the binaries are compared and the pods'
	// programs recovered, so every pod runs the same variant. The probe load
	// needs the global maps. On a node without them yet (first start), or when
	// the events binary changed and replaces them below, possibly with another
	// layout, the ct-deny binary is probed once the events binary has created them.
	_, _, eventsBinaryChanged, _ := checkAndUpdateBPFBinaries(ebpfClient.bpfTCClient, []string{eventsBinary}, hostBinaryPath)
	ingressBinary, probeCtDenyLater := ebpfClient.chooseIngressBinary(enableIPv6, eventsBinaryChanged)
	// Programs keep the maps they were loaded with. If the shared maps are
	// created again (the shared binary changed, or a pin is missing), every
	// pod's programs are reloaded against them, as for the events binary;
	// otherwise they'd keep the old config, or fail to load on a new layout.
	reloadTCSharedMaps := binaryChanged(TC_SHARED_BINARY, hostBinaryPath) || !tcSharedMapsPinned()
	ebpfClient.ingressBinary, ebpfClient.egressBinary,
		ebpfClient.hostMask = ingressBinary, egressBinary, hostMask

	bpfBinaries := []string{eventsBinary, TC_SHARED_BINARY, ingressBinary, egressBinary, cliBinary}

	//Compare BPF binaries. The events binary was compared above; its change
	//reloads the ingress and egress probes too.
	ingressUpdateRequired, egressUpdateRequired, eventsUpdateRequired, err := checkAndUpdateBPFBinaries(ebpfClient.bpfTCClient,
		[]string{ingressBinary, egressBinary, cliBinary}, hostBinaryPath)
	if err != nil {
		//Log the error and move on
		log().Errorf("Probe validation/update failed but will continue to load %v", err)
	}
	if eventsBinaryChanged {
		ingressUpdateRequired, egressUpdateRequired, eventsUpdateRequired = true, true, true
	}
	// Each program has copies of the other's maps, which only a reload of both fills.
	if reloadTCSharedMaps || ingressUpdateRequired || egressUpdateRequired {
		ingressUpdateRequired, egressUpdateRequired = true, true
	}
	log().Info("Probe validation Done")

	//Copy the latest binaries to /opt/cni/bin
	err = cp.InstallBPFBinaries(bpfBinaries, hostBinaryPath)
	if err != nil {
		//Log the error and move on
		log().Errorf("Failed to copy the eBPF binaries to host path....error: %v", err)
	}
	log().Info("Copied eBPF binaries to the host directory")

	var interfaceNametoIngressPinPath map[string]string
	var interfaceNametoEgressPinPath map[string]string
	eventBufferFD := 0
	isConntrackMapPresent, isPolicyEventsMapPresent, eventBufferFD, interfaceNametoIngressPinPath, interfaceNametoEgressPinPath, err = ebpfClient.recoverBPFState(ebpfClient.bpfTCClient, ebpfClient.bpfSDKClient, ebpfClient.policyEndpointeBPFContext,
		ebpfClient.globalMaps, ingressUpdateRequired, egressUpdateRequired, eventsUpdateRequired)
	if err != nil {
		//Log the error and move on
		log().Errorf("Failed to recover the BPF state error: %v", err)
		sdkAPIErr.WithLabelValues("RecoverBPFState").Inc()
	}
	log().Info("Successfully recovered BPF state")
	ebpfClient.interfaceNametoIngressPinPath = interfaceNametoIngressPinPath
	ebpfClient.interfaceNametoEgressPinPath = interfaceNametoEgressPinPath

	// Load the current events binary, if ..
	// - Current events binary packaged with network policy agent is different than the one installed
	//   during the previous installation (or)
	// - Either Conntrack Map (or) Events Map is currently missing on the node
	if eventsUpdateRequired || (!isConntrackMapPresent || !isPolicyEventsMapPresent) {
		log().Info("Install the default global maps")
		eventsProbe := EVENTS_BINARY
		if enableIPv6 {
			eventsProbe = EVENTS_V6_BINARY
		}
		var bpfSdkInputData goelf.BpfCustomData
		bpfSdkInputData.FilePath = eventsProbe
		bpfSdkInputData.CustomPinPath = globalMapsPinPrefix
		bpfSdkInputData.CustomMapSize = make(map[string]int)

		bpfSdkInputData.CustomMapSize[AWS_CONNTRACK_MAP] = conntrackTableSize

		log().Infof("Setting conntrack cache map size: max entries: %d", conntrackTableSize)

		_, globalMapInfo, err := ebpfClient.bpfSDKClient.LoadBpfFileWithCustomData(bpfSdkInputData)
		if err != nil {
			log().Errorf("Unable to load events binary. Required for policy enforcement, exiting..error: %v", err)
			sdkAPIErr.WithLabelValues("LoadBpfFileWithCustomData").Inc()
			return nil, err
		}
		log().Info("Successfully loaded events probe")
		// The events binary's maps replaced the ones the ct-deny probe recovered
		// in the SDK's cache, so those FDs are no longer referenced. With the
		// events binary unchanged, recoverBPFState used them as the agent's
		// global map FDs instead of recovering the maps again, so they stay open.
		if eventsUpdateRequired {
			for _, m := range ebpfClient.probeGlobalMaps {
				closeFD(int(m.MapFD))
			}
		}

		for mapName, mapInfo := range globalMapInfo {
			if mapName == AWS_CONNTRACK_MAP {
				conntrackMap = mapInfo
			}
			if mapName == AWS_EVENTS_MAP {
				eventBufferFD = int(mapInfo.MapFD)
			}
		}
	}

	if isConntrackMapPresent {
		recoveredConntrackMap, ok := ebpfClient.globalMaps.Load(CONNTRACK_MAP_PIN_PATH)
		if ok {
			conntrackMap = recoveredConntrackMap.(goebpfmaps.BpfMap)
			log().Info("Derived existing ConntrackMap identifier")
		} else {
			log().Errorf("Unable to get conntrackMap post recovery..error: %v", err)
			sdkAPIErr.WithLabelValues("RecoveryFailed").Inc()
			return nil, err
		}
	}

	// Every TC program references the shared maps, so they must exist before
	// the deferred ct-deny probe below and before any pod's program loads.
	tcConfigMap, dropCountMap, err := ebpfClient.loadTCSharedMaps(eventsUpdateRequired || reloadTCSharedMaps)
	if err != nil {
		log().Errorf("Unable to load %s. Required for policy enforcement, exiting..error: %v", TC_SHARED_BINARY, err)
		sdkAPIErr.WithLabelValues("LoadBpfFile-TCShared").Inc()
		return nil, err
	}
	// The scope comes from the flag and the log level and is written on every start.
	// With event logs off nothing reads the ring, so the scope is 'deny': no ACCEPT
	// events are written, and a stale 'all' from an earlier start is cleared.
	policyEventScope, scopeMsg := POLICY_EVENT_SCOPE_DENY, "Policy event logs disabled: ACCEPT events are not emitted"
	if enablePolicyEventLogs {
		policyEventScope, scopeMsg = policyEventDatapathScope(policyEventsDenyOnly, events.AcceptEventsConsumed(policyEventsDenyOnly))
	}
	if err := writeTCConfig(tcConfigMap, enableTCPResetOnDeny, policyEventScope); err != nil {
		log().Errorf("Unable to write the TC programs' config, exiting..error: %v", err)
		sdkAPIErr.WithLabelValues("UpdateMapEntry-TCConfig").Inc()
		return nil, err
	}
	log().Infof("TCP reset on deny enabled: %v", enableTCPResetOnDeny)

	// First start, or the events binary changed: no pod runs this run's ingress
	// program yet (an events binary change reloads them all), so switching to the
	// regular binary here still leaves every pod on one variant. Install it over
	// the ct-deny binary's host copy so the next start compares the right binary.
	if probeCtDenyLater && !ebpfClient.ctDenyBinaryLoads(ingressBinary) {
		ingressBinary, _ = ingressBinaries(enableIPv6)
		ebpfClient.ingressBinary = ingressBinary
		if err := cp.InstallBPFBinaries([]string{ingressBinary}, hostBinaryPath); err != nil {
			log().Errorf("Failed to copy %s to the host directory: %v", ingressBinary, err)
		}
	}

	ebpfClient.conntrackClient = conntrack.NewConntrackClient(conntrackMap, enableIPv6)
	log().Info("Initialized Conntrack client")

	if enablePolicyEventLogs {
		log().Info(scopeMsg)
		// Export the kernel's failed-DENY-write counter. Read only at /metrics
		// scrape time on the existing controller-runtime registry; no new
		// listener.
		registerRingbufDropMetrics(dropCountMap)
		err = events.ConfigurePolicyEventsLogging(enableCloudWatchLogs, eventBufferFD, enableIPv6, policyEventsDenyOnly)
		if err != nil {
			log().Errorf("unable to initialize event buffer for Policy event exiting..error: %v", err)
			sdkAPIErr.WithLabelValues("ConfigurePolicyEventsLogging").Inc()
			return nil, err
		}
		log().Info("Configured event logging")
	} else {
		log().Info("Disabled event logging")
	}

	// Start Conntrack routines
	duration := time.Duration(conntrackTTL) * time.Second
	halfDuration := duration / 2
	if enableIPv6 {
		go wait.Forever(ebpfClient.conntrackClient.Cleanupv6ConntrackMap, halfDuration)
	} else {
		go wait.Forever(ebpfClient.conntrackClient.CleanupConntrackMap, halfDuration)
	}

	// Load ipam.json data only when multi-NIC is enabled for interface counts
	if ebpfClient.isMultiNICEnabled {
		err = ebpfClient.loadIPAMDataFromFile(IPAM_JSON_PATH)
		if err != nil {
			log().Errorf("Failed to load IPAM data: %v", err)
			return nil, err
		}
	}

	// Initializes prometheus metrics
	prometheusRegister()
	ebpfClient.startDeletedPodsCleanupRoutine(ctx)

	log().Info("BPF Client initialization done")
	return ebpfClient, nil
}

var _ BpfClient = (*bpfClient)(nil)

type bpfClient struct {
	// Stores eBPF Ingress and Egress context per policyEndpoint resource
	policyEndpointeBPFContext *sync.Map
	// Stores the Ingress eBPF Prog FD per pod
	ingressPodToProgMap *sync.Map
	// Stores the Egress eBPF Prog FD per pod
	egressPodToProgMap *sync.Map
	// Stores info on the global maps the agent creates
	globalMaps *sync.Map
	// Ingress eBPF probe binary: the ct-deny or the regular one, chosen once in
	// NewBpfClient (see chooseIngressBinary) and not changed afterwards
	ingressBinary string
	// Global maps chooseIngressBinary recovered for the ct-deny probe. Their
	// FDs are in the SDK's map cache, so recoverBPFState reuses them instead
	// of recovering the maps again, and they are only closed once the events
	// binary has replaced them in the cache. Only used during NewBpfClient.
	probeGlobalMaps map[string]goebpfmaps.BpfMap
	// Egress eBPF probe binary
	egressBinary string
	// host IP Mask - will be initialized based on the IP family
	hostMask string
	// Conntrack client instance
	conntrackClient conntrack.ConntrackClient
	// eBPF SDK Client
	bpfSDKClient goelf.BpfSDKClient
	// eBPF TC Client
	bpfTCClient tc.BpfTc
	// Stores the Ingress eBPF Prog FD to pods mapping
	ingressProgToPodsMap *sync.Map
	// Stores the Egress eBPF Prog FD to pods mapping
	egressProgToPodsMap *sync.Map
	// Serializes changes to a podIdentifier's BPFContext, its shadow maps and the
	// kernel maps behind them. Not re-entrant: methods that take it must not call
	// each other while holding it. recoverBPFState and the attach helpers called by
	// ReAttachEbpfProbes run without it, before the RPC server and controllers start.
	podIdentifierLocks keyedMutex
	// This is only updated and used for probe binary updates during initialization
	interfaceNametoIngressPinPath map[string]string
	// This is only updated and used for probe binary updates during initialization
	interfaceNametoEgressPinPath map[string]string
	// network policy mode
	networkPolicyMode string
	// per podIdentifier and pod-state key policy generation
	podPolicyGenerations sync.Map
	// multi nic enabled flag
	isMultiNICEnabled bool
	// maps pod namespaced name to interface count
	// This is loaded once at startup and will not be up to date on new pod info
	podNameToInterfaceCount *sync.Map
	// FirewallRuleProcessor is used to convert firewall rules into ebpf Map content
	fwRuleProcessor *fwrp.FirewallRuleProcessor
	// This is in-memory map backed by ingressBpfMap (key: podIdentifier, value: InMemoryBpfMap pointer)
	ingressInMemoryMap *sync.Map
	// This is in-memory map backed by egressBpfMap (key: podIdentifier, value: InMemoryBpfMap pointer)
	egressInMemoryMap *sync.Map
	// Mirrors egress policy rules into the ingress program's egress map for reverse-flow rechecks.
	ingressProgramEgressInMemoryMap *sync.Map
	// Mirrors ingress policy rules into the egress program's ingress map for reverse-flow rechecks.
	egressProgramIngressInMemoryMap *sync.Map
	// This is in-memory map backed by clusterPolicyIngressBpfMap (key: podIdentifier, value: InMemoryBpfMap pointer)
	clusterPolicyIngressInMemoryMap *sync.Map
	// This is in-memory map backed by clusterPolicyEgressBpfMap (key: podIdentifier, value: InMemoryBpfMap pointer)
	clusterPolicyEgressInMemoryMap *sync.Map
	// Mirrors cluster egress rules into the ingress program's cluster egress map.
	clusterPolicyIngressProgramEgressInMemoryMap *sync.Map
	// Mirrors cluster ingress rules into the egress program's cluster ingress map.
	clusterPolicyEgressProgramIngressInMemoryMap *sync.Map
	// This is in-memory map to track recently deleted pods (key: podNamespacedName, value: time added to map)
	deletedPods *sync.Map
}

// resolveGlobalMap prefers the map from a fresh events-binary load, else the
// one recoverBPFState stored under pinPath. A stored value that is not a
// goebpfmaps.BpfMap is treated as not found.
func (l *bpfClient) resolveGlobalMap(fresh goebpfmaps.BpfMap, freshOK bool, pinPath string) (goebpfmaps.BpfMap, bool) {
	if freshOK {
		return fresh, true
	}
	if l.globalMaps == nil {
		return goebpfmaps.BpfMap{}, false
	}
	v, ok := l.globalMaps.Load(pinPath)
	if !ok {
		return goebpfmaps.BpfMap{}, false
	}
	m, ok := v.(goebpfmaps.BpfMap)
	return m, ok
}

func checkAndUpdateBPFBinaries(bpfTCClient tc.BpfTc, bpfBinaries []string, hostBinaryPath string) (bool, bool, bool, error) {
	updateIngressProbe, updateEgressProbe, updateEventsProbe := false, false, false

	for _, bpfProbe := range bpfBinaries {
		if bpfProbe == EKS_CLI_BINARY || bpfProbe == EKS_V6_CLI_BINARY {
			continue
		}

		log().Infof("Validating Probe: %s", bpfProbe)
		if binaryChanged(bpfProbe, hostBinaryPath) {
			if bpfProbe == EVENTS_BINARY || bpfProbe == EVENTS_V6_BINARY {
				// Ingress and Egress probes refer to Conntrack and Policy Events maps defined in
				// events binary. So, if the events binary changes, we will need to update all the existing
				// probes in the local node
				updateEventsProbe, updateIngressProbe, updateEgressProbe = true, true, true
				log().Info("change detected in event probe binaries..")
				break
			}
			if bpfProbe == TC_INGRESS_BINARY || bpfProbe == TC_V6_INGRESS_BINARY ||
				bpfProbe == TC_INGRESS_CT_DENY_BINARY || bpfProbe == TC_V6_INGRESS_CT_DENY_BINARY {
				log().Info("change detected in ingress probe binaries.. ")
				updateIngressProbe = true
			}
			if bpfProbe == TC_EGRESS_BINARY || bpfProbe == TC_V6_EGRESS_BINARY {
				log().Info("change detected in egress probe binaries..")
				updateEgressProbe = true
			}
		}
	}
	return updateIngressProbe, updateEgressProbe, updateEventsProbe, nil
}

// binaryChanged reports whether binary differs from its copy on the host,
// which is the one the programs and maps already on the node came from. A
// missing copy, as on a first start, counts as a change. The ct-deny ingress
// binaries are installed under the regular ingress binary's name, so a switch
// between the variants shows up as a change.
func binaryChanged(binary, hostBinaryPath string) bool {
	current, err := os.ReadFile(binary)
	if err != nil {
		// Not expected: the image ships every binary. No early return: an
		// unreadable copy compares as empty, as the agent has always treated it,
		// so a node keeps running on its recovered state.
		log().Errorf("error opening Probe: %s error: %v", binary, err)
	}
	existingPath := hostBinaryPath + cp.HostBinaryName(binary)
	existing, err := os.ReadFile(existingPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Expected on a node's first start, or for a binary new in this version.
		// A missing copy compares as changed, so the binary is loaded and installed.
		log().Infof("No host copy of %s yet", binary)
	case err != nil:
		log().Errorf("error opening Probe: %s error: %v", existingPath, err)
	}
	log().Info("comparing new and existing probes ...")
	return !cmp.Equal(current, existing)
}

// tcSharedMapsPinned reports whether both shared maps are pinned. If not,
// loadTCSharedMaps creates both again.
func tcSharedMapsPinned() bool {
	for _, pinPath := range []string{TC_CONFIG_MAP_PIN_PATH, TCP_RESET_PENDING_MAP_PIN_PATH, POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH} {
		if _, err := os.Stat(pinPath); err != nil {
			return false
		}
	}
	return true
}

func (l *bpfClient) recoverBPFState(bpfTCClient tc.BpfTc, eBPFSDKClient goelf.BpfSDKClient, policyEndpointeBPFContext *sync.Map, globalMaps *sync.Map, updateIngressProbe,
	updateEgressProbe, updateEventsProbe bool) (bool, bool, int, map[string]string, map[string]string, error) {
	isConntrackMapPresent, isPolicyEventsMapPresent := false, false
	eventsMapFD := 0
	var interfaceNametoIngressPinPath = make(map[string]string)
	var interfaceNametoEgressPinPath = make(map[string]string)

	// Rename legacy "-" separator pin files to the new "_" format using
	// VPC CNI's local pod inventory. Runs once per node, guarded by
	// formatV2MarkerPath.
	if err := migrateLegacyPinsFromCNIState(
		utils.BPF_PROGRAMS_PIN_PATH_DIRECTORY,
		utils.BPF_MAPS_PIN_PATH_DIRECTORY,
		cniIpamStatePath,
		formatV2MarkerPath,
	); err != nil {
		log().Errorf("legacy pin migration failed (non-fatal): %v", err)
	}

	// Recover global maps (Conntrack and Events) if there is no need to update
	// events binary
	if !updateEventsProbe {
		recoveredGlobalMaps, err := l.probeGlobalMaps, error(nil)
		if recoveredGlobalMaps == nil {
			recoveredGlobalMaps, err = eBPFSDKClient.RecoverGlobalMaps()
		}
		if err != nil {
			log().Errorf("failed to recover global maps %v", err)
			sdkAPIErr.WithLabelValues("RecoverGlobalMaps").Inc()
			return isConntrackMapPresent, isPolicyEventsMapPresent, eventsMapFD, interfaceNametoIngressPinPath, interfaceNametoEgressPinPath, nil
		}
		log().Infof("Total no of  global maps recovered count: %d", len(recoveredGlobalMaps))
		for globalMapName, globalMap := range recoveredGlobalMaps {
			log().Infof("Global Map.. Name: %s, updateEventsProbe: %v", globalMapName, updateEventsProbe)
			if globalMapName == CONNTRACK_MAP_PIN_PATH {
				log().Info("Conntrack Map is already present on the node")
				isConntrackMapPresent = true
				globalMaps.Store(globalMapName, globalMap)
			}
			if globalMapName == POLICY_EVENTS_MAP_PIN_PATH {
				isPolicyEventsMapPresent = true
				eventsMapFD = int(globalMap.MapFD)
				log().Infof("Policy event Map is already present on the node Recovered FD: %d", eventsMapFD)
			}
			if globalMapName == POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH {
				// Store so the DENY drop counter can be exported on warm restart.
				globalMaps.Store(globalMapName, globalMap)
				log().Info("Policy events drop count map recovered")
			}
			// Kept so loadTCSharedMaps can reuse them: the programs pods
			// already run reference these maps, not new copies.
			if globalMapName == TC_CONFIG_MAP_PIN_PATH || globalMapName == TCP_RESET_PENDING_MAP_PIN_PATH {
				globalMaps.Store(globalMapName, globalMap)
			}
		}
	}

	// If no updates required to probes, Recover BPF Programs and Maps from BPF_FS. We only aim to recover programs and maps
	// created by aws-network-policy-agent (Located under /sys/fs/bpf/globals/aws)
	if !updateIngressProbe || !updateEgressProbe {
		bpfState, err := eBPFSDKClient.RecoverAllBpfProgramsAndMaps()
		if err != nil {
			//Log it and move on. We will overwrite and recreate the maps/programs
			log().Errorf("BPF State Recovery failed error: %v", err)
			sdkAPIErr.WithLabelValues("RecoverAllBpfProgramAndMaps").Inc()
		}

		log().Infof("Number of probes/maps recovered - count: %d", len(bpfState))
		for pinPath, bpfEntry := range bpfState {
			podIdentifier, direction := utils.GetPodIdentifierFromBPFPinPath(pinPath)
			log().Infof("Recovered program Identifier: Pin Path: %s PodIdentifier: %s direction: %s", pinPath, podIdentifier, direction)
			var peBPFContext BPFContext
			value, ok := policyEndpointeBPFContext.Load(podIdentifier)
			if ok {
				peBPFContext = value.(BPFContext)
			}
			if direction == "ingress" && !updateIngressProbe {
				peBPFContext.ingressPgmInfo = bpfEntry
				ingressVal, found := bpfEntry.Maps[utils.TC_INGRESS_MAP]
				if found {
					log().Infof("found ingress ebpf map for %v, map %+v", podIdentifier, ingressVal)

					_, ok := l.ingressInMemoryMap.Load(podIdentifier)
					if !ok {
						inMemMap, err := NewInMemoryBpfMap(&ingressVal)
						if err != nil {
							log().Errorf("got err for ingress in-mem map for %v, err %v", podIdentifier, err)
							sdkAPIErr.WithLabelValues("recoverBPFState-ingress").Inc()
						} else {
							l.ingressInMemoryMap.Store(podIdentifier, inMemMap)
							log().Infof("ingress map for %v loaded successfully", podIdentifier)
						}
					}
				}
				cpIngressVal, found := bpfEntry.Maps[utils.TC_CLUSTER_POLICY_INGRESS_MAP]
				if found {
					log().Infof("found cluster policy ingress ebpf map for %v, map %+v", podIdentifier, cpIngressVal)

					_, ok := l.clusterPolicyIngressInMemoryMap.Load(podIdentifier)
					if !ok {
						inMemMap, err := NewInMemoryBpfMap(&cpIngressVal)
						if err != nil {
							log().Errorf("got err for cluster policy ingress in-mem map for %v, err %v", podIdentifier, err)
							sdkAPIErr.WithLabelValues("recoverBPFState-cluster-ingress").Inc()
						} else {
							l.clusterPolicyIngressInMemoryMap.Store(podIdentifier, inMemMap)
							log().Infof("cluster policy ingress map for %v loaded successfully", podIdentifier)
						}
					}
				}
			} else if direction == "egress" && !updateEgressProbe {
				peBPFContext.egressPgmInfo = bpfEntry
				egressVal, found := bpfEntry.Maps[utils.TC_EGRESS_MAP]
				if found {
					log().Infof("found egress ebpf map for %v, map %+v", podIdentifier, egressVal)

					_, ok := l.egressInMemoryMap.Load(podIdentifier)
					if !ok {
						inMemMap, err := NewInMemoryBpfMap(&egressVal)
						if err != nil {
							log().Errorf("got err for egress in-mem map for %v, err %v", podIdentifier, err)
							sdkAPIErr.WithLabelValues("recoverBPFState-egress").Inc()
						} else {
							l.egressInMemoryMap.Store(podIdentifier, inMemMap)
							log().Infof("egress map for %v loaded successfully", podIdentifier)
						}
					}
				}
				cpEgressVal, found := bpfEntry.Maps[utils.TC_CLUSTER_POLICY_EGRESS_MAP]
				if found {
					log().Infof("found cluster policy egress ebpf map for %v, map %+v", podIdentifier, cpEgressVal)

					_, ok := l.clusterPolicyEgressInMemoryMap.Load(podIdentifier)
					if !ok {
						inMemMap, err := NewInMemoryBpfMap(&cpEgressVal)
						if err != nil {
							log().Errorf("got err for cluster policy egress in-mem map for %v, err %v", podIdentifier, err)
							sdkAPIErr.WithLabelValues("recoverBPFState-cluster-egress").Inc()
						} else {
							l.clusterPolicyEgressInMemoryMap.Store(podIdentifier, inMemMap)
							log().Infof("cluster policy egress map for %v loaded successfully", podIdentifier)
						}
					}
				}
			}
			policyEndpointeBPFContext.Store(podIdentifier, peBPFContext)
		}
	}

	//If update required, cleanup probes and gather data to re attach probes with new programs
	if updateIngressProbe || updateEgressProbe {
		// Get all loaded programs and maps
		bpfState, err := eBPFSDKClient.GetAllBpfProgramsAndMaps()
		if err != nil {
			log().Errorf("GetAllBpfProgramsAndMaps failed %v", err)
			sdkAPIErr.WithLabelValues("GetAllBpfProgramsAndMaps").Inc()
			return isConntrackMapPresent, isPolicyEventsMapPresent, eventsMapFD, interfaceNametoIngressPinPath, interfaceNametoEgressPinPath, err
		}
		log().Infof("GetAllBpfProgramsAndMaps returned %d", len(bpfState))
		progIdToPinPath := make(map[int]string)
		for pinPath, bpfData := range bpfState {
			progId := bpfData.Program.ProgID
			if progId > 0 {
				progIdToPinPath[progId] = pinPath
			}
		}

		// Get attached progIds
		interfaceToIngressProgIds, interfaceToEgressProgIds, err := bpfTCClient.GetAllAttachedProgIds()
		log().Infof("Got attached ingressprogIds: %d, egressprogIds: %d", len(interfaceToIngressProgIds), len(interfaceToEgressProgIds))

		//cleanup all existing filters
		cleanupErr := bpfTCClient.CleanupQdiscs(updateIngressProbe, updateEgressProbe)
		if cleanupErr != nil {
			// log the error and continue. Attaching new probes will cleanup the old ones
			log().Errorf("Probe cleanup failed error: %v", cleanupErr)
			sdkAPIErr.WithLabelValues("CleanupQdiscs").Inc()
		}

		for interfaceName, existingIngressProgId := range interfaceToIngressProgIds {
			pinPath, ok := progIdToPinPath[existingIngressProgId]
			if ok && updateIngressProbe {
				interfaceNametoIngressPinPath[interfaceName] = pinPath
			}
		}
		for interfaceName, existingEgressProgId := range interfaceToEgressProgIds {
			pinPath, ok := progIdToPinPath[existingEgressProgId]
			if ok && updateEgressProbe {
				interfaceNametoEgressPinPath[interfaceName] = pinPath
			}
		}
		log().Info("Collected all data for reattaching probes")
	}

	return isConntrackMapPresent, isPolicyEventsMapPresent, eventsMapFD, interfaceNametoIngressPinPath, interfaceNametoEgressPinPath, nil
}

func (l *bpfClient) ReAttachEbpfProbes() error {
	state := DEFAULT_ALLOW
	if utils.IsStrictMode(l.networkPolicyMode) {
		state = DEFAULT_DENY
	}

	// The ClusterNetworkPolicy tier is only ever POLICIES_APPLIED (a CNP applied) or DEFAULT_ALLOW (no CNP), it is never DEFAULT_DENY (even in strict mode).
	// Thus: Seed the cluster-policy pod-state key with DEFAULT_ALLOW.
	cpState := DEFAULT_ALLOW
	recoveredPodIdentifiers := make(map[string]struct{})

	for interfaceName, pinPath := range l.interfaceNametoIngressPinPath {
		podIdentifier, _ := utils.GetPodIdentifierFromBPFPinPath(pinPath)
		recoveredPodIdentifiers[podIdentifier] = struct{}{}
		log().Infof("ReattachEbpfProbes attaching ingress for %s interface %s", podIdentifier, interfaceName)
		_, loaded, err := l.attachIngressBPFProbe(interfaceName, podIdentifier)
		if err != nil {
			log().Errorf("Failed to Attach Ingress TC probe for interface: %s podIdentifier: %s error: %v", interfaceName, podIdentifier, err)
			sdkAPIErr.WithLabelValues("attachIngressBPFProbe").Inc()
			if loaded {
				l.unloadBPFProgram(podIdentifier, "ingress")
				continue
			}
		}

	}

	for interfaceName, pinPath := range l.interfaceNametoEgressPinPath {
		podIdentifier, _ := utils.GetPodIdentifierFromBPFPinPath(pinPath)
		recoveredPodIdentifiers[podIdentifier] = struct{}{}
		log().Infof("ReattachEbpfProbes attaching egress for %s interface %s", podIdentifier, interfaceName)
		_, loaded, err := l.attachEgressBPFProbe(interfaceName, podIdentifier)
		if err != nil {
			log().Errorf("Failed to Attach Egress TC probe for interface: %s podIdentifier %s error: %v", interfaceName, podIdentifier, err)
			sdkAPIErr.WithLabelValues("attachEgressBPFProbe").Inc()
			if loaded {
				l.unloadBPFProgram(podIdentifier, "egress")
				continue
			}
		}
	}
	for podIdentifier := range recoveredPodIdentifiers {
		if !l.HasBPFContext(podIdentifier) {
			continue
		}
		log().Infof("Updating recovered pod_state maps for podIdentifier: %s, networkPolicyMode: %s", podIdentifier, l.networkPolicyMode)
		if err := l.UpdatePodStateEbpfMaps(podIdentifier, POD_STATE_MAP_KEY, state, state, true, true); err != nil {
			log().Errorf("Map update(s) failed for podIdentifier %s error: %v", podIdentifier, err)
		}
		if err := l.UpdatePodStateEbpfMaps(podIdentifier, CLUSTER_POLICY_POD_STATE_MAP_KEY, cpState, cpState, true, true); err != nil {
			log().Errorf("Map update(s) failed for podIdentifier %s error: %v", podIdentifier, err)
		}
	}
	return nil
}

func (l *bpfClient) GetNetworkPolicyMode() string {
	return l.networkPolicyMode
}

// loadIPAMDataFromFile reads IPAM JSON file from specified path and caches pod to interface count mapping
func (l *bpfClient) loadIPAMDataFromFile(filePath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read ipam.json file: %v", err)
	}

	var checkpointData datastore.CheckpointData
	if err := json.Unmarshal(data, &checkpointData); err != nil {
		return fmt.Errorf("failed to parse ipam.json: %v", err)
	}

	// Store interface count per pod from IPAM data
	for _, entry := range checkpointData.Allocations {
		// Skip entries with missing pod information
		if entry.Metadata.K8SPodName == "" || entry.Metadata.K8SPodNamespace == "" {
			continue
		}

		podNamespacedName := utils.GetPodNamespacedName(entry.Metadata.K8SPodName, entry.Metadata.K8SPodNamespace)
		if entry.Metadata.InterfacesCount > 0 {
			l.podNameToInterfaceCount.Store(podNamespacedName, entry.Metadata.InterfacesCount)
			log().Debugf("Cached interface count for pod %s: %d", podNamespacedName, entry.Metadata.InterfacesCount)
		}
	}

	log().Infof("Loaded IPAM data from %d allocations", len(checkpointData.Allocations))
	return nil
}

// getInterfaceCountFromBackupFile attempts to read interface count from ipam.json loaded in podNameToInterfaceCount cache
func (l *bpfClient) getInterfaceCountFromBackupFile(pod types.NamespacedName, podIdentifier string) (int, error) {
	podNamespacedName := utils.GetPodNamespacedName(pod.Name, pod.Namespace)
	if count, ok := l.podNameToInterfaceCount.Load(podNamespacedName); ok {
		return count.(int), nil
	}
	return 0, errors.New("interface count not found in podNameToInterfaceCount cache")
}

// getInterfaceCountForPod determines the number of interfaces for a pod
// Returns the interface count or an error if it cannot be determined
func (l *bpfClient) getInterfaceCountForPod(pod types.NamespacedName, podIdentifier string, providedCount int) (int, error) {
	// If interface count is provided (from RPC call), use it
	if providedCount > 0 {
		return providedCount, nil
	}

	// If multi-NIC is not enabled, default to 1 interface
	if !l.isMultiNICEnabled {
		return INTERFACE_COUNT_DEFAULT, nil
	}

	// Multi-NIC is enabled but we don't have interface count
	// Try to get interface count from podNameToInterfaceCount cache
	backupInterfaceCount, err := l.getInterfaceCountFromBackupFile(pod, podIdentifier)
	if err == nil && backupInterfaceCount > 0 {
		log().Infof("Found interface count %d from cache for pod %s", backupInterfaceCount, pod.Name)
		return backupInterfaceCount, nil
	}

	// No interface count available and multi-NIC enabled - skip attachment
	return 0, fmt.Errorf("%w: multiNIC enabled and interface count is unknown", ErrProbeAttachSkipped)
}

func (l *bpfClient) AttacheBPFProbes(pod types.NamespacedName, podIdentifier string, numInterfaces int, podConfirmedLive bool) (_ bool, err error) {
	var ingressProgFD int
	var egressProgFD int

	podNamespacedName := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	// Reconcilers skip pods already known to be deleted without waiting for the
	// lock, which a CNI ADD for the pod's replacement may hold while loading programs.
	if !podConfirmedLive {
		if _, deleted := l.deletedPods.Load(podNamespacedName); deleted {
			log().Debugf("ignoring attaching ebpf probe to pod %s in namespace %s with pod identifier %s as it is already deleted", pod.Name, pod.Namespace, podIdentifier)
			return false, nil
		}
	}

	// Two go routines can try to attach the probes at the same time
	// Locking will help updating all the datastructures correctly
	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)
	log().Debugf("Got the podIdentifierLock for Pod: %s, Namespace: %s, PodIdentifier: %s", pod.Name, pod.Namespace, podIdentifier)

	// Checked again under the lock, so a CNI DEL in progress for this pod finishes
	// first. A CNI ADD clears a marker left by an earlier pod of the same name.
	if podConfirmedLive {
		l.deletedPods.Delete(podNamespacedName)
	} else if _, deleted := l.deletedPods.Load(podNamespacedName); deleted {
		log().Debugf("ignoring attaching ebpf probe to pod %s in namespace %s with pod identifier %s as it is already deleted", pod.Name, pod.Namespace, podIdentifier)
		return false, nil
	}
	firstPodInPodIdentifier := l.isFirstPodInPodIdentifierLocked(podIdentifier)

	// Unload the programs this call loaded if the attach fails, so their pins
	// don't outlive the pod. Programs loaded earlier may be in use by other pods.
	var loadedDirections []string
	defer func() {
		if err != nil {
			for _, direction := range loadedDirections {
				l.unloadBPFProgram(podIdentifier, direction)
			}
		}
	}()

	// Check if an eBPF probe is already attached on both ingress and egress direction(s) for this pod.
	// If yes, then skip probe attach flow for this pod.
	isIngressProbeAttached, isEgressProbeAttached := l.isEBPFProbeAttached(pod.Name, pod.Namespace)
	if isIngressProbeAttached && isEgressProbeAttached {
		return firstPodInPodIdentifier, nil
	}

	// Determine the actual number of interfaces to attach probes to
	actualInterfaceCount, err := l.getInterfaceCountForPod(pod, podIdentifier, numInterfaces)
	if err != nil {
		return false, err
	}

	hostVethNames := make([]string, actualInterfaceCount)
	for index := range hostVethNames {
		// We attach the TC probes to the hostVeth interfaces of the pod. Derive the hostVeth name from the Name and Namespace of the Pod.
		// Note: The below naming convention is tied to VPC CNI and isn't meant to be generic
		hostVethNames[index], err = utils.GetHostVethName(pod.Name, pod.Namespace, index, []string{POD_VETH_PREFIX, BRANCH_ENI_VETH_PREFIX})
		if err != nil {
			// A multiple-prefix match is not a missing pod, so the error matters here.
			log().Warnf("Failed to attach ebpf probes for pod %s in namespace %s. Pod might have been deleted: %v", pod.Name, pod.Namespace, err)
			return false, err
		}
	}

	// Load every program this pod still needs before attaching any, so a failed
	// load leaves the pod's veths as they were.
	for _, direction := range []string{"ingress", "egress"} {
		if (direction == "ingress" && isIngressProbeAttached) || (direction == "egress" && isEgressProbeAttached) {
			continue
		}
		var loaded bool
		_, loaded, err = l.ensureBPFProgram(podIdentifier, direction)
		if err != nil {
			log().Errorf("Failed to load %s program for pod: %s in namespace %s error: %v", direction, pod.Name, pod.Namespace, err)
			return false, err
		}
		if loaded {
			loadedDirections = append(loadedDirections, direction)
		}
	}

	for index, hostVethName := range hostVethNames {
		log().Infof("AttacheBPFProbes for pod %s in namespace %s with hostVethName %s at interface %d", pod.Name, pod.Namespace, hostVethName, index)

		if !isIngressProbeAttached {
			start := time.Now()
			ingressProgFD, _, err = l.attachIngressBPFProbe(hostVethName, podIdentifier)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("attachIngressBPFProbe", fmt.Sprint(err != nil)).Observe(duration)
			if err != nil {
				log().Errorf("Failed to Attach Ingress TC probe for pod: %s in namespace %s at interface %d error: %v", pod.Name, pod.Namespace, index, err)
				sdkAPIErr.WithLabelValues("attachIngressBPFProbe").Inc()
				return false, err
			}
			log().Infof("Successfully attached Ingress TC probe for pod: %s in namespace %s at interface %d", pod.Name, pod.Namespace, index)
		}

		if !isEgressProbeAttached {
			start := time.Now()
			egressProgFD, _, err = l.attachEgressBPFProbe(hostVethName, podIdentifier)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("attachEgressBPFProbe", fmt.Sprint(err != nil)).Observe(duration)
			if err != nil {
				log().Errorf("Failed to Attach Egress TC probe for pod: %s in namespace %s at interface %d error: %v", pod.Name, pod.Namespace, index, err)
				sdkAPIErr.WithLabelValues("attachEgressBPFProbe").Inc()
				return false, err
			}
			log().Infof("Successfully attached Egress TC probe for pod: %s in namespace %s at interface %d", pod.Name, pod.Namespace, index)
		}
	}
	if !isIngressProbeAttached {
		l.ingressPodToProgMap.Store(podNamespacedName, ingressProgFD)
		currentPodSet, _ := l.ingressProgToPodsMap.LoadOrStore(ingressProgFD, make(map[string]struct{}))
		currentPodSet.(map[string]struct{})[podNamespacedName] = struct{}{}
	}

	if !isEgressProbeAttached {
		l.egressPodToProgMap.Store(podNamespacedName, egressProgFD)
		currentPodSet, _ := l.egressProgToPodsMap.LoadOrStore(egressProgFD, make(map[string]struct{}))
		currentPodSet.(map[string]struct{})[podNamespacedName] = struct{}{}
	}
	return firstPodInPodIdentifier, nil
}

// ensureBPFProgram loads podIdentifier's program for direction unless its context
// already has one, which pods of the same identifier share. loaded reports
// whether it did.
func (l *bpfClient) ensureBPFProgram(podIdentifier string, direction string) (progFD int, loaded bool, err error) {
	var peBPFContext BPFContext
	if value, ok := l.policyEndpointeBPFContext.Load(podIdentifier); ok {
		peBPFContext = value.(BPFContext)
	}
	pgmInfo, binary := &peBPFContext.ingressPgmInfo, l.ingressBinary
	if direction == "egress" {
		pgmInfo, binary = &peBPFContext.egressPgmInfo, l.egressBinary
	}
	if pgmInfo.Program.ProgFD != 0 {
		log().Debugf("Found an existing instance, let's derive the %s context..", direction)
		return pgmInfo.Program.ProgFD, false, nil
	}
	progInfo, progFD, err := l.loadBPFProgram(binary, direction, podIdentifier)
	if err != nil {
		return 0, false, err
	}
	*pgmInfo = progInfo[utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)]
	l.policyEndpointeBPFContext.Store(podIdentifier, peBPFContext)
	return progFD, true, nil
}

// loaded reports whether this call loaded the program, even if the attach then failed.
func (l *bpfClient) attachIngressBPFProbe(hostVethName string, podIdentifier string) (progFD int, loaded bool, err error) {
	progFD, loaded, err = l.ensureBPFProgram(podIdentifier, "ingress")
	if err != nil {
		return 0, false, err
	}

	log().Infof("Attempting to do an Ingress Attach with progFD: %d", progFD)
	// Replace creates the filter, or swaps the program of the one still on the
	// hook after a restart or a rolled-back attach, so the hook is never empty.
	err = l.bpfTCClient.TCEgressReplace(hostVethName, progFD, utils.TC_INGRESS_PROG)
	if err != nil {
		log().Errorf("Ingress Attach failed %v", err)
		return 0, loaded, err
	}
	return progFD, loaded, nil
}

// loaded reports whether this call loaded the program, even if the attach then failed.
func (l *bpfClient) attachEgressBPFProbe(hostVethName string, podIdentifier string) (progFD int, loaded bool, err error) {
	progFD, loaded, err = l.ensureBPFProgram(podIdentifier, "egress")
	if err != nil {
		return 0, false, err
	}

	log().Infof("Attempting to do an Egress Attach with progFD: %d", progFD)
	// See attachIngressBPFProbe.
	err = l.bpfTCClient.TCIngressReplace(hostVethName, progFD, utils.TC_EGRESS_PROG)
	if err != nil {
		log().Errorf("Egress Attach failed %v", err)
		return 0, loaded, err
	}

	return progFD, loaded, nil
}

// HasBPFContext reports whether an eBPF context is currently registered for the given
// podIdentifier. The context is created when probes are attached and removed once the last
// pod of the identifier leaves the node, so callers can use this to skip map updates that
// would otherwise fail with "no bpf context registered".
func (l *bpfClient) HasBPFContext(podIdentifier string) bool {
	_, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	return ok
}

func (l *bpfClient) DeleteBPFProbes(pod types.NamespacedName, podIdentifier string) error {
	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)
	log().Debugf("Got the podIdentifierLock for Pod: %s Namespace: %s PodIdentifier: %s", pod.Name, pod.Namespace, podIdentifier)

	isProgFdShared, err := l.isProgFdShared(pod.Name, pod.Namespace)
	l.deletePodFromIngressProgPodCaches(pod.Name, pod.Namespace)
	l.deletePodFromEgressProgPodCaches(pod.Name, pod.Namespace)
	l.deletedPods.Store(utils.GetPodNamespacedName(pod.Name, pod.Namespace), time.Now())

	if err == nil && !isProgFdShared {
		err := l.deleteBPFProbes(podIdentifier)
		if err != nil {
			log().Errorf("BPF programs and Maps delete failed for podIdentifier: %s, error: %v", podIdentifier, err)
			return err
		}
	}
	return nil
}

func (l *bpfClient) deleteBPFProbes(podIdentifier string) error {
	start := time.Now()
	err := l.deleteBPFProgramAndMaps(podIdentifier, "ingress")
	duration := msSince(start)
	sdkAPILatency.WithLabelValues("deleteBPFProgramAndMaps", fmt.Sprint(err != nil)).Observe(duration)
	if err != nil {
		log().Errorf("Error while deleting Ingress BPF Probe for podIdentifier: %s error: %v", podIdentifier, err)
		sdkAPIErr.WithLabelValues("deleteBPFProgramAndMaps").Inc()
	}

	start = time.Now()
	err = l.deleteBPFProgramAndMaps(podIdentifier, "egress")
	duration = msSince(start)
	sdkAPILatency.WithLabelValues("deleteBPFProgramAndMaps", fmt.Sprint(err != nil)).Observe(duration)
	if err != nil {
		log().Errorf("Error while deleting Egress BPF Probe for podIdentifier: %s error: %v", podIdentifier, err)
		sdkAPIErr.WithLabelValues("deleteBPFProgramAndMaps").Inc()
	}

	l.ingressInMemoryMap.Delete(podIdentifier)
	l.egressInMemoryMap.Delete(podIdentifier)
	l.ingressProgramEgressInMemoryMap.Delete(podIdentifier)
	l.egressProgramIngressInMemoryMap.Delete(podIdentifier)
	l.clusterPolicyIngressInMemoryMap.Delete(podIdentifier)
	l.clusterPolicyEgressInMemoryMap.Delete(podIdentifier)
	l.clusterPolicyIngressProgramEgressInMemoryMap.Delete(podIdentifier)
	l.clusterPolicyEgressProgramIngressInMemoryMap.Delete(podIdentifier)
	l.policyEndpointeBPFContext.Delete(podIdentifier)
	for _, key := range []int{POD_STATE_MAP_KEY, CLUSTER_POLICY_POD_STATE_MAP_KEY} {
		l.podPolicyGenerations.Delete(podStateGenerationKey{podIdentifier: podIdentifier, key: key})
	}
	return nil
}

func (l *bpfClient) deleteBPFProgramAndMaps(podIdentifier string, direction string) error {
	var peBPFContext BPFContext
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if ok {
		peBPFContext = value.(BPFContext)
	}

	pgmPinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)
	pgmInfo := peBPFContext.ingressPgmInfo
	if direction == "egress" {
		pgmInfo = peBPFContext.egressPgmInfo
	}

	log().Infof("Deleting: Program: %s", pgmPinPath)

	var errs []error
	if pgmInfo.Program.ProgFD != 0 {
		log().Infof("Found the Program and Maps to delete for pod %s direction %s", podIdentifier, direction)
		err := unpinProgram(&pgmInfo.Program, pgmPinPath)
		if err != nil {
			log().Errorf("Failed to delete the Program: %v", err)
			errs = append(errs, err)
			closeAfterFailedUnpin(pgmInfo.Program.ProgFD)
		}
		for _, name := range utils.NamespacedBPFMapsForDirection(direction) {
			m := pgmInfo.Maps[name]
			pinPath := utils.GetBPFMapPinPath(podIdentifier, name)
			if err := unpinMap(&m, pinPath); err != nil {
				log().Errorf("Failed to delete map %s: %v", name, err)
				errs = append(errs, err)
				closeAfterFailedUnpin(int(m.MapFD))
			}
		}
	}
	return errors.Join(errs...)
}

// ingressBinaries returns the regular and the ct-deny ingress binary for the
// IP family.
func ingressBinaries(enableIPv6 bool) (string, string) {
	if enableIPv6 {
		return TC_V6_INGRESS_BINARY, TC_V6_INGRESS_CT_DENY_BINARY
	}
	return TC_INGRESS_BINARY, TC_INGRESS_CT_DENY_BINARY
}

// globalMapsPinPrefix is the pin prefix of node-wide maps. The SDK treats a
// map as node-wide by its name, and pins it as <prefix>_<name>.
const globalMapsPinPrefix = "global"

// ctDenyProbePinPrefix is the pin prefix the ct-deny probe loads under. It
// can't match a pod's pins, including the "name-namespace" ones of agents
// before v1.4.0: pod names and namespaces are lowercase (RFC 1123), and pod
// identifiers only add "-", "@" and "_" (utils.GetPodIdentifier). It has no
// "_": the SDK takes a pin name's prefix to be everything before the first "_",
// and would treat the probe's per-pod maps as global ones otherwise.
const ctDenyProbePinPrefix = "CTDENYPROBE"

// closeFD closes a file descriptor the agent opened through a load. A variable
// so that tests don't close real descriptors.
var closeFD = unix.Close

// chooseIngressBinary returns the ingress binary to use for this run. It is
// the ct-deny binary if the kernel has the nf_conntrack kfuncs it calls and a
// probe load of it succeeds, and the regular binary otherwise (kernels before
// 6.0, such as AL2's 5.10, or no BTF, or a verifier that rejects it).
//
// The probe needs the global maps the ingress programs reference. If they
// can't be recovered (the agent's first start on the node), or eventsChanged
// says the events binary will replace them, it returns the ct-deny binary with
// probeLater set, and the caller probes it once the events binary has created
// them. Probing against the old maps could fail on a layout the new events
// binary changes, such as the conntrack value growing from 1 to 16 bytes.
func (l *bpfClient) chooseIngressBinary(enableIPv6, eventsChanged bool) (binary string, probeLater bool) {
	binary, ctDenyBinary := ingressBinaries(enableIPv6)
	if err := checkKfuncs(ctDenyKfuncs); err != nil {
		log().Warnf("Kernel lacks the conntrack kfuncs for shortening denied connections, using %s: %v", binary, err)
		return binary, false
	}
	if eventsChanged {
		log().Infof("Events binary changed, probing %s after the global maps are recreated", ctDenyBinary)
		return ctDenyBinary, true
	}
	// Recovering the global maps puts their FDs in the SDK's map cache, which
	// the probe load relocates against. They stay open: see probeGlobalMaps.
	globalMaps, err := l.bpfSDKClient.RecoverGlobalMaps()
	if err != nil || len(globalMaps) == 0 {
		log().Infof("Global maps not present yet, probing %s after they are created", ctDenyBinary)
		return ctDenyBinary, true
	}
	l.probeGlobalMaps = globalMaps
	// An agent before the shared maps existed leaves only the events
	// binary's maps; the probe would fail to relocate against the missing
	// ones and wrongly fall back to the regular binary.
	if !hasTCSharedMaps(globalMaps) {
		log().Infof("Shared TC maps not present yet, probing %s after they are created", ctDenyBinary)
		return ctDenyBinary, true
	}
	if !l.ctDenyBinaryLoads(ctDenyBinary) {
		return binary, false
	}
	return ctDenyBinary, false
}

// ctDenyBinaryLoads loads ctDenyBinary once under ctDenyProbePinPrefix, then
// removes everything the load created, and reports whether it loaded. It needs
// the global maps in the SDK's cache.
func (l *bpfClient) ctDenyBinaryLoads(ctDenyBinary string) bool {
	// Pins left by an agent that stopped during an earlier probe.
	removeCtDenyProbePins()
	progs, maps, err := l.bpfSDKClient.LoadBpfFile(ctDenyBinary, ctDenyProbePinPrefix)
	fds := map[int]struct{}{}
	for _, p := range progs {
		fds[p.Program.ProgFD] = struct{}{}
	}
	// Only the maps this load created: the global maps it references come
	// from the SDK's cache and aren't returned here.
	for _, m := range maps {
		fds[int(m.MapFD)] = struct{}{}
	}
	for fd := range fds {
		if fd > 0 {
			closeFD(fd)
		}
	}
	removeCtDenyProbePins()
	if err != nil {
		log().Errorf("%s failed to load, using the regular ingress binary: %v", ctDenyBinary, err)
		sdkAPIErr.WithLabelValues("LoadBpfFile-CtDenyProbe").Inc()
		return false
	}
	log().Infof("Denied TCP connections will have their kernel conntrack entries shortened, using %s", ctDenyBinary)
	return true
}

// removeCtDenyProbePins removes the programs and maps pinned under
// ctDenyProbePinPrefix.
func removeCtDenyProbePins() {
	for _, dir := range []string{utils.BPF_PROGRAMS_PIN_PATH_DIRECTORY, utils.BPF_MAPS_PIN_PATH_DIRECTORY} {
		pins, _ := filepath.Glob(dir + ctDenyProbePinPrefix + "_*")
		for _, pin := range pins {
			if err := os.Remove(pin); err != nil && !os.IsNotExist(err) {
				log().Errorf("Failed to remove probe pin %s: %v", pin, err)
			}
		}
	}
}

// The ingress and egress binaries reference the shared maps, so with any of
// them missing they can't load.
func hasTCSharedMaps(globalMaps map[string]goebpfmaps.BpfMap) bool {
	_, config := globalMaps[TC_CONFIG_MAP_PIN_PATH]
	_, pending := globalMaps[TCP_RESET_PENDING_MAP_PIN_PATH]
	_, dropCount := globalMaps[POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH]
	return config && pending && dropCount
}

// loadTCSharedMaps returns the config map and the policy event drop counter of
// TC_SHARED_BINARY, reusing the pinned maps recoverBPFState recovered or loading
// the binary otherwise.
//
// Recovered maps are kept because running programs reference them. With
// reloadMaps, every pod's programs are reloaded anyway, so new maps are safe
// and the recovered ones are closed.
func (l *bpfClient) loadTCSharedMaps(reloadMaps bool) (goebpfmaps.BpfMap, goebpfmaps.BpfMap, error) {
	if !reloadMaps {
		config, configFound := l.globalMaps.Load(TC_CONFIG_MAP_PIN_PATH)
		_, pendingFound := l.globalMaps.Load(TCP_RESET_PENDING_MAP_PIN_PATH)
		dropCount, dropFound := l.globalMaps.Load(POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH)
		if configFound && pendingFound && dropFound {
			log().Info("Recovered the shared TC maps")
			return config.(goebpfmaps.BpfMap), dropCount.(goebpfmaps.BpfMap), nil
		}
	}
	_, maps, err := l.bpfSDKClient.LoadBpfFileWithCustomData(goelf.BpfCustomData{
		FilePath:      TC_SHARED_BINARY,
		CustomPinPath: globalMapsPinPrefix,
	})
	if err != nil {
		return goebpfmaps.BpfMap{}, goebpfmaps.BpfMap{}, err
	}
	config, found := maps[TC_CONFIG_MAP]
	if !found {
		return goebpfmaps.BpfMap{}, goebpfmaps.BpfMap{}, fmt.Errorf("%s has no %s map", TC_SHARED_BINARY, TC_CONFIG_MAP)
	}
	dropCount, found := maps[AWS_EVENTS_DROP_COUNT_MAP]
	if !found {
		return goebpfmaps.BpfMap{}, goebpfmaps.BpfMap{}, fmt.Errorf("%s has no %s map", TC_SHARED_BINARY, AWS_EVENTS_DROP_COUNT_MAP)
	}
	for _, pinPath := range []string{TC_CONFIG_MAP_PIN_PATH, TCP_RESET_PENDING_MAP_PIN_PATH, POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH} {
		if recovered, ok := l.globalMaps.LoadAndDelete(pinPath); ok {
			closeFD(int(recovered.(goebpfmaps.BpfMap).MapFD))
		}
	}
	log().Infof("Loaded %s", TC_SHARED_BINARY)
	return config, dropCount, nil
}

// tcConfig mirrors struct tc_config in pkg/ebpf/c/tc_shared.h. Both fields are
// __u32, so the struct is 8 bytes with no padding.
type tcConfig struct {
	tcpResetOnDeny   uint32
	policyEventScope uint32
}

// tcConfigKey is TC_CONFIG_KEY in pkg/ebpf/c/tc_shared.h: the config map is
// an array with one entry.
const tcConfigKey uint32 = 0

// writeTCConfig writes the agent's settings that the TC programs read, at every
// start: the TCP reset flag and the policy event scope.
func writeTCConfig(configMap goebpfmaps.BpfMap, enableTCPResetOnDeny bool, policyEventScope uint32) error {
	var config tcConfig
	if enableTCPResetOnDeny {
		config.tcpResetOnDeny = 1
	}
	config.policyEventScope = policyEventScope
	key := tcConfigKey
	return configMap.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&config)), 0)
}

// closeAfterFailedUnpin closes an FD the SDK left open because unpinning failed.
// On success the SDK has already closed it and zeroed the field.
func closeAfterFailedUnpin(fd int) {
	if fd > 0 {
		closeFD(fd)
	}
}

// unloadBPFProgram unpins one direction's program and maps and removes them from
// the context. It does not detach the TC filter.
func (l *bpfClient) unloadBPFProgram(podIdentifier string, direction string) {
	log().Infof("Unloading the %s program this attach loaded for podIdentifier %s", direction, podIdentifier)
	sdkAPIErr.WithLabelValues("unloadBPFProgram").Inc()
	if err := l.deleteBPFProgramAndMaps(podIdentifier, direction); err != nil {
		sdkAPIErr.WithLabelValues("unloadBPFProgram-unpin").Inc()
	}
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if !ok {
		return
	}
	peBPFContext := value.(BPFContext)
	if direction == "ingress" {
		peBPFContext.ingressPgmInfo = goelf.BpfData{}
		l.ingressInMemoryMap.Delete(podIdentifier)
		l.ingressProgramEgressInMemoryMap.Delete(podIdentifier)
		l.clusterPolicyIngressInMemoryMap.Delete(podIdentifier)
		l.clusterPolicyIngressProgramEgressInMemoryMap.Delete(podIdentifier)
	} else {
		peBPFContext.egressPgmInfo = goelf.BpfData{}
		l.egressInMemoryMap.Delete(podIdentifier)
		l.egressProgramIngressInMemoryMap.Delete(podIdentifier)
		l.clusterPolicyEgressInMemoryMap.Delete(podIdentifier)
		l.clusterPolicyEgressProgramIngressInMemoryMap.Delete(podIdentifier)
	}
	if peBPFContext.ingressPgmInfo.Program.ProgFD == 0 && peBPFContext.egressPgmInfo.Program.ProgFD == 0 {
		l.policyEndpointeBPFContext.Delete(podIdentifier)
		return
	}
	l.policyEndpointeBPFContext.Store(podIdentifier, peBPFContext)
}

// Overridden in tests.
var (
	unpinProgram = (*goebpfprogs.BpfProgram).UnPinProg
	unpinMap     = (*goebpfmaps.BpfMap).UnPinMap
)

// closeLoadedObjects unpins and closes the objects of a discarded load.
// progInfo keys are the program pin paths. loadedMaps holds only the maps the
// load created (not global maps); their pin paths are derived from podIdentifier.
// Unpinning before closing prevents partial-load FDs from staying open and
// prevents their pins from being recovered into a live BPF context on agent
// restart. PinMap and PinProg overwrite any existing pin before creating a new
// one, so stale pins from a failed load do not block retries.
// Unpin by path is safe: for callers holding podIdentifierLocks no concurrent
// load for the same identifier can own the pins being removed. The one caller
// that does not hold that lock — ReAttachEbpfProbes — is safe because it runs
// before the RPC server starts, so no concurrent caller exists.
// When an unpin fails, closeAfterFailedUnpin closes the FD only if the SDK
// still holds it: a failed unlink leaves the FD field set, while a successful
// unlink followed by a failed close has already zeroed it and released the FD,
// so closing the saved number again could hit an FD reused by another object.
func closeLoadedObjects(progInfo map[string]goelf.BpfData, loadedMaps map[string]goebpfmaps.BpfMap, podIdentifier string) {
	for pinPath, bpfData := range progInfo {
		prog := bpfData.Program
		if prog.ProgFD > 0 {
			if err := unpinProgram(&prog, pinPath); err != nil {
				closeAfterFailedUnpin(prog.ProgFD)
			}
		}
	}
	for mapName, bpfMap := range loadedMaps {
		m := bpfMap
		if m.MapFD > 0 {
			pinPath := utils.GetBPFMapPinPath(podIdentifier, mapName)
			if err := unpinMap(&m, pinPath); err != nil {
				closeAfterFailedUnpin(int(m.MapFD))
			}
		}
	}
}

func (l *bpfClient) loadBPFProgram(fileName string, direction string,
	podIdentifier string) (map[string]goelf.BpfData, int, error) {

	start := time.Now()
	log().Info("Load the eBPF program")
	// Load a new instance of the program
	progInfo, loadedMaps, err := l.bpfSDKClient.LoadBpfFile(fileName, podIdentifier)
	duration := msSince(start)
	sdkAPILatency.WithLabelValues("LoadBpfFile", fmt.Sprint(err != nil)).Observe(duration)
	if err != nil {
		sdkAPIErr.WithLabelValues("LoadBpfFile").Inc()
		log().Errorf("Load BPF failed err: %v", err)
		return nil, -1, err
	}

	// Validate the loaded program before returning it. A successful LoadBpfFile
	// must yield a program with a valid FD and its associated maps linked.
	pinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)
	bpfData, ok := progInfo[pinPath]
	if !ok {
		sdkAPIErr.WithLabelValues("LoadBpfFile-NoPinPath").Inc()
		closeLoadedObjects(progInfo, loadedMaps, podIdentifier)
		return nil, -1, fmt.Errorf("no program data found at pinPath %s for pod %s direction %s", pinPath, podIdentifier, direction)
	}

	progFD := bpfData.Program.ProgFD
	if progFD == 0 {
		sdkAPIErr.WithLabelValues("LoadBpfFile-InvalidFD").Inc()
		closeLoadedObjects(progInfo, loadedMaps, podIdentifier)
		return nil, -1, fmt.Errorf("program loaded with invalid FD 0 for pod %s direction %s", podIdentifier, direction)
	}

	// Kept for the LoadBpfFile-NoMaps metric; the per-map loop below would also
	// catch this, but would not distinguish it from a partial map set.
	if len(bpfData.Maps) == 0 {
		sdkAPIErr.WithLabelValues("LoadBpfFile-NoMaps").Inc()
		closeLoadedObjects(progInfo, loadedMaps, podIdentifier)
		return nil, -1, fmt.Errorf("program loaded but has no associated maps for pod %s direction %s progFD %d", podIdentifier, direction, progFD)
	}

	for _, name := range utils.NamespacedBPFMapsForDirection(direction) {
		m, ok := bpfData.Maps[name]
		if !ok || m.MapFD == 0 {
			sdkAPIErr.WithLabelValues("LoadBpfFile-MissingMap").Inc()
			closeLoadedObjects(progInfo, loadedMaps, podIdentifier)
			return nil, -1, fmt.Errorf("program loaded missing map %s for pod %s direction %s", name, podIdentifier, direction)
		}
	}

	log().Infof("Prog Load Succeeded for %s, progFD: %d, pinpath: %s, maps: %d", direction, progFD, pinPath, len(bpfData.Maps))

	return progInfo, progFD, nil
}

// UpdateEbpfMaps writes the namespaced-policy ingress and egress firewall rule
// sets for podIdentifier into the kernel TC_INGRESS_MAP / TC_EGRESS_MAP, hydrating
// the userspace shadow map on first use. Ingress and egress are attempted
// independently and any errors are returned joined.
func (l *bpfClient) UpdateEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules,
	egressFirewallRules []fwrp.EbpfFirewallRules) error {
	// Map entries are a pure function of the rules and can take a while to compute
	// for large policies. Computing them before taking the lock means a CNI ADD or
	// DEL for this identifier only waits for the map writes.
	ingressEntries, ingressComputeErr := l.fwRuleProcessor.ComputeMapEntriesFromEndpointRules(ingressFirewallRules)
	egressEntries, egressComputeErr := l.fwRuleProcessor.ComputeMapEntriesFromEndpointRules(egressFirewallRules)

	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)

	var ingressErr, egressErr error
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if !ok {
		sdkAPIErr.WithLabelValues("updateEbpfMap-no-context").Inc()
		return fmt.Errorf("no bpf context registered for pod %s", podIdentifier)
	}
	peBPFContext, ok := value.(BPFContext)
	if !ok {
		sdkAPIErr.WithLabelValues("updateEbpfMap-bad-context-type").Inc()
		return fmt.Errorf("unexpected bpf context type %T for pod %s", value, podIdentifier)
	}
	ingressProgInfo := peBPFContext.ingressPgmInfo
	egressProgInfo := peBPFContext.egressPgmInfo

	if ingressProgInfo.Program.ProgFD != 0 {
		ingressProgFD := ingressProgInfo.Program.ProgFD
		mapToUpdate := ingressProgInfo.Maps[utils.TC_INGRESS_MAP]
		log().Infof("Pod has an Ingress hook attached. Update the corresponding map progFD: %d, mapName: %s", ingressProgFD, utils.TC_INGRESS_MAP)

		inMemMap, err := shadowMapForLocked(l.ingressInMemoryMap, podIdentifier, mapToUpdate)
		if err != nil {
			ingressErr = fmt.Errorf("ingress in-mem map: %w", err)
		} else {
			start := time.Now()
			writeErr := refreshShadowMap(ingressEntries, ingressComputeErr, inMemMap)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("updateEbpfMap-ingress", fmt.Sprint(writeErr != nil)).Observe(duration)
			if writeErr != nil {
				ingressErr = fmt.Errorf("ingress map write: %w", writeErr)
			}
		}
		if ingressErr != nil {
			log().Errorf("Ingress Map update failed: %v", ingressErr)
			sdkAPIErr.WithLabelValues("updateEbpfMap-ingress").Inc()
		}
	}
	if egressProgInfo.Program.ProgFD != 0 {
		ingressErr = errors.Join(ingressErr, refreshMirrorMapLocked(l.egressProgramIngressInMemoryMap, podIdentifier, egressProgInfo.Maps[utils.TC_INGRESS_MIRROR_MAP], ingressEntries, ingressComputeErr, "updateEbpfMap-egress-program-ingress"))
	}
	if egressProgInfo.Program.ProgFD != 0 {
		egressProgFD := egressProgInfo.Program.ProgFD
		mapToUpdate := egressProgInfo.Maps[utils.TC_EGRESS_MAP]

		log().Infof("Pod has an Egress hook attached. Update the corresponding map progFD: %d, mapName: %s", egressProgFD, utils.TC_EGRESS_MAP)

		inMemMap, err := shadowMapForLocked(l.egressInMemoryMap, podIdentifier, mapToUpdate)
		if err != nil {
			egressErr = fmt.Errorf("egress in-mem map: %w", err)
		} else {
			start := time.Now()
			writeErr := refreshShadowMap(egressEntries, egressComputeErr, inMemMap)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("updateEbpfMap-egress", fmt.Sprint(writeErr != nil)).Observe(duration)
			if writeErr != nil {
				egressErr = fmt.Errorf("egress map write: %w", writeErr)
			}
		}
		if egressErr != nil {
			log().Errorf("Egress Map update failed: %v", egressErr)
			sdkAPIErr.WithLabelValues("updateEbpfMap-egress").Inc()
		}
	}
	if ingressProgInfo.Program.ProgFD != 0 {
		egressErr = errors.Join(egressErr, refreshMirrorMapLocked(l.ingressProgramEgressInMemoryMap, podIdentifier, ingressProgInfo.Maps[utils.TC_EGRESS_MIRROR_MAP], egressEntries, egressComputeErr, "updateEbpfMap-ingress-program-egress"))
	}
	return errors.Join(ingressErr, egressErr)
}

// UpdateClusterPolicyEbpfMaps writes the cluster-policy ingress and egress
// firewall rule sets for podIdentifier into the kernel
// TC_CLUSTER_POLICY_INGRESS_MAP / TC_CLUSTER_POLICY_EGRESS_MAP, hydrating the
// userspace shadow map on first use. Ingress and egress are attempted
// independently and any errors are returned joined.
func (l *bpfClient) UpdateClusterPolicyEbpfMaps(podIdentifier string, ingressFirewallRules []fwrp.EbpfFirewallRules,
	egressFirewallRules []fwrp.EbpfFirewallRules) error {
	// Map entries are a pure function of the rules and can take a while to compute
	// for large policies. Computing them before taking the lock means a CNI ADD or
	// DEL for this identifier only waits for the map writes.
	ingressEntries, ingressComputeErr := l.fwRuleProcessor.ComputeClusterPolicyMapEntriesFromEndpointRules(ingressFirewallRules)
	egressEntries, egressComputeErr := l.fwRuleProcessor.ComputeClusterPolicyMapEntriesFromEndpointRules(egressFirewallRules)

	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)

	var ingressProgFD, egressProgFD int
	var ingressErr, egressErr error
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if !ok {
		sdkAPIErr.WithLabelValues("updateClusterPolicyEbpfMap-no-context").Inc()
		return fmt.Errorf("no bpf context registered for pod %s", podIdentifier)
	}
	peBPFContext, ok := value.(BPFContext)
	if !ok {
		sdkAPIErr.WithLabelValues("updateClusterPolicyEbpfMap-bad-context-type").Inc()
		return fmt.Errorf("unexpected bpf context type %T for pod %s", value, podIdentifier)
	}
	ingressProgInfo := peBPFContext.ingressPgmInfo
	egressProgInfo := peBPFContext.egressPgmInfo

	if ingressProgInfo.Program.ProgFD != 0 {
		ingressProgFD = ingressProgInfo.Program.ProgFD
		mapToUpdate := ingressProgInfo.Maps[utils.TC_CLUSTER_POLICY_INGRESS_MAP]
		log().Infof("Pod has a ClusterPolicyIngress hook attached. Update the corresponding map progFD: %d, mapName: %s", ingressProgFD, utils.TC_CLUSTER_POLICY_INGRESS_MAP)

		inMemMap, err := shadowMapForLocked(l.clusterPolicyIngressInMemoryMap, podIdentifier, mapToUpdate)
		if err != nil {
			ingressErr = fmt.Errorf("cluster policy ingress in-mem map: %w", err)
		} else {
			start := time.Now()
			writeErr := refreshShadowMap(ingressEntries, ingressComputeErr, inMemMap)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("updateClusterPolicyEbpfMap-ingress", fmt.Sprint(writeErr != nil)).Observe(duration)
			if writeErr != nil {
				ingressErr = fmt.Errorf("cluster policy ingress map write: %w", writeErr)
			}
		}
		if ingressErr != nil {
			log().Errorf("Ingress Map update failed: %v", ingressErr)
			sdkAPIErr.WithLabelValues("updateClusterPolicyEbpfMap-ingress").Inc()
		}
	}
	if egressProgInfo.Program.ProgFD != 0 {
		ingressErr = errors.Join(ingressErr, refreshMirrorMapLocked(l.clusterPolicyEgressProgramIngressInMemoryMap, podIdentifier, egressProgInfo.Maps[utils.TC_CLUSTER_POLICY_INGRESS_MIRROR_MAP], ingressEntries, ingressComputeErr, "updateClusterPolicyEbpfMap-egress-program-ingress"))
	}
	if egressProgInfo.Program.ProgFD != 0 {
		egressProgFD = egressProgInfo.Program.ProgFD
		mapToUpdate := egressProgInfo.Maps[utils.TC_CLUSTER_POLICY_EGRESS_MAP]

		log().Infof("Pod has an Egress hook attached. Update the corresponding map progFD: %d, mapName: %s", egressProgFD, utils.TC_CLUSTER_POLICY_EGRESS_MAP)

		inMemMap, err := shadowMapForLocked(l.clusterPolicyEgressInMemoryMap, podIdentifier, mapToUpdate)
		if err != nil {
			egressErr = fmt.Errorf("cluster policy egress in-mem map: %w", err)
		} else {
			start := time.Now()
			writeErr := refreshShadowMap(egressEntries, egressComputeErr, inMemMap)
			duration := msSince(start)
			sdkAPILatency.WithLabelValues("updateClusterPolicyEbpfMap-egress", fmt.Sprint(writeErr != nil)).Observe(duration)
			if writeErr != nil {
				egressErr = fmt.Errorf("cluster policy egress map write: %w", writeErr)
			}
		}
		if egressErr != nil {
			log().Errorf("Cluster Policy Egress Map update failed: %v", egressErr)
			sdkAPIErr.WithLabelValues("updateClusterPolicyEbpfMap-egress").Inc()
		}
	}
	if ingressProgInfo.Program.ProgFD != 0 {
		egressErr = errors.Join(egressErr, refreshMirrorMapLocked(l.clusterPolicyIngressProgramEgressInMemoryMap, podIdentifier, ingressProgInfo.Maps[utils.TC_CLUSTER_POLICY_EGRESS_MIRROR_MAP], egressEntries, egressComputeErr, "updateClusterPolicyEbpfMap-ingress-program-egress"))
	}
	return errors.Join(ingressErr, egressErr)
}

// CreatePodStateEbpfEntryIfNotExists seeds the initial pod-state map entry for
// podIdentifier under both the ingress and egress hooks. Used at probe-attach
// time to put the pod into a defined default state (DEFAULT_ALLOW or
// DEFAULT_DENY) before any policy rules are programmed.
func (l *bpfClient) CreatePodStateEbpfEntryIfNotExists(podIdentifier string, key int, state int) error {
	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)
	keyval := uint32(key)
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if !ok {
		sdkAPIErr.WithLabelValues("createPodStateEntry-no-context").Inc()
		return fmt.Errorf("no bpf context registered for pod %s", podIdentifier)
	}
	peBPFContext, ok := value.(BPFContext)
	if !ok {
		sdkAPIErr.WithLabelValues("createPodStateEntry-bad-context-type").Inc()
		return fmt.Errorf("unexpected bpf context type %T for pod %s", value, podIdentifier)
	}
	ingressProgInfo := peBPFContext.ingressPgmInfo
	egressProgInfo := peBPFContext.egressPgmInfo
	podStateValue := pod_state{state: uint8(state)}
	var errs []error
	// CreateMapEntry uses BPF_NOEXIST and the SDK swallows EEXIST as nil,
	// so repeated calls are no-ops and this function stays idempotent.
	if ingressProgInfo.Program.ProgFD != 0 {
		if err := writePodStateMapEntry(ingressProgInfo.Maps[utils.TC_INGRESS_POD_STATE_MAP], keyval, podStateValue, "ingress", true); err != nil {
			log().Errorf("Ingress Pod State entry create failed: %v", err)
			sdkAPIErr.WithLabelValues("createPodStateEntry-ingress").Inc()
			errs = append(errs, err)
		}
		if err := writePodStateMapEntry(ingressProgInfo.Maps[utils.TC_EGRESS_POD_STATE_MIRROR_MAP], keyval, podStateValue, "ingress program egress", true); err != nil {
			log().Errorf("Ingress program Egress Pod State entry create failed: %v", err)
			sdkAPIErr.WithLabelValues("createPodStateEntry-ingress-program-egress").Inc()
			errs = append(errs, err)
		}
	}
	if egressProgInfo.Program.ProgFD != 0 {
		if err := writePodStateMapEntry(egressProgInfo.Maps[utils.TC_EGRESS_POD_STATE_MAP], keyval, podStateValue, "egress", true); err != nil {
			log().Errorf("Egress Pod State entry create failed: %v", err)
			sdkAPIErr.WithLabelValues("createPodStateEntry-egress").Inc()
			errs = append(errs, err)
		}
		if err := writePodStateMapEntry(egressProgInfo.Maps[utils.TC_INGRESS_POD_STATE_MIRROR_MAP], keyval, podStateValue, "egress program ingress", true); err != nil {
			log().Errorf("Egress program Ingress Pod State entry create failed: %v", err)
			sdkAPIErr.WithLabelValues("createPodStateEntry-egress-program-ingress").Inc()
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type podStateGenerationKey struct {
	podIdentifier string
	key           int
}

func readPodStateGeneration(mapToRead goebpfmaps.BpfMap, keyval uint32) (uint32, bool) {
	var current pod_state
	if err := mapToRead.GetMapEntry(uintptr(unsafe.Pointer(&keyval)), uintptr(unsafe.Pointer(&current))); err != nil {
		return 0, false
	}
	return current.generation, true
}

var writePodStateMapEntry = func(mapToUpdate goebpfmaps.BpfMap, keyval uint32, value pod_state, label string, createOnly bool) error {
	if mapToUpdate.MapFD == 0 {
		return nil
	}
	if createOnly {
		if err := mapToUpdate.CreateMapEntry(uintptr(unsafe.Pointer(&keyval)), uintptr(unsafe.Pointer(&value))); err != nil {
			return fmt.Errorf("%s pod state entry create: %w", label, err)
		}
		return nil
	}
	if err := mapToUpdate.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&keyval)), uintptr(unsafe.Pointer(&value)), 0); err != nil {
		return fmt.Errorf("%s pod state map write: %w", label, err)
	}
	return nil
}

// nextPodStateGeneration returns a generation no conntrack entry of the pod can
// carry yet. Entries can outlive the pod_state maps, so with no generation to
// continue from it starts at the current time, past any an earlier agent used.
func (l *bpfClient) nextPodStateGeneration(podIdentifier string, key int, currentMapGeneration uint32) uint32 {
	genKey := podStateGenerationKey{podIdentifier: podIdentifier, key: key}
	generation := currentMapGeneration
	if stored, ok := l.podPolicyGenerations.Load(genKey); ok {
		generation = max(generation, stored.(uint32))
	}
	if generation == 0 {
		generation = uint32(time.Now().Unix())
	}
	generation++
	l.podPolicyGenerations.Store(genKey, generation)
	return generation
}

// UpdatePodStateEbpfMaps writes the pod-state value (DEFAULT_ALLOW,
// DEFAULT_DENY, or POLICIES_APPLIED) for podIdentifier into the
// TC_INGRESS_POD_STATE_MAP and/or TC_EGRESS_POD_STATE_MAP, gated by the
// updateIngress and updateEgress flags. Ingress and egress are attempted
// independently and any errors are returned joined.
func (l *bpfClient) UpdatePodStateEbpfMaps(podIdentifier string, key int, ingressState int, egressState int, updateIngress bool, updateEgress bool) error {
	l.podIdentifierLocks.Lock(podIdentifier)
	defer l.podIdentifierLocks.Unlock(podIdentifier)

	keyval := uint32(key)
	value, ok := l.policyEndpointeBPFContext.Load(podIdentifier)
	if !ok {
		sdkAPIErr.WithLabelValues("updateEbpfMap-podstate-no-context").Inc()
		return fmt.Errorf("no bpf context registered for pod %s", podIdentifier)
	}
	peBPFContext, ok := value.(BPFContext)
	if !ok {
		sdkAPIErr.WithLabelValues("updateEbpfMap-podstate-bad-context-type").Inc()
		return fmt.Errorf("unexpected bpf context type %T for pod %s", value, podIdentifier)
	}
	ingressProgInfo := peBPFContext.ingressPgmInfo
	egressProgInfo := peBPFContext.egressPgmInfo
	// The copies are written even if the other direction's program isn't loaded:
	// one from an earlier agent may still be attached.
	writes := []struct {
		prog    goelf.BpfData
		mapName string
		state   int
		update  bool
		label   string
	}{
		{ingressProgInfo, utils.TC_INGRESS_POD_STATE_MAP, ingressState, updateIngress, "ingress"},
		{egressProgInfo, utils.TC_INGRESS_POD_STATE_MIRROR_MAP, ingressState, updateIngress, "egress-program-ingress"},
		{egressProgInfo, utils.TC_EGRESS_POD_STATE_MAP, egressState, updateEgress, "egress"},
		{ingressProgInfo, utils.TC_EGRESS_POD_STATE_MIRROR_MAP, egressState, updateEgress, "ingress-program-egress"},
	}
	var currentMapGeneration uint32
	for _, w := range writes {
		if w.prog.Program.ProgFD == 0 {
			continue
		}
		if current, ok := readPodStateGeneration(w.prog.Maps[w.mapName], keyval); ok {
			currentMapGeneration = max(currentMapGeneration, current)
		}
	}
	generation := l.nextPodStateGeneration(podIdentifier, key, currentMapGeneration)

	var errs []error
	for _, w := range writes {
		if !w.update || w.prog.Program.ProgFD == 0 {
			continue
		}
		log().Infof("Updating pod state map progFD: %d, mapName: %s, key: %d, value: %d, generation: %d", w.prog.Program.ProgFD, w.mapName, keyval, w.state, generation)
		metric := "updateEbpfMap-" + w.label + "-podstate"
		start := time.Now()
		err := writePodStateMapEntry(w.prog.Maps[w.mapName], keyval, pod_state{state: uint8(w.state), generation: generation}, w.label, false)
		sdkAPILatency.WithLabelValues(metric, fmt.Sprint(err != nil)).Observe(msSince(start))
		if err != nil {
			log().Errorf("%s failed: %v", metric, err)
			sdkAPIErr.WithLabelValues(metric).Inc()
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (l *bpfClient) isEBPFProbeAttached(podName string, podNamespace string) (bool, bool) {
	ingress, egress := false, false
	if _, ok := l.ingressPodToProgMap.Load(utils.GetPodNamespacedName(podName, podNamespace)); ok {
		log().Infof("Pod already has Ingress Probe attached - Name: %s, Namespace: %s", podName, podNamespace)
		ingress = true
	}
	if _, ok := l.egressPodToProgMap.Load(utils.GetPodNamespacedName(podName, podNamespace)); ok {
		log().Infof("Pod already has Egress Probe attached - Name: %s, Namespace: %s", podName, podNamespace)
		egress = true
	}
	return ingress, egress
}

// isFirstPodInPodIdentifierLocked reports whether podIdentifier is missing an ingress
// or egress program on this node. Callers must hold the podIdentifier lock.
func (l *bpfClient) isFirstPodInPodIdentifierLocked(podIdentifier string) bool {
	firstPodInPodIdentifier := false
	if value, ok := l.policyEndpointeBPFContext.Load(podIdentifier); !ok {
		log().Info("No map instance found")
		firstPodInPodIdentifier = true
	} else {
		peBPFContext := value.(BPFContext)
		ingressProgInfo := peBPFContext.ingressPgmInfo
		egressProgInfo := peBPFContext.egressPgmInfo
		// If we don't find ingress or egress program info we should load missing bpf prog
		// and also update maps for the new bpf program added
		if ingressProgInfo.Program.ProgFD == 0 || egressProgInfo.Program.ProgFD == 0 {
			log().Info("No ingress or egress program found")
			firstPodInPodIdentifier = true
		}
	}
	return firstPodInPodIdentifier
}

func (l *bpfClient) isProgFdShared(targetPodName string, targetPodNamespace string) (bool, error) {
	targetpodNamespacedName := utils.GetPodNamespacedName(targetPodName, targetPodNamespace)
	// check ingress caches
	if targetProgFD, ok := l.ingressPodToProgMap.Load(targetpodNamespacedName); ok {
		if currentList, ok := l.ingressProgToPodsMap.Load(targetProgFD); ok {
			podsList, ok := currentList.(map[string]struct{})
			if ok {
				if len(podsList) > 1 {
					log().Debugf("Found shared ingress progFD for target: %s, progFD: %d", targetPodName, targetProgFD)
					return true, nil
				}
				return false, nil // Not shared (only one pod)
			}
		}
	}

	// Check Egress Maps if not found in Ingress
	if targetProgFD, ok := l.egressPodToProgMap.Load(targetpodNamespacedName); ok {
		if currentList, ok := l.egressProgToPodsMap.Load(targetProgFD); ok {
			podsList, ok := currentList.(map[string]struct{})
			if ok {
				if len(podsList) > 1 {
					log().Debugf("Found shared egress progFD for target: %s, progFD: %d", targetPodName, targetProgFD)
					return true, nil
				}
				return false, nil // Not shared (only one pod)
			}
		}
	}

	// If not found in both maps, return an error
	log().Debugf("Pod not found in either IngressPodToProgMap or EgressPodToProgMap: %s", targetpodNamespacedName)
	return false, fmt.Errorf("pod not found in either IngressPodToProgMap or EgressPodToProgMap: %s", targetpodNamespacedName)
}

// shadowMapForLocked returns the shadow map cached for podIdentifier, building it from
// bpfMap if none is cached. A cached shadow map is valid for as long as the
// identifier's context: deleteBPFProbes drops both under the lock. Callers must
// hold the identifier lock.
func shadowMapForLocked(cache *sync.Map, podIdentifier string, bpfMap goebpfmaps.BpfMap) (*InMemoryBpfMap, error) {
	if value, ok := cache.Load(podIdentifier); ok {
		inMemMap, ok := value.(*InMemoryBpfMap)
		if !ok {
			return nil, fmt.Errorf("unexpected type %T", value)
		}
		return inMemMap, nil
	}
	log().Infof("Building shadow map for %s from map ID %d", podIdentifier, bpfMap.MapID)
	inMemMap, err := newInMemoryBpfMap(&bpfMap)
	if err != nil {
		return nil, fmt.Errorf("hydrate: %w", err)
	}
	cache.Store(podIdentifier, inMemMap)
	return inMemMap, nil
}

// refreshMirrorMapLocked writes one direction's rules to the copy of its map that
// the other direction's program reads. Callers must hold the identifier lock.
func refreshMirrorMapLocked(cache *sync.Map, podIdentifier string, mirror goebpfmaps.BpfMap, entries map[string][]byte, computeErr error, metric string) error {
	if mirror.MapFD == 0 {
		return nil
	}
	inMemMap, err := shadowMapForLocked(cache, podIdentifier, mirror)
	if err == nil {
		start := time.Now()
		err = refreshShadowMap(entries, computeErr, inMemMap)
		sdkAPILatency.WithLabelValues(metric, fmt.Sprint(err != nil)).Observe(msSince(start))
	}
	if err != nil {
		log().Errorf("%s failed: %v", metric, err)
		sdkAPIErr.WithLabelValues(metric).Inc()
		return fmt.Errorf("%s: %w", metric, err)
	}
	return nil
}

// refreshShadowMap writes precomputed map entries through inMemMap, or returns
// the error from computing them.
func refreshShadowMap(mapEntries map[string][]byte, computeErr error, inMemMap *InMemoryBpfMap) error {
	if computeErr != nil {
		log().Errorf("Trie entry creation/validation failed %v", computeErr)
		return computeErr
	}
	start := time.Now()
	log().Infof("ID of map to update: ID: %d", inMemMap.GetUnderlyingMap().MapID)
	err := inMemMap.BulkRefresh(mapEntries)
	sdkAPILatency.WithLabelValues("BulkRefreshMapEntries", fmt.Sprint(err != nil)).Observe(msSince(start))
	if err != nil {
		log().Errorf("BPF map update failed %v", err)
		sdkAPIErr.WithLabelValues("BulkRefreshMapEntries").Inc()
		return err
	}
	return nil
}

func (l *bpfClient) deletePodFromIngressProgPodCaches(podName string, podNamespace string) {
	podNamespacedName := utils.GetPodNamespacedName(podName, podNamespace)
	if progFD, ok := l.ingressPodToProgMap.Load(podNamespacedName); ok {
		l.ingressPodToProgMap.Delete(podNamespacedName)
		if currentSet, ok := l.ingressProgToPodsMap.Load(progFD); ok {
			set := currentSet.(map[string]struct{})
			delete(set, podNamespacedName)
			if len(set) == 0 {
				l.ingressProgToPodsMap.Delete(progFD)
			}
		}
	}
}

func (l *bpfClient) deletePodFromEgressProgPodCaches(podName string, podNamespace string) {
	podNamespacedName := utils.GetPodNamespacedName(podName, podNamespace)
	if progFD, ok := l.egressPodToProgMap.Load(podNamespacedName); ok {
		l.egressPodToProgMap.Delete(podNamespacedName)
		if currentSet, ok := l.egressProgToPodsMap.Load(progFD); ok {
			set := currentSet.(map[string]struct{})
			delete(set, podNamespacedName)
			if len(set) == 0 {
				l.egressProgToPodsMap.Delete(progFD)
			}
		}
	}
}

// startDeletedPodsCleanupRoutine cleans up entries from the deletedPods map that are older than deletedPodsMinAge.
func (l *bpfClient) startDeletedPodsCleanupRoutine(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(deletedPodsMinAge / 2)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.cleanupDeletedPodsIfNeeded()
			}
		}
	}()
}

func (l *bpfClient) cleanupDeletedPodsIfNeeded() {
	now := time.Now()
	cleaned := 0
	l.deletedPods.Range(func(key, value any) bool {
		ts, ok := value.(time.Time)
		if !ok {
			log().Warnf("unexpected type for timestamp, got %T, expected time.Time", value)
			l.deletedPods.Delete(key)
			cleaned++
			return true
		}
		if now.Sub(ts) > deletedPodsMinAge {
			l.deletedPods.Delete(key)
			cleaned++
		}
		return true
	})
	log().Debugf("deletedPods cleanup complete, removed %d entries", cleaned)
}
