package ebpf

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	goelf "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser"
	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	goebpfprogs "github.com/aws/aws-ebpf-sdk-go/pkg/progs"
	"github.com/samber/lo"

	mock_bpfclient "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser/mocks"
	mock_bpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps/mocks"
	"github.com/aws/aws-ebpf-sdk-go/pkg/tc"
	mock_tc "github.com/aws/aws-ebpf-sdk-go/pkg/tc/mocks"
	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/aws/aws-network-policy-agent/pkg/utils/cp"
	"github.com/golang/mock/gomock"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	// "unsafe"
	"unsafe"
)

// mapsForDirection returns a BpfData with the three maps required by
// loadBPFProgram for the given direction.
func mapsForDirection(direction string, progFD int) goelf.BpfData {
	names := utils.NamespacedBPFMapsForDirection(direction)
	maps := make(map[string]goebpfmaps.BpfMap, len(names))
	for i, name := range names {
		maps[name] = goebpfmaps.BpfMap{MapFD: uint32(100 + i)}
	}
	return goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: progFD}, Maps: maps}
}

func TestBpfClient_IsEBPFProbeAttached(t *testing.T) {
	ingressProgFD, egressProgFD := 12, 13
	type want struct {
		ingress bool
		egress  bool
	}

	tests := []struct {
		name            string
		podName         string
		podNamespace    string
		ingressAttached bool
		egressAttached  bool
		want            want
	}{
		{
			name:            "Ingress and Egress probes attached",
			podName:         "foo",
			podNamespace:    "bar",
			ingressAttached: true,
			egressAttached:  true,
			want: want{
				ingress: true,
				egress:  true,
			},
		},
		{
			name:            "Only Ingress Probe attached",
			podName:         "foo",
			podNamespace:    "bar",
			ingressAttached: true,
			egressAttached:  false,
			want: want{
				ingress: true,
				egress:  false,
			},
		},
		{
			name:            "Only Egress Probe attached",
			podName:         "foo",
			podNamespace:    "bar",
			ingressAttached: false,
			egressAttached:  true,
			want: want{
				ingress: false,
				egress:  true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				hostMask:            "/32",
				ingressPodToProgMap: new(sync.Map),
				egressPodToProgMap:  new(sync.Map),
			}

			if tt.ingressAttached {
				podIdentifier := utils.GetPodNamespacedName(tt.podName, tt.podNamespace)
				testBpfClient.ingressPodToProgMap.Store(podIdentifier, ingressProgFD)
			}
			if tt.egressAttached {
				podIdentifier := utils.GetPodNamespacedName(tt.podName, tt.podNamespace)
				testBpfClient.egressPodToProgMap.Store(podIdentifier, egressProgFD)
			}
			gotIngress, gotEgress := testBpfClient.isEBPFProbeAttached(tt.podName, tt.podNamespace)
			assert.Equal(t, tt.want.ingress, gotIngress)
			assert.Equal(t, tt.want.egress, gotEgress)
		})
	}
}

// Pre-attach pod ("ab", "c") and verify pod ("a", "bc") does not inherit
// attachment state — the buggy raw concatenation aliased these to the same key.
func TestBpfClient_IsEBPFProbeAttached_NoCollisionAcrossPods(t *testing.T) {
	ingressProgFD, egressProgFD := 12, 13
	testBpfClient := &bpfClient{
		hostMask:            "/32",
		ingressPodToProgMap: new(sync.Map),
		egressPodToProgMap:  new(sync.Map),
	}

	// Pod A: ("ab", "c") is the first pod attached.
	attachedKey := utils.GetPodNamespacedName("ab", "c")
	testBpfClient.ingressPodToProgMap.Store(attachedKey, ingressProgFD)
	testBpfClient.egressPodToProgMap.Store(attachedKey, egressProgFD)

	// Pod B: ("a", "bc") arrives next; under the buggy concatenation both
	// pods produced key "abc" and Pod B inherited Pod A's attachment state.
	gotIngress, gotEgress := testBpfClient.isEBPFProbeAttached("a", "bc")
	assert.False(t, gotIngress, "pod (a, bc) must not see pod (ab, c)'s ingress attachment")
	assert.False(t, gotEgress, "pod (a, bc) must not see pod (ab, c)'s egress attachment")
}

func TestLoadBPFProgram(t *testing.T) {
	const podID = "test-abcd"
	ingressPinPath := utils.GetBPFPinPathFromPodIdentifier(podID, "ingress")
	egressPinPath := utils.GetBPFPinPathFromPodIdentifier(podID, "egress")

	ingressMaps := map[string]goebpfmaps.BpfMap{
		utils.TC_INGRESS_MAP:                {MapFD: 100},
		utils.TC_CLUSTER_POLICY_INGRESS_MAP: {MapFD: 102},
		utils.TC_INGRESS_POD_STATE_MAP:      {MapFD: 104},
	}
	egressMaps := map[string]goebpfmaps.BpfMap{
		utils.TC_EGRESS_MAP:                {MapFD: 200},
		utils.TC_CLUSTER_POLICY_EGRESS_MAP: {MapFD: 202},
		utils.TC_EGRESS_POD_STATE_MAP:      {MapFD: 204},
	}

	// dropMap returns a copy of maps with one entry removed.
	dropMap := func(src map[string]goebpfmaps.BpfMap, drop string) map[string]goebpfmaps.BpfMap {
		m := make(map[string]goebpfmaps.BpfMap, len(src))
		for k, v := range src {
			if k != drop {
				m[k] = v
			}
		}
		return m
	}

	// allDirectionMaps is both ingress and egress maps combined; used in
	// "succeeds with all maps" cases to show that extra maps do not cause failures.
	allDirectionMaps := make(map[string]goebpfmaps.BpfMap, len(ingressMaps)+len(egressMaps))
	for k, v := range ingressMaps {
		allDirectionMaps[k] = v
	}
	for k, v := range egressMaps {
		allDirectionMaps[k] = v
	}

	tests := []struct {
		name       string
		direction  string
		pinPath    string
		maps       map[string]goebpfmaps.BpfMap
		progFD     int
		wantErr    bool
		wantProgFD int
	}{
		// --- success cases ---
		{
			name:       "ingress succeeds with all maps present",
			direction:  "ingress",
			pinPath:    ingressPinPath,
			maps:       allDirectionMaps, // both directions present — must not cause failure
			progFD:     7,
			wantErr:    false,
			wantProgFD: 7,
		},
		{
			name:       "ingress succeeds without egress maps present",
			direction:  "ingress",
			pinPath:    ingressPinPath,
			maps:       ingressMaps, // only ingress maps — must not cause failure
			progFD:     7,
			wantErr:    false,
			wantProgFD: 7,
		},
		{
			name:       "egress succeeds with all maps present",
			direction:  "egress",
			pinPath:    egressPinPath,
			maps:       allDirectionMaps, // both directions present — must not cause failure
			progFD:     7,
			wantErr:    false,
			wantProgFD: 7,
		},
		{
			name:       "egress succeeds without ingress maps present",
			direction:  "egress",
			pinPath:    egressPinPath,
			maps:       egressMaps, // only egress maps — must not cause failure
			progFD:     7,
			wantErr:    false,
			wantProgFD: 7,
		},
		// --- ingress missing-map cases ---
		{
			name:      "ingress missing ingress_map",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps:      dropMap(ingressMaps, utils.TC_INGRESS_MAP),
			progFD:    7,
			wantErr:   true,
		},
		{
			name:      "ingress missing cp_ingress_map",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps:      dropMap(ingressMaps, utils.TC_CLUSTER_POLICY_INGRESS_MAP),
			progFD:    7,
			wantErr:   true,
		},
		{
			name:      "ingress missing ingress_pod_state_map",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps:      dropMap(ingressMaps, utils.TC_INGRESS_POD_STATE_MAP),
			progFD:    7,
			wantErr:   true,
		},
		// --- egress missing-map cases ---
		{
			name:      "egress missing egress_map",
			direction: "egress",
			pinPath:   egressPinPath,
			maps:      dropMap(egressMaps, utils.TC_EGRESS_MAP),
			progFD:    7,
			wantErr:   true,
		},
		{
			name:      "egress missing cp_egress_map",
			direction: "egress",
			pinPath:   egressPinPath,
			maps:      dropMap(egressMaps, utils.TC_CLUSTER_POLICY_EGRESS_MAP),
			progFD:    7,
			wantErr:   true,
		},
		{
			name:      "egress missing egress_pod_state_map",
			direction: "egress",
			pinPath:   egressPinPath,
			maps:      dropMap(egressMaps, utils.TC_EGRESS_POD_STATE_MAP),
			progFD:    7,
			wantErr:   true,
		},
		// --- zero-FD map entry (key present but SDK set MapFD to 0) ---
		{
			name:      "ingress map key present with zero FD",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps: func() map[string]goebpfmaps.BpfMap {
				m := make(map[string]goebpfmaps.BpfMap, len(ingressMaps))
				for k, v := range ingressMaps {
					m[k] = v
				}
				m[utils.TC_INGRESS_MAP] = goebpfmaps.BpfMap{MapFD: 0}
				return m
			}(),
			progFD:  7,
			wantErr: true,
		},
		{
			name:      "egress map key present with zero FD",
			direction: "egress",
			pinPath:   egressPinPath,
			maps: func() map[string]goebpfmaps.BpfMap {
				m := make(map[string]goebpfmaps.BpfMap, len(egressMaps))
				for k, v := range egressMaps {
					m[k] = v
				}
				m[utils.TC_EGRESS_MAP] = goebpfmaps.BpfMap{MapFD: 0}
				return m
			}(),
			progFD:  7,
			wantErr: true,
		},
		// --- pre-existing guards ---
		{
			name:      "program loaded but no associated maps",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps:      map[string]goebpfmaps.BpfMap{},
			progFD:    7,
			wantErr:   true,
		},
		{
			name:      "program loaded with invalid FD",
			direction: "ingress",
			pinPath:   ingressPinPath,
			maps:      ingressMaps,
			progFD:    0,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			recordBPFFS(t)
			mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			testBpfClient := &bpfClient{bpfSDKClient: mockBpfClient}

			loadReturn := map[string]goelf.BpfData{
				tt.pinPath: {
					Program: goebpfprogs.BpfProgram{ProgFD: tt.progFD},
					Maps:    tt.maps,
				},
			}

			mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), podID).Return(
				loadReturn, map[string]goebpfmaps.BpfMap{}, nil,
			).Times(1)

			_, gotProgFD, gotErr := testBpfClient.loadBPFProgram("handle_"+tt.direction, tt.direction, podID)
			if tt.wantErr {
				assert.Error(t, gotErr)
			} else {
				assert.NoError(t, gotErr)
				assert.Equal(t, tt.wantProgFD, gotProgFD)
			}
		})
	}
}

// TestLoadBPFProgram_RetryAfterPartialLoad verifies that a second load for the
// same pod identifier succeeds after the first load returned a partial map set.
// closeLoadedObjects must unpin the failed load's objects so they do not leak
// or get recovered into a live context on restart.
func TestLoadBPFProgram_RetryAfterPartialLoad(t *testing.T) {
	const podID = "retry-pod"
	ingressPinPath := utils.GetBPFPinPathFromPodIdentifier(podID, "ingress")

	partialMaps := map[string]goebpfmaps.BpfMap{
		utils.TC_INGRESS_MAP:                {MapFD: 100},
		utils.TC_CLUSTER_POLICY_INGRESS_MAP: {MapFD: 102},
		// TC_INGRESS_POD_STATE_MAP absent — triggers the missing-map error
	}
	fullMaps := map[string]goebpfmaps.BpfMap{
		utils.TC_INGRESS_MAP:                {MapFD: 110},
		utils.TC_CLUSTER_POLICY_INGRESS_MAP: {MapFD: 112},
		utils.TC_INGRESS_POD_STATE_MAP:      {MapFD: 114},
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	bpffs := recordBPFFS(t)
	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	testBpfClient := &bpfClient{bpfSDKClient: mockBpfClient}

	gomock.InOrder(
		// First call: partial map set — loadBPFProgram must clean up and return error.
		// The SDK also reports the maps it created in loadedMaps; those must be
		// unpinned too, or the retry would only pass because the mock returns a
		// full map set regardless of cleanup.
		mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), podID).Return(
			map[string]goelf.BpfData{ingressPinPath: {Program: goebpfprogs.BpfProgram{ProgFD: 7}, Maps: partialMaps}},
			partialMaps, nil,
		),
		// Second call: complete map set — must succeed.
		mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), podID).Return(
			map[string]goelf.BpfData{ingressPinPath: {Program: goebpfprogs.BpfProgram{ProgFD: 9}, Maps: fullMaps}},
			map[string]goebpfmaps.BpfMap{}, nil,
		),
	)

	// First load: expect error.
	_, _, err := testBpfClient.loadBPFProgram("handle_ingress", "ingress", podID)
	assert.Error(t, err, "first load with partial maps must fail")

	// The failed load must have unpinned the program and every map it created.
	wantUnpinned := []string{ingressPinPath}
	for name := range partialMaps {
		wantUnpinned = append(wantUnpinned, utils.GetBPFMapPinPath(podID, name))
	}
	assert.ElementsMatch(t, wantUnpinned, bpffs.unpinned,
		"closeLoadedObjects must unpin the program and created maps after a partial-map failure")

	// Second load: must succeed on the same pod identifier.
	_, gotFD, err := testBpfClient.loadBPFProgram("handle_ingress", "ingress", podID)
	assert.NoError(t, err, "second load after cleanup must succeed")
	assert.Equal(t, 9, gotFD)
}

func TestBpfClient_UpdateEbpfMaps(t *testing.T) {
	protocolTCP := corev1.ProtocolTCP
	var port80 int32 = 80
	ingressMapFD, ingressMapID, egressMapFD, egressMapID := 11, 12, 13, 14

	sampleIngressFirewalls := []fwrp.EbpfFirewallRules{
		{
			IPCidr: "10.1.1.2/32",
			L4Info: []v1alpha1.Port{
				{
					Protocol: &protocolTCP,
					Port:     &port80,
				},
			},
		},
	}

	sampleEgressFirewalls := []fwrp.EbpfFirewallRules{
		{
			IPCidr: "10.1.1.2/32",
			L4Info: []v1alpha1.Port{
				{
					Protocol: &protocolTCP,
					Port:     &port80,
				},
			},
		},
	}

	sampleIngressPgmInfo := goelf.BpfData{
		Maps: map[string]goebpfmaps.BpfMap{
			utils.TC_INGRESS_MAP: {
				MapFD: uint32(ingressMapFD),
				MapID: uint32(ingressMapID),
			},
		},
	}
	sampleEgressPgmInfo := goelf.BpfData{
		Maps: map[string]goebpfmaps.BpfMap{
			utils.TC_EGRESS_MAP: {
				MapFD: uint32(egressMapFD),
				MapID: uint32(egressMapID),
			},
		},
	}

	tests := []struct {
		name                 string
		podIdentifier        string
		ingressFirewallRules []fwrp.EbpfFirewallRules
		egressFirewallRules  []fwrp.EbpfFirewallRules
		wantErr              error
	}{
		{
			name:                 "Sample Map Update",
			ingressFirewallRules: sampleIngressFirewalls,
			egressFirewallRules:  sampleEgressFirewalls,
			wantErr:              nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				hostMask:                  "/32",
				fwRuleProcessor:           fwrp.NewFirewallRuleProcessor("10.1.1.1", "/32", false),
				policyEndpointeBPFContext: new(sync.Map),
			}

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			mockMapClient := mock_bpfmaps.NewMockBpfMapAPIs(ctrl)
			mockMapClient.EXPECT().BulkRefreshMapEntries(gomock.Any()).AnyTimes()

			sampleBPFContext := BPFContext{
				ingressPgmInfo: sampleIngressPgmInfo,
				egressPgmInfo:  sampleEgressPgmInfo,
			}
			testBpfClient.policyEndpointeBPFContext.Store(tt.podIdentifier, sampleBPFContext)
			gotErr := testBpfClient.UpdateEbpfMaps(tt.podIdentifier, tt.ingressFirewallRules,
				tt.egressFirewallRules)
			assert.Equal(t, gotErr, tt.wantErr)
		})
	}
}

func TestBpfClient_UpdatePodStateEbpfMaps(t *testing.T) {
	ingressPodStateMapFD, ingressPodStateMapID, egressPodStateMapFD, egressPodStateMapID := 11, 12, 13, 14

	sampleIngressPgmInfo := goelf.BpfData{
		Maps: map[string]goebpfmaps.BpfMap{
			utils.TC_INGRESS_POD_STATE_MAP: {
				MapFD: uint32(ingressPodStateMapFD),
				MapID: uint32(ingressPodStateMapID),
			},
		},
	}
	sampleEgressPgmInfo := goelf.BpfData{
		Maps: map[string]goebpfmaps.BpfMap{
			utils.TC_EGRESS_POD_STATE_MAP: {
				MapFD: uint32(egressPodStateMapFD),
				MapID: uint32(egressPodStateMapID),
			},
		},
	}

	tests := []struct {
		name          string
		podIdentifier string
		state         int
		wantErr       error
	}{
		{
			name:          "Sample Pod State Map Update",
			podIdentifier: "sample_pod_identifier",
			state:         DEFAULT_ALLOW,
			wantErr:       nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				hostMask:                  "/32",
				policyEndpointeBPFContext: new(sync.Map),
			}

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			mockMapClient := mock_bpfmaps.NewMockBpfMapAPIs(ctrl)
			mockMapClient.EXPECT().CreateUpdateMapEntry(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

			sampleBPFContext := BPFContext{
				ingressPgmInfo: sampleIngressPgmInfo,
				egressPgmInfo:  sampleEgressPgmInfo,
			}
			testBpfClient.policyEndpointeBPFContext.Store(tt.podIdentifier, sampleBPFContext)
			gotErr := testBpfClient.UpdatePodStateEbpfMaps(tt.podIdentifier, POD_STATE_MAP_KEY, tt.state, true, true)
			assert.Equal(t, gotErr, tt.wantErr)
		})
	}
}

func TestCheckAndUpdateBPFBinaries(t *testing.T) {
	testBpfBinaries := []string{TC_INGRESS_BINARY, TC_EGRESS_BINARY, EVENTS_BINARY}

	type want struct {
		updateIngressProbe bool
		updateEgressProbe  bool
		updateEventsProbe  bool
	}

	tests := []struct {
		name           string
		bpfBinaries    []string
		hostBinaryPath string
		want           want
		wantErr        error
	}{
		{
			name:           "No change in binaries",
			bpfBinaries:    testBpfBinaries,
			hostBinaryPath: "./test_files/same_files/",
			want: want{
				updateIngressProbe: false,
				updateEgressProbe:  false,
				updateEventsProbe:  false,
			},
			wantErr: nil,
		},
		/*
			{
				name:           "Change in Ingress binary",
				bpfBinaries:    testBpfBinaries,
				hostBinaryPath: "./pkg/ebpf/test_files/diff_files/",
				want: want{
					updateIngressProbe: true,
					updateEgressProbe:  true,
					updateEventsProbe:  false,
				},
				wantErr: nil,
			},
		*/
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bpfTCClient := tc.New([]string{POD_VETH_PREFIX})
			gotUpdateIngressProbe, gotUpdateEgressProbe, gotUpdateEventsProbe, gotError := checkAndUpdateBPFBinaries(bpfTCClient, tt.bpfBinaries, tt.hostBinaryPath)
			assert.Equal(t, tt.want.updateIngressProbe, gotUpdateIngressProbe)
			assert.Equal(t, tt.want.updateEgressProbe, gotUpdateEgressProbe)
			assert.Equal(t, tt.want.updateEventsProbe, gotUpdateEventsProbe)
			assert.Equal(t, tt.wantErr, gotError)
		})
	}
}

func TestBpfClient_AttacheBPFProbes(t *testing.T) {
	sampleIngressPgmInfo := goelf.BpfData{
		Program: goebpfprogs.BpfProgram{
			ProgID: 2,
			ProgFD: 3,
		},
	}
	sampleEgressPgmInfo := goelf.BpfData{
		Program: goebpfprogs.BpfProgram{
			ProgID: 4,
			ProgFD: 5,
		},
	}

	testPod := types.NamespacedName{
		Name:      "testPod",
		Namespace: "testNS",
	}

	tests := []struct {
		name              string
		testPod           types.NamespacedName
		podIdentifier     string
		numInterfaces     int
		isMultiNICEnabled bool
		wantErr           error
		wantTCAttachCalls int
	}{
		{
			name:              "Single interface - existing probes",
			testPod:           testPod,
			podIdentifier:     utils.GetPodIdentifier(testPod.Name, testPod.Namespace),
			numInterfaces:     1,
			isMultiNICEnabled: false,
			wantErr:           nil,
			wantTCAttachCalls: 2,
		},
		{
			name:              "Multiple interfaces - 3 interfaces",
			testPod:           testPod,
			podIdentifier:     "test-pod-multi",
			numInterfaces:     3,
			isMultiNICEnabled: true,
			wantErr:           nil,
			wantTCAttachCalls: 6,
		},
		{
			name:              "Multi-NIC enabled but no interface count",
			testPod:           testPod,
			podIdentifier:     "test-pod-skip",
			numInterfaces:     0,
			isMultiNICEnabled: true,
			wantErr:           ErrProbeAttachSkipped,
			wantTCAttachCalls: 0,
		},
		{
			name:              "Multi-NIC disabled defaults to single interface",
			testPod:           testPod,
			podIdentifier:     "test-pod-default",
			numInterfaces:     0,
			isMultiNICEnabled: false,
			wantErr:           nil,
			wantTCAttachCalls: 2,
		},
	}

	origGetHostVethName := utils.GetHostVethName
	origGetHostVethIfIndex := getHostVethIfIndex
	t.Cleanup(func() {
		utils.GetHostVethName = origGetHostVethName
		getHostVethIfIndex = origGetHostVethIfIndex
	})

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockTCClient := mock_tc.NewMockBpfTc(ctrl)
		mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()

		mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
		mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).AnyTimes()

		testBpfClient := &bpfClient{
			hostMask:                  "/32",
			policyEndpointeBPFContext: new(sync.Map),
			bpfSDKClient:              mockBpfClient,
			bpfTCClient:               mockTCClient,
			ingressPodToProgMap:       new(sync.Map),
			egressPodToProgMap:        new(sync.Map),
			ingressProgToPodsMap:      new(sync.Map),
			egressProgToPodsMap:       new(sync.Map),
			deletedPods:               new(sync.Map),
		}

		sampleBPFContext := BPFContext{
			ingressPgmInfo: sampleIngressPgmInfo,
			egressPgmInfo:  sampleEgressPgmInfo,
		}
		testBpfClient.policyEndpointeBPFContext.Store(tt.podIdentifier, sampleBPFContext)

		utils.GetHostVethName = func(podName, podNamespace string, interfaceIndex int, interfacePrefixes []string) (string, error) {
			return "mockedveth0", nil
		}
		getHostVethIfIndex = func(name string) (int, error) {
			return 1, nil
		}

		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(tt.wantTCAttachCalls / 2)
			mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(tt.wantTCAttachCalls / 2)

			mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).AnyTimes()

			testBpfClient := &bpfClient{
				hostMask:                  "/32",
				policyEndpointeBPFContext: new(sync.Map),
				bpfSDKClient:              mockBpfClient,
				bpfTCClient:               mockTCClient,
				ingressPodToProgMap:       new(sync.Map),
				egressPodToProgMap:        new(sync.Map),
				ingressProgToPodsMap:      new(sync.Map),
				egressProgToPodsMap:       new(sync.Map),
				isMultiNICEnabled:         tt.isMultiNICEnabled,
				podNameToInterfaceCount:   new(sync.Map),
				deletedPods:               new(sync.Map),
			}

			sampleBPFContext := BPFContext{
				ingressPgmInfo: sampleIngressPgmInfo,
				egressPgmInfo:  sampleEgressPgmInfo,
			}
			testBpfClient.policyEndpointeBPFContext.Store(tt.podIdentifier, sampleBPFContext)

			utils.GetHostVethName = func(podName, podNamespace string, interfaceIndex int, interfacePrefixes []string) (string, error) {
				return fmt.Sprintf("mockedveth%d", interfaceIndex), nil
			}
			stubHostVethIfIndex(t, func(name string) (int, error) {
				return 10 + int(name[len(name)-1]-'0'), nil
			})

			_, gotError := testBpfClient.AttacheBPFProbes(tt.testPod, tt.podIdentifier, tt.numInterfaces, false)
			assert.ErrorIs(t, gotError, tt.wantErr)
		})
	}
}

func TestRecoverBPFState(t *testing.T) {
	sampleConntrackMap := goebpfmaps.BpfMap{
		MapFD: 2,
	}
	sampleEventsMap := goebpfmaps.BpfMap{
		MapFD: 3,
	}

	ConntrackandEventMaps := map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH:     sampleConntrackMap,
		POLICY_EVENTS_MAP_PIN_PATH: sampleEventsMap,
	}

	OnlyConntrackMap := map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH: sampleConntrackMap,
	}

	OnlyEventsMap := map[string]goebpfmaps.BpfMap{
		POLICY_EVENTS_MAP_PIN_PATH: sampleEventsMap,
	}

	ProgramAndMap := map[string]goelf.BpfData{
		"/sys/fs/bpf/globals/aws/programs/hello-udp-748dc8d996-default_handle_ingress": {
			Program: goebpfprogs.BpfProgram{
				ProgFD: 1,
			},
			Maps: make(map[string]goebpfmaps.BpfMap),
		},
		"/sys/fs/bpf/globals/aws/programs/hello-udp-748dc8d996-default_handle_egress": {
			Program: goebpfprogs.BpfProgram{
				ProgFD: 2,
			},
			Maps: make(map[string]goebpfmaps.BpfMap),
		},
	}

	type bpfContextValidation struct {
		ingressProbeFd int
		egressProbeFd  int
	}

	type want struct {
		isConntrackMapPresent    bool
		isPolicyEventsMapPresent bool
		eventsMapFD              int
		bpfContextCount          int
		bpfContextValidation     map[string]bpfContextValidation
	}

	tests := []struct {
		name                      string
		policyEndpointeBPFContext *sync.Map
		currentGlobalMaps         map[string]goebpfmaps.BpfMap
		currentProgramAndMap      map[string]goelf.BpfData
		updateIngressProbe        bool
		updateEgressProbe         bool
		updateEventsProbe         bool
		want                      want
		wantErr                   error
	}{
		{
			name:                 "Conntrack and Events map are already present",
			updateIngressProbe:   false,
			updateEgressProbe:    false,
			updateEventsProbe:    false,
			currentGlobalMaps:    ConntrackandEventMaps,
			currentProgramAndMap: ProgramAndMap,
			want: want{
				isPolicyEventsMapPresent: true,
				isConntrackMapPresent:    true,
				eventsMapFD:              3,
				bpfContextCount:          1,
			},
			wantErr: nil,
		},
		{
			name:                 "Conntrack Map present while Events map is missing",
			updateIngressProbe:   false,
			updateEgressProbe:    false,
			updateEventsProbe:    false,
			currentGlobalMaps:    OnlyConntrackMap,
			currentProgramAndMap: ProgramAndMap,
			want: want{
				isPolicyEventsMapPresent: false,
				isConntrackMapPresent:    true,
				eventsMapFD:              0,
				bpfContextCount:          1,
			},
			wantErr: nil,
		},
		{
			name:                 "Conntrack Map missing while Events map is present",
			updateIngressProbe:   false,
			updateEgressProbe:    false,
			updateEventsProbe:    false,
			currentGlobalMaps:    OnlyEventsMap,
			currentProgramAndMap: ProgramAndMap,
			want: want{
				isPolicyEventsMapPresent: true,
				isConntrackMapPresent:    false,
				eventsMapFD:              3,
				bpfContextCount:          1,
			},
			wantErr: nil,
		},
		{
			name:               "Prevent BpfContext mangling",
			updateIngressProbe: false,
			updateEgressProbe:  false,
			updateEventsProbe:  false,
			currentGlobalMaps:  ConntrackandEventMaps,
			currentProgramAndMap: lo.Assign(
				ProgramAndMap,
				map[string]goelf.BpfData{
					"/sys/fs/bpf/globals/aws/programs/hello-udp-1234-default_handle_ingress": {
						Program: goebpfprogs.BpfProgram{
							ProgFD: 3,
						},
						Maps: make(map[string]goebpfmaps.BpfMap),
					},
				},
			),
			want: want{
				isPolicyEventsMapPresent: true,
				isConntrackMapPresent:    true,
				eventsMapFD:              3,
				bpfContextCount:          2,
				bpfContextValidation: map[string]bpfContextValidation{
					"hello-udp-748dc8d996-default": {
						ingressProbeFd: 1,
						egressProbeFd:  2,
					},
					"hello-udp-1234-default": {
						ingressProbeFd: 3,
						egressProbeFd:  0,
					},
				},
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
		mockTCClient := mock_tc.NewMockBpfTc(ctrl)

		mockBpfClient.EXPECT().RecoverGlobalMaps().DoAndReturn(
			func() (map[string]goebpfmaps.BpfMap, error) {
				return tt.currentGlobalMaps, nil
			},
		).AnyTimes()
		mockBpfClient.EXPECT().RecoverAllBpfProgramsAndMaps().DoAndReturn(
			func() (map[string]goelf.BpfData, error) {
				return tt.currentProgramAndMap, nil
			},
		).AnyTimes()

		t.Run(tt.name, func(t *testing.T) {
			policyEndpointeBPFContext := new(sync.Map)
			globapMaps := new(sync.Map)
			gotIsConntrackMapPresent, gotIsPolicyEventsMapPresent, gotEventsMapFD, _, _, gotError := NewMockBpfClient().recoverBPFState(mockTCClient, mockBpfClient, policyEndpointeBPFContext, globapMaps,
				tt.updateIngressProbe, tt.updateEgressProbe, tt.updateEventsProbe)
			assert.Equal(t, tt.want.isConntrackMapPresent, gotIsConntrackMapPresent)
			assert.Equal(t, tt.want.isPolicyEventsMapPresent, gotIsPolicyEventsMapPresent)
			assert.Equal(t, tt.want.eventsMapFD, gotEventsMapFD)
			assert.Equal(t, tt.wantErr, gotError)
			assert.Equal(t, tt.want.bpfContextCount, sizeOfSyncMap(policyEndpointeBPFContext))

			if tt.want.bpfContextValidation != nil {
				for k, v := range tt.want.bpfContextValidation {
					context, ok := policyEndpointeBPFContext.Load(k)
					assert.True(t, ok)
					assert.Equal(t, v.ingressProbeFd, context.(BPFContext).ingressPgmInfo.Program.ProgFD)
					assert.Equal(t, v.egressProbeFd, context.(BPFContext).egressPgmInfo.Program.ProgFD)
				}
			}
		})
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

func TestIsFirstPodInPodIdentifierLocked(t *testing.T) {
	sampleIngressPgmInfo := goelf.BpfData{
		Program: goebpfprogs.BpfProgram{
			ProgID: 2,
			ProgFD: 3,
		},
	}
	sampleEgressPgmInfo := goelf.BpfData{
		Program: goebpfprogs.BpfProgram{
			ProgID: 4,
			ProgFD: 5,
		},
	}

	tests := []struct {
		name                    string
		podIdentifier           string
		isIngressPgmInfoPresent bool
		isEgressPgmInfoPresent  bool
		want                    bool
	}{
		{
			name:                    "PodIdentifier with existing maps",
			podIdentifier:           "foo-bar",
			isIngressPgmInfoPresent: true,
			isEgressPgmInfoPresent:  true,
			want:                    false,
		},
		{
			name:          "PodIdentifier without existing maps",
			podIdentifier: "foo-bar",
			want:          true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				hostMask:                  "/32",
				policyEndpointeBPFContext: new(sync.Map),
			}

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			if tt.isIngressPgmInfoPresent || tt.isEgressPgmInfoPresent {
				sampleBPFContext := BPFContext{
					ingressPgmInfo: sampleIngressPgmInfo,
					egressPgmInfo:  sampleEgressPgmInfo,
				}
				testBpfClient.policyEndpointeBPFContext.Store(tt.podIdentifier, sampleBPFContext)
			}
			gotIsMapUpdateRequired := testBpfClient.isFirstPodInPodIdentifierLocked(tt.podIdentifier)
			assert.Equal(t, tt.want, gotIsMapUpdateRequired)
		})
	}

}

func TestBpfClient_getInterfaceCountForPod(t *testing.T) {
	testPod := types.NamespacedName{
		Name:      "testPod",
		Namespace: "testNS",
	}

	tests := []struct {
		name                        string
		providedCount               int
		isMultiNICEnabled           bool
		podNameToInterfaceCountData map[string]int
		wantCount                   int
		wantErr                     error
	}{
		{
			name:          "Provided count takes precedence",
			providedCount: 3,
			wantCount:     3,
			wantErr:       nil,
		},
		{
			name:              "Multi-NIC disabled defaults to 1",
			providedCount:     0,
			isMultiNICEnabled: false,
			wantCount:         1,
			wantErr:           nil,
		},
		{
			name:                        "Multi-NIC enabled with IPAM cache data",
			providedCount:               0,
			isMultiNICEnabled:           true,
			podNameToInterfaceCountData: map[string]int{"testPod_testNS": 2},
			wantCount:                   2,
			wantErr:                     nil,
		},
		{
			name:              "Multi-NIC enabled without data returns skip error",
			providedCount:     0,
			isMultiNICEnabled: true,
			wantCount:         0,
			wantErr:           ErrProbeAttachSkipped,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				isMultiNICEnabled:       tt.isMultiNICEnabled,
				podNameToInterfaceCount: new(sync.Map),
			}

			for key, count := range tt.podNameToInterfaceCountData {
				testBpfClient.podNameToInterfaceCount.Store(key, count)
			}

			gotCount, gotErr := testBpfClient.getInterfaceCountForPod(testPod, "test-pod-id", tt.providedCount)
			assert.Equal(t, tt.wantCount, gotCount)
			assert.ErrorIs(t, gotErr, tt.wantErr)
		})
	}
}

func TestBpfClient_AttacheBPFProbes_MultipleInterfacesFlow(t *testing.T) {
	testPod := types.NamespacedName{
		Name:      "multi-nic-pod",
		Namespace: "default",
	}
	podIdentifier := "multi-nic-pod-default"

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", gomock.Any(), gomock.Any()).Times(1)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", gomock.Any(), gomock.Any()).Times(1)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth1", gomock.Any(), gomock.Any()).Times(1)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth1", gomock.Any(), gomock.Any()).Times(1)

	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	ingressMaps := mapsForDirection("ingress", 10)
	ingressMaps.Maps[utils.TC_INGRESS_MAP] = goebpfmaps.BpfMap{MapFD: 100}
	ingressMaps.Maps[utils.TC_INGRESS_POD_STATE_MAP] = goebpfmaps.BpfMap{MapFD: 101}
	mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).Return(
		map[string]goelf.BpfData{"/sys/fs/bpf/globals/aws/programs/multi-nic-pod-default_handle_ingress": ingressMaps},
		map[string]goebpfmaps.BpfMap{}, nil,
	).Times(1)
	egressMaps := mapsForDirection("egress", 11)
	egressMaps.Maps[utils.TC_EGRESS_MAP] = goebpfmaps.BpfMap{MapFD: 110}
	egressMaps.Maps[utils.TC_EGRESS_POD_STATE_MAP] = goebpfmaps.BpfMap{MapFD: 111}
	mockBpfClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).Return(
		map[string]goelf.BpfData{"/sys/fs/bpf/globals/aws/programs/multi-nic-pod-default_handle_egress": egressMaps},
		map[string]goebpfmaps.BpfMap{}, nil,
	).Times(1)

	testBpfClient := &bpfClient{
		hostMask:                  "/32",
		policyEndpointeBPFContext: new(sync.Map),
		bpfSDKClient:              mockBpfClient,
		bpfTCClient:               mockTCClient,
		ingressPodToProgMap:       new(sync.Map),
		egressPodToProgMap:        new(sync.Map),
		ingressProgToPodsMap:      new(sync.Map),
		egressProgToPodsMap:       new(sync.Map),
		isMultiNICEnabled:         true,
		ingressBinary:             "tc.v4ingress.bpf.o",
		egressBinary:              "tc.v4egress.bpf.o",
		deletedPods:               new(sync.Map),
	}

	origGetHostVethName := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origGetHostVethName })
	utils.GetHostVethName = func(podName, podNamespace string, interfaceIndex int, interfacePrefixes []string) (string, error) {
		return fmt.Sprintf("mockedveth%d", interfaceIndex), nil
	}
	stubHostVethIfIndex(t, func(name string) (int, error) {
		return 10 + int(name[len(name)-1]-'0'), nil
	})

	_, err := testBpfClient.AttacheBPFProbes(testPod, podIdentifier, 2, false)
	assert.NoError(t, err)

	podNamespacedName := utils.GetPodNamespacedName(testPod.Name, testPod.Namespace)
	_, ingressExists := testBpfClient.ingressPodToProgMap.Load(podNamespacedName)
	_, egressExists := testBpfClient.egressPodToProgMap.Load(podNamespacedName)
	assert.True(t, ingressExists)
	assert.True(t, egressExists)
}

func TestBpfClient_loadIPAMData(t *testing.T) {
	tests := []struct {
		name       string
		ipamData   string
		wantErr    bool
		wantCached map[string]int
	}{
		{
			name: "Valid IPAM data",
			ipamData: `{
				"allocations": [
					{
						"metadata": {
							"k8sPodName": "test-pod",
							"k8sPodNamespace": "default",
							"interfacesCount": 2
						}
					},
					{
						"metadata": {
							"k8sPodName": "multi-pod",
							"k8sPodNamespace": "kube-system",
							"interfacesCount": 3
						}
					}
				]
			}`,
			wantErr: false,
			wantCached: map[string]int{
				"test-pod_default":      2,
				"multi-pod_kube-system": 3,
			},
		},
		{
			name:     "Invalid JSON",
			ipamData: `{invalid json}`,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpFile, err := os.CreateTemp("", "ipam-test-*.json")
			assert.NoError(t, err)
			defer os.Remove(tmpFile.Name())

			_, err = tmpFile.WriteString(tt.ipamData)
			assert.NoError(t, err)
			tmpFile.Close()

			testBpfClient := &bpfClient{
				podNameToInterfaceCount: new(sync.Map),
			}

			err = testBpfClient.loadIPAMDataFromFile(tmpFile.Name())
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				for key, expectedCount := range tt.wantCached {
					count, ok := testBpfClient.podNameToInterfaceCount.Load(key)
					assert.True(t, ok)
					assert.Equal(t, expectedCount, count)
				}
			}
		})
	}
}

func TestBpfClient_getInterfaceCountFromBackupFile(t *testing.T) {
	testPod := types.NamespacedName{
		Name:      "test-pod",
		Namespace: "default",
	}

	tests := []struct {
		name      string
		cacheData map[string]int
		wantCount int
		wantErr   bool
	}{
		{
			name:      "Interface count found in cache",
			cacheData: map[string]int{"test-pod_default": 2},
			wantCount: 2,
			wantErr:   false,
		},
		{
			name:      "Interface count not found in cache",
			cacheData: map[string]int{},
			wantCount: 0,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				podNameToInterfaceCount: new(sync.Map),
			}

			for key, count := range tt.cacheData {
				testBpfClient.podNameToInterfaceCount.Store(key, count)
			}

			gotCount, gotErr := testBpfClient.getInterfaceCountFromBackupFile(testPod, "test-pod-id")
			assert.Equal(t, tt.wantCount, gotCount)
			if tt.wantErr {
				assert.Error(t, gotErr)
			} else {
				assert.NoError(t, gotErr)
			}
		})
	}
}

func Int32Ptr(i int32) *int32 {
	return &i
}

func TestIsProgFdShared(t *testing.T) {
	type want struct {
		isProgFdShared bool
	}
	podToProgFd := map[string]int{
		"pod1_A": 2,
		"pod2_A": 2,
		"pod1_B": 15,
	}
	tests := []struct {
		name         string
		podName      string
		podNamespace string
		want         want
		wantErr      error
	}{
		{
			name:         "ProgFD Shared",
			podName:      "pod1",
			podNamespace: "A",
			want: want{
				isProgFdShared: true,
			},
			wantErr: nil,
		},
		{
			name:         "ProgFD Not Shared",
			podName:      "pod1",
			podNamespace: "B",
			want: want{
				isProgFdShared: false,
			},
			wantErr: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testBpfClient := &bpfClient{
				ingressPodToProgMap:  new(sync.Map),
				egressPodToProgMap:   new(sync.Map),
				ingressProgToPodsMap: new(sync.Map),
				egressProgToPodsMap:  new(sync.Map),
			}

			// Set up test data
			for pod, progFd := range podToProgFd {
				testBpfClient.ingressPodToProgMap.Store(pod, progFd)
				currentPodSet, _ := testBpfClient.ingressProgToPodsMap.LoadOrStore(progFd, make(map[string]struct{}))
				currentPodSet.(map[string]struct{})[pod] = struct{}{}
			}

			isProgFdShared, _ := testBpfClient.isProgFdShared(tt.podName, tt.podNamespace)
			assert.Equal(t, tt.want.isProgFdShared, isProgFdShared)
		})
	}
}

func TestAttacheBPFProbes_SkipsDeletedPod(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

	testBpfClient := &bpfClient{
		deletedPods: new(sync.Map),
		bpfTCClient: mockTCClient,
	}

	pod := types.NamespacedName{Name: "nginx-abc123", Namespace: "default"}
	testBpfClient.deletedPods.Store(utils.GetPodNamespacedName(pod.Name, pod.Namespace), time.Now())

	_, err := testBpfClient.AttacheBPFProbes(pod, utils.GetPodIdentifier(pod.Name, pod.Namespace), 1, false)
	assert.NoError(t, err)
}

func TestAttacheBPFProbes_ConfirmedLiveClearsDeletedMarker(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(1)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(1)

	mockBpfSDK := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockBpfSDK.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).AnyTimes()

	pod := types.NamespacedName{Name: "nginx-abc123", Namespace: "default"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podNamespacedName := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	testBpfClient := &bpfClient{
		hostMask:                  "/32",
		policyEndpointeBPFContext: new(sync.Map),
		bpfSDKClient:              mockBpfSDK,
		bpfTCClient:               mockTCClient,
		ingressPodToProgMap:       new(sync.Map),
		egressPodToProgMap:        new(sync.Map),
		ingressProgToPodsMap:      new(sync.Map),
		egressProgToPodsMap:       new(sync.Map),
		deletedPods:               new(sync.Map),
	}
	testBpfClient.policyEndpointeBPFContext.Store(podIdentifier, BPFContext{
		ingressPgmInfo: goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgID: 2, ProgFD: 3}},
		egressPgmInfo:  goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgID: 4, ProgFD: 5}},
	})
	stubHostVeth(t)

	// CNI DEL of the previous pod with this name, then CNI ADD of the new one
	testBpfClient.deletedPods.Store(podNamespacedName, time.Now())

	_, err := testBpfClient.AttacheBPFProbes(pod, podIdentifier, 1, true)
	assert.NoError(t, err)

	_, attached := testBpfClient.ingressPodToProgMap.Load(podNamespacedName)
	assert.True(t, attached)
	_, stillMarked := testBpfClient.deletedPods.Load(podNamespacedName)
	assert.False(t, stillMarked)
}

func TestDeleteBPFProbes_AddsPodToDeletedMap(t *testing.T) {
	testBpfClient := &bpfClient{
		ingressPodToProgMap:  new(sync.Map),
		egressPodToProgMap:   new(sync.Map),
		ingressProgToPodsMap: new(sync.Map),
		egressProgToPodsMap:  new(sync.Map),
		deletedPods:          new(sync.Map),
	}

	pod := types.NamespacedName{Name: "nginx-xyz789", Namespace: "production"}
	_ = testBpfClient.DeleteBPFProbes(pod, utils.GetPodIdentifier(pod.Name, pod.Namespace))

	val, exists := testBpfClient.deletedPods.Load(utils.GetPodNamespacedName(pod.Name, pod.Namespace))
	assert.True(t, exists)
	_, isTime := val.(time.Time)
	assert.True(t, isTime)
}

func TestCleanupDeletedPodsIfNeeded(t *testing.T) {
	testBpfClient := &bpfClient{
		deletedPods: new(sync.Map),
	}

	now := time.Now()
	for i := 0; i <= 500; i++ {
		age := -10 * time.Minute // old
		if i > 100 {
			age = -1 * time.Minute // recent
		}
		testBpfClient.deletedPods.Store(fmt.Sprintf("pod-%d-ns", i), now.Add(age))
	}

	testBpfClient.cleanupDeletedPodsIfNeeded()

	remaining := 0
	testBpfClient.deletedPods.Range(func(_, _ any) bool {
		remaining++
		return true
	})
	assert.Equal(t, 400, remaining)
}

// newRaceTestBpfClient returns a bpfClient wired for exercising per-podIdentifier
// state without a kernel. Shadow maps are pre-seeded with the entries an empty
// rule set computes to, so BulkRefresh never issues a map syscall.
func newRaceTestBpfClient(t *testing.T) (*bpfClient, map[string][]byte) {
	t.Helper()
	fwRuleProcessor := fwrp.NewFirewallRuleProcessor("10.1.1.1", "/32", false)
	seed, err := fwRuleProcessor.ComputeMapEntriesFromEndpointRules(nil)
	assert.NoError(t, err)
	client := &bpfClient{
		hostMask:                        "/32",
		fwRuleProcessor:                 fwRuleProcessor,
		policyEndpointeBPFContext:       new(sync.Map),
		ingressPodToProgMap:             new(sync.Map),
		egressPodToProgMap:              new(sync.Map),
		ingressProgToPodsMap:            new(sync.Map),
		egressProgToPodsMap:             new(sync.Map),
		ingressInMemoryMap:              new(sync.Map),
		egressInMemoryMap:               new(sync.Map),
		clusterPolicyIngressInMemoryMap: new(sync.Map),
		clusterPolicyEgressInMemoryMap:  new(sync.Map),
		deletedPods:                     new(sync.Map),
	}
	return client, seed
}

// seededShadowMap builds shadow maps preloaded with a copy of seed, standing in
// for a kernel read.
func seededShadowMap(seed map[string][]byte) func(*goebpfmaps.BpfMap) (*InMemoryBpfMap, error) {
	return func(bpfMap *goebpfmaps.BpfMap) (*InMemoryBpfMap, error) {
		contents := make(map[string][]byte, len(seed))
		for k, v := range seed {
			contents[k] = v
		}
		return &InMemoryBpfMap{bpfMap: bpfMap, contents: contents}, nil
	}
}

// lockWaiters reports how many goroutines hold or wait on podIdentifier's lock.
func lockWaiters(client *bpfClient, podIdentifier string) int {
	client.podIdentifierLocks.mu.Lock()
	defer client.podIdentifierLocks.mu.Unlock()
	if m := client.podIdentifierLocks.locks[podIdentifier]; m != nil {
		return m.refs
	}
	return 0
}

// receiveWithin returns the next value from ch, failing the test if none
// arrives within a second, e.g. because the sending goroutine was stopped by a
// mock expectation failure.
func receiveWithin[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Second):
		t.Fatal("no result within a second")
		var zero T
		return zero
	}
}

// disposableFD returns a descriptor the test owns, for program handles that
// real teardown code will close: DeleteBPFProbes unpins and closes the
// program FDs it finds in the context, so a made-up number could close an
// unrelated descriptor of the test process.
func disposableFD(t *testing.T) int {
	t.Helper()
	fd, err := syscall.Open(os.DevNull, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	return fd
}

// seedLastPodOfIdentifier records podKey as the only pod using
// podIdentifier's programs, as after that pod's CNI ADD. The program FDs are
// test-owned so the DeleteBPFProbes teardown can close them.
func seedLastPodOfIdentifier(t *testing.T, client *bpfClient, podIdentifier, podKey string, ingressMapID, egressMapID int) {
	t.Helper()
	ingressProgFD, egressProgFD := disposableFD(t), disposableFD(t)
	client.policyEndpointeBPFContext.Store(podIdentifier, raceTestBPFContext(ingressProgFD, ingressMapID, egressProgFD, egressMapID))
	client.ingressPodToProgMap.Store(podKey, ingressProgFD)
	client.ingressProgToPodsMap.Store(ingressProgFD, map[string]struct{}{podKey: {}})
	client.egressPodToProgMap.Store(podKey, egressProgFD)
	client.egressProgToPodsMap.Store(egressProgFD, map[string]struct{}{podKey: {}})
}

func raceTestBPFContext(ingressProgFD, ingressMapID, egressProgFD, egressMapID int) BPFContext {
	return BPFContext{
		ingressPgmInfo: goelf.BpfData{
			Program: goebpfprogs.BpfProgram{ProgFD: ingressProgFD},
			Maps:    map[string]goebpfmaps.BpfMap{utils.TC_INGRESS_MAP: {MapID: uint32(ingressMapID)}},
		},
		egressPgmInfo: goelf.BpfData{
			Program: goebpfprogs.BpfProgram{ProgFD: egressProgFD},
			Maps:    map[string]goebpfmaps.BpfMap{utils.TC_EGRESS_MAP: {MapID: uint32(egressMapID)}},
		},
	}
}

func cachedMapID(t *testing.T, cache *sync.Map, podIdentifier string) uint32 {
	t.Helper()
	value, ok := cache.Load(podIdentifier)
	if !assert.True(t, ok, "no shadow map cached for %s", podIdentifier) {
		return 0
	}
	return value.(*InMemoryBpfMap).GetUnderlyingMap().MapID
}

// Issue #676: a PolicyEndpoint reconcile updating the maps of the last pod of a
// podIdentifier races that pod's CNI DEL. The update must not leave a shadow map
// for the deleted (unpinned) map behind, or every later rule write for the
// identifier lands in a map no attached program reads.
func TestBpfClient_UpdateEbpfMaps_RacingDeleteDoesNotCacheOrphanMap(t *testing.T) {
	client, seed := newRaceTestBpfClient(t)
	podIdentifier := utils.GetPodIdentifier("ds-old", "ns")
	oldPod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	oldPodKey := utils.GetPodNamespacedName(oldPod.Name, oldPod.Namespace)

	// State after the old pod's CNI ADD: one program pair, used by one pod.
	seedLastPodOfIdentifier(t, client, podIdentifier, oldPodKey, 100, 101)

	deleteDone := make(chan struct{})
	var once sync.Once
	origNewInMemoryBpfMap := newInMemoryBpfMap
	defer func() { newInMemoryBpfMap = origNewInMemoryBpfMap }()
	newInMemoryBpfMap = func(bpfMap *goebpfmaps.BpfMap) (*InMemoryBpfMap, error) {
		// The first shadow-map build happens mid-update, after the context was
		// read. Deliver the CNI DEL here: it must wait for the update to finish
		// rather than tear the identifier down underneath it.
		once.Do(func() {
			go func() {
				_ = client.DeleteBPFProbes(oldPod, podIdentifier)
				close(deleteDone)
			}()
			select {
			case <-deleteDone:
				t.Error("CNI DEL completed while UpdateEbpfMaps was mid-update")
			case <-time.After(50 * time.Millisecond):
			}
		})
		return seededShadowMap(seed)(bpfMap)
	}

	assert.NoError(t, client.UpdateEbpfMaps(podIdentifier, nil, nil))
	<-deleteDone
	assert.False(t, client.HasBPFContext(podIdentifier))

	// The replacement pod's CNI ADD loads a fresh program pair for the identifier.
	client.policyEndpointeBPFContext.Store(podIdentifier, raceTestBPFContext(7, 200, 9, 201))

	assert.NoError(t, client.UpdateEbpfMaps(podIdentifier, nil, nil))
	assert.Equal(t, uint32(200), cachedMapID(t, client.ingressInMemoryMap, podIdentifier))
	assert.Equal(t, uint32(201), cachedMapID(t, client.egressInMemoryMap, podIdentifier))
}

// Issue #676: an attach for a pod whose CNI DEL is in progress must observe the
// DEL once it gets the lock, instead of loading a new program set for the
// identifier on behalf of a pod that no longer exists.
func TestBpfClient_AttacheBPFProbes_WaitsForInProgressDelete(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).Times(0)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	stubHostVeth(t)

	pod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)

	client.podIdentifierLocks.Lock(podIdentifier) // the CNI DEL holds the lock
	attachDone := make(chan error)
	go func() {
		_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, false)
		attachDone <- err
	}()
	assert.Eventually(t, func() bool { return lockWaiters(client, podIdentifier) == 2 }, time.Second, time.Millisecond)
	client.deletedPods.Store(utils.GetPodNamespacedName(pod.Name, pod.Namespace), time.Now())
	client.podIdentifierLocks.Unlock(podIdentifier)

	assert.NoError(t, receiveWithin(t, attachDone))
	assert.False(t, client.HasBPFContext(podIdentifier))
}

func TestBpfClient_DeleteBPFProbes_ReleasesPodIdentifierLock(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	pod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	seedLastPodOfIdentifier(t, client, podIdentifier, podKey, 100, 101)

	assert.NoError(t, client.DeleteBPFProbes(pod, podIdentifier))
	assert.False(t, client.HasBPFContext(podIdentifier))
	assert.Zero(t, client.podIdentifierLocks.len())
}

// The first-pod decision is made under the lock, after a CNI DEL of the
// identifier's last pod has finished, so an attach that loads a fresh program
// set reports it and the CNI ADD programs the new maps.
func TestBpfClient_AttacheBPFProbes_ReportsFreshLoadAfterLastPodDeleted(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	podIdentifier := utils.GetPodIdentifier("ds-new", "ns")
	newPod := types.NamespacedName{Name: "ds-new", Namespace: "ns"}
	oldPod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	oldPodKey := utils.GetPodNamespacedName(oldPod.Name, oldPod.Namespace)
	seedLastPodOfIdentifier(t, client, podIdentifier, oldPodKey, 100, 101)
	assert.True(t, client.HasBPFContext(podIdentifier), "precondition: old pod's programs exist")
	assert.NoError(t, client.DeleteBPFProbes(oldPod, podIdentifier))

	ingressPinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "ingress")
	egressPinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(map[string]goelf.BpfData{ingressPinPath: mapsForDirection("ingress", 7)}, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(map[string]goelf.BpfData{egressPinPath: mapsForDirection("egress", 9)}, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient
	stubHostVeth(t)

	first, err := client.AttacheBPFProbes(newPod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	assert.NoError(t, err)
	assert.True(t, first, "a fresh program load must be reported so the caller programs the new maps")

	// A second pod of the identifier reuses the programs.
	otherPod := types.NamespacedName{Name: "ds-other", Namespace: "ns"}
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil)
	first, err = client.AttacheBPFProbes(otherPod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	assert.NoError(t, err)
	assert.False(t, first)
}

// The pod-state writers go through the context's map FDs, which a concurrent
// CNI DEL closes; they must wait for the identifier lock too.
func TestBpfClient_PodStateWritersWaitForPodIdentifierLock(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	podIdentifier := utils.GetPodIdentifier("ds-old", "ns")
	writers := map[string]func() error{
		"UpdatePodStateEbpfMaps": func() error {
			return client.UpdatePodStateEbpfMaps(podIdentifier, POD_STATE_MAP_KEY, DEFAULT_ALLOW, true, true)
		},
		"CreatePodStateEbpfEntryIfNotExists": func() error {
			return client.CreatePodStateEbpfEntryIfNotExists(podIdentifier, CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW)
		},
		"UpdateClusterPolicyEbpfMaps": func() error {
			return client.UpdateClusterPolicyEbpfMaps(podIdentifier, nil, nil)
		},
		"UpdateEbpfMaps": func() error {
			return client.UpdateEbpfMaps(podIdentifier, nil, nil)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			client.podIdentifierLocks.Lock(podIdentifier) // a CNI DEL in progress
			done := make(chan error)
			go func() { done <- write() }()
			ranUnderLock := false
			select {
			case <-done:
				ranUnderLock = true
			case <-time.After(50 * time.Millisecond):
			}
			client.podIdentifierLocks.Unlock(podIdentifier) // DEL finished: no context left
			if ranUnderLock {
				t.Fatal("writer ran while the identifier lock was held")
			}
			assert.ErrorContains(t, <-done, "no bpf context registered")
		})
	}
}

// ReAttachEbpfProbes runs at startup and calls the locked pod-state writer for
// each identifier it reattaches, so it must not hold an identifier lock itself.
func TestBpfClient_ReAttachEbpfProbes_ReleasesPodIdentifierLocks(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	client.ingressBinary, client.egressBinary = "ingress.bpf.o", "egress.bpf.o"
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	podIdentifier := utils.GetPodIdentifier("ds-a", "ns")
	ingressPinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "ingress")
	egressPinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "egress")
	client.interfaceNametoIngressPinPath = map[string]string{"eni1": ingressPinPath}
	client.interfaceNametoEgressPinPath = map[string]string{"eni1": egressPinPath}

	notAMap := disposableFD(t)
	defer syscall.Close(notAMap)
	loaded := func(direction, pinPath string, progFD int, podStateMap string) map[string]goelf.BpfData {
		d := mapsForDirection(direction, progFD)
		d.Maps[podStateMap] = goebpfmaps.BpfMap{MapFD: uint32(notAMap)}
		return map[string]goelf.BpfData{pinPath: d}
	}
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockSDKClient.EXPECT().LoadBpfFile(client.ingressBinary, podIdentifier).Return(loaded("ingress", ingressPinPath, 7, utils.TC_INGRESS_POD_STATE_MAP), nil, nil)
	mockSDKClient.EXPECT().LoadBpfFile(client.egressBinary, podIdentifier).Return(loaded("egress", egressPinPath, 9, utils.TC_EGRESS_POD_STATE_MAP), nil, nil)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("eni1", 7, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("eni1", 9, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	done := make(chan error)
	go func() { done <- client.ReAttachEbpfProbes() }()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("ReAttachEbpfProbes did not return")
	}
	value, ok := client.policyEndpointeBPFContext.Load(podIdentifier)
	require.True(t, ok)
	assert.Equal(t, 7, value.(BPFContext).ingressPgmInfo.Program.ProgFD)
	assert.Equal(t, 9, value.(BPFContext).egressPgmInfo.Program.ProgFD)
	assert.Zero(t, client.podIdentifierLocks.len())
}

func TestShadowMapForLocked_RejectsUnexpectedCacheValue(t *testing.T) {
	cache := new(sync.Map)
	cache.Store("ds@ns", "not a shadow map")
	_, err := shadowMapForLocked(cache, "ds@ns", goebpfmaps.BpfMap{MapID: 200})
	assert.ErrorContains(t, err, "unexpected type string")
}

// A CNI ADD for a pod recreated under the same name (a StatefulSet pod, say)
// must not be skipped by the previous pod's deleted-pod marker, even when that
// marker is written by a CNI DEL that holds the identifier lock while the ADD
// waits for it.
func TestBpfClient_AttacheBPFProbes_ConfirmedLiveAttachSurvivesConcurrentDelete(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "web-0", Namespace: "ns"}
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	loaded := func(direction string, progFD int) map[string]goelf.BpfData {
		return map[string]goelf.BpfData{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction): mapsForDirection(direction, progFD)}
	}
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", 7), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", 9), nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient
	stubHostVeth(t)

	client.podIdentifierLocks.Lock(podIdentifier) // the previous web-0's CNI DEL
	type result struct {
		first bool
		err   error
	}
	attachDone := make(chan result)
	go func() {
		first, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
		attachDone <- result{first, err}
	}()
	assert.Eventually(t, func() bool { return lockWaiters(client, podIdentifier) == 2 }, time.Second, time.Millisecond)
	client.deletedPods.Store(podKey, time.Now()) // DEL publishes its marker last
	client.podIdentifierLocks.Unlock(podIdentifier)

	got := receiveWithin(t, attachDone)
	assert.NoError(t, got.err)
	assert.True(t, got.first, "the replacement pod's maps must be programmed")
	_, attached := client.ingressPodToProgMap.Load(podKey)
	assert.True(t, attached, "the replacement pod must be attached")
	_, stillMarked := client.deletedPods.Load(podKey)
	assert.False(t, stillMarked)
}

// Only the attach that loads an identifier's programs reports its first pod. A
// sibling pod and a repeated ADD reuse the programs and their shared maps.
func TestBpfClient_AttacheBPFProbes_OnlyTheLoadingAttachIsFirstPod(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	podIdentifier := utils.GetPodIdentifier("app-b", "ns")
	loaded := func(direction string, progFD int) map[string]goelf.BpfData {
		return map[string]goelf.BpfData{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction): mapsForDirection(direction, progFD)}
	}
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", 7), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", 9), nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil).Times(2)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil).Times(2)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient
	stubHostVeth(t)

	attach := func(name string) bool {
		t.Helper()
		first, err := client.AttacheBPFProbes(types.NamespacedName{Name: name, Namespace: "ns"}, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
		require.NoError(t, err)
		return first
	}
	assert.True(t, attach("app-b-1"), "the attach that loads the programs")
	assert.False(t, attach("app-b-2"), "a sibling reuses the loaded programs")
	assert.False(t, attach("app-b-2"), "a repeated ADD for an attached pod")
}

// The first-pod decision is made under the lock: a CNI ADD that is waiting on
// the lock while the CNI DEL of the identifier's last pod tears it down must
// find no programs, load fresh ones and report the first pod.
func TestBpfClient_AttacheBPFProbes_FirstPodDecidedAfterConcurrentDelete(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	podIdentifier := utils.GetPodIdentifier("ds-new", "ns")
	newPod := types.NamespacedName{Name: "ds-new", Namespace: "ns"}
	oldPod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	seedLastPodOfIdentifier(t, client, podIdentifier, utils.GetPodNamespacedName(oldPod.Name, oldPod.Namespace), 100, 101)

	loaded := func(direction string, progFD int) map[string]goelf.BpfData {
		return map[string]goelf.BpfData{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction): mapsForDirection(direction, progFD)}
	}
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", 7), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", 9), nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient
	stubHostVeth(t)

	client.podIdentifierLocks.Lock(podIdentifier) // the old pod's CNI DEL
	type result struct {
		first bool
		err   error
	}
	attachDone := make(chan result)
	go func() {
		first, err := client.AttacheBPFProbes(newPod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
		attachDone <- result{first, err}
	}()
	assert.Eventually(t, func() bool { return lockWaiters(client, podIdentifier) == 2 }, time.Second, time.Millisecond)
	client.deletePodFromIngressProgPodCaches(oldPod.Name, oldPod.Namespace)
	client.deletePodFromEgressProgPodCaches(oldPod.Name, oldPod.Namespace)
	assert.NoError(t, client.deleteBPFProbes(podIdentifier))
	client.podIdentifierLocks.Unlock(podIdentifier)

	got := receiveWithin(t, attachDone)
	assert.NoError(t, got.err)
	assert.True(t, got.first, "the new pod's freshly loaded maps must be programmed by its CNI ADD")
}

// Concurrent CNI ADDs for two pods of a new identifier: exactly one loads the
// programs and reports the first pod; the other reuses them.
func TestBpfClient_AttacheBPFProbes_ConcurrentSiblingsLoadProgramsOnce(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	podIdentifier := utils.GetPodIdentifier("app-b", "ns")
	loaded := func(direction string, progFD int) map[string]goelf.BpfData {
		return map[string]goelf.BpfData{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction): mapsForDirection(direction, progFD)}
	}
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", 7), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", 9), nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace(gomock.Any(), 7, gomock.Any()).Return(nil).Times(2)
	mockTCClient.EXPECT().TCIngressReplace(gomock.Any(), 9, gomock.Any()).Return(nil).Times(2)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient
	stubHostVeth(t)

	client.podIdentifierLocks.Lock(podIdentifier) // hold both ADDs until they are queued
	firsts := make(chan bool, 2)
	for _, name := range []string{"app-b-1", "app-b-2"} {
		go func() {
			first, err := client.AttacheBPFProbes(types.NamespacedName{Name: name, Namespace: "ns"}, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
			assert.NoError(t, err)
			firsts <- first
		}()
	}
	assert.Eventually(t, func() bool { return lockWaiters(client, podIdentifier) == 3 }, time.Second, time.Millisecond)
	client.podIdentifierLocks.Unlock(podIdentifier)

	a, b := receiveWithin(t, firsts), receiveWithin(t, firsts)
	assert.True(t, a != b, "exactly one ADD must report the first pod, got %v and %v", a, b)
}

// A reconciler attach for a pod already marked deleted must return without
// waiting for the identifier lock: after an agent restart PolicyEndpoints still
// list just-deleted pods, and waiting behind the replacement pod's CNI ADD for
// each of them delays the reconcile of every other identifier.
func TestBpfClient_AttacheBPFProbes_DeletedPodSkipsWithoutWaitingForLock(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	pod := types.NamespacedName{Name: "ds-old", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	client.deletedPods.Store(utils.GetPodNamespacedName(pod.Name, pod.Namespace), time.Now())

	client.podIdentifierLocks.Lock(podIdentifier) // the replacement pod's CNI ADD
	defer client.podIdentifierLocks.Unlock(podIdentifier)
	done := make(chan bool)
	go func() {
		first, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, false)
		done <- err == nil && !first
	}()
	select {
	case ok := <-done:
		assert.True(t, ok)
	case <-time.After(time.Second):
		t.Fatal("reconciler attach of a deleted pod waited for the identifier lock")
	}
}

// probeErrorCount returns the LoadBpfFile-CtDenyProbe error count.
func probeErrorCount(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	assert.NoError(t, sdkAPIErr.WithLabelValues("LoadBpfFile-CtDenyProbe").Write(&m))
	return m.GetCounter().GetValue()
}

// recordClosedFDs replaces closeFD for the test and returns the closed FDs.
func recordClosedFDs(t *testing.T) *[]int {
	t.Helper()
	var closed []int
	saved := closeFD
	closeFD = func(fd int) error {
		closed = append(closed, fd)
		return nil
	}
	t.Cleanup(func() { closeFD = saved })
	return &closed
}

func TestChooseIngressBinary(t *testing.T) {
	// Distinct fake FDs, only so the test can tell which FDs the probe
	// closed. Nothing is opened: the SDK is mocked and closeFD records.
	globalMaps := map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH:                {MapFD: 50},
		POLICY_EVENTS_MAP_PIN_PATH:            {MapFD: 51},
		TC_CONFIG_MAP_PIN_PATH:                {MapFD: 52},
		TCP_RESET_PENDING_MAP_PIN_PATH:        {MapFD: 53},
		POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH: {MapFD: 54},
	}
	// What an agent from before the shared TC maps leaves on the node.
	eventsMapsOnly := map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH:     {MapFD: 50},
		POLICY_EVENTS_MAP_PIN_PATH: {MapFD: 51},
	}
	probeLoaded := map[string]goelf.BpfData{
		"/sys/fs/bpf/globals/aws/programs/CTDENYPROBE_handle_ingress": {
			Program: goebpfprogs.BpfProgram{ProgFD: 60},
			Maps:    map[string]goebpfmaps.BpfMap{utils.TC_INGRESS_MAP: {MapFD: 61}},
		},
	}
	probeMaps := map[string]goebpfmaps.BpfMap{utils.TC_INGRESS_MAP: {MapFD: 61}, utils.TC_INGRESS_POD_STATE_MAP: {MapFD: 62}}

	tests := []struct {
		name           string
		enableIPv6     bool
		eventsChanged  bool
		kfuncErr       error
		globalMaps     map[string]goebpfmaps.BpfMap
		probeErr       error
		wantBinary     string
		wantProbeLater bool
		wantProbe      bool
		wantClosed     []int
		wantProbeError float64
	}{
		{
			name:       "kfuncs missing: regular, no probe",
			kfuncErr:   errors.New(`kfunc "bpf_skb_ct_lookup" not found in kernel BTF`),
			wantBinary: TC_INGRESS_BINARY,
		},
		{
			name:       "probe loads: ct-deny",
			globalMaps: globalMaps,
			wantBinary: TC_INGRESS_CT_DENY_BINARY,
			wantProbe:  true,
			wantClosed: []int{60, 61, 62},
		},
		{
			name:       "probe loads, IPv6: ct-deny",
			enableIPv6: true,
			globalMaps: globalMaps,
			wantBinary: TC_V6_INGRESS_CT_DENY_BINARY,
			wantProbe:  true,
			wantClosed: []int{60, 61, 62},
		},
		{
			name:           "probe fails: regular, counted",
			globalMaps:     globalMaps,
			probeErr:       errors.New("failed to Load the prog: permission denied"),
			wantBinary:     TC_INGRESS_BINARY,
			wantProbe:      true,
			wantClosed:     nil,
			wantProbeError: 1,
		},
		{
			name:           "no global maps yet: probe later",
			wantBinary:     TC_INGRESS_CT_DENY_BINARY,
			wantProbeLater: true,
		},
		{
			// The probe would fail to relocate against the missing maps.
			// The recovered ones are kept for recoverBPFState.
			name:           "shared TC maps missing: probe later",
			globalMaps:     eventsMapsOnly,
			wantBinary:     TC_INGRESS_CT_DENY_BINARY,
			wantProbeLater: true,
		},
		{
			// The events binary replaces the global maps, so the current ones
			// aren't recovered or probed against.
			name:           "events binary changed: probe later",
			eventsChanged:  true,
			globalMaps:     nil,
			wantBinary:     TC_INGRESS_CT_DENY_BINARY,
			wantProbeLater: true,
		},
		{
			name:          "events binary changed, kfuncs missing: regular",
			eventsChanged: true,
			kfuncErr:      errors.New(`kfunc "bpf_skb_ct_lookup" not found in kernel BTF`),
			wantBinary:    TC_INGRESS_BINARY,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			saved := checkKfuncs
			defer func() { checkKfuncs = saved }()
			checkKfuncs = func([]string) error { return tt.kfuncErr }
			closed := recordClosedFDs(t)
			errsBefore := probeErrorCount(t)

			mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			if tt.kfuncErr == nil && !tt.eventsChanged {
				mockBpfClient.EXPECT().RecoverGlobalMaps().Return(tt.globalMaps, nil).Times(1)
			}
			_, ctDenyBinary := ingressBinaries(tt.enableIPv6)
			if tt.wantProbe {
				if tt.probeErr != nil {
					mockBpfClient.EXPECT().LoadBpfFile(ctDenyBinary, ctDenyProbePinPrefix).Return(nil, nil, tt.probeErr).Times(1)
				} else {
					mockBpfClient.EXPECT().LoadBpfFile(ctDenyBinary, ctDenyProbePinPrefix).Return(probeLoaded, probeMaps, nil).Times(1)
				}
			}

			c := &bpfClient{bpfSDKClient: mockBpfClient}
			binary, probeLater := c.chooseIngressBinary(tt.enableIPv6, tt.eventsChanged)
			assert.Equal(t, tt.wantBinary, binary)
			assert.Equal(t, tt.wantProbeLater, probeLater)
			// The probe closes the FDs its own load opened, once each. The recovered
			// global maps stay open and are kept for recoverBPFState, since their
			// FDs are in the SDK's map cache.
			assert.ElementsMatch(t, tt.wantClosed, *closed)
			assert.Equal(t, tt.globalMaps, c.probeGlobalMaps)
			assert.Equal(t, tt.wantProbeError, probeErrorCount(t)-errsBefore)
		})
	}
}

// bpffsRecorder records unpinned paths and closed FDs instead of touching bpffs.
type bpffsRecorder struct {
	unpinErr     error  // returned by every unpin, if set
	unpinErrPath string // if set, unpinErr is returned only for this path
	// closeErrPath fails like the SDK when the unlink works but its close
	// fails: the FD field is zeroed and an error returned.
	closeErrPath string
	unpinned     []string
	mapFDs       map[string]uint32 // map FD passed for each unpinned map path
	closed       []int
}

func (r *bpffsRecorder) errFor(pinPath string) error {
	if r.unpinErrPath != "" && pinPath != r.unpinErrPath {
		return nil
	}
	return r.unpinErr
}

func recordBPFFS(t *testing.T) *bpffsRecorder {
	t.Helper()
	r := &bpffsRecorder{mapFDs: map[string]uint32{}}
	origProgram, origMap, origClose := unpinProgram, unpinMap, closeFD
	t.Cleanup(func() { unpinProgram, unpinMap, closeFD = origProgram, origMap, origClose })
	// Like the SDK, a successful unlink zeroes the FD field before closing it.
	unpinProgram = func(p *goebpfprogs.BpfProgram, pinPath string) error {
		r.unpinned = append(r.unpinned, pinPath)
		if err := r.errFor(pinPath); err != nil {
			return err
		}
		p.ProgFD = 0
		if pinPath == r.closeErrPath {
			return errors.New("close failed")
		}
		return nil
	}
	unpinMap = func(m *goebpfmaps.BpfMap, pinPath string) error {
		r.unpinned = append(r.unpinned, pinPath)
		r.mapFDs[pinPath] = m.MapFD
		if err := r.errFor(pinPath); err != nil {
			return err
		}
		m.MapFD = 0
		if pinPath == r.closeErrPath {
			return errors.New("close failed")
		}
		return nil
	}
	closeFD = func(fd int) error {
		r.closed = append(r.closed, fd)
		return nil
	}
	return r
}

// unloadPins is in the order deleteBPFProgramAndMaps unpins.
func unloadPins(podIdentifier, direction string) []string {
	pins := []string{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)}
	for _, name := range utils.NamespacedBPFMapsForDirection(direction) {
		pins = append(pins, utils.GetBPFMapPinPath(podIdentifier, name))
	}
	return pins
}

func concat(lists ...[]string) []string {
	var all []string
	for _, l := range lists {
		all = append(all, l...)
	}
	return all
}

// Fake map FDs; recordBPFFS never closes them.
const (
	testMapFD              = 1001
	testPodStateMapFD      = 1002
	testClusterPolicyMapFD = 1003
)

func loadedProgram(t *testing.T, podIdentifier, direction string) (map[string]goelf.BpfData, int) {
	t.Helper()
	progFD := disposableFD(t)
	t.Cleanup(func() { syscall.Close(progFD) })
	mapName, podStateMapName, clusterPolicyMapName := utils.TC_INGRESS_MAP, utils.TC_INGRESS_POD_STATE_MAP, utils.TC_CLUSTER_POLICY_INGRESS_MAP
	if direction == "egress" {
		mapName, podStateMapName, clusterPolicyMapName = utils.TC_EGRESS_MAP, utils.TC_EGRESS_POD_STATE_MAP, utils.TC_CLUSTER_POLICY_EGRESS_MAP
	}
	// loadBPFProgram requires only this direction's three maps.
	return map[string]goelf.BpfData{utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction): {
		Program: goebpfprogs.BpfProgram{ProgFD: progFD},
		Maps: map[string]goebpfmaps.BpfMap{
			mapName:              {MapID: uint32(progFD), MapFD: testMapFD},
			podStateMapName:      {MapFD: testPodStateMapFD},
			clusterPolicyMapName: {MapFD: testClusterPolicyMapFD},
		},
	}}, progFD
}

// assertUnpinnedMapFDs checks each map pin was unpinned through its own map,
// whose FD the real unpin closes.
func assertUnpinnedMapFDs(t *testing.T, bpffs *bpffsRecorder, podIdentifier, direction string) {
	t.Helper()
	mapPinPath, clusterPolicyMapPinPath := utils.GetBPFMapPinPathFromPodIdentifier(podIdentifier, direction)
	assert.Equal(t, uint32(testMapFD), bpffs.mapFDs[mapPinPath])
	assert.Equal(t, uint32(testClusterPolicyMapFD), bpffs.mapFDs[clusterPolicyMapPinPath])
	assert.Equal(t, uint32(testPodStateMapFD), bpffs.mapFDs[utils.GetPodStateBPFMapPinPathFromPodIdentifier(podIdentifier, direction)])
}

func stubHostVethIfIndex(t *testing.T, fn func(string) (int, error)) {
	t.Helper()
	orig := getHostVethIfIndex
	t.Cleanup(func() { getHostVethIfIndex = orig })
	getHostVethIfIndex = fn
}

func stubHostVeth(t *testing.T) {
	t.Helper()
	orig := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = orig })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "mockedveth0", nil }
	stubHostVethIfIndex(t, func(string) (int, error) { return 1, nil })
}

func assertNotRegistered(t *testing.T, client *bpfClient, pod types.NamespacedName) {
	t.Helper()
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)
	_, ingress := client.ingressPodToProgMap.Load(podKey)
	_, egress := client.egressPodToProgMap.Load(podKey)
	_, veths := client.podAttachedVeths.Load(podKey)
	assert.False(t, ingress || egress || veths, "a failed attach must not register the pod")
}

func sdkAPIErrCount(t *testing.T, label string) float64 {
	t.Helper()
	var m dto.Metric
	assert.NoError(t, sdkAPIErr.WithLabelValues(label).Write(&m))
	return m.GetCounter().GetValue()
}

// #621: ingress loads, then the egress load fails. Nothing is attached, so the
// strict TC mock fails the test on any attach or detach.
func TestBpfClient_AttacheBPFProbes_EgressLoadFailureUnloadsIngress(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "cron-29748810-792ck", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, _ := loadedProgram(t, podIdentifier, "ingress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(nil, nil, errors.New("failed to load progs")),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	client.ingressInMemoryMap.Store(podIdentifier, &InMemoryBpfMap{})
	client.clusterPolicyIngressInMemoryMap.Store(podIdentifier, &InMemoryBpfMap{})
	rollbacksBefore, unpinErrsBefore := sdkAPIErrCount(t, "unloadBPFProgram"), sdkAPIErrCount(t, "unloadBPFProgram-unpin")
	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	assert.ErrorContains(t, err, "failed to load progs")
	assert.Equal(t, float64(1), sdkAPIErrCount(t, "unloadBPFProgram")-rollbacksBefore)
	assert.Equal(t, float64(0), sdkAPIErrCount(t, "unloadBPFProgram-unpin")-unpinErrsBefore)
	_, ingressShadow := client.ingressInMemoryMap.Load(podIdentifier)
	_, clusterPolicyShadow := client.clusterPolicyIngressInMemoryMap.Load(podIdentifier)
	assert.False(t, ingressShadow || clusterPolicyShadow, "the unloaded direction's shadow maps must go")
	assert.False(t, client.HasBPFContext(podIdentifier), "the ingress program must be unloaded")
	assert.Equal(t, unloadPins(podIdentifier, "ingress"), bpffs.unpinned)
	assertNotRegistered(t, client, pod)
}

func TestBpfClient_AttacheBPFProbes_EgressAttachFailureUnloadsBoth(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "job-a-x1", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(errors.New("Link not found"))
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, false)
	assert.ErrorContains(t, err, "Link not found")
	assert.False(t, client.HasBPFContext(podIdentifier))
	assert.ElementsMatch(t, concat(unloadPins(podIdentifier, "ingress"), unloadPins(podIdentifier, "egress")), bpffs.unpinned)
	assertUnpinnedMapFDs(t, bpffs, podIdentifier, "ingress")
	assertUnpinnedMapFDs(t, bpffs, podIdentifier, "egress")
	assertNotRegistered(t, client, pod)
}

func TestBpfClient_AttacheBPFProbes_IngressAttachFailureUnloadsBoth(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "job-b-x1", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, _ := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(errors.New("Link not found"))
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, false)
	assert.ErrorContains(t, err, "Link not found")
	assert.False(t, client.HasBPFContext(podIdentifier))
	assert.ElementsMatch(t, concat(unloadPins(podIdentifier, "ingress"), unloadPins(podIdentifier, "egress")), bpffs.unpinned)
	assertNotRegistered(t, client, pod)
}

// Each hook gets one replace with the loaded program, and nothing is rolled
// back. The strict mock fails the test on any attach, detach or cleanup.
func TestBpfClient_AttacheBPFProbes_ReplacesEachHook(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "job-c-x1", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)
	_, ingressRegistered := client.ingressPodToProgMap.Load(podKey)
	_, egressRegistered := client.egressPodToProgMap.Load(podKey)
	assert.True(t, ingressRegistered && egressRegistered)
	assert.Empty(t, bpffs.unpinned, "a successful replace must not roll anything back")
}

// A failed replace fails the attach like any attach error: the programs this
// call loaded are unloaded and the pod is not registered.
func TestBpfClient_AttacheBPFProbes_ReplaceFailureUnloads(t *testing.T) {
	for _, direction := range []string{"ingress", "egress"} {
		t.Run(direction, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			bpffs := recordBPFFS(t)
			stubHostVeth(t)

			pod := types.NamespacedName{Name: "job-c-x1", Namespace: "ns"}
			podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
			mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
			egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
			gomock.InOrder(
				mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
				mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
			)
			// The strict mock fails the test on any attach or detach.
			if direction == "ingress" {
				mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(errors.New("replace failed"))
			} else {
				mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
				mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(errors.New("replace failed"))
			}
			wantUnpinned := concat(unloadPins(podIdentifier, "ingress"), unloadPins(podIdentifier, "egress"))
			client.bpfSDKClient = mockSDKClient
			client.bpfTCClient = mockTCClient

			_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
			assert.ErrorContains(t, err, "replace failed")
			assert.False(t, client.HasBPFContext(podIdentifier))
			assert.Equal(t, wantUnpinned, bpffs.unpinned)
			assertNotRegistered(t, client, pod)
		})
	}
}

// ReAttachEbpfProbes replaces the filter of each veth whose program it reloads.
func TestBpfClient_ReAttachEbpfProbes_ReplacesFilter(t *testing.T) {
	for _, direction := range []string{"ingress", "egress"} {
		t.Run(direction, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			recordBPFFS(t)
			podIdentifier := utils.GetPodIdentifier("web-a", "ns")
			pinPaths := map[string]string{"eni1": utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)}

			load, progFD := loadedProgram(t, podIdentifier, direction)
			mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(load, nil, nil)
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			if direction == "ingress" {
				client.interfaceNametoIngressPinPath = pinPaths
				mockTCClient.EXPECT().TCEgressReplace("eni1", progFD, gomock.Any()).Return(nil)
			} else {
				client.interfaceNametoEgressPinPath = pinPaths
				mockTCClient.EXPECT().TCIngressReplace("eni1", progFD, gomock.Any()).Return(nil)
			}
			client.bpfSDKClient = mockSDKClient
			client.bpfTCClient = mockTCClient

			assert.NoError(t, client.ReAttachEbpfProbes())
			assert.True(t, client.HasBPFContext(podIdentifier))
		})
	}
}

// recoverBPFState reuses the global maps the ct-deny probe recovered instead
// of recovering them again, so the FDs in the SDK's map cache stay the ones
// the agent uses.
func TestRecoverBPFState_ReusesProbeGlobalMaps(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockBpfClient.EXPECT().RecoverGlobalMaps().Times(0)
	mockBpfClient.EXPECT().RecoverAllBpfProgramsAndMaps().Return(map[string]goelf.BpfData{}, nil).AnyTimes()

	c := NewMockBpfClient()
	c.probeGlobalMaps = map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH:     {MapFD: 50},
		POLICY_EVENTS_MAP_PIN_PATH: {MapFD: 51},
	}
	globalMaps := new(sync.Map)
	conntrackPresent, eventsPresent, eventsFD, _, _, err := c.recoverBPFState(mockTCClient, mockBpfClient, new(sync.Map), globalMaps, false, false, false)
	assert.NoError(t, err)
	assert.True(t, conntrackPresent)
	assert.True(t, eventsPresent)
	assert.Equal(t, 51, eventsFD)
	conntrackMap, ok := globalMaps.Load(CONNTRACK_MAP_PIN_PATH)
	assert.True(t, ok)
	assert.Equal(t, uint32(50), conntrackMap.(goebpfmaps.BpfMap).MapFD)
}

// loadTCSharedMaps reuses only the shared maps recoverBPFState stored. If they
// weren't stored, every restart would create new ones, and the programs pods
// already run would keep the old config.
func TestRecoverBPFState_StoresSharedTCMaps(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	// Distinct fake FDs, only so the test can tell which map was stored under
	// which pin path. Nothing is opened: the SDK is mocked.
	mockBpfClient.EXPECT().RecoverGlobalMaps().Return(map[string]goebpfmaps.BpfMap{
		TC_CONFIG_MAP_PIN_PATH:         {MapFD: 60},
		TCP_RESET_PENDING_MAP_PIN_PATH: {MapFD: 61},
	}, nil)
	mockBpfClient.EXPECT().RecoverAllBpfProgramsAndMaps().Return(map[string]goelf.BpfData{}, nil).AnyTimes()

	c := NewMockBpfClient()
	globalMaps := new(sync.Map)
	_, _, _, _, _, err := c.recoverBPFState(mockTCClient, mockBpfClient, new(sync.Map), globalMaps, false, false, false)
	require.NoError(t, err)
	for pinPath, fd := range map[string]uint32{TC_CONFIG_MAP_PIN_PATH: 60, TCP_RESET_PENDING_MAP_PIN_PATH: 61} {
		stored, ok := globalMaps.Load(pinPath)
		require.True(t, ok, pinPath)
		assert.Equal(t, fd, stored.(goebpfmaps.BpfMap).MapFD, pinPath)
	}
}

// The probe that runs after the events binary created the global maps.
func TestCtDenyBinaryLoads(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	closed := recordClosedFDs(t)
	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockBpfClient.EXPECT().LoadBpfFile(TC_INGRESS_CT_DENY_BINARY, ctDenyProbePinPrefix).Return(nil, nil, errors.New("boom")).Times(1)
	c := &bpfClient{bpfSDKClient: mockBpfClient}
	assert.False(t, c.ctDenyBinaryLoads(TC_INGRESS_CT_DENY_BINARY))
	assert.Empty(t, *closed)
}

// The probe prefix must not be a possible pod identifier prefix, so removing
// its pins can't touch a pod's. Pod names and namespaces are lowercase.
func TestCtDenyProbePinPrefixIsNotAPodIdentifier(t *testing.T) {
	id := utils.GetPodIdentifier("ctdeny.probe.x-abc", "default")
	assert.False(t, strings.HasPrefix(id, ctDenyProbePinPrefix), id)
	assert.NotEqual(t, strings.ToLower(ctDenyProbePinPrefix), ctDenyProbePinPrefix)
	// The SDK splits a pin name at its first "_" to find the prefix, and treats
	// maps under a prefix it doesn't recognize as global.
	assert.NotContains(t, ctDenyProbePinPrefix, "_")
}

// The ct-deny ingress binaries must be installed under the regular ingress
// binary's name. cp keeps its own copy of the names, so check they agree.
func TestCtDenyIngressHostBinaryName(t *testing.T) {
	for _, enableIPv6 := range []bool{false, true} {
		regular, ctDeny := ingressBinaries(enableIPv6)
		assert.Equal(t, regular, cp.HostBinaryName(ctDeny))
		assert.Equal(t, regular, cp.HostBinaryName(regular))
	}
}

// TestCheckAndUpdateBPFBinaries_CtDenyIngress checks that the selected ingress
// binary is compared with the host copy under the regular ingress binary's
// name, so switching between the regular and ct-deny variants, in either
// direction, marks the ingress probes for reload.
func TestCheckAndUpdateBPFBinaries_CtDenyIngress(t *testing.T) {
	tests := []struct {
		name       string
		binary     string
		hostCopy   []byte // installed under the regular ingress binary's name; nil: none
		wantUpdate bool
	}{
		{name: "v4 regular to ct-deny", binary: TC_INGRESS_CT_DENY_BINARY, hostCopy: []byte("regular"), wantUpdate: true},
		{name: "v4 ct-deny to regular", binary: TC_INGRESS_BINARY, hostCopy: []byte("ct-deny"), wantUpdate: true},
		{name: "v4 ct-deny, no host copy", binary: TC_INGRESS_CT_DENY_BINARY, wantUpdate: true},
		{name: "v4 ct-deny, unchanged", binary: TC_INGRESS_CT_DENY_BINARY, hostCopy: []byte("ct-deny"), wantUpdate: false},
		{name: "v6 regular to ct-deny", binary: TC_V6_INGRESS_CT_DENY_BINARY, hostCopy: []byte("regular"), wantUpdate: true},
		{name: "v6 ct-deny, unchanged", binary: TC_V6_INGRESS_CT_DENY_BINARY, hostCopy: []byte("ct-deny"), wantUpdate: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// checkAndUpdateBPFBinaries reads the new binaries from the
			// working directory and their host copies from hostBinaryPath.
			t.Chdir(t.TempDir())
			hostDir := t.TempDir() + "/"
			content := "regular"
			if tt.binary == TC_INGRESS_CT_DENY_BINARY || tt.binary == TC_V6_INGRESS_CT_DENY_BINARY {
				content = "ct-deny"
			}
			assert.NoError(t, os.WriteFile(tt.binary, []byte(content), 0644))
			if tt.hostCopy != nil {
				regular, _ := ingressBinaries(tt.binary == TC_V6_INGRESS_BINARY || tt.binary == TC_V6_INGRESS_CT_DENY_BINARY)
				assert.NoError(t, os.WriteFile(hostDir+regular, tt.hostCopy, 0644))
			}
			ingress, egress, events, err := checkAndUpdateBPFBinaries(nil, []string{tt.binary}, hostDir)
			assert.NoError(t, err)
			assert.Equal(t, tt.wantUpdate, ingress)
			assert.False(t, egress)
			assert.False(t, events)
		})
	}
}

func TestBpfClient_AttacheBPFProbes_FailureKeepsSharedPrograms(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	podIdentifier := utils.GetPodIdentifier("app-7d4b9c-a", "ns")
	livePodKey := utils.GetPodNamespacedName("app-7d4b9c-a", "ns")
	seedLastPodOfIdentifier(t, client, podIdentifier, livePodKey, 100, 101)
	before, _ := client.policyEndpointeBPFContext.Load(podIdentifier)
	ingressProgFD := before.(BPFContext).ingressPgmInfo.Program.ProgFD
	egressProgFD := before.(BPFContext).egressPgmInfo.Program.ProgFD
	t.Cleanup(func() { syscall.Close(ingressProgFD); syscall.Close(egressProgFD) })

	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), gomock.Any()).Times(0)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(errors.New("Link not found"))
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	newPod := types.NamespacedName{Name: "app-7d4b9c-b", Namespace: "ns"}
	_, err := client.AttacheBPFProbes(newPod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	assert.Error(t, err)
	after, ok := client.policyEndpointeBPFContext.Load(podIdentifier)
	require.True(t, ok, "the live pod's programs must stay")
	assert.Equal(t, before, after)
	assert.Empty(t, bpffs.unpinned)
	assert.Empty(t, bpffs.closed)
	_, live := client.ingressPodToProgMap.Load(livePodKey)
	assert.True(t, live)
	assertNotRegistered(t, client, newPod)
}

// After a restart, recovered programs have no registered pods but are still in
// use. Only the program this call loaded is unloaded.
func TestBpfClient_AttacheBPFProbes_FailureKeepsRecoveredProgram(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "app-7d4b9c-a", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	recovered := BPFContext{ingressPgmInfo: goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: 41}}}
	client.policyEndpointeBPFContext.Store(podIdentifier, recovered)

	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", 41, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(errors.New("Link not found"))
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, false)
	assert.Error(t, err)
	after, ok := client.policyEndpointeBPFContext.Load(podIdentifier)
	require.True(t, ok)
	assert.Equal(t, recovered, after, "only the egress program loaded by this call is unloaded")
	assert.Equal(t, unloadPins(podIdentifier, "egress"), bpffs.unpinned)
}

// A pod whose veth is gone, here on its second interface, fails before any
// program is loaded or attached.
func TestBpfClient_AttacheBPFProbes_MissingInterfaceLoadsNothing(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	orig := utils.GetHostVethName
	defer func() { utils.GetHostVethName = orig }()
	utils.GetHostVethName = func(_ string, _ string, index int, _ []string) (string, error) {
		if index == 1 {
			return "", errors.New("veth not found")
		}
		return "mockedveth0", nil
	}
	stubHostVethIfIndex(t, func(string) (int, error) { return 1, nil })

	pod := types.NamespacedName{Name: "multi-nic", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	client.bpfSDKClient = mock_bpfclient.NewMockBpfSDKClient(ctrl)
	client.bpfTCClient = mock_tc.NewMockBpfTc(ctrl)

	_, err := client.AttacheBPFProbes(pod, podIdentifier, 2, false)
	assert.ErrorContains(t, err, "veth not found")
	assert.False(t, client.HasBPFContext(podIdentifier))
	assert.Empty(t, bpffs.unpinned)
	assertNotRegistered(t, client, pod)
}

func TestBpfClient_AttacheBPFProbes_RetryAfterFailedAttachLoadsAgain(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	recordBPFFS(t)
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "cron-29748810-792ck", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	firstIngress, _ := loadedProgram(t, podIdentifier, "ingress")
	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(firstIngress, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(nil, nil, errors.New("failed to load progs")),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(nil)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.Error(t, err)
	first, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)
	assert.True(t, first, "the retry loads fresh programs, so the caller must program their maps")
	value, ok := client.policyEndpointeBPFContext.Load(podIdentifier)
	require.True(t, ok)
	assert.Equal(t, ingressProgFD, value.(BPFContext).ingressPgmInfo.Program.ProgFD)
	assert.Equal(t, egressProgFD, value.(BPFContext).egressPgmInfo.Program.ProgFD)
	_, registered := client.egressPodToProgMap.Load(utils.GetPodNamespacedName(pod.Name, pod.Namespace))
	assert.True(t, registered)
}

func TestBpfClient_ReAttachEbpfProbes_FailedAttachUnloads(t *testing.T) {
	for _, direction := range []string{"ingress", "egress"} {
		t.Run(direction, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			bpffs := recordBPFFS(t)
			podIdentifier := utils.GetPodIdentifier("gone-a", "ns")
			pinPaths := map[string]string{"eni1": utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)}

			load, progFD := loadedProgram(t, podIdentifier, direction)
			mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(load, nil, nil)
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			if direction == "ingress" {
				client.interfaceNametoIngressPinPath = pinPaths
				mockTCClient.EXPECT().TCEgressReplace("eni1", progFD, gomock.Any()).Return(errors.New("Link not found"))
			} else {
				client.interfaceNametoEgressPinPath = pinPaths
				mockTCClient.EXPECT().TCIngressReplace("eni1", progFD, gomock.Any()).Return(errors.New("Link not found"))
			}
			client.bpfSDKClient = mockSDKClient
			client.bpfTCClient = mockTCClient

			assert.NoError(t, client.ReAttachEbpfProbes())
			assert.False(t, client.HasBPFContext(podIdentifier))
			assert.Equal(t, unloadPins(podIdentifier, direction), bpffs.unpinned)
		})
	}
}

// A failed load unpins and closes the objects it created so that a retry for
// the same pod identifier starts from a clean slate.
func TestBpfClient_loadBPFProgram_FailureUnpins(t *testing.T) {
	podIdentifier := "test-abcd"
	pinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "egress")
	mapPinPrefix := utils.BPF_MAPS_PIN_PATH_DIRECTORY + podIdentifier + "_"
	// loadedMaps returned by the SDK on a successful-but-partial call.
	loadedMaps := map[string]goebpfmaps.BpfMap{
		"egress_map":           {MapFD: 21},
		"egress_pod_state_map": {MapFD: 22},
	}
	tests := map[string]struct {
		loadReturn    map[string]goelf.BpfData
		loadMaps      map[string]goebpfmaps.BpfMap
		loadErr       error
		unlinkErrPath string // unpin of this pin fails before unlink; SDK keeps the FD
		closeErrPath  string // unpin of this pin unlinks, zeroes the FD, then fails close
		wantUnpinned  []string
		wantClosed    []int // FDs closed only when the SDK still holds them
	}{
		// SDK-level error: closeLoadedObjects is not called, nothing to unpin.
		"load error": {loadErr: errors.New("failed to load progs")},
		// No program data at pin path: only the maps in loadedMaps are unpinned.
		"no program data": {
			loadReturn:   map[string]goelf.BpfData{},
			loadMaps:     loadedMaps,
			wantUnpinned: []string{mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
		// Invalid program FD (0): program is skipped, maps in loadedMaps are unpinned.
		"invalid program FD": {
			loadReturn:   map[string]goelf.BpfData{pinPath: {Maps: map[string]goebpfmaps.BpfMap{"m": {}}}},
			loadMaps:     loadedMaps,
			wantUnpinned: []string{mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
		// No maps in BpfData: program pin is removed, maps in loadedMaps are unpinned.
		"no maps": {
			loadReturn:   map[string]goelf.BpfData{pinPath: {Program: goebpfprogs.BpfProgram{ProgFD: 7}}},
			loadMaps:     loadedMaps,
			wantUnpinned: []string{pinPath, mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
		// Missing-map failure with non-empty loadedMaps: the new per-map check
		// triggers closeLoadedObjects with the maps the SDK placed in loadedMaps.
		"missing map failure with loaded maps": {
			loadReturn: map[string]goelf.BpfData{pinPath: {
				Program: goebpfprogs.BpfProgram{ProgFD: 7},
				Maps: map[string]goebpfmaps.BpfMap{
					"egress_map":    {MapFD: 31},
					"cp_egress_map": {MapFD: 32},
					// egress_pod_state_map absent — triggers missing-map error
				},
			}},
			loadMaps:     loadedMaps, // SDK also populated loadedMaps
			wantUnpinned: []string{pinPath, mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
		// Unlink fails: the SDK still holds the FD, so closeLoadedObjects must
		// close it itself.
		"prog unpin fails before unlink": {
			loadReturn:    map[string]goelf.BpfData{pinPath: {Program: goebpfprogs.BpfProgram{ProgFD: 7}}},
			loadMaps:      loadedMaps,
			unlinkErrPath: pinPath,
			wantUnpinned:  []string{pinPath, mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
			wantClosed:    []int{7},
		},
		"map unpin fails before unlink": {
			loadReturn:    map[string]goelf.BpfData{},
			loadMaps:      loadedMaps,
			unlinkErrPath: mapPinPrefix + "egress_map",
			wantUnpinned:  []string{mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
			wantClosed:    []int{21},
		},
		// Unlink succeeds but the SDK's own close fails: the SDK has already
		// zeroed the field and released the FD, so nothing may be closed again.
		"prog unpin zeroes FD then fails close": {
			loadReturn:   map[string]goelf.BpfData{pinPath: {Program: goebpfprogs.BpfProgram{ProgFD: 7}}},
			loadMaps:     loadedMaps,
			closeErrPath: pinPath,
			wantUnpinned: []string{pinPath, mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
		"map unpin zeroes FD then fails close": {
			loadReturn:   map[string]goelf.BpfData{},
			loadMaps:     loadedMaps,
			closeErrPath: mapPinPrefix + "egress_map",
			wantUnpinned: []string{mapPinPrefix + "egress_map", mapPinPrefix + "egress_pod_state_map"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			bpffs := recordBPFFS(t)
			if tt.unlinkErrPath != "" {
				bpffs.unpinErr = errors.New("unlink failed")
				bpffs.unpinErrPath = tt.unlinkErrPath
			}
			bpffs.closeErrPath = tt.closeErrPath
			mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(tt.loadReturn, tt.loadMaps, tt.loadErr)
			client := &bpfClient{bpfSDKClient: mockSDKClient}

			_, _, err := client.loadBPFProgram("egress.bpf.o", "egress", podIdentifier)
			assert.Error(t, err)
			assert.ElementsMatch(t, tt.wantUnpinned, bpffs.unpinned)
			assert.ElementsMatch(t, tt.wantClosed, bpffs.closed)
		})
	}
}

func TestBpfClient_AttacheBPFProbes_SecondInterfaceAttachFailureUnloads(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	orig := utils.GetHostVethName
	defer func() { utils.GetHostVethName = orig }()
	utils.GetHostVethName = func(_ string, _ string, index int, _ []string) (string, error) {
		return fmt.Sprintf("mockedveth%d", index), nil
	}
	stubHostVethIfIndex(t, func(name string) (int, error) {
		return 10 + int(name[len(name)-1]-'0'), nil
	})

	pod := types.NamespacedName{Name: "multi-nic", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth0", ingressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCIngressReplace("mockedveth0", egressProgFD, gomock.Any()).Return(nil)
	mockTCClient.EXPECT().TCEgressReplace("mockedveth1", ingressProgFD, gomock.Any()).Return(errors.New("Link not found"))
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	_, err := client.AttacheBPFProbes(pod, podIdentifier, 2, true)
	assert.ErrorContains(t, err, "Link not found")
	assert.False(t, client.HasBPFContext(podIdentifier))
	assert.ElementsMatch(t, concat(unloadPins(podIdentifier, "ingress"), unloadPins(podIdentifier, "egress")), bpffs.unpinned)
	assertNotRegistered(t, client, pod)
}

// A rollback whose unpins fail still drops the program from the context, and
// counts the failure.
func TestBpfClient_AttacheBPFProbes_RollbackUnpinFailureIsCounted(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	bpffs := recordBPFFS(t)
	bpffs.unpinErr = errors.New("unpin failed")
	stubHostVeth(t)

	pod := types.NamespacedName{Name: "job-u-x1", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	ingressLoad, _ := loadedProgram(t, podIdentifier, "ingress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(nil, nil, errors.New("failed to load progs")),
	)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mock_tc.NewMockBpfTc(ctrl)

	unpinErrsBefore := sdkAPIErrCount(t, "unloadBPFProgram-unpin")
	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	assert.ErrorContains(t, err, "failed to load progs")
	assert.Equal(t, float64(1), sdkAPIErrCount(t, "unloadBPFProgram-unpin")-unpinErrsBefore)
	assert.False(t, client.HasBPFContext(podIdentifier))
}

func TestBpfClient_deleteBPFProgramAndMaps_ReturnsUnpinErrors(t *testing.T) {
	podIdentifier := utils.GetPodIdentifier("app-a", "ns")
	for _, pinPath := range unloadPins(podIdentifier, "ingress") {
		t.Run(pinPath, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			bpffs := recordBPFFS(t)
			bpffs.unpinErr, bpffs.unpinErrPath = errors.New("unpin failed"), pinPath
			seedLastPodOfIdentifier(t, client, podIdentifier, utils.GetPodNamespacedName("app-a", "ns"), 100, 101)

			assert.ErrorContains(t, client.deleteBPFProgramAndMaps(podIdentifier, "ingress"), "unpin failed")
			assert.Len(t, bpffs.unpinned, 4, "every pin is still attempted")
		})
	}
}

// A startup reattach that fails with a recovered program, which other pods of
// the identifier may still run, leaves it loaded.
func TestBpfClient_ReAttachEbpfProbes_FailedAttachKeepsRecoveredProgram(t *testing.T) {
	for _, direction := range []string{"ingress", "egress"} {
		t.Run(direction, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			bpffs := recordBPFFS(t)
			podIdentifier := utils.GetPodIdentifier("kept-a", "ns")
			recovered := BPFContext{
				ingressPgmInfo: goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: 41}},
				egressPgmInfo:  goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: 42}},
			}
			client.policyEndpointeBPFContext.Store(podIdentifier, recovered)
			pinPaths := map[string]string{"eni1": utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)}

			client.bpfSDKClient = mock_bpfclient.NewMockBpfSDKClient(ctrl)
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			if direction == "ingress" {
				client.interfaceNametoIngressPinPath = pinPaths
				mockTCClient.EXPECT().TCEgressReplace("eni1", 41, gomock.Any()).Return(errors.New("Link not found"))
			} else {
				client.interfaceNametoEgressPinPath = pinPaths
				mockTCClient.EXPECT().TCIngressReplace("eni1", 42, gomock.Any()).Return(errors.New("Link not found"))
			}
			client.bpfTCClient = mockTCClient

			assert.NoError(t, client.ReAttachEbpfProbes())
			after, ok := client.policyEndpointeBPFContext.Load(podIdentifier)
			require.True(t, ok)
			assert.Equal(t, recovered, after)
			assert.Empty(t, bpffs.unpinned)
		})
	}
}

// When an unpin fails, the SDK leaves that object's FD open; it is closed once,
// and only for the object whose unpin failed.
func TestBpfClient_deleteBPFProgramAndMaps_ClosesFDAfterFailedUnpin(t *testing.T) {
	podIdentifier := utils.GetPodIdentifier("app-a", "ns")
	progPin := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, "ingress")
	mapPin, clusterPolicyMapPin := utils.GetBPFMapPinPathFromPodIdentifier(podIdentifier, "ingress")
	podStatePin := utils.GetPodStateBPFMapPinPathFromPodIdentifier(podIdentifier, "ingress")
	wantClosed := map[string]int{progPin: 300, mapPin: 301, podStatePin: 302, clusterPolicyMapPin: 303}
	for pinPath, fd := range wantClosed {
		t.Run(pinPath, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			bpffs := recordBPFFS(t)
			bpffs.unpinErr, bpffs.unpinErrPath = errors.New("unpin failed"), pinPath
			client.policyEndpointeBPFContext.Store(podIdentifier, BPFContext{ingressPgmInfo: goelf.BpfData{
				Program: goebpfprogs.BpfProgram{ProgFD: 300},
				Maps: map[string]goebpfmaps.BpfMap{
					utils.TC_INGRESS_MAP:                {MapFD: 301},
					utils.TC_INGRESS_POD_STATE_MAP:      {MapFD: 302},
					utils.TC_CLUSTER_POLICY_INGRESS_MAP: {MapFD: 303},
				},
			}})

			assert.ErrorContains(t, client.deleteBPFProgramAndMaps(podIdentifier, "ingress"), "unpin failed")
			assert.Equal(t, []int{fd}, bpffs.closed)
		})
	}
}

// A map missing from the context has no FD to close, even if its unpin fails:
// its zero value must not close fd 0.
func TestBpfClient_deleteBPFProgramAndMaps_FailedUnpinOfMissingMapClosesNothing(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	bpffs := recordBPFFS(t)
	podIdentifier := utils.GetPodIdentifier("app-a", "ns")
	_, clusterPolicyMapPin := utils.GetBPFMapPinPathFromPodIdentifier(podIdentifier, "ingress")
	bpffs.unpinErr, bpffs.unpinErrPath = errors.New("unpin failed"), clusterPolicyMapPin
	client.policyEndpointeBPFContext.Store(podIdentifier, BPFContext{ingressPgmInfo: goelf.BpfData{
		Program: goebpfprogs.BpfProgram{ProgFD: 300},
		Maps:    map[string]goebpfmaps.BpfMap{utils.TC_INGRESS_MAP: {MapFD: 301}},
	}})

	assert.ErrorContains(t, client.deleteBPFProgramAndMaps(podIdentifier, "ingress"), "unpin failed")
	assert.Empty(t, bpffs.closed)
}

// When the unlink works but the SDK's own close fails, the SDK has already
// zeroed the field and given up the FD, so nothing is closed again.
func TestBpfClient_deleteBPFProgramAndMaps_FailedSDKCloseIsNotRepeated(t *testing.T) {
	podIdentifier := utils.GetPodIdentifier("app-a", "ns")
	for _, pinPath := range unloadPins(podIdentifier, "ingress") {
		t.Run(pinPath, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			bpffs := recordBPFFS(t)
			bpffs.closeErrPath = pinPath
			client.policyEndpointeBPFContext.Store(podIdentifier, BPFContext{ingressPgmInfo: goelf.BpfData{
				Program: goebpfprogs.BpfProgram{ProgFD: 300},
				Maps: map[string]goebpfmaps.BpfMap{
					utils.TC_INGRESS_MAP:                {MapFD: 301},
					utils.TC_INGRESS_POD_STATE_MAP:      {MapFD: 302},
					utils.TC_CLUSTER_POLICY_INGRESS_MAP: {MapFD: 303},
				},
			}})

			assert.ErrorContains(t, client.deleteBPFProgramAndMaps(podIdentifier, "ingress"), "close failed")
			assert.Empty(t, bpffs.closed)
		})
	}
}

func TestLoadTCSharedMaps(t *testing.T) {
	// Distinct fake FDs, only so the test can tell a reused map from a loaded
	// one, and which were closed. Nothing is opened: the SDK is mocked and
	// closeFD records.
	recoveredConfig := goebpfmaps.BpfMap{MapFD: 70}
	recoveredPending := goebpfmaps.BpfMap{MapFD: 71}
	recoveredDrop := goebpfmaps.BpfMap{MapFD: 72}
	loadedConfig := goebpfmaps.BpfMap{MapFD: 80}
	loadedDrop := goebpfmaps.BpfMap{MapFD: 81}
	sharedBinary := goelf.BpfCustomData{FilePath: TC_SHARED_BINARY, CustomPinPath: globalMapsPinPrefix}
	allRecovered := map[string]goebpfmaps.BpfMap{
		TC_CONFIG_MAP_PIN_PATH:                recoveredConfig,
		TCP_RESET_PENDING_MAP_PIN_PATH:        recoveredPending,
		POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH: recoveredDrop,
	}
	loadedAll := map[string]goebpfmaps.BpfMap{TC_CONFIG_MAP: loadedConfig, AWS_EVENTS_DROP_COUNT_MAP: loadedDrop}

	tests := []struct {
		name       string
		recovered  map[string]goebpfmaps.BpfMap // pin paths recoverBPFState stored
		reloadMaps bool
		loadMaps   map[string]goebpfmaps.BpfMap
		loadErr    error
		wantLoad   bool
		want       goebpfmaps.BpfMap
		wantDrop   goebpfmaps.BpfMap
		wantClosed []int
		wantErr    bool
	}{
		{
			// Pods' programs reference the pinned maps, so they are kept.
			name:      "recovered: reused",
			recovered: allRecovered,
			want:      recoveredConfig,
			wantDrop:  recoveredDrop,
		},
		{
			name:     "first start: loaded",
			loadMaps: loadedAll,
			wantLoad: true,
			want:     loadedConfig,
			wantDrop: loadedDrop,
		},
		{
			name:       "only one map recovered: loaded",
			recovered:  map[string]goebpfmaps.BpfMap{TC_CONFIG_MAP_PIN_PATH: recoveredConfig},
			loadMaps:   loadedAll,
			wantLoad:   true,
			want:       loadedConfig,
			wantDrop:   loadedDrop,
			wantClosed: []int{int(recoveredConfig.MapFD)},
		},
		{
			// The drop counter is part of the shared set: without its pin the
			// maps are loaded again, and the recovered config is closed.
			name:       "drop counter not recovered: loaded",
			recovered:  map[string]goebpfmaps.BpfMap{TC_CONFIG_MAP_PIN_PATH: recoveredConfig, TCP_RESET_PENDING_MAP_PIN_PATH: recoveredPending},
			loadMaps:   loadedAll,
			wantLoad:   true,
			want:       loadedConfig,
			wantDrop:   loadedDrop,
			wantClosed: []int{int(recoveredConfig.MapFD), int(recoveredPending.MapFD)},
		},
		{
			// The caller reloads every pod's programs, so new maps are
			// safe, and the recovered ones are closed.
			name:       "reload: loaded, recovered closed",
			recovered:  allRecovered,
			reloadMaps: true,
			loadMaps:   loadedAll,
			wantLoad:   true,
			want:       loadedConfig,
			wantDrop:   loadedDrop,
			wantClosed: []int{int(recoveredConfig.MapFD), int(recoveredPending.MapFD), int(recoveredDrop.MapFD)},
		},
		{
			name:     "load fails",
			loadErr:  errors.New("failed to create map"),
			wantLoad: true,
			wantErr:  true,
		},
		{
			name:     "binary has no config map",
			loadMaps: map[string]goebpfmaps.BpfMap{AWS_EVENTS_DROP_COUNT_MAP: loadedDrop},
			wantLoad: true,
			wantErr:  true,
		},
		{
			name:     "binary has no drop counter map",
			loadMaps: map[string]goebpfmaps.BpfMap{TC_CONFIG_MAP: loadedConfig},
			wantLoad: true,
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			if tt.wantLoad {
				mockBpfClient.EXPECT().LoadBpfFileWithCustomData(sharedBinary).Return(nil, tt.loadMaps, tt.loadErr).Times(1)
			}
			c := &bpfClient{bpfSDKClient: mockBpfClient, globalMaps: new(sync.Map)}
			for pinPath, m := range tt.recovered {
				c.globalMaps.Store(pinPath, m)
			}
			closed := recordClosedFDs(t)

			got, gotDrop, err := c.loadTCSharedMaps(tt.reloadMaps)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantDrop, gotDrop)
			assert.Equal(t, tt.wantClosed, *closed, "recovered maps closed")
		})
	}
}

func TestBinaryChanged(t *testing.T) {
	// binaryChanged reads the binary relative to the working directory, as
	// the agent does from the image's root.
	t.Chdir(t.TempDir())
	binary := TC_SHARED_BINARY
	require.NoError(t, os.WriteFile(binary, []byte("new"), 0o644))
	hostDir := "host/"
	require.NoError(t, os.Mkdir(hostDir, 0o755))

	// No copy on the host yet, as on the first start after an upgrade.
	assert.True(t, binaryChanged(binary, hostDir), "missing host copy")

	require.NoError(t, os.WriteFile(hostDir+TC_SHARED_BINARY, []byte("new"), 0o644))
	assert.False(t, binaryChanged(binary, hostDir), "same contents")

	require.NoError(t, os.WriteFile(hostDir+TC_SHARED_BINARY, []byte("old"), 0o644))
	assert.True(t, binaryChanged(binary, hostDir), "different contents")

	// Neither copy readable compares as unchanged, as the agent has always
	// treated it, so the node keeps running on its recovered state rather
	// than reloading every pod's programs from a binary it can't read.
	require.NoError(t, os.Remove(binary))
	require.NoError(t, os.Remove(hostDir+TC_SHARED_BINARY))
	assert.False(t, binaryChanged(binary, hostDir), "both copies missing")
}

// On warm restart recoverBPFState stores the drop-counter map under its pin path,
// so loadTCSharedMaps can reuse it. A fresh load still wins over nothing.
func TestRecoverBPFStatePolicyEventMaps(t *testing.T) {
	dropMap := goebpfmaps.BpfMap{MapFD: 42}
	freshDrop := goebpfmaps.BpfMap{MapFD: 77}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockBpfClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockBpfClient.EXPECT().RecoverGlobalMaps().Return(map[string]goebpfmaps.BpfMap{
		CONNTRACK_MAP_PIN_PATH:                {MapFD: 2},
		POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH: dropMap,
	}, nil).AnyTimes()
	mockBpfClient.EXPECT().RecoverAllBpfProgramsAndMaps().Return(map[string]goelf.BpfData{}, nil).AnyTimes()

	client := NewMockBpfClient()
	_, _, _, _, _, err := client.recoverBPFState(mockTCClient, mockBpfClient, new(sync.Map), client.globalMaps, false, false, false)
	assert.NoError(t, err)

	got, ok := client.resolveGlobalMap(goebpfmaps.BpfMap{}, false, POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH)
	assert.True(t, ok)
	assert.Equal(t, dropMap, got)
	got, ok = client.resolveGlobalMap(freshDrop, true, POLICY_EVENTS_DROP_COUNT_MAP_PIN_PATH)
	assert.True(t, ok)
	assert.Equal(t, freshDrop, got)
	_, ok = client.resolveGlobalMap(goebpfmaps.BpfMap{}, false, "/sys/fs/bpf/globals/aws/maps/does_not_exist")
	assert.False(t, ok)
}

// tcConfig must match struct tc_config in tc_shared.h field for field: both
// fields are __u32, so the struct is 8 bytes and the agent writes the scope where
// the datapath reads it.
func TestTCConfigLayoutMatchesDatapath(t *testing.T) {
	var c tcConfig
	assert.Equal(t, uintptr(8), unsafe.Sizeof(c))
	assert.Equal(t, uintptr(0), unsafe.Offsetof(c.tcpResetOnDeny))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(c.policyEventScope))
}

// The tests below attach the agent's compiled TC programs to a veth in a test
// network namespace. Like the other kernel tests in this package, they need
// root and the objects from `make build-bpf` (see requireBPFKernelTests).

// enterTestNetns moves the test's thread into a new network namespace with a
// veth pair whose host side is named hostVeth, until the test ends. netlink
// works in the calling thread's namespace, so the test must not hand the work
// to other goroutines.
func enterTestNetns(t *testing.T, hostVeth string) netlink.Link {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	require.NoError(t, err)
	ns, err := netns.New()
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, netns.Set(orig))
		ns.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	require.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}, PeerName: "testpeer0"}))
	link, err := netlink.LinkByName(hostVeth)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(link))
	return link
}

// cniHostVethName is the name the VPC CNI gives a pod's host-side veth, which
// is the name the agent looks up (utils.GetHostVethName).
func cniHostVethName(pod types.NamespacedName) string {
	h := sha1.Sum([]byte(fmt.Sprintf("%s.%s", pod.Namespace, pod.Name)))
	return POD_VETH_PREFIX + hex.EncodeToString(h[:])[:11]
}

// hookWatcher is the SDK's TC client, checking the veth's two hooks after
// every attach or detach. The pod's traffic meets whatever the hooks hold
// between two calls.
type hookWatcher struct {
	tc.BpfTc
	t    *testing.T
	link netlink.Link
	// filters holds, after each call, how many filters each hook had.
	filters  []hookFilterCounts
	detaches int
	replaces map[string]int
	// fail holds an error for a replace method to return once, without
	// calling the SDK.
	fail map[string]error
}

// hookFilterCounts is the filter count on the hook that carries the pod's
// ingress program (the veth's TC egress) and on the one that carries its
// egress program (TC ingress).
type hookFilterCounts struct {
	call            string
	ingress, egress int
}

func (w *hookWatcher) record(call string) {
	count := func(hook uint32) int {
		filters, err := netlink.FilterList(w.link, hook)
		require.NoError(w.t, err)
		return len(filters)
	}
	w.filters = append(w.filters, hookFilterCounts{call, count(netlink.HANDLE_MIN_EGRESS), count(netlink.HANDLE_MIN_INGRESS)})
}

func (w *hookWatcher) TCEgressAttach(name string, progFD int, funcName string) error {
	defer w.record("TCEgressAttach")
	return w.BpfTc.TCEgressAttach(name, progFD, funcName)
}

func (w *hookWatcher) TCIngressAttach(name string, progFD int, funcName string) error {
	defer w.record("TCIngressAttach")
	return w.BpfTc.TCIngressAttach(name, progFD, funcName)
}

func (w *hookWatcher) TCEgressReplace(name string, progFD int, funcName string) error {
	defer w.record("TCEgressReplace")
	w.replaces["TCEgressReplace"]++
	if err := w.fail["TCEgressReplace"]; err != nil {
		delete(w.fail, "TCEgressReplace")
		return err
	}
	return w.BpfTc.TCEgressReplace(name, progFD, funcName)
}

func (w *hookWatcher) TCIngressReplace(name string, progFD int, funcName string) error {
	defer w.record("TCIngressReplace")
	w.replaces["TCIngressReplace"]++
	if err := w.fail["TCIngressReplace"]; err != nil {
		delete(w.fail, "TCIngressReplace")
		return err
	}
	return w.BpfTc.TCIngressReplace(name, progFD, funcName)
}

func (w *hookWatcher) TCEgressDetach(name string) error {
	defer w.record("TCEgressDetach")
	w.detaches++
	return w.BpfTc.TCEgressDetach(name)
}

func (w *hookWatcher) TCIngressDetach(name string) error {
	defer w.record("TCIngressDetach")
	w.detaches++
	return w.BpfTc.TCIngressDetach(name)
}

// newAgentClient is a bpfClient as a freshly started agent has it: no record
// of attached pods, and the pod's programs recovered from their pins.
func newAgentClient(tcClient tc.BpfTc, podIdentifier string, progs loadedFamily) *bpfClient {
	contexts := &sync.Map{}
	contexts.Store(podIdentifier, BPFContext{
		ingressPgmInfo: goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: progs.ingressFD}},
		egressPgmInfo:  goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: progs.egressFD}},
	})
	return &bpfClient{
		bpfTCClient:               tcClient,
		policyEndpointeBPFContext: contexts,
		ingressPodToProgMap:       &sync.Map{},
		egressPodToProgMap:        &sync.Map{},
		ingressProgToPodsMap:      &sync.Map{},
		egressProgToPodsMap:       &sync.Map{},
		deletedPods:               &sync.Map{},
	}
}

// hookIDs returns the program IDs of the filters on link's two hooks.
func hookIDs(t *testing.T, link netlink.Link) [2][]uint32 {
	t.Helper()
	var ids [2][]uint32
	for i, hook := range []uint32{netlink.HANDLE_MIN_EGRESS, netlink.HANDLE_MIN_INGRESS} {
		filters, err := netlink.FilterList(link, hook)
		require.NoError(t, err)
		for _, f := range filters {
			ids[i] = append(ids[i], uint32(f.(*netlink.BpfFilter).Id))
		}
	}
	return ids
}

// TestReattachAfterRestartKeepsPodFilteredKernel is #790: after an agent
// restart, the PolicyEndpoint reconcile attaches a policy-selected pod's
// programs again over the filters the previous agent left. The pod's traffic
// must stay filtered throughout, so neither hook may be empty at any point.
func TestReattachAfterRestartKeepsPodFilteredKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	v4 := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}}
	progs := loadFamily(t, dir, v4, TC_INGRESS_BINARY)
	pod := types.NamespacedName{Namespace: "default", Name: "reattach-0"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	link := enterTestNetns(t, cniHostVethName(pod))
	sdkTC := tc.New([]string{POD_VETH_PREFIX, BRANCH_ENI_VETH_PREFIX})

	// The agent before the restart attaches the pod's programs, as on CNI ADD.
	_, err := newAgentClient(sdkTC, podIdentifier, progs).AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, true)
	require.NoError(t, err)
	before := hookIDs(t, link)
	require.Len(t, before[0], 1)
	require.Len(t, before[1], 1)

	// The restarted agent's reconcile attaches them again.
	watcher := &hookWatcher{BpfTc: sdkTC, t: t, link: link, replaces: map[string]int{}}
	_, err = newAgentClient(watcher, podIdentifier, progs).AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
	require.NoError(t, err)

	// The checks below only see TC calls that go through the watcher. If the
	// re-attach used a method the watcher doesn't wrap, they would check
	// nothing and pass, so require a watched call on each hook. TCEgress*
	// calls set the hook with the pod's ingress program, TCIngress* the other.
	var ingressHookCalls, egressHookCalls int
	for _, f := range watcher.filters {
		if strings.HasPrefix(f.call, "TCEgress") {
			ingressHookCalls++
		} else {
			egressHookCalls++
		}
	}
	require.NotZero(t, ingressHookCalls, "no watched TC call set the pod's ingress program")
	require.NotZero(t, egressHookCalls, "no watched TC call set the pod's egress program")

	for _, f := range watcher.filters {
		assert.Equal(t, 1, f.ingress, "filters carrying the pod's ingress program after %s", f.call)
		assert.Equal(t, 1, f.egress, "filters carrying the pod's egress program after %s", f.call)
	}
	assert.Zero(t, watcher.detaches, "the pod's filters were detached")
	assert.Equal(t, map[string]int{"TCEgressReplace": 1, "TCIngressReplace": 1}, watcher.replaces, "each hook replaced once")
	assert.Equal(t, before, hookIDs(t, link), "the pod runs the same programs after the restart")
}

func TestPolicyEventDatapathScope(t *testing.T) {
	tests := []struct {
		name           string
		denyOnly       bool
		acceptConsumed bool
		wantVal        uint32
		wantMsg        string
	}{
		{"scope all at debug", false, true, POLICY_EVENT_SCOPE_ALL, "Policy event logs scope: all"},
		{"scope all above debug", false, false, POLICY_EVENT_SCOPE_DENY, "Policy event logs scope: all (ACCEPT events are not emitted: log level is above debug)"},
		{"scope deny at debug", true, true, POLICY_EVENT_SCOPE_DENY, "Policy event logs scope: deny (ACCEPT events are not emitted)"},
		{"scope deny above debug", true, false, POLICY_EVENT_SCOPE_DENY, "Policy event logs scope: deny (ACCEPT events are not emitted)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotVal, gotMsg := policyEventDatapathScope(tt.denyOnly, tt.acceptConsumed)
			assert.Equal(t, tt.wantVal, gotVal)
			assert.Equal(t, tt.wantMsg, gotMsg)
		})
	}
}

// progID returns the kernel ID of the program fd refers to.
func progID(t *testing.T, fd int) uint32 {
	t.Helper()
	info, err := goebpfprogs.GetBPFprogInfo(fd)
	require.NoError(t, err)
	return info.ID
}

// TestRetryAfterRollbackReplacesFilterKernel: a failed attach unloads what it
// loaded but keeps the filter it already replaced, which runs a program the
// agent no longer has. The retry loads new programs and must leave each hook
// running them.
func TestRetryAfterRollbackReplacesFilterKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	v4 := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}}
	first := loadFamily(t, dir, v4, TC_INGRESS_BINARY)
	retry := loadFamily(t, dir, v4, TC_INGRESS_BINARY)
	// The hook checks below tell the two loads apart only by program ID.
	require.NotEqual(t, progID(t, first.ingressFD), progID(t, retry.ingressFD))
	require.NotEqual(t, progID(t, first.egressFD), progID(t, retry.egressFD))
	pod := types.NamespacedName{Namespace: "default", Name: "rollback-0"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	link := enterTestNetns(t, cniHostVethName(pod))
	recordBPFFS(t)

	// The SDK client returns the loaded programs; only their FDs reach the kernel.
	loaded := func(direction string, fd int) map[string]goelf.BpfData {
		data, _ := loadedProgram(t, podIdentifier, direction)
		pinPath := utils.GetBPFPinPathFromPodIdentifier(podIdentifier, direction)
		d := data[pinPath]
		d.Program.ProgFD = fd
		data[pinPath] = d
		return data
	}
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", first.ingressFD), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", first.egressFD), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("ingress", retry.ingressFD), nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(loaded("egress", retry.egressFD), nil, nil),
	)
	watcher := &hookWatcher{BpfTc: tc.New([]string{POD_VETH_PREFIX, BRANCH_ENI_VETH_PREFIX}), t: t, link: link,
		replaces: map[string]int{}, fail: map[string]error{"TCIngressReplace": errors.New("replace failed")}}
	client, _ := newRaceTestBpfClient(t)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = watcher

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, true)
	require.ErrorContains(t, err, "replace failed")
	require.False(t, client.HasBPFContext(podIdentifier))
	require.Equal(t, [2][]uint32{{progID(t, first.ingressFD)}, nil}, hookIDs(t, link), "the rollback keeps the filter it replaced")

	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, true)
	require.NoError(t, err)
	assert.Equal(t, [2][]uint32{{progID(t, retry.ingressFD)}, {progID(t, retry.egressFD)}}, hookIDs(t, link),
		"each hook must run the retry's program")
	assert.Zero(t, watcher.detaches)
}

func TestBpfClient_AttacheBPFProbes_UnchangedIfIndexShortCircuits(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "kr-0", Namespace: "adv-a"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("eni-kr0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil).Times(1)
	mockTCClient.EXPECT().TCIngressReplace("eni-kr0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil).Times(1)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "eni-kr0", nil }
	stubHostVethIfIndex(t, func(name string) (int, error) {
		require.Equal(t, "eni-kr0", name)
		return 29, nil
	})

	first, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)
	assert.True(t, first)

	// Reconciler call with unchanged ifindex must short-circuit with no TC calls.
	first, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
	require.NoError(t, err)
	assert.False(t, first)

	// Repeated CNI ADD with unchanged ifindex must also short-circuit.
	first, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)
	assert.False(t, first)

	cached, ok := client.podAttachedVeths.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []attachedVeth{{name: "eni-kr0", ifindex: 29}}, cached)
}

func TestBpfClient_AttacheBPFProbes_ReattachesWhenIfIndexChanges(t *testing.T) {
	tests := []struct {
		name             string
		numInterfaces    int
		podConfirmedLive bool
	}{
		{
			name:             "CNI ADD for recreated same-name pod",
			numInterfaces:    INTERFACE_COUNT_DEFAULT,
			podConfirmedLive: true,
		},
		{
			name:             "Reconciler for recreated same-name pod",
			numInterfaces:    INTERFACE_COUNT_UNKNOWN,
			podConfirmedLive: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := newRaceTestBpfClient(t)
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			pod := types.NamespacedName{Name: "kr-0", Namespace: "adv-a"}
			podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
			podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

			ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
			egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
			mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
			gomock.InOrder(
				mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
				mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
			)
			mockTCClient := mock_tc.NewMockBpfTc(ctrl)
			mockTCClient.EXPECT().TCEgressReplace("eni-kr0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil).Times(2)
			mockTCClient.EXPECT().TCIngressReplace("eni-kr0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil).Times(2)
			client.bpfSDKClient = mockSDKClient
			client.bpfTCClient = mockTCClient

			currentIfIndex := 29
			origVeth := utils.GetHostVethName
			t.Cleanup(func() { utils.GetHostVethName = origVeth })
			utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "eni-kr0", nil }
			stubHostVethIfIndex(t, func(name string) (int, error) {
				require.Equal(t, "eni-kr0", name)
				return currentIfIndex, nil
			})

			// Initial pod attaches to ifindex 29.
			first, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
			require.NoError(t, err)
			assert.True(t, first)

			// Missed CNI DEL: pod is recreated with the same host veth name and new ifindex 54.
			currentIfIndex = 54
			first, err = client.AttacheBPFProbes(pod, podIdentifier, tt.numInterfaces, tt.podConfirmedLive)
			require.NoError(t, err)
			assert.False(t, first)

			cached, ok := client.podAttachedVeths.Load(podKey)
			require.True(t, ok)
			assert.Equal(t, []attachedVeth{{name: "eni-kr0", ifindex: 54}}, cached)

			// Subsequent reconcile with unchanged new ifindex short-circuits again.
			first, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
			require.NoError(t, err)
			assert.False(t, first)
		})
	}
}

func TestBpfClient_AttacheBPFProbes_ReattachCleansStaleProgFDMapping(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "app-0", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	const oldIngressFD, oldEgressFD = 3, 5
	const newIngressFD, newEgressFD = 13, 15

	client.ingressPodToProgMap.Store(podKey, oldIngressFD)
	client.ingressProgToPodsMap.Store(oldIngressFD, map[string]struct{}{podKey: {}})
	client.egressPodToProgMap.Store(podKey, oldEgressFD)
	client.egressProgToPodsMap.Store(oldEgressFD, map[string]struct{}{podKey: {}})
	client.podAttachedVeths.Store(podKey, []attachedVeth{{name: "eni-app0", ifindex: 29}})
	client.policyEndpointeBPFContext.Store(podIdentifier, BPFContext{
		ingressPgmInfo: goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: newIngressFD}},
		egressPgmInfo:  goelf.BpfData{Program: goebpfprogs.BpfProgram{ProgFD: newEgressFD}},
	})

	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("eni-app0", newIngressFD, utils.TC_INGRESS_PROG).Return(nil).Times(1)
	mockTCClient.EXPECT().TCIngressReplace("eni-app0", newEgressFD, utils.TC_EGRESS_PROG).Return(nil).Times(1)
	client.bpfSDKClient = mock_bpfclient.NewMockBpfSDKClient(ctrl)
	client.bpfTCClient = mockTCClient

	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "eni-app0", nil }
	stubHostVethIfIndex(t, func(string) (int, error) { return 54, nil })

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)

	gotIngressFD, ok := client.ingressPodToProgMap.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, newIngressFD, gotIngressFD)
	_, oldIngressPresent := client.ingressProgToPodsMap.Load(oldIngressFD)
	assert.False(t, oldIngressPresent, "stale ingress progFD mapping must be removed")
	newIngressSet, ok := client.ingressProgToPodsMap.Load(newIngressFD)
	require.True(t, ok)
	assert.Contains(t, newIngressSet.(map[string]struct{}), podKey)

	gotEgressFD, ok := client.egressPodToProgMap.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, newEgressFD, gotEgressFD)
	_, oldEgressPresent := client.egressProgToPodsMap.Load(oldEgressFD)
	assert.False(t, oldEgressPresent, "stale egress progFD mapping must be removed")
	newEgressSet, ok := client.egressProgToPodsMap.Load(newEgressFD)
	require.True(t, ok)
	assert.Contains(t, newEgressSet.(map[string]struct{}), podKey)
}

func TestBpfClient_AttacheBPFProbes_MultiNICReattachesWhenOneIfIndexChanges(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	client.isMultiNICEnabled = true
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "multi-0", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("eni-m0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil).Times(2)
	mockTCClient.EXPECT().TCIngressReplace("eni-m0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil).Times(2)
	mockTCClient.EXPECT().TCEgressReplace("eni-m1", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil).Times(2)
	mockTCClient.EXPECT().TCIngressReplace("eni-m1", egressProgFD, utils.TC_EGRESS_PROG).Return(nil).Times(2)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	ifIndexes := map[string]int{
		"eni-m0": 10,
		"eni-m1": 11,
	}
	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(_ string, _ string, index int, _ []string) (string, error) {
		return fmt.Sprintf("eni-m%d", index), nil
	}
	stubHostVethIfIndex(t, func(name string) (int, error) {
		return ifIndexes[name], nil
	})

	// Initial attach for 2 interfaces.
	_, err := client.AttacheBPFProbes(pod, podIdentifier, 2, true)
	require.NoError(t, err)

	// Reconcile with INTERFACE_COUNT_UNKNOWN while both ifindexes match must short-circuit.
	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
	require.NoError(t, err)

	// Only the second interface's ifindex changes.
	ifIndexes["eni-m1"] = 42
	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
	require.NoError(t, err)

	cached, ok := client.podAttachedVeths.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []attachedVeth{
		{name: "eni-m0", ifindex: 10},
		{name: "eni-m1", ifindex: 42},
	}, cached)

	// Subsequent reconcile with updated ifindexes short-circuits again.
	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_UNKNOWN, false)
	require.NoError(t, err)
}

func TestBpfClient_AttacheBPFProbes_ReattachesWhenVethPrefixChanges(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "app-0", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	gomock.InOrder(
		mockTCClient.EXPECT().TCEgressReplace("eni-app0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCIngressReplace("eni-app0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCEgressReplace("vlan-app0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCIngressReplace("vlan-app0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil),
	)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	currentVeth := "eni-app0"
	ifIndexes := map[string]int{"eni-app0": 29}
	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return currentVeth, nil }
	stubHostVethIfIndex(t, func(name string) (int, error) {
		idx, ok := ifIndexes[name]
		if !ok {
			return 0, errors.New("Link not found")
		}
		return idx, nil
	})

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)

	// Replacement uses a branch-ENI vlan link while the old eni link is gone.
	delete(ifIndexes, "eni-app0")
	currentVeth = "vlan-app0"
	ifIndexes["vlan-app0"] = 54

	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)

	cached, ok := client.podAttachedVeths.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []attachedVeth{{name: "vlan-app0", ifindex: 54}}, cached)
}

func TestBpfClient_AttacheBPFProbes_FailedReattachKeepsOldIfIndex(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	pod := types.NamespacedName{Name: "retry-0", Namespace: "ns"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	gomock.InOrder(
		mockTCClient.EXPECT().TCEgressReplace("eni-retry0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCIngressReplace("eni-retry0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil),
		// Failed re-attach after veth recreation: ingress succeeds, egress fails.
		mockTCClient.EXPECT().TCEgressReplace("eni-retry0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCIngressReplace("eni-retry0", egressProgFD, utils.TC_EGRESS_PROG).Return(errors.New("replace failed")),
		// Retry must not short-circuit and must attach both directions.
		mockTCClient.EXPECT().TCEgressReplace("eni-retry0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil),
		mockTCClient.EXPECT().TCIngressReplace("eni-retry0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil),
	)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	currentIfIndex := 29
	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "eni-retry0", nil }
	stubHostVethIfIndex(t, func(string) (int, error) { return currentIfIndex, nil })

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)

	currentIfIndex = 54
	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.ErrorContains(t, err, "replace failed")

	cached, ok := client.podAttachedVeths.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []attachedVeth{{name: "eni-retry0", ifindex: 29}}, cached, "failed re-attach must not overwrite cached ifindex")

	_, err = client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)

	cached, ok = client.podAttachedVeths.Load(podKey)
	require.True(t, ok)
	assert.Equal(t, []attachedVeth{{name: "eni-retry0", ifindex: 54}}, cached)
}

func TestBpfClient_DeleteBPFProbes_EvictsCachedVethIfIndex(t *testing.T) {
	client, _ := newRaceTestBpfClient(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	recordBPFFS(t)

	pod := types.NamespacedName{Name: "kr-0", Namespace: "adv-a"}
	podIdentifier := utils.GetPodIdentifier(pod.Name, pod.Namespace)
	podKey := utils.GetPodNamespacedName(pod.Name, pod.Namespace)

	ingressLoad, ingressProgFD := loadedProgram(t, podIdentifier, "ingress")
	egressLoad, egressProgFD := loadedProgram(t, podIdentifier, "egress")
	mockSDKClient := mock_bpfclient.NewMockBpfSDKClient(ctrl)
	gomock.InOrder(
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(ingressLoad, nil, nil),
		mockSDKClient.EXPECT().LoadBpfFile(gomock.Any(), podIdentifier).Return(egressLoad, nil, nil),
	)
	mockTCClient := mock_tc.NewMockBpfTc(ctrl)
	mockTCClient.EXPECT().TCEgressReplace("eni-kr0", ingressProgFD, utils.TC_INGRESS_PROG).Return(nil).Times(1)
	mockTCClient.EXPECT().TCIngressReplace("eni-kr0", egressProgFD, utils.TC_EGRESS_PROG).Return(nil).Times(1)
	client.bpfSDKClient = mockSDKClient
	client.bpfTCClient = mockTCClient

	origVeth := utils.GetHostVethName
	t.Cleanup(func() { utils.GetHostVethName = origVeth })
	utils.GetHostVethName = func(string, string, int, []string) (string, error) { return "eni-kr0", nil }
	stubHostVethIfIndex(t, func(string) (int, error) { return 29, nil })

	_, err := client.AttacheBPFProbes(pod, podIdentifier, INTERFACE_COUNT_DEFAULT, true)
	require.NoError(t, err)
	_, ok := client.podAttachedVeths.Load(podKey)
	require.True(t, ok, "veth ifindex must be cached after attach")

	require.NoError(t, client.DeleteBPFProbes(pod, podIdentifier))
	_, ok = client.podAttachedVeths.Load(podKey)
	assert.False(t, ok, "DeleteBPFProbes must evict cached veth ifindex")
}
