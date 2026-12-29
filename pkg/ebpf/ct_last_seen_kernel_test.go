package ebpf

import (
	"net/netip"
	"testing"
	"unsafe"

	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// onlyLastSeen returns last_seen of the one entry in the conntrack map.
func onlyLastSeen(t *testing.T, conntrack goebpfmaps.BpfMap) uint64 {
	t.Helper()
	keys, err := conntrack.GetAllMapKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1, "one recorded flow")
	key := []byte(keys[0])
	var value utils.ConntrackVal
	require.NoError(t, conntrack.GetMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value))))
	return value.LastSeen
}

func readTCConfig(t *testing.T, configMap goebpfmaps.BpfMap) tcConfig {
	t.Helper()
	key := tcConfigKey
	var config tcConfig
	require.NoError(t, configMap.GetMapEntry(uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&config))))
	return config
}

// TestLastSeenRefreshedOncePerGCPassKernel: last_seen is written when recorded, then once per published GC pass.
func TestLastSeenRefreshedOncePerGCPassKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	for _, fam := range []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:443"), netip.MustParseAddrPort("10.0.1.2:40000"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:443"), netip.MustParseAddrPort("[fd00:1::2]:40000"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	} {
		t.Run(fam.name, func(t *testing.T) {
			// Egress allows, so the SYN records the flow; ingress denies, so replies pass only as its reverse.
			progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
			writePodState(t, progs.egressPodState, POD_STATE_MAP_KEY, DEFAULT_ALLOW)
			require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL))
			publish := gcStartPublisher(progs.config)

			run := func(progFD int, segment tcpSegment) {
				t.Helper()
				verdict, _ := testRun(t, progFD, segment.packet())
				require.Equal(t, uint32(tcActOK), verdict)
			}
			syn := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			ack := tcpSegment{src: fam.pod, dst: fam.client, seq: 2, flags: tcpFlagAck}
			reply := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagAck}

			run(progs.egressFD, syn)
			recorded := onlyLastSeen(t, progs.conntrack)
			require.NotZero(t, recorded, "a new flow is recorded with the time")

			// No pass published since the agent started: nothing to refresh for.
			run(progs.egressFD, ack)
			run(progs.ingressFD, reply)
			assert.Equal(t, recorded, onlyLastSeen(t, progs.conntrack), "no GC pass published: established packets do not write")

			// A pass starts: the first packet refreshes, the ones after it do not.
			passStart, err := utils.KtimeGetNs()
			require.NoError(t, err)
			require.Greater(t, passStart, recorded)
			require.NoError(t, publish(passStart))
			run(progs.egressFD, ack)
			refreshed := onlyLastSeen(t, progs.conntrack)
			assert.GreaterOrEqual(t, refreshed, passStart, "the first packet of the pass refreshes the flow")
			run(progs.ingressFD, reply)
			run(progs.egressFD, ack)
			assert.Equal(t, refreshed, onlyLastSeen(t, progs.conntrack), "later packets of the pass do not write")

			// The reply direction refreshes as well, in the next pass.
			passStart, err = utils.KtimeGetNs()
			require.NoError(t, err)
			require.Greater(t, passStart, refreshed)
			require.NoError(t, publish(passStart))
			run(progs.ingressFD, reply)
			assert.GreaterOrEqual(t, onlyLastSeen(t, progs.conntrack), passStart, "a reply refreshes the flow through its reverse key")

			// Publishing keeps the settings written at startup.
			config := readTCConfig(t, progs.config)
			assert.Equal(t, passStart, config.ctStampAfter)
			assert.Equal(t, uint32(0), config.tcpResetOnDeny)
			assert.Equal(t, uint32(POLICY_EVENT_SCOPE_ALL), config.policyEventScope)
		})
	}
}
