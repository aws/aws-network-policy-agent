package ebpf

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepliesRecoverAfterStartupKernel checks a flow the pod opened before the
// agent started with an empty conntrack map. The pod starts as default allow,
// so the first packet of either side is recorded, and the policy that then
// applies allows only the pod's side. Replies must pass once the pod sends.
func TestRepliesRecoverAfterStartupKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	const peerPort = 18082
	tcp := func(frame []byte) []byte { return frame }
	for _, fam := range []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:18082"), netip.MustParseAddrPort("10.0.1.2:45123"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:18082"), netip.MustParseAddrPort("[fd00:1::2]:45123"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	} {
		for _, proto := range []struct {
			name  string
			frame func([]byte) []byte
		}{{"TCP", tcp}, {"UDP", asUDP}} {
			for _, first := range []string{"reply", "pod"} {
				t.Run(fam.name+"/"+proto.name+"/"+first+" first", func(t *testing.T) {
					progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
					fromPod := func() uint32 {
						verdict, _ := testRun(t, progs.egressFD, proto.frame(tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagAck}.packet()))
						return verdict
					}
					reply := func() uint32 {
						verdict, _ := testRun(t, progs.ingressFD, proto.frame(tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagAck}.packet()))
						return verdict
					}
					writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
					writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
					if first == "reply" {
						require.Equal(t, uint32(tcActOK), reply())
					} else {
						require.Equal(t, uint32(tcActOK), fromPod())
					}

					allowEgressTCPPort(t, progs, fam.client.Addr(), peerPort)
					if proto.name == "UDP" {
						allowUDPPort(t, progs.egress, fam.client.Addr(), peerPort)
						allowUDPPort(t, progs.ingressProgramEgress, fam.client.Addr(), peerPort)
					}
					writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
					writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)

					reply() // denied if the entry was recorded for the peer's side
					assert.Equal(t, uint32(tcActOK), fromPod(), "policy allows the pod's side")
					assert.Equal(t, uint32(tcActOK), reply(), "so replies pass")
				})
			}
		}
	}
}
