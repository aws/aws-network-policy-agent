package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/stretchr/testify/assert"
)

const (
	ethTypeARP   = 0x0806
	ethTypeVLAN  = 0x8100
	ethTypeDot1Q = 0x88a8
)

func withVLANTags(frame []byte, tags ...uint16) []byte {
	out := append([]byte{}, frame[:12]...)
	for _, tag := range tags {
		out = binary.BigEndian.AppendUint16(out, tag)
		out = binary.BigEndian.AppendUint16(out, 0)
	}
	out = append(out, frame[12:]...)
	return out
}

func arpFrame() []byte {
	frame := binary.BigEndian.AppendUint16(append(append([]byte{}, clientMAC...), podMAC...), ethTypeARP)
	frame = binary.BigEndian.AppendUint16(frame, ethTypeIPv4) // hardware/protocol type
	frame = append(frame, 6, 4, 0, 1)                         // sizes, request
	frame = append(frame, podMAC...)
	frame = append(frame, []byte{10, 0, 1, 2}...)
	frame = append(frame, clientMAC...)
	frame = append(frame, []byte{10, 0, 0, 1}...)
	return frame
}

func TestUnparsedL2FramesKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	families := []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:40000"), netip.MustParseAddrPort("[fd00:1::2]:80"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	}
	for _, fam := range families {
		t.Run(fam.name, func(t *testing.T) {
			progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])

			var sameFamily, otherFamily []byte
			if fam.client.Addr().Is4() {
				sameFamily = tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}.packet()
				otherFamily = tcpSegment{
					src: netip.MustParseAddrPort("[fd00::1]:40000"),
					dst: netip.MustParseAddrPort("[fd00:1::2]:80"),
					seq: 1, flags: tcpFlagSyn,
				}.packet()
			} else {
				sameFamily = tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}.packet()
				otherFamily = tcpSegment{
					src: netip.MustParseAddrPort("10.0.0.1:40000"),
					dst: netip.MustParseAddrPort("10.0.1.2:80"),
					seq: 1, flags: tcpFlagSyn,
				}.packet()
			}
			tagged := withVLANTags(sameFamily, ethTypeVLAN, ethTypeVLAN)
			taggedDot1Q := withVLANTags(sameFamily, ethTypeDot1Q)
			taggedDot1QQinQ := withVLANTags(sameFamily, ethTypeDot1Q, ethTypeVLAN)

			for _, d := range []struct {
				name     string
				progFD   int
				setState func(int)
			}{
				{"ingress", progs.ingressFD,
					func(state int) { writePodState(t, progs.ingressPodState, POD_STATE_MAP_KEY, state) }},
				{"egress", progs.egressFD,
					func(state int) { writePodState(t, progs.egressPodState, POD_STATE_MAP_KEY, state) }},
			} {
				t.Run(d.name, func(t *testing.T) {
					for _, tc := range []struct {
						name    string
						packet  []byte
						verdict uint32
					}{
						{"double VLAN", tagged, tcActShot},
						{"802.1ad outer tag", taggedDot1Q, tcActShot},
						{"802.1ad outer plus VLAN inner", taggedDot1QQinQ, tcActShot},
						{"other IP family", otherFamily, tcActShot},
						{"ARP", arpFrame(), tcActOK},
					} {
						t.Run(tc.name, func(t *testing.T) {
							clearMap(t, progs.conntrack)
							verdict, _ := testRun(t, d.progFD, tc.packet)
							assert.Equal(t, tc.verdict, verdict)
						})
					}

					d.setState(DEFAULT_ALLOW)
					for _, tc := range []struct {
						name   string
						packet []byte
					}{
						{"normal family packet", sameFamily},
						{"double VLAN", tagged},
						{"802.1ad outer plus VLAN inner", taggedDot1QQinQ},
						{"other IP family", otherFamily},
						{"ARP", arpFrame()},
					} {
						t.Run("DEFAULT_ALLOW "+tc.name, func(t *testing.T) {
							clearMap(t, progs.conntrack)
							verdict, _ := testRun(t, d.progFD, tc.packet)
							assert.Equal(t, uint32(tcActOK), verdict)
						})
					}

					d.setState(DEFAULT_ALLOW)
					writePodState(t, mapForDirection(progs, d.name), CLUSTER_POLICY_POD_STATE_MAP_KEY, POLICIES_APPLIED)
					verdict, _ := testRun(t, d.progFD, tagged)
					assert.Equal(t, uint32(tcActShot), verdict, "cluster policy state drops unparsed frames")
					writePodState(t, mapForDirection(progs, d.name), CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW)
					d.setState(DEFAULT_DENY)
				})
			}
		})
	}
}

func mapForDirection(progs loadedFamily, direction string) goebpfmaps.BpfMap {
	if direction == "ingress" {
		return progs.ingressPodState
	}
	return progs.egressPodState
}
