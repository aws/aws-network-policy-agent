package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// withIPv4Options adds optLen bytes of IP options: a Stream ID option whose
// last two bytes, port, sit where the destination port would be if the
// transport header followed a fixed-size IPv4 header, then NOPs.
func withIPv4Options(frame []byte, optLen int, port uint16) []byte {
	ip := ethHeaderLen
	opt := make([]byte, optLen)
	for i := range opt {
		opt[i] = 1 // NOP
	}
	opt[0], opt[1] = 0x88, 0x04
	binary.BigEndian.PutUint16(opt[2:], port)
	out := append(append(append([]byte{}, frame[:ip+ipv4HeaderLen]...), opt...), frame[ip+ipv4HeaderLen:]...)
	out[ip] = ipv4VersionIHL + byte(optLen/4)
	binary.BigEndian.PutUint16(out[ip+2:], binary.BigEndian.Uint16(out[ip+2:])+uint16(optLen))
	binary.BigEndian.PutUint16(out[ip+10:], 0)
	binary.BigEndian.PutUint16(out[ip+10:], checksum(out[ip:ip+ipv4HeaderLen+optLen]))
	return out
}

// withIPv4HeaderLen sets ihl to a value shorter than the fixed header.
func withIPv4HeaderLen(frame []byte, ihl byte) []byte {
	out := append([]byte{}, frame...)
	out[ethHeaderLen] = 0x40 | ihl
	return out
}

// maxIPv4OptionsLen is the most options ihl can describe (ihl 15).
const maxIPv4OptionsLen = 40

func TestIPv4OptionsPolicyKernel(t *testing.T) {
	dir, required := requireBPFKernelTests(t)
	fam := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY, TC_INGRESS_CT_DENY_BINARY}}
	variants := fam.ingressBinaries
	if err := checkKfuncs(ctDenyKfuncs); err != nil {
		require.False(t, required, "kernel lacks the conntrack kfuncs the ct-deny variant needs: %v", err)
		variants = variants[:1]
	}
	for _, ingressBinary := range variants {
		t.Run(ingressBinary, func(t *testing.T) {
			removeTestPins()
			progs := loadFamily(t, dir, fam, ingressBinary)
			writeIngressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
			writeEgressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
			port, tcp, udp := int32(allowedPort), corev1.ProtocolTCP, corev1.ProtocolUDP
			ports := []v1alpha1.Port{{Protocol: &tcp, Port: &port}, {Protocol: &udp, Port: &port}}
			allowPorts(t, progs.ingress, fam.client.Addr(), ports)
			allowPorts(t, progs.egressProgramIngress, fam.client.Addr(), ports)
			allowPorts(t, progs.egress, fam.client.Addr(), ports)
			allowPorts(t, progs.ingressProgramEgress, fam.client.Addr(), ports)

			for _, d := range []struct {
				name     string
				progFD   int
				src, dst func(port uint16) netip.AddrPort
			}{
				{"ingress", progs.ingressFD,
					func(uint16) netip.AddrPort { return fam.client },
					func(port uint16) netip.AddrPort { return netip.AddrPortFrom(fam.pod.Addr(), port) }},
				{"egress", progs.egressFD,
					func(uint16) netip.AddrPort { return fam.pod },
					func(port uint16) netip.AddrPort { return netip.AddrPortFrom(fam.client.Addr(), port) }},
			} {
				syn := func(port uint16) []byte {
					return tcpSegment{src: d.src(port), dst: d.dst(port), seq: 1, flags: tcpFlagSyn}.packet()
				}
				for _, tc := range []struct {
					name    string
					packet  []byte
					verdict uint32
				}{
					{"allowed port with options", withIPv4Options(syn(allowedPort), 4, 0), tcActOK},
					{"allowed port with the most options", withIPv4Options(syn(allowedPort), maxIPv4OptionsLen, 0), tcActOK},
					{"other port with options that read as the allowed port", withIPv4Options(syn(9090), 4, allowedPort), tcActShot},
					{"other port with the most options", withIPv4Options(syn(9090), maxIPv4OptionsLen, allowedPort), tcActShot},
					{"UDP to the allowed port with options", withIPv4Options(withIPv4Protocol(syn(allowedPort), 17), 4, 0), tcActOK},
					{"UDP with options that read as the allowed port", withIPv4Options(withIPv4Protocol(syn(9090), 17), 4, allowedPort), tcActShot},
					{"options longer than the packet", withIPv4HeaderLen(syn(allowedPort)[:ethHeaderLen+ipv4HeaderLen+tcpHeaderLen], 15), tcActShot},
					{"header shorter than the fixed header", withIPv4HeaderLen(syn(allowedPort), 4), tcActShot},
				} {
					clearMap(t, progs.conntrack)
					verdict, _ := testRun(t, d.progFD, tc.packet)
					assert.Equal(t, tc.verdict, verdict, d.name+": "+tc.name)
				}
			}

			// A reply with options passes as part of the flow recorded without them.
			clearMap(t, progs.conntrack)
			allowEgressTCPPort(t, progs, fam.client.Addr(), allowedPort)
			out := tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), allowedPort), seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, out.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows the pod's SYN")
			reply := tcpSegment{src: out.dst, dst: out.src, seq: 100, flags: tcpFlagSyn | tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, withIPv4Options(reply.packet(), maxIPv4OptionsLen, 0))
			assert.Equal(t, uint32(tcActOK), verdict, "the reply with options passes ingress")

			// With TCP reset on deny, a RST the pod sends records no flow, also with options.
			clearMap(t, progs.conntrack)
			require.NoError(t, writeTCConfig(progs.config, true, POLICY_EVENT_SCOPE_ALL))
			defer func() { require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL)) }()
			rst := tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), allowedPort), seq: 1, flags: tcpFlagRst}
			verdict, _ = testRun(t, progs.egressFD, withIPv4Options(rst.packet(), 4, 0))
			assert.Equal(t, uint32(tcActOK), verdict, "egress allows the pod's RST with options")
			assert.Zero(t, countEntries(t, progs.conntrack), "no flow recorded for the RST")
		})
	}
}
