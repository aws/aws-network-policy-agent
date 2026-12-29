package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withExtHeader inserts an IPv6 extension header of the given type and
// (hdrlen+1)*8 bytes, PadN-filled, right after the IPv6 header of frame.
func withExtHeader(frame []byte, headerType byte, hdrlen int) []byte {
	ip := ethHeaderLen
	ext := make([]byte, (hdrlen+1)*8)
	ext[0], ext[1], ext[2], ext[3] = frame[ip+6], byte(hdrlen), 1, byte(len(ext)-4) // next header, length, PadN
	out := append(append(append([]byte{}, frame[:ip+ipv6HeaderLen]...), ext...), frame[ip+ipv6HeaderLen:]...)
	out[ip+6] = headerType
	binary.BigEndian.PutUint16(out[ip+4:], binary.BigEndian.Uint16(out[ip+4:])+uint16(len(ext)))
	return out
}

func withHopByHop(frame []byte) []byte { return withExtHeader(frame, 0, 0) }

func withFragment(frame []byte, offsetUnits uint16) []byte {
	ip := ethHeaderLen
	frag := make([]byte, 8)
	frag[0] = frame[ip+6]
	binary.BigEndian.PutUint16(frag[2:], offsetUnits<<3)
	out := append(append(append([]byte{}, frame[:ip+ipv6HeaderLen]...), frag...), frame[ip+ipv6HeaderLen:]...)
	out[ip+6] = 44
	binary.BigEndian.PutUint16(out[ip+4:], binary.BigEndian.Uint16(out[ip+4:])+uint16(len(frag)))
	return out
}

func withExtHeaderChain(frame []byte, headerType byte, count int) []byte {
	out := append([]byte{}, frame...)
	for i := 0; i < count; i++ {
		out = withExtHeader(out, headerType, 0)
	}
	return out
}

// asUDP relabels a frame's transport header as UDP. The ports stay where TCP
// and UDP both keep them.
func asUDP(frame []byte) []byte {
	out := append([]byte{}, frame...)
	if binary.BigEndian.Uint16(out[12:]) == ethTypeIPv4 {
		ip := out[ethHeaderLen : ethHeaderLen+ipv4HeaderLen]
		ip[9] = 17
		ip[10], ip[11] = 0, 0
		sum := checksum(ip)
		ip[10], ip[11] = byte(sum>>8), byte(sum)
		return out
	}
	out[ethHeaderLen+6] = 17
	return out
}

func asICMPv6(frame []byte) []byte {
	out := append([]byte{}, frame...)
	out[ethHeaderLen+6] = 58
	return out
}

// lengthPastEnd sets the frame's first extension header length to its maximum,
// past the end of the packet.
func lengthPastEnd(frame []byte) []byte {
	out := append([]byte{}, frame...)
	out[ethHeaderLen+ipv6HeaderLen+1] = 255
	return out
}

// The policy allows only TCP to allowedPort. A packet whose transport header
// sits behind an IPv6 Hop-by-Hop header must be judged on that transport
// header, and a packet with IP protocol 0 must not match the unused, zeroed
// entries of the policy's port list.
func TestHopByHopPolicyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	fam := family{"v6", netip.MustParseAddrPort("[fd00::1]:40000"), netip.MustParseAddrPort("[fd00:1::2]:80"),
		EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}}
	progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])

	t.Run("ingress", func(t *testing.T) {
		writeIngressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
		allowIngressTCPPort(t, progs, fam.client.Addr(), allowedPort)
		to := func(port uint16) tcpSegment {
			return tcpSegment{src: fam.client, dst: netip.AddrPortFrom(fam.pod.Addr(), port), seq: 1, flags: tcpFlagSyn}
		}
		for _, tc := range []struct {
			name    string
			packet  []byte
			verdict uint32
		}{
			{"allowed port", to(allowedPort).packet(), tcActOK},
			{"other port", to(9090).packet(), tcActShot},
			{"allowed port behind Hop-by-Hop", withHopByHop(to(allowedPort).packet()), tcActOK},
			{"other port behind Hop-by-Hop", withHopByHop(to(9090).packet()), tcActShot},
			{"allowed port behind a longer Hop-by-Hop", withExtHeader(to(allowedPort).packet(), 0, 1), tcActOK},
			{"other port behind a longer Hop-by-Hop", withExtHeader(to(9090).packet(), 0, 5), tcActShot},
			{"UDP to the TCP port behind Hop-by-Hop", withHopByHop(asUDP(to(allowedPort).packet())), tcActShot},
			{"allowed port behind Destination Options", withExtHeader(to(allowedPort).packet(), 60, 0), tcActOK},
			{"allowed port behind Hop-by-Hop and Destination Options", withHopByHop(withExtHeader(to(allowedPort).packet(), 60, 0)), tcActOK},
			{"other port behind Hop-by-Hop and Destination Options", withHopByHop(withExtHeader(to(9090).packet(), 60, 0)), tcActShot},
			{"allowed port behind Hop-by-Hop and Routing", withHopByHop(withExtHeader(to(allowedPort).packet(), 43, 0)), tcActOK},
			{"other port behind Hop-by-Hop and Routing", withHopByHop(withExtHeader(to(9090).packet(), 43, 0)), tcActShot},
			{"allowed port behind Hop-by-Hop and first fragment", withHopByHop(withFragment(to(allowedPort).packet(), 0)), tcActOK},
			{"later fragment behind Hop-by-Hop has no ports", withHopByHop(withFragment(to(allowedPort).packet(), 1)), tcActShot},
			{"ICMPv6 behind Hop-by-Hop and Destination Options", withHopByHop(withExtHeader(asICMPv6(to(9090).packet()), 60, 0)), tcActOK},
			{"extension chain over the walk limit", withExtHeaderChain(to(allowedPort).packet(), 60, 7), tcActShot},
			{"Hop-by-Hop behind Hop-by-Hop (protocol 0)", withHopByHop(withHopByHop(to(9090).packet())), tcActShot},
			{"truncated after the IPv6 header", withHopByHop(to(9090).packet())[:ethHeaderLen+ipv6HeaderLen], tcActShot},
			{"truncated in the transport header", withHopByHop(to(9090).packet())[:ethHeaderLen+ipv6HeaderLen+8+2], tcActShot},
			{"Hop-by-Hop longer than the packet", lengthPastEnd(withHopByHop(to(9090).packet())), tcActShot},
		} {
			clearMap(t, progs.conntrack)
			verdict, _ := testRun(t, progs.ingressFD, tc.packet)
			assert.Equal(t, tc.verdict, verdict, tc.name)
		}
	})

	t.Run("ingress, rule for any protocol", func(t *testing.T) {
		// A rule with no ports allows every protocol and port, including
		// packets behind a Hop-by-Hop header and protocol 0.
		writeIngressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
		peer := netip.MustParseAddrPort("[fd00::3]:40000")
		key, value := policyKey(peer.Addr()), utils.ComputeTrieValue(nil, true, false)
		require.NoError(t, progs.ingress.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value[0])), 0))
		require.NoError(t, progs.egressProgramIngress.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value[0])), 0))
		syn := tcpSegment{src: peer, dst: netip.AddrPortFrom(fam.pod.Addr(), 9090), seq: 1, flags: tcpFlagSyn}.packet()
		for _, tc := range []struct {
			name   string
			packet []byte
		}{
			{"TCP behind Hop-by-Hop", withHopByHop(syn)},
			{"UDP behind Hop-by-Hop", withHopByHop(asUDP(syn))},
			{"Hop-by-Hop behind Hop-by-Hop (protocol 0)", withHopByHop(withHopByHop(syn))},
		} {
			clearMap(t, progs.conntrack)
			verdict, _ := testRun(t, progs.ingressFD, tc.packet)
			assert.Equal(t, uint32(tcActOK), verdict, tc.name)
		}
	})

	t.Run("egress", func(t *testing.T) {
		writeEgressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
		allowEgressTCPPort(t, progs, fam.client.Addr(), allowedPort)
		to := func(port uint16) tcpSegment {
			return tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), port), seq: 1, flags: tcpFlagSyn}
		}
		for _, tc := range []struct {
			name    string
			packet  []byte
			verdict uint32
		}{
			{"allowed port", to(allowedPort).packet(), tcActOK},
			{"other port", to(9090).packet(), tcActShot},
			{"allowed port behind Hop-by-Hop", withHopByHop(to(allowedPort).packet()), tcActOK},
			{"other port behind Hop-by-Hop", withHopByHop(to(9090).packet()), tcActShot},
			{"allowed port behind Hop-by-Hop and Destination Options", withHopByHop(withExtHeader(to(allowedPort).packet(), 60, 0)), tcActOK},
			{"later fragment behind Hop-by-Hop has no ports", withHopByHop(withFragment(to(allowedPort).packet(), 1)), tcActShot},
			{"ICMPv6 behind Hop-by-Hop and Routing", withHopByHop(withExtHeader(asICMPv6(to(9090).packet()), 43, 0)), tcActOK},
		} {
			clearMap(t, progs.conntrack)
			verdict, _ := testRun(t, progs.egressFD, tc.packet)
			assert.Equal(t, tc.verdict, verdict, tc.name)
		}

		// With TCP reset on deny, a RST the pod sends records no flow, also behind
		// an extension header.
		clearMap(t, progs.conntrack)
		require.NoError(t, writeTCConfig(progs.config, true, POLICY_EVENT_SCOPE_ALL))
		defer func() { require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL)) }()
		rst := tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), allowedPort), seq: 1, flags: tcpFlagRst}
		verdict, _ := testRun(t, progs.egressFD, withHopByHop(rst.packet()))
		assert.Equal(t, uint32(tcActOK), verdict, "egress allows the pod's RST behind Hop-by-Hop")
		assert.Zero(t, countEntries(t, progs.conntrack), "no flow recorded for the RST behind Hop-by-Hop")
	})
}

// A reply passes the pod's ingress deny as part of the flow its egress allowed,
// whichever side added a Hop-by-Hop header.
func TestHopByHopReplyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	fam := family{"v6", netip.MustParseAddrPort("[fd00::1]:443"), netip.MustParseAddrPort("[fd00:1::2]:40000"),
		EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}}
	progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
	writeEgressPodState(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW)
	syn := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}.packet()
	synAck := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagSyn | tcpFlagAck}.packet()
	for _, tc := range []struct {
		name       string
		out, reply []byte
	}{
		{"Hop-by-Hop on the reply", syn, withHopByHop(synAck)},
		{"Hop-by-Hop on the SYN", withHopByHop(syn), synAck},
		{"Hop-by-Hop on both", withHopByHop(syn), withHopByHop(synAck)},
	} {
		clearMap(t, progs.conntrack)
		verdict, _ := testRun(t, progs.egressFD, tc.out)
		require.Equal(t, uint32(tcActOK), verdict, tc.name+": egress allows the SYN")
		verdict, _ = testRun(t, progs.ingressFD, tc.reply)
		assert.Equal(t, uint32(tcActOK), verdict, tc.name+": the reply passes ingress")
	}
}

func TestIPv4ProtocolZeroPolicyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	fam := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}}
	progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
	writeIngressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
	writeEgressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
	allowIngressTCPPort(t, progs, fam.client.Addr(), allowedPort)
	allowEgressTCPPort(t, progs, fam.client.Addr(), allowedPort)

	in := tcpSegment{src: fam.client, dst: netip.AddrPortFrom(fam.pod.Addr(), allowedPort), seq: 1, flags: tcpFlagSyn}
	out := tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), allowedPort), seq: 1, flags: tcpFlagSyn}
	verdict, _ := testRun(t, progs.ingressFD, withIPv4Protocol(in.packet(), 0))
	assert.Equal(t, uint32(tcActShot), verdict, "ingress protocol 0")
	verdict, _ = testRun(t, progs.egressFD, withIPv4Protocol(out.packet(), 0))
	assert.Equal(t, uint32(tcActShot), verdict, "egress protocol 0")
}
