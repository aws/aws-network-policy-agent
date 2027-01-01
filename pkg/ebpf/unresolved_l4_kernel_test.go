package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cluster policy deny names a protocol and port, so it cannot match a packet
// whose transport header was never read. Such packets must be dropped, not
// evaluated on ports of 0. The pod has no namespace policy of its own.

const deniedPort = 9090

// denyTCPPortAdmin writes an admin-tier rule for peer that denies TCP to port.
func denyTCPPortAdmin(t *testing.T, cpMap goebpfmaps.BpfMap, peer netip.Addr, port uint32) {
	t.Helper()
	const ruleSize, maxRules = 16, 24
	const adminDeny = 100*10 + 0 // priority 100, ACTION_DENY
	key := policyKey(peer)
	val := make([]byte, maxRules*ruleSize)
	binary.LittleEndian.PutUint32(val[0:], ipProtoTCP)
	binary.LittleEndian.PutUint32(val[4:], adminDeny)
	binary.LittleEndian.PutUint32(val[8:], port)
	require.NoError(t, cpMap.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&val[0])), 0))
}

// truncV6 cuts an IPv6 frame to n bytes and fixes the payload length.
func truncV6(frame []byte, n int) []byte {
	out := append([]byte{}, frame[:n]...)
	binary.BigEndian.PutUint16(out[ethHeaderLen+4:], uint16(n-ethHeaderLen-ipv6HeaderLen))
	return out
}

// truncV4 cuts an IPv4 frame, options included, to payloadLen bytes after
// the IP header and sets frag_off (flags and offset, host order).
func truncV4(frame []byte, payloadLen int, fragOff uint16) []byte {
	hdrLen := int(frame[ethHeaderLen]&0x0f) * 4
	out := append([]byte{}, frame[:ethHeaderLen+hdrLen+payloadLen]...)
	ip := out[ethHeaderLen : ethHeaderLen+hdrLen]
	binary.BigEndian.PutUint16(ip[2:], uint16(hdrLen+payloadLen))
	binary.BigEndian.PutUint16(ip[6:], fragOff)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	return out
}

type direction struct {
	name   string
	progFD int
	cp     goebpfmaps.BpfMap
	state  goebpfmaps.BpfMap
	to     func(port uint16) tcpSegment
}

func directions(fam family, progs loadedFamily) []direction {
	return []direction{
		{"ingress", progs.ingressFD, progs.cpIngress, progs.ingressPodState, func(port uint16) tcpSegment {
			return tcpSegment{src: fam.client, dst: netip.AddrPortFrom(fam.pod.Addr(), port), seq: 1, flags: tcpFlagSyn}
		}},
		{"egress", progs.egressFD, progs.cpEgress, progs.egressPodState, func(port uint16) tcpSegment {
			return tcpSegment{src: fam.pod, dst: netip.AddrPortFrom(fam.client.Addr(), port), seq: 1, flags: tcpFlagSyn}
		}},
	}
}

// adminDenyOnly puts the pod under a cluster policy that denies the peer's
// TCP/deniedPort and nothing else.
func adminDenyOnly(t *testing.T, d direction, peer netip.Addr) {
	writePodState(t, d.state, POD_STATE_MAP_KEY, DEFAULT_ALLOW)
	writePodState(t, d.state, CLUSTER_POLICY_POD_STATE_MAP_KEY, POLICIES_APPLIED)
	denyTCPPortAdmin(t, d.cp, peer, deniedPort)
}

func TestIPv6UnresolvedL4AdminDenyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	fam := family{"v6", netip.MustParseAddrPort("[fd00::1]:40000"), netip.MustParseAddrPort("[fd00:1::2]:80"),
		EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}}
	progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])

	for _, d := range directions(fam, progs) {
		t.Run(d.name, func(t *testing.T) {
			adminDenyOnly(t, d, fam.client.Addr())
			denied, other := d.to(deniedPort).packet(), d.to(allowedPort).packet()
			chain := func(frame []byte, n int) []byte { return withExtHeaderChain(frame, 60, n) }
			for _, tc := range []struct {
				name    string
				packet  []byte
				verdict uint32
			}{
				{"control: denied port", denied, tcActShot},
				{"control: other port", other, tcActOK},
				{"denied port behind 7 extension headers", chain(denied, 7), tcActShot},
				{"denied port behind 8 extension headers", chain(denied, 8), tcActShot},
				{"other port behind 8 extension headers", chain(other, 8), tcActOK},
				{"denied port behind 9 extension headers", chain(denied, 9), tcActShot},
				{"other port behind 9 extension headers fails closed", chain(other, 9), tcActShot},
				{"denied port, first fragment cut in the TCP header", truncV6(withFragment(denied, 0), ethHeaderLen+ipv6HeaderLen+8+8), tcActShot},
				{"denied port, first fragment ending between extension headers", truncV6(chain(denied, 2), ethHeaderLen+ipv6HeaderLen+8), tcActShot},
				{"denied port, later fragment has no ports", withFragment(denied, 1), tcActOK},
			} {
				clearMap(t, progs.conntrack)
				verdict, _ := testRun(t, d.progFD, tc.packet)
				assert.Equal(t, tc.verdict, verdict, tc.name)
			}

			// With no policy at all the pod keeps passing what it cannot parse.
			writePodState(t, d.state, CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW)
			clearMap(t, progs.conntrack)
			verdict, _ := testRun(t, d.progFD, chain(other, 9))
			assert.Equal(t, uint32(tcActOK), verdict, "no policy: chain over the walk limit passes")
			verdict, _ = testRun(t, d.progFD, truncV6(withFragment(denied, 0), ethHeaderLen+ipv6HeaderLen+8+8))
			assert.Equal(t, uint32(tcActShot), verdict, "no policy: a cut first fragment is still dropped")
		})
	}
}

func TestIPv4OptionsShortL4AdminDenyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	fam := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}}
	progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])

	for _, d := range directions(fam, progs) {
		t.Run(d.name, func(t *testing.T) {
			adminDenyOnly(t, d, fam.client.Addr())
			opts := func(frame []byte) []byte { return withIPv4Options(frame, 4, 0) }
			denied, other := opts(d.to(deniedPort).packet()), opts(d.to(allowedPort).packet())
			udp := func(frame []byte) []byte { return withIPv4Protocol(frame, ipProtoUDP) }
			sctp := func(frame []byte) []byte { return withIPv4Protocol(frame, ipProtoSCTP) }
			for _, tc := range []struct {
				name    string
				packet  []byte
				verdict uint32
			}{
				{"control: denied port with options", denied, tcActShot},
				{"control: other port with options", other, tcActOK},
				{"denied port, 8-byte first fragment", truncV4(denied, 8, ipv4FlagMoreFragments), tcActShot},
				{"denied port, 8 bytes unfragmented", truncV4(denied, 8, 0), tcActShot},
				{"denied port, 19-byte first fragment", truncV4(denied, 19, ipv4FlagMoreFragments), tcActShot},
				{"SCTP, 8-byte first fragment", truncV4(sctp(denied), 8, ipv4FlagMoreFragments), tcActShot},
				{"UDP, 4-byte first fragment", truncV4(udp(denied), 4, ipv4FlagMoreFragments), tcActShot},
				{"UDP, 8-byte first fragment is evaluated", truncV4(udp(denied), 8, ipv4FlagMoreFragments), tcActOK},
				{"denied port, later fragment has no ports", truncV4(denied, 8, 1), tcActOK},
				{"header shorter than the fixed header", withIPv4HeaderLen(denied, 4), tcActShot},
			} {
				clearMap(t, progs.conntrack)
				verdict, _ := testRun(t, d.progFD, tc.packet)
				assert.Equal(t, tc.verdict, verdict, tc.name)
			}
		})
	}
}
