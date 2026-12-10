package ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// These tests load the agent's compiled v4 TC programs and run them on
// hand-built IPv4 packets with BPF_PROG_TEST_RUN, like tcp_reset_kernel_test.go,
// and share its helpers.
//
// The v4 programs return TC_ACT_OK before any policy lookup when the packet is
// too short to hold its L4 header. The pod here has no policy that allows the
// peer and its namespace denies by default, so a packet that reaches policy
// evaluation is dropped. A short first fragment (offset 0) must be dropped
// like any other packet. A short later fragment has no L4 header by design
// and must keep passing, since dropping it would lose the whole datagram.

const (
	ipv4FlagMoreFragments = 0x2000
	ipProtoUDP            = 17
	ipProtoSCTP           = 132
)

// shortV4 returns frame (a full TCP SYN) rewritten as an IPv4 packet of the
// given protocol whose IP payload is payloadLen bytes, with the given
// frag_off (flags and offset, host order).
func shortV4(frame []byte, proto byte, payloadLen int, fragOff uint16) []byte {
	out := append([]byte{}, frame[:ethHeaderLen+ipv4HeaderLen+payloadLen]...)
	ip := out[ethHeaderLen : ethHeaderLen+ipv4HeaderLen]
	ip[9] = proto
	binary.BigEndian.PutUint16(ip[2:], uint16(ipv4HeaderLen+payloadLen))
	binary.BigEndian.PutUint16(ip[6:], fragOff)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	return out
}

func TestIPv4ShortFirstFragmentKernel(t *testing.T) {
	dir, required := requireBPFKernelTests(t)
	fam := family{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
		EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY, TC_INGRESS_CT_DENY_BINARY}}

	variants := fam.ingressBinaries
	if err := checkKfuncs(ctDenyKfuncs); err != nil {
		if required {
			t.Fatalf("kernel lacks the conntrack kfuncs the ct-deny variants need (modprobe nf_conntrack): %v", err)
		}
		t.Logf("skipping %s: kernel lacks the conntrack kfuncs: %v", variants[1], err)
		variants = variants[:1]
	}

	for _, ingressBinary := range variants {
		t.Run(ingressBinary, func(t *testing.T) {
			progs := loadFamily(t, dir, fam, ingressBinary)
			runShortFirstFragmentCases(t, fam, progs)
		})
	}
}

func runShortFirstFragmentCases(t *testing.T, fam family, progs loadedFamily) {
	directions := []struct {
		name     string
		progFD   int
		src, dst netip.AddrPort
	}{
		{"ingress", progs.ingressFD, fam.client, fam.pod},
		{"egress", progs.egressFD, fam.pod, fam.client},
	}
	for _, d := range directions {
		syn := tcpSegment{src: d.src, dst: d.dst, seq: 1, flags: tcpFlagSyn}.packet()
		cases := []struct {
			name    string
			packet  []byte
			verdict uint32
		}{
			{"control: full TCP SYN is evaluated and denied", syn, tcActShot},
			// The packet is 8 bytes of TCP: the ports are there, the rest of
			// the header is not.
			{"TCP first fragment, 8 bytes", shortV4(syn, ipProtoTCP, 8, ipv4FlagMoreFragments), tcActShot},
			{"TCP unfragmented, 8 bytes", shortV4(syn, ipProtoTCP, 8, 0), tcActShot},
			{"SCTP first fragment, 8 bytes", shortV4(syn, ipProtoSCTP, 8, ipv4FlagMoreFragments), tcActShot},
			// A UDP header is 8 bytes, so only a shorter payload is too short.
			{"control: UDP first fragment, 8 bytes is evaluated and denied", shortV4(syn, ipProtoUDP, 8, ipv4FlagMoreFragments), tcActShot},
			{"UDP first fragment, 4 bytes", shortV4(syn, ipProtoUDP, 4, ipv4FlagMoreFragments), tcActShot},
			// A later fragment carries no L4 header and must keep passing.
			{"TCP later fragment, 8 bytes", shortV4(syn, ipProtoTCP, 8, 1), tcActOK},
			{"TCP last fragment, 4 bytes", shortV4(syn, ipProtoTCP, 4, 2), tcActOK},
		}
		for _, tc := range cases {
			t.Run(d.name+"/"+tc.name, func(t *testing.T) {
				clearMap(t, progs.conntrack)
				verdict, _ := testRun(t, d.progFD, tc.packet)
				assert.Equal(t, tc.verdict, verdict)
			})
		}
	}
}
