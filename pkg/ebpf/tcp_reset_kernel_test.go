package ebpf

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	goelf "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser"
	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// These tests load the agent's compiled TC programs into the kernel and run
// them on hand-built packets with BPF_PROG_TEST_RUN, which returns the
// program's verdict and the packet as the program left it. They check that a
// denied SYN becomes a well-formed RST only with the flag on, that the egress
// program passes that RST without recording a flow, that the ingress
// program admits replies to a flow the egress program allowed, and that
// neither program takes a new SYN on a flow's reversed tuple for a reply.
//
// They need root and the objects from `make build-bpf` (in pkg/ebpf/c, or in
// BPF_OBJECTS_DIR), so they skip under `make test`. CI runs them with
// BPF_KERNEL_TESTS=required, which turns a skip into a failure.

// tcVerdict values (TC_ACT_* in include/uapi/linux/pkt_cls.h), as the
// programs return them.
const (
	tcActOK        = 0
	tcActShot      = 2
	tcActRedirect  = 7
	ctOwnerIngress = 1
	ctOwnerEgress  = 2
	ctVerdictDeny  = 0
	ctVerdictAllow = 1
)

// testPinPrefix keeps the test's pins apart from an agent's on the same node.
// It has no "_": see ctDenyProbePinPrefix.
const testPinPrefix = "TCPRESETTEST"

// tcpFlag* are the TCP header flag bits (RFC 9293 3.1).
const (
	tcpFlagFin = 0x01
	tcpFlagSyn = 0x02
	tcpFlagRst = 0x04
	tcpFlagPsh = 0x08
	tcpFlagAck = 0x10
	tcpFlagUrg = 0x20
)

const (
	ethHeaderLen  = 14
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	tcpHeaderLen  = 20
	// synOptionsLen is a typical SYN's options (MSS, SACK permitted,
	// timestamps, window scale), which the RST must not carry.
	synOptionsLen = 20
	ipProtoTCP    = 6
	ethTypeIPv4   = 0x0800
	ethTypeIPv6   = 0x86dd
	// The first byte of each IP header: version 4 with a 5-word header, and
	// version 6 with traffic class 0.
	ipv4VersionIHL = 0x45
	ipv6Version    = 0x60
	// ipTTL is the Linux default (net.ipv4.ip_default_ttl); the programs
	// don't read it.
	ipTTL = 64
	// packetBufferLen is enough for every packet in these tests.
	packetBufferLen = 256
)

var (
	clientMAC = []byte{0x02, 0, 0, 0, 0, 0x01} // the host veth, as seen by the pod
	podMAC    = []byte{0x02, 0, 0, 0, 0, 0x02}
)

// requireBPFKernelTests returns the directory with the BPF objects, or skips
// the test where it can't run (not root, objects not built). Under
// BPF_KERNEL_TESTS=required a skip fails instead, so CI can't pass without
// running it; it also returns whether that is set. It mounts bpffs if needed,
// since the loader pins every map there.
func requireBPFKernelTests(t *testing.T) (dir string, required bool) {
	t.Helper()
	required = os.Getenv("BPF_KERNEL_TESTS") == "required"
	skip := t.Skipf
	if required {
		skip = t.Fatalf
	}
	if os.Geteuid() != 0 {
		skip("loading BPF programs needs root")
	}
	dir = os.Getenv("BPF_OBJECTS_DIR")
	if dir == "" {
		dir = "c"
	}
	if _, err := os.Stat(filepath.Join(dir, TC_SHARED_BINARY)); err != nil {
		skip("BPF objects not built (make build-bpf): %v", err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/bpf", &fs); err != nil || fs.Type != unix.BPF_FS_MAGIC {
		require.NoError(t, unix.Mount("bpf", "/sys/fs/bpf", "bpf", 0, ""), "mount bpffs")
	}
	t.Cleanup(removeTestPins)
	return dir, required
}

// removeTestPins removes what the test pinned. Left behind, the next run's
// loader would reuse those maps, with their old contents, instead of creating
// fresh ones.
func removeTestPins() {
	for _, dir := range []string{utils.BPF_PROGRAMS_PIN_PATH_DIRECTORY, utils.BPF_MAPS_PIN_PATH_DIRECTORY} {
		pins, _ := filepath.Glob(dir + testPinPrefix + "*_*")
		for _, pin := range pins {
			os.Remove(pin)
		}
	}
}

// family is one address family's test addresses and binaries. The second
// ingress binary is the ct-deny variant.
type family struct {
	name                       string
	client, pod                netip.AddrPort
	eventsBinary, egressBinary string
	ingressBinaries            []string
}

// loadedFamily holds one address family's programs and the maps the tests
// read or write.
type loadedFamily struct {
	ingressFD, egressFD                                                                                    int
	config, pending, conntrack, events, ingress, egress, ingressPodState, egressPodState                   goebpfmaps.BpfMap
	ingressProgramEgress, egressProgramIngress, ingressProgramEgressPodState, egressProgramIngressPodState goebpfmaps.BpfMap
}

// loadFamily loads the events and shared binaries, then ingressBinary and the
// family's egress binary, with both pods' policy state set to default deny.
// The events and shared binaries come first because the TC programs reference
// their maps. Default deny on both sides means every test packet is denied
// without writing any policy, and the egress side is the hardest case for the
// RST: a pod whose own egress denies everything must still get it out.
func loadFamily(t *testing.T, dir string, fam family, ingressBinary string) loadedFamily {
	t.Helper()
	sdk := goelf.New(goelf.Config{NamespacedMaps: utils.NamespacedBPFMaps})
	var fds []int
	t.Cleanup(func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	})
	load := func(binary, pinPrefix string) (progFD int, maps map[string]goebpfmaps.BpfMap) {
		progs, maps, err := sdk.LoadBpfFile(filepath.Join(dir, binary), testPinPrefix+pinPrefix)
		require.NoError(t, err, "load %s", binary)
		for _, p := range progs {
			progFD = p.Program.ProgFD
			fds = append(fds, progFD)
		}
		for _, m := range maps {
			fds = append(fds, int(m.MapFD))
		}
		return progFD, maps
	}
	_, globalMaps := load(fam.eventsBinary, "EVENTS")
	_, sharedMaps := load(TC_SHARED_BINARY, "SHARED")
	ingressFD, ingressMaps := load(ingressBinary, "POD")
	egressFD, egressMaps := load(fam.egressBinary, "POD")
	// No policy applies to the pod, and its namespace denies by default, so
	// every new connection to or from it is denied.
	for _, stateMap := range []goebpfmaps.BpfMap{
		ingressMaps[utils.TC_INGRESS_POD_STATE_MAP],
		ingressMaps[utils.TC_EGRESS_POD_STATE_MIRROR_MAP],
		egressMaps[utils.TC_INGRESS_POD_STATE_MIRROR_MAP],
		egressMaps[utils.TC_EGRESS_POD_STATE_MAP],
	} {
		writePodState(t, stateMap, POD_STATE_MAP_KEY, DEFAULT_DENY)
		writePodState(t, stateMap, CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW)
	}
	return loadedFamily{ingressFD: ingressFD, egressFD: egressFD,
		config: sharedMaps[TC_CONFIG_MAP], pending: sharedMaps[TCP_RESET_PENDING_MAP],
		conntrack: globalMaps[AWS_CONNTRACK_MAP], events: globalMaps[AWS_EVENTS_MAP], ingress: ingressMaps[utils.TC_INGRESS_MAP], egress: egressMaps[utils.TC_EGRESS_MAP],
		ingressPodState: ingressMaps[utils.TC_INGRESS_POD_STATE_MAP], egressPodState: egressMaps[utils.TC_EGRESS_POD_STATE_MAP],
		ingressProgramEgress: ingressMaps[utils.TC_EGRESS_MIRROR_MAP], egressProgramIngress: egressMaps[utils.TC_INGRESS_MIRROR_MAP],
		ingressProgramEgressPodState: ingressMaps[utils.TC_EGRESS_POD_STATE_MIRROR_MAP], egressProgramIngressPodState: egressMaps[utils.TC_INGRESS_POD_STATE_MIRROR_MAP]}
}

func writePodState(t *testing.T, stateMap goebpfmaps.BpfMap, key, state int) {
	t.Helper()
	writePodStateGeneration(t, stateMap, key, state, 0)
}

func writePodStateGeneration(t *testing.T, stateMap goebpfmaps.BpfMap, key, state int, generation uint32) {
	t.Helper()
	k, value := uint32(key), pod_state{state: uint8(state), generation: generation}
	require.NoError(t, stateMap.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&value)), 0))
}

// testRun runs the program on packet once, the way the kernel would at its
// TC hook, and returns its verdict and the packet it left.
func testRun(t *testing.T, progFD int, packet []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, packetBufferLen)
	attr := struct {
		progFD, retval, dataSizeIn, dataSizeOut uint32
		dataIn, dataOut                         uint64
		repeat, duration                        uint32
	}{
		progFD:      uint32(progFD),
		dataSizeIn:  uint32(len(packet)),
		dataSizeOut: uint32(len(out)),
		dataIn:      uint64(uintptr(unsafe.Pointer(&packet[0]))),
		dataOut:     uint64(uintptr(unsafe.Pointer(&out[0]))),
		repeat:      1,
	}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_TEST_RUN, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	require.Zero(t, errno, "BPF_PROG_TEST_RUN")
	return attr.retval, out[:attr.dataSizeOut]
}

// tcpSegment is a TCP segment and the addresses its checksum covers.
type tcpSegment struct {
	src, dst netip.AddrPort
	seq      uint32
	flags    uint8
}

// packet builds an Ethernet frame from the client to the pod carrying s, with
// synOptionsLen bytes of options because real SYNs carry them, and the RST
// must not: the tests check that the program drops them.
func (s tcpSegment) packet() []byte {
	src, dst := s.src.Addr(), s.dst.Addr()
	tcp := make([]byte, tcpHeaderLen+synOptionsLen)
	binary.BigEndian.PutUint16(tcp[0:], s.src.Port())
	binary.BigEndian.PutUint16(tcp[2:], s.dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], s.seq)
	tcp[12] = byte(len(tcp)/4) << 4 // data offset, in 32-bit words
	tcp[13] = s.flags
	binary.BigEndian.PutUint16(tcp[14:], 64240) // the window Linux advertises in a SYN
	binary.BigEndian.PutUint16(tcp[16:], tcpChecksum(src, dst, tcp))

	ethType, ip := uint16(ethTypeIPv6), make([]byte, ipv6HeaderLen)
	if src.Is4() {
		ethType, ip = ethTypeIPv4, make([]byte, ipv4HeaderLen)
		ip[0] = ipv4VersionIHL
		binary.BigEndian.PutUint16(ip[2:], uint16(ipv4HeaderLen+len(tcp))) // total length
		ip[8], ip[9] = ipTTL, ipProtoTCP
	} else {
		ip[0] = ipv6Version
		binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp))) // payload length
		ip[6], ip[7] = ipProtoTCP, ipTTL                     // next header, hop limit
	}
	// Both IP headers end with the source address, then the destination.
	copy(ip[len(ip)-2*len(src.AsSlice()):], append(src.AsSlice(), dst.AsSlice()...))
	if src.Is4() {
		binary.BigEndian.PutUint16(ip[10:], checksum(ip)) // header checksum
	}
	frame := binary.BigEndian.AppendUint16(append(append([]byte{}, podMAC...), clientMAC...), ethType)
	return append(append(frame, ip...), tcp...)
}

// checksum is the Internet checksum of data. The tests check the program's
// checksums with this independent implementation, so a mistake in the
// program's checksum code shows up as a mismatch. Over a header whose checksum
// field is zero it is the value for that field; over a header with a valid
// checksum it is zero.
func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// tcpChecksum is checksum over segment preceded by the pseudo header of src
// and dst, the part of the TCP checksum input that comes from the IP header
// (RFC 9293 3.1 for IPv4, RFC 8200 8.1 for IPv6).
func tcpChecksum(src, dst netip.Addr, segment []byte) uint16 {
	pseudo := append(src.AsSlice(), dst.AsSlice()...)
	if src.Is4() {
		pseudo = binary.BigEndian.AppendUint16(append(pseudo, 0, ipProtoTCP), uint16(len(segment)))
	} else {
		pseudo = append(binary.BigEndian.AppendUint32(pseudo, uint32(len(segment))), 0, 0, 0, ipProtoTCP)
	}
	return checksum(append(pseudo, segment...))
}

// assertAnsweredWithReset checks that the ingress program answers syn with
// the RST (from the pod back to the client, seq 0, acking syn's seq + 1, no
// options, valid checksums) and that the egress program passes that RST once.
// It returns the ifindex BPF_PROG_TEST_RUN gave the packet, which the programs
// put in their flow and pending keys, read from the pending entry.
func assertAnsweredWithReset(t *testing.T, progs loadedFamily, syn tcpSegment) (ifindex uint32) {
	t.Helper()
	verdict, frame := testRun(t, progs.ingressFD, syn.packet())
	require.Equal(t, uint32(tcActRedirect), verdict)
	ipLen, ethType := ipv6HeaderLen, ethTypeIPv6
	if syn.src.Addr().Is4() {
		ipLen, ethType = ipv4HeaderLen, ethTypeIPv4
	}
	require.Len(t, frame, ethHeaderLen+ipLen+tcpHeaderLen, "RST length")
	assert.Equal(t, clientMAC, frame[0:6], "destination MAC: the host veth")
	assert.Equal(t, podMAC, frame[6:12], "source MAC: the pod")
	assert.Equal(t, uint16(ethType), binary.BigEndian.Uint16(frame[12:]), "EtherType")

	ip, tcp := frame[ethHeaderLen:ethHeaderLen+ipLen], frame[ethHeaderLen+ipLen:]
	if syn.src.Addr().Is4() {
		assert.Equal(t, byte(ipv4VersionIHL), ip[0], "version and header length")
		assert.Equal(t, uint16(ipv4HeaderLen+tcpHeaderLen), binary.BigEndian.Uint16(ip[2:]), "total length")
		assert.Equal(t, byte(ipProtoTCP), ip[9], "protocol")
		assert.Zero(t, checksum(ip), "IPv4 header checksum")
	} else {
		assert.Equal(t, byte(ipv6Version), ip[0], "version")
		assert.Equal(t, uint16(tcpHeaderLen), binary.BigEndian.Uint16(ip[4:]), "payload length")
		assert.Equal(t, byte(ipProtoTCP), ip[6], "next header")
	}
	addrs := ip[len(ip)-2*len(syn.src.Addr().AsSlice()):]
	src, _ := netip.AddrFromSlice(addrs[:len(addrs)/2])
	dst, _ := netip.AddrFromSlice(addrs[len(addrs)/2:])
	assert.Equal(t, syn.dst.Addr(), src, "source: the pod")
	assert.Equal(t, syn.src.Addr(), dst, "destination: the client")
	assert.Equal(t, syn.dst.Port(), binary.BigEndian.Uint16(tcp[0:]), "source port")
	assert.Equal(t, syn.src.Port(), binary.BigEndian.Uint16(tcp[2:]), "destination port")
	assert.Zero(t, binary.BigEndian.Uint32(tcp[4:]), "seq")
	assert.Equal(t, syn.seq+1, binary.BigEndian.Uint32(tcp[8:]), "ack")
	assert.Equal(t, byte(tcpHeaderLen/4)<<4, tcp[12], "data offset")
	assert.Equal(t, byte(tcpFlagRst|tcpFlagAck), tcp[13], "flags")
	assert.Zero(t, tcpChecksum(src, dst, tcp), "TCP checksum")

	pending, err := progs.pending.GetAllMapKeys()
	require.NoError(t, err)
	if assert.Len(t, pending, 1, "RST recorded for the egress program") {
		key := []byte(pending[0])
		ifindex = binary.NativeEndian.Uint32(key[len(key)-4:]) // the key's last field, a __u32
	}

	// The pod's egress policy denies everything, yet the RST passes, and
	// leaves no flow that would let the client's packets on that tuple in as
	// replies.
	verdict, _ = testRun(t, progs.egressFD, frame)
	assert.Equal(t, uint32(tcActOK), verdict, "egress passes the RST")
	assert.Zero(t, countEntries(t, progs.pending), "egress consumed the entry")

	verdict, _ = testRun(t, progs.egressFD, frame)
	assert.Equal(t, uint32(tcActShot), verdict, "a second identical RST is the pod's own and is denied")
	return ifindex
}

// clearMap deletes every entry in m.
func clearMap(t *testing.T, m goebpfmaps.BpfMap) {
	t.Helper()
	keys, err := m.GetAllMapKeys()
	require.NoError(t, err)
	for _, k := range keys {
		key := []byte(k)
		require.NoError(t, m.DeleteMapEntry(uintptr(unsafe.Pointer(&key[0]))))
	}
}

// countEntries is how the tests see what the programs left in a map: that the
// pending RST was consumed, and that no flow was recorded for it.
func countEntries(t *testing.T, m goebpfmaps.BpfMap) int {
	t.Helper()
	keys, err := m.GetAllMapKeys()
	require.NoError(t, err)
	return len(keys)
}

func onlyConntrackValue(t *testing.T, m goebpfmaps.BpfMap) utils.ConntrackVal {
	t.Helper()
	keys, err := m.GetAllMapKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	key := []byte(keys[0])
	var value utils.ConntrackVal
	require.NoError(t, m.GetMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value))))
	return value
}

func TestTCPResetOnDenyKernel(t *testing.T) {
	dir, required := requireBPFKernelTests(t)
	families := []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.1.2:80"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY, TC_INGRESS_CT_DENY_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:40000"), netip.MustParseAddrPort("[fd00:1::2]:80"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY, TC_V6_INGRESS_CT_DENY_BINARY}},
	}
	kfuncsErr := checkKfuncs(ctDenyKfuncs)
	if kfuncsErr != nil && required {
		// nf_conntrack registers the kfuncs when it loads, and the CI runner's
		// kernel has them (both ct-deny variants run there), so in CI their
		// absence means the module isn't loaded, not a kernel without them.
		// Skipping would silently drop half the cases.
		t.Fatalf("kernel lacks the conntrack kfuncs the ct-deny variants need (modprobe nf_conntrack): %v", kfuncsErr)
	}
	for _, fam := range families {
		variants := fam.ingressBinaries
		if kfuncsErr != nil {
			t.Logf("skipping %s: kernel lacks the conntrack kfuncs: %v", variants[1], kfuncsErr)
			variants = variants[:1]
		}
		for _, ingressBinary := range variants {
			t.Run(fam.name+"/"+ingressBinary, func(t *testing.T) {
				progs := loadFamily(t, dir, fam, ingressBinary)
				syn := tcpSegment{src: fam.client, dst: fam.pod, seq: 0x11223344, flags: tcpFlagSyn} // any seq: the RST must ack it + 1

				require.NoError(t, writeTCConfig(progs.config, true, POLICY_EVENT_SCOPE_ALL))
				var ifindex uint32
				t.Run("flag on: denied SYN answered with RST", func(t *testing.T) {
					ifindex = assertAnsweredWithReset(t, progs, syn)
					assert.Zero(t, countEntries(t, progs.conntrack), "new denied SYN records no flow")
				})
				t.Run("flag on: SYN on a flow the policy no longer allows answered with RST", func(t *testing.T) {
					// The ingress program has a second deny path: a SYN on a
					// flow it recorded under an earlier policy state, such as a
					// retransmit after a policy change, is evaluated again. A
					// recorded flow whose state differs from the pod's current
					// one takes that path.
					recordStaleFlow(t, progs.conntrack, syn, ifindex)
					assertAnsweredWithReset(t, progs, syn)
					assert.Equal(t, 1, countEntries(t, progs.conntrack), "stale denied SYN leaves a denied sentinel")
				})
				t.Run("a RST that misses its pending entry records no flow with the flag on, as before with it off", func(t *testing.T) {
					clearMap(t, progs.conntrack)
					// Two SYNs on one tuple, denied before the first RST reaches
					// egress, leave one pending entry for two RSTs. With the
					// pod's egress allowing everything, the second RST is
					// evaluated as the pod's own and allowed. If it recorded a
					// flow, the client's packets on that tuple would match it as
					// replies and skip ingress policy.
					writeEgressPodState(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW)
					defer writeEgressPodState(t, progs, POD_STATE_MAP_KEY, DEFAULT_DENY)
					_, first := testRun(t, progs.ingressFD, syn.packet())
					_, second := testRun(t, progs.ingressFD, syn.packet())
					for _, rst := range [][]byte{first, second} {
						verdict, _ := testRun(t, progs.egressFD, rst)
						require.Equal(t, uint32(tcActOK), verdict, "egress passes the RST")
					}
					assert.Zero(t, countEntries(t, progs.conntrack), "no flow recorded for either RST")
					verdict, third := testRun(t, progs.ingressFD, syn.packet())
					assert.Equal(t, uint32(tcActRedirect), verdict, "a third SYN is still denied and answered")
					testRun(t, progs.egressFD, third) // consumes its pending entry, for the cases below

					// With the flag off, a RST the pod sends is recorded as
					// before: only the ingress program's RSTs need the rule.
					require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL))
					defer func() { require.NoError(t, writeTCConfig(progs.config, true, POLICY_EVENT_SCOPE_ALL)) }()
					verdict, _ = testRun(t, progs.egressFD, third)
					assert.Equal(t, uint32(tcActOK), verdict, "egress allows the pod's RST")
					assert.Equal(t, 1, countEntries(t, progs.conntrack), "flag off: the RST's flow is recorded as before")
					clearMap(t, progs.conntrack) // the recorded flow would let the cases below in as replies
				})

				for _, tc := range []struct {
					name     string
					flagOn   bool
					flags    uint8
					podState int
					verdict  uint32
				}{
					{"flag off: denied SYN dropped", false, tcpFlagSyn, DEFAULT_DENY, tcActShot},
					// Only a bare SYN is answered. Each segment here fails
					// exactly one of its conditions, so each catches that one
					// being dropped.
					{"flag on: denied segment without SYN dropped", true, 0, DEFAULT_DENY, tcActShot},
					{"flag on: denied SYN-ACK dropped", true, tcpFlagSyn | tcpFlagAck, DEFAULT_DENY, tcActShot},
					{"flag on: denied SYN-FIN dropped", true, tcpFlagSyn | tcpFlagFin, DEFAULT_DENY, tcActShot},
					{"flag on: denied SYN-RST dropped", true, tcpFlagSyn | tcpFlagRst, DEFAULT_DENY, tcActShot},
					// Every other case is denied, so without this one, a RST
					// for every SYN would pass them all. Last: the allowed SYN
					// records a flow, which later packets of the same 5-tuple
					// would match.
					{"flag on: allowed SYN passed unchanged", true, tcpFlagSyn, DEFAULT_ALLOW, tcActOK},
				} {
					t.Run(tc.name, func(t *testing.T) {
						require.NoError(t, writeTCConfig(progs.config, tc.flagOn, POLICY_EVENT_SCOPE_ALL))
						writeIngressPodState(t, progs, POD_STATE_MAP_KEY, tc.podState)
						segment := syn
						segment.flags = tc.flags
						verdict, out := testRun(t, progs.ingressFD, segment.packet())
						assert.Equal(t, tc.verdict, verdict)
						assert.Equal(t, segment.packet(), out, "packet unchanged")
						assert.Zero(t, countEntries(t, progs.pending), "no RST pending")
					})
				}
			})
		}
	}
}

// staleFlowState is a policy state value no pod state produces, so a flow
// recorded with it always differs from the pod's current state.
const staleFlowState = 0xff

// recordStaleFlow records syn's flow in the conntrack map the way the ingress
// program would have when it allowed it, but with staleFlowState.
func recordStaleFlow(t *testing.T, conntrack goebpfmaps.BpfMap, syn tcpSegment, ifindex uint32) {
	t.Helper()
	value := utils.ConntrackVal{Value: staleFlowState, OwnerDirection: ctOwnerIngress, Verdict: ctVerdictAllow}
	src, dst := syn.src.Addr(), syn.dst.Addr()
	if src.Is4() {
		// The programs store IPv4 addresses as the raw network-order bytes
		// loaded into a native u32, and ports in host order.
		s, d := src.As4(), dst.As4()
		key := utils.ConntrackKey{
			Source_ip: binary.NativeEndian.Uint32(s[:]), Source_port: syn.src.Port(),
			Dest_ip: binary.NativeEndian.Uint32(d[:]), Dest_port: syn.dst.Port(),
			Protocol: ipProtoTCP, Owner_ip: binary.NativeEndian.Uint32(d[:]), Ifindex: ifindex,
		}
		require.NoError(t, conntrack.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&value)), 0))
		return
	}
	key := utils.ConntrackKeyV6{
		Source_ip: src.As16(), Source_port: syn.src.Port(),
		Dest_ip: dst.As16(), Dest_port: syn.dst.Port(),
		Protocol: ipProtoTCP, Owner_ip: dst.As16(), Ifindex: ifindex,
	}
	require.NoError(t, conntrack.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&value)), 0))
}

// TestReplyToEgressAllowedFlowPassesIngressDenyKernel checks that a pod's
// ingress program admits replies to a connection its egress program allowed,
// whatever the pod's ingress policy, and nothing else from the same peer. It
// is also why a connection that gets in while a pod is unfiltered stays
// allowed afterwards (#790): the pod's answer records the flow.
func TestReplyToEgressAllowedFlowPassesIngressDenyKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	for _, fam := range []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:443"), netip.MustParseAddrPort("10.0.1.2:40000"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:443"), netip.MustParseAddrPort("[fd00:1::2]:40000"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	} {
		t.Run(fam.name, func(t *testing.T) {
			// The pod's ingress is denied by default and its egress allowed,
			// as with an ingress-only policy. fam.client is the peer.
			progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
			writeEgressPodState(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW)

			syn := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, syn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "the pod's egress allows its SYN")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "egress recorded the flow")

			synAck := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagSyn | tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, synAck.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "the peer's reply passes the pod's ingress deny")

			other := tcpSegment{src: fam.client, dst: netip.AddrPortFrom(fam.pod.Addr(), 40001), seq: 1, flags: tcpFlagSyn}
			verdict, _ = testRun(t, progs.ingressFD, other.packet())
			assert.Equal(t, uint32(tcActShot), verdict, "a new connection from the peer is denied")
		})
	}
}

// TestNewSYNOnReversedFlowIsEvaluatedKernel checks that a bare SYN whose
// reversed tuple is an allowed flow is evaluated as a new connection, while
// real replies on that flow still pass. The conntrack key has no direction or
// TCP state, so the reverse match alone would take the SYN for a reply.
func TestNewSYNOnReversedFlowIsEvaluatedKernel(t *testing.T) {
	dir, required := requireBPFKernelTests(t)
	const serverPort, ephemeralPort = 18081, 45123
	families := []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:0"), netip.MustParseAddrPort("10.0.1.2:0"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY, TC_INGRESS_CT_DENY_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:0"), netip.MustParseAddrPort("[fd00:1::2]:0"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY, TC_V6_INGRESS_CT_DENY_BINARY}},
	}
	kfuncsErr := checkKfuncs(ctDenyKfuncs)
	if kfuncsErr != nil && required {
		t.Fatalf("kernel lacks the conntrack kfuncs the ct-deny variants need (modprobe nf_conntrack): %v", kfuncsErr)
	}
	load := func(t *testing.T, fam family, ingressBinary string) loadedFamily {
		progs := loadFamily(t, dir, fam, ingressBinary)
		writeIngressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
		writeEgressPodState(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED)
		return progs
	}
	for _, fam := range families {
		t.Run(fam.name+"/egress", func(t *testing.T) {
			// An ingress policy allows the peer to the victim's port, and the
			// victim's egress denies everything.
			progs := load(t, fam, fam.ingressBinaries[0])
			allowIngressTCPPort(t, progs, fam.client.Addr(), serverPort)
			peer := netip.AddrPortFrom(fam.client.Addr(), ephemeralPort)
			victim := netip.AddrPortFrom(fam.pod.Addr(), serverPort)

			verdict, _ := testRun(t, progs.ingressFD, tcpSegment{src: peer, dst: victim, seq: 1, flags: tcpFlagSyn}.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows the peer's SYN")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "ingress recorded the flow")

			reply := tcpSegment{src: victim, dst: peer, seq: 100}
			assertRepliesPass(t, progs.egressFD, reply, "the victim's egress deny")

			for _, flagOn := range []bool{false, true} {
				require.NoError(t, writeTCConfig(progs.config, flagOn, POLICY_EVENT_SCOPE_ALL))
				syn := tcpSegment{src: victim, dst: peer, seq: 200, flags: tcpFlagSyn}
				verdict, _ = testRun(t, progs.egressFD, syn.packet())
				assert.Equal(t, uint32(tcActShot), verdict, "flag on %v: the victim's new SYN is denied by its egress", flagOn)
				assert.Equal(t, 1, countEntries(t, progs.conntrack), "flag on %v: no flow recorded for it", flagOn)
				assert.Zero(t, countEntries(t, progs.pending), "flag on %v: no RST pending", flagOn)
			}

			require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL))
			for _, opener := range newConnectionVariants(tcpSegment{src: victim, dst: peer, seq: 200}) {
				verdict, _ = testRun(t, progs.egressFD, opener.packet)
				assert.Equal(t, uint32(tcActShot), verdict, "the victim's %s is denied by its egress", opener.name)
			}
			assertRepliesPass(t, progs.egressFD, reply, "the victim's egress deny after the denied SYNs")

			allowEgressTCPPort(t, progs, fam.client.Addr(), ephemeralPort)
			verdict, _ = testRun(t, progs.egressFD, tcpSegment{src: victim, dst: peer, seq: 300, flags: tcpFlagSyn}.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "a new SYN the victim's egress allows passes")
		})

		variants := fam.ingressBinaries
		if kfuncsErr != nil {
			t.Logf("skipping %s: kernel lacks the conntrack kfuncs: %v", variants[1], kfuncsErr)
			variants = variants[:1]
		}
		for _, ingressBinary := range variants {
			t.Run(fam.name+"/ingress/"+ingressBinary, func(t *testing.T) {
				// The mirror: the victim's egress policy allows it to the peer's
				// port, and its ingress denies everything.
				progs := load(t, fam, ingressBinary)
				allowEgressTCPPort(t, progs, fam.client.Addr(), serverPort)
				peer := netip.AddrPortFrom(fam.client.Addr(), serverPort)
				victim := netip.AddrPortFrom(fam.pod.Addr(), ephemeralPort)

				verdict, _ := testRun(t, progs.egressFD, tcpSegment{src: victim, dst: peer, seq: 1, flags: tcpFlagSyn}.packet())
				require.Equal(t, uint32(tcActOK), verdict, "egress allows the victim's SYN")
				require.Equal(t, 1, countEntries(t, progs.conntrack), "egress recorded the flow")

				reply := tcpSegment{src: peer, dst: victim, seq: 100}
				assertRepliesPass(t, progs.ingressFD, reply, "the victim's ingress deny")

				syn := tcpSegment{src: peer, dst: victim, seq: 200, flags: tcpFlagSyn}
				require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL))
				verdict, _ = testRun(t, progs.ingressFD, syn.packet())
				assert.Equal(t, uint32(tcActShot), verdict, "flag off: the peer's new SYN is dropped")

				require.NoError(t, writeTCConfig(progs.config, true, POLICY_EVENT_SCOPE_ALL))
				verdict, rst := testRun(t, progs.ingressFD, syn.packet())
				assert.Equal(t, uint32(tcActRedirect), verdict, "flag on: the peer's new SYN is answered with a RST")
				assert.Equal(t, 1, countEntries(t, progs.pending), "RST recorded for the egress program")
				verdict, _ = testRun(t, progs.egressFD, rst)
				assert.Equal(t, uint32(tcActOK), verdict, "egress passes the RST")
				assert.Zero(t, countEntries(t, progs.pending), "egress consumed the entry")
				assert.Equal(t, 1, countEntries(t, progs.conntrack), "no flow recorded for the new SYN or its RST")

				require.NoError(t, writeTCConfig(progs.config, false, POLICY_EVENT_SCOPE_ALL))
				for _, opener := range newConnectionVariants(tcpSegment{src: peer, dst: victim, seq: 300}) {
					verdict, _ = testRun(t, progs.ingressFD, opener.packet)
					assert.Equal(t, uint32(tcActShot), verdict, "the peer's %s is denied by the victim's ingress", opener.name)
				}
				assertRepliesPass(t, progs.ingressFD, reply, "the victim's ingress deny after the denied SYNs")

				allowIngressTCPPort(t, progs, fam.client.Addr(), ephemeralPort)
				verdict, _ = testRun(t, progs.ingressFD, syn.packet())
				assert.Equal(t, uint32(tcActOK), verdict, "a new SYN the victim's ingress allows passes")
			})
		}
	}
}

// TestConntrackPolicyGenerationKernel checks that a conntrack entry created
// under an older pod policy generation never admits packets after policy has
// changed without evaluating the current maps. A still-allowed flow refreshes
// the conntrack entry under the new generation; a removed rule drops the packet.
func TestConntrackPolicyGenerationKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	families := []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:443"), netip.MustParseAddrPort("10.0.1.2:40000"),
			EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:443"), netip.MustParseAddrPort("[fd00:1::2]:40000"),
			EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	}

	loadPoliciesApplied := func(t *testing.T, fam family) loadedFamily {
		t.Helper()
		progs := loadFamily(t, dir, fam, fam.ingressBinaries[0])
		for _, stateMap := range []goebpfmaps.BpfMap{
			progs.ingressPodState, progs.egressProgramIngressPodState,
			progs.egressPodState, progs.ingressProgramEgressPodState,
		} {
			writePodStateGeneration(t, stateMap, POD_STATE_MAP_KEY, POLICIES_APPLIED, 1)
			writePodStateGeneration(t, stateMap, CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
		}
		return progs
	}
	clearIngress := func(t *testing.T, progs loadedFamily) {
		t.Helper()
		clearMap(t, progs.ingress)
		clearMap(t, progs.egressProgramIngress)
	}
	clearEgress := func(t *testing.T, progs loadedFamily) {
		t.Helper()
		clearMap(t, progs.egress)
		clearMap(t, progs.ingressProgramEgress)
	}

	for _, fam := range families {
		t.Run(fam.name+"/egress/still allowed refreshes generation", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			syn := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, syn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows the first SYN")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "egress recorded the flow")

			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			ack := syn
			ack.seq, ack.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.egressFD, ack.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "still-allowed flow passes after re-evaluation")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "flow refreshed under the new generation")
		})

		t.Run(fam.name+"/egress/removed rule drops same direction", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			syn := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, syn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows the first SYN")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "egress recorded the flow")

			clearEgress(t, progs)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			ack := syn
			ack.seq, ack.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.egressFD, ack.packet())
			assert.Equal(t, uint32(tcActShot), verdict, "same-direction packet is denied after the rule is removed")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "denied sentinel stays to block reverse recreation")
		})

		t.Run(fam.name+"/ingress/still allowed refreshes generation", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowIngressTCPPort(t, progs, fam.client.Addr(), int32(fam.pod.Port()))
			syn := tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.ingressFD, syn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows the first SYN")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "ingress recorded the flow")

			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			ack := syn
			ack.seq, ack.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.ingressFD, ack.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "still-allowed flow passes after re-evaluation")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "flow refreshed under the new generation")
		})

		t.Run(fam.name+"/ingress/removed rule drops same direction", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowIngressTCPPort(t, progs, fam.client.Addr(), int32(fam.pod.Port()))
			syn := tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.ingressFD, syn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows the first SYN")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "ingress recorded the flow")

			clearIngress(t, progs)
			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			ack := syn
			ack.seq, ack.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.ingressFD, ack.packet())
			assert.Equal(t, uint32(tcActShot), verdict, "same-direction packet is denied after the rule is removed")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "denied sentinel stays to block reverse recreation")
		})

		t.Run(fam.name+"/reverse/egress opener keeps allowed idle replies", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			outbound := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, outbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows and records the flow")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "egress recorded the flow")

			reply := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, reply.packet())
			require.Equal(t, uint32(tcActOK), verdict, "reply passes while generations match")

			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			verdict, _ = testRun(t, progs.ingressFD, reply.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "ingress reconcile does not break the egress-opened flow")

			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			verdict, _ = testRun(t, progs.ingressFD, reply.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "reply rechecks the opener egress rules and still passes")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "egress-opened flow remains tracked")
		})

		t.Run(fam.name+"/reverse/ingress opener keeps allowed idle replies", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowIngressTCPPort(t, progs, fam.client.Addr(), int32(fam.pod.Port()))
			inbound := tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.ingressFD, inbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows and records the flow")
			require.Equal(t, 1, countEntries(t, progs.conntrack), "ingress recorded the flow")

			reply := tcpSegment{src: fam.pod, dst: fam.client, seq: 100, flags: tcpFlagAck}
			verdict, _ = testRun(t, progs.egressFD, reply.packet())
			require.Equal(t, uint32(tcActOK), verdict, "reply passes while generations match")

			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			verdict, _ = testRun(t, progs.egressFD, reply.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "egress reconcile does not break the ingress-opened flow")

			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			verdict, _ = testRun(t, progs.egressFD, reply.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "reply rechecks the opener ingress rules and still passes")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "ingress-opened flow remains tracked")
		})

		t.Run(fam.name+"/reverse/removed egress rule cannot be reopened by peer", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			outbound := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, outbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows and records the flow")

			clearEgress(t, progs)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			outbound.seq, outbound.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.egressFD, outbound.packet())
			require.Equal(t, uint32(tcActShot), verdict, "egress rule removal denies the opener side")

			peerData := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, peerData.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "peer traffic follows ingress allow-all")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "peer traffic records no flow over the denied egress sentinel")
			verdict, _ = testRun(t, progs.egressFD, outbound.packet())
			assert.Equal(t, uint32(tcActShot), verdict, "egress remains denied after the peer sends")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "denied sentinel remains the only entry")
		})

		t.Run(fam.name+"/reverse/restored egress rule lets the peer's packets through first", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			outbound := tcpSegment{src: fam.pod, dst: fam.client, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.egressFD, outbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "egress allows and records the flow")

			clearEgress(t, progs)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			reply := tcpSegment{src: fam.client, dst: fam.pod, seq: 100, flags: tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, reply.packet())
			require.Equal(t, uint32(tcActShot), verdict, "the reply is denied once the rule is gone")

			allowEgressTCPPort(t, progs, fam.client.Addr(), int32(fam.client.Port()))
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 3)
			verdict, _ = testRun(t, progs.ingressFD, reply.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "the reply passes again without waiting for the pod to send")
		})

		t.Run(fam.name+"/reverse/removed ingress rule cannot be reopened by pod", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
			allowIngressTCPPort(t, progs, fam.client.Addr(), int32(fam.pod.Port()))
			inbound := tcpSegment{src: fam.client, dst: fam.pod, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.ingressFD, inbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows and records the flow")

			clearIngress(t, progs)
			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			inbound.seq, inbound.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.ingressFD, inbound.packet())
			require.Equal(t, uint32(tcActShot), verdict, "ingress rule removal denies the opener side")

			podData := tcpSegment{src: fam.pod, dst: fam.client, seq: 100, flags: tcpFlagAck}
			verdict, _ = testRun(t, progs.egressFD, podData.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "pod traffic follows egress allow-all")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "pod traffic records no flow over the denied ingress sentinel")
			verdict, _ = testRun(t, progs.ingressFD, inbound.packet())
			assert.Equal(t, uint32(tcActShot), verdict, "ingress remains denied after the pod sends")
			assert.Equal(t, 1, countEntries(t, progs.conntrack), "denied sentinel remains the only entry")
		})

		t.Run(fam.name+"/reverse/removed ingress rule does not block allowed UDP from pod", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
			const gossipPort = 7946
			allowIngressUDPPort(t, progs, fam.client.Addr(), gossipPort)
			peer := netip.AddrPortFrom(fam.client.Addr(), gossipPort)
			pod := netip.AddrPortFrom(fam.pod.Addr(), gossipPort)

			inbound := tcpSegment{src: peer, dst: pod, seq: 1}
			verdict, _ := testRun(t, progs.ingressFD, asUDP(inbound.packet()))
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows and records the UDP flow")

			clearIngress(t, progs)
			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			verdict, _ = testRun(t, progs.ingressFD, asUDP(inbound.packet()))
			require.Equal(t, uint32(tcActShot), verdict, "ingress rule removal denies the peer's UDP")
			denied := onlyConntrackValue(t, progs.conntrack)
			require.Equal(t, uint8(ctOwnerIngress), denied.OwnerDirection)
			require.Equal(t, uint8(ctVerdictDeny), denied.Verdict)

			outbound := tcpSegment{src: pod, dst: peer, seq: 100}
			verdict, _ = testRun(t, progs.egressFD, asUDP(outbound.packet()))
			assert.Equal(t, uint32(tcActOK), verdict, "pod UDP uses egress allow-all despite the denied ingress sentinel")
			after := onlyConntrackValue(t, progs.conntrack)
			assert.Equal(t, denied.LastSeen, after.LastSeen, "allowed reverse UDP does not keep the denied sentinel alive")
			assert.Equal(t, uint8(ctOwnerIngress), after.OwnerDirection, "allowed reverse UDP records no new flow")
			assert.Equal(t, uint8(ctVerdictDeny), after.Verdict)

			verdict, _ = testRun(t, progs.ingressFD, asUDP(inbound.packet()))
			assert.Equal(t, uint32(tcActShot), verdict, "peer UDP is still denied after the pod sends")
		})

		t.Run(fam.name+"/reverse/removed ingress rule allows pod TCP reconnect on same ports", func(t *testing.T) {
			progs := loadPoliciesApplied(t, fam)
			writeEgressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, DEFAULT_ALLOW, 1)
			const servicePort = 7946
			allowIngressTCPPort(t, progs, fam.client.Addr(), servicePort)
			peer := netip.AddrPortFrom(fam.client.Addr(), servicePort)
			pod := netip.AddrPortFrom(fam.pod.Addr(), servicePort)

			inbound := tcpSegment{src: peer, dst: pod, seq: 1, flags: tcpFlagSyn}
			verdict, _ := testRun(t, progs.ingressFD, inbound.packet())
			require.Equal(t, uint32(tcActOK), verdict, "ingress allows and records the TCP flow")

			clearIngress(t, progs)
			writeIngressPodStateGeneration(t, progs, POD_STATE_MAP_KEY, POLICIES_APPLIED, 2)
			inbound.seq, inbound.flags = 2, tcpFlagAck
			verdict, _ = testRun(t, progs.ingressFD, inbound.packet())
			require.Equal(t, uint32(tcActShot), verdict, "ingress rule removal denies the old TCP flow")
			denied := onlyConntrackValue(t, progs.conntrack)
			require.Equal(t, uint8(ctOwnerIngress), denied.OwnerDirection)
			require.Equal(t, uint8(ctVerdictDeny), denied.Verdict)

			outboundSyn := tcpSegment{src: pod, dst: peer, seq: 100, flags: tcpFlagSyn}
			verdict, _ = testRun(t, progs.egressFD, outboundSyn.packet())
			require.Equal(t, uint32(tcActOK), verdict, "pod SYN uses egress allow-all and replaces the denied reverse sentinel")
			allowed := onlyConntrackValue(t, progs.conntrack)
			assert.Equal(t, uint8(ctOwnerEgress), allowed.OwnerDirection)
			assert.Equal(t, uint8(ctVerdictAllow), allowed.Verdict)

			synAck := tcpSegment{src: peer, dst: pod, seq: 200, flags: tcpFlagSyn | tcpFlagAck}
			verdict, _ = testRun(t, progs.ingressFD, synAck.packet())
			assert.Equal(t, uint32(tcActOK), verdict, "peer SYN-ACK passes as the reply to the pod's new SYN")
		})
	}
}

// assertRepliesPass checks that replies on the flow reply belongs to pass the
// program behind fd, whose policy denies them.
func assertRepliesPass(t *testing.T, fd int, reply tcpSegment, deny string) {
	t.Helper()
	for _, v := range []struct {
		name  string
		flags uint8
	}{{"SYN-ACK", tcpFlagSyn | tcpFlagAck}, {"ACK", tcpFlagAck}, {"FIN-ACK", tcpFlagFin | tcpFlagAck}, {"RST-ACK", tcpFlagRst | tcpFlagAck}} {
		reply.flags = v.flags
		verdict, _ := testRun(t, fd, reply.packet())
		assert.Equal(t, uint32(tcActOK), verdict, "a %s on the allowed flow passes %s", v.name, deny)
	}
}

type namedPacket struct {
	name   string
	packet []byte
}

// newConnectionVariants are SYNs without ACK on s's tuple that also carry
// other flags or, for IPv4, IP options.
func newConnectionVariants(s tcpSegment) []namedPacket {
	var out []namedPacket
	for _, v := range []struct {
		name  string
		flags uint8
	}{{"SYN+FIN", tcpFlagSyn | tcpFlagFin}, {"SYN+RST", tcpFlagSyn | tcpFlagRst}, {"SYN+PSH+URG", tcpFlagSyn | tcpFlagPsh | tcpFlagUrg}} {
		s.flags = v.flags
		out = append(out, namedPacket{v.name, s.packet()})
	}
	if s.src.Addr().Is4() {
		s.flags = tcpFlagSyn
		out = append(out, namedPacket{"SYN with IP options", withIPv4Options(s.packet(), 4, 0)},
			namedPacket{"SYN with a header shorter than the fixed header", withIPv4HeaderLen(s.packet(), 4)})
	}
	return out
}
