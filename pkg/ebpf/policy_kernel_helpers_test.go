package ebpf

import (
	"net"
	"net/netip"
	"testing"
	"unsafe"

	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// allowedPort is the only port the policy tests allow.
const allowedPort = 8080

// allowPorts writes a policy entry for peer that allows only ports.
func allowPorts(t *testing.T, policyMap goebpfmaps.BpfMap, peer netip.Addr, ports []v1alpha1.Port) {
	t.Helper()
	key, value := policyKey(peer), utils.ComputeTrieValue(ports, false, false)
	require.NoError(t, policyMap.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&value[0])), 0))
}

// allowTCPPort writes a policy entry for peer that allows only TCP to port.
func allowTCPPort(t *testing.T, policyMap goebpfmaps.BpfMap, peer netip.Addr, port int32) {
	t.Helper()
	tcp := corev1.ProtocolTCP
	allowPorts(t, policyMap, peer, []v1alpha1.Port{{Protocol: &tcp, Port: &port}})
}

// allowUDPPort writes a policy entry for peer that allows only UDP to port.
func allowUDPPort(t *testing.T, policyMap goebpfmaps.BpfMap, peer netip.Addr, port int32) {
	t.Helper()
	udp := corev1.ProtocolUDP
	allowPorts(t, policyMap, peer, []v1alpha1.Port{{Protocol: &udp, Port: &port}})
}

func allowIngressTCPPort(t *testing.T, progs loadedFamily, peer netip.Addr, port int32) {
	t.Helper()
	allowTCPPort(t, progs.ingress, peer, port)
	allowTCPPort(t, progs.egressProgramIngress, peer, port)
}

func allowIngressUDPPort(t *testing.T, progs loadedFamily, peer netip.Addr, port int32) {
	t.Helper()
	allowUDPPort(t, progs.ingress, peer, port)
	allowUDPPort(t, progs.egressProgramIngress, peer, port)
}

func allowEgressTCPPort(t *testing.T, progs loadedFamily, peer netip.Addr, port int32) {
	t.Helper()
	allowTCPPort(t, progs.egress, peer, port)
	allowTCPPort(t, progs.ingressProgramEgress, peer, port)
}

func writeIngressPodState(t *testing.T, progs loadedFamily, key, state int) {
	t.Helper()
	writeIngressPodStateGeneration(t, progs, key, state, 0)
}

func writeEgressPodState(t *testing.T, progs loadedFamily, key, state int) {
	t.Helper()
	writeEgressPodStateGeneration(t, progs, key, state, 0)
}

func writeIngressPodStateGeneration(t *testing.T, progs loadedFamily, key, state int, generation uint32) {
	t.Helper()
	writePodStateGeneration(t, progs.ingressPodState, key, state, generation)
	writePodStateGeneration(t, progs.egressProgramIngressPodState, key, state, generation)
}

func writeEgressPodStateGeneration(t *testing.T, progs loadedFamily, key, state int, generation uint32) {
	t.Helper()
	writePodStateGeneration(t, progs.egressPodState, key, state, generation)
	writePodStateGeneration(t, progs.ingressProgramEgressPodState, key, state, generation)
}

// policyKey is the policy map key for peer's host prefix.
func policyKey(peer netip.Addr) []byte {
	bits := peer.BitLen()
	return utils.ComputeTrieKey(net.IPNet{IP: peer.AsSlice(), Mask: net.CIDRMask(bits, bits)}, peer.Is6())
}

// withIPv4Protocol rewrites the protocol of an IPv4 frame and its header checksum.
func withIPv4Protocol(frame []byte, protocol byte) []byte {
	out := append([]byte{}, frame...)
	ip := out[ethHeaderLen : ethHeaderLen+ipv4HeaderLen]
	ip[9] = protocol
	ip[10], ip[11] = 0, 0
	sum := checksum(ip)
	ip[10], ip[11] = byte(sum>>8), byte(sum)
	return out
}
