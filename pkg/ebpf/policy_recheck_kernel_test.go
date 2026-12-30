package ebpf

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	goelf "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser"
	"github.com/aws/aws-ebpf-sdk-go/pkg/progs"
	"github.com/aws/aws-network-policy-agent/api/v1alpha1"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

const (
	recheckPod = "default/web-1"
	recheckID  = "web-default"
)

// recheckHarness drives policy changes through bpfClient and packets through the
// loaded programs. Test packets arrive on lo, so the pod's host veth is lo.
type recheckHarness struct {
	*testing.T
	client    *bpfClient
	progs     loadedFamily
	peer, pod netip.AddrPort
	v6        bool
}

func newRecheckHarness(t *testing.T, dir string, fam family) *recheckHarness {
	p := loadFamily(t, dir, fam, fam.ingressBinaries[0])
	v6 := fam.pod.Addr().Is6()
	mask, node := "/32", "10.9.9.9"
	if v6 {
		mask, node = "/128", "fd00:9::9"
	}
	c := &bpfClient{
		policyEndpointeBPFContext: new(sync.Map),
		ingressPodToProgMap:       new(sync.Map), egressPodToProgMap: new(sync.Map),
		ingressProgToPodsMap: new(sync.Map), egressProgToPodsMap: new(sync.Map),
		ingressInMemoryMap: new(sync.Map), egressInMemoryMap: new(sync.Map),
		clusterPolicyIngressInMemoryMap: new(sync.Map), clusterPolicyEgressInMemoryMap: new(sync.Map),
		deletedPods:     new(sync.Map),
		fwRuleProcessor: fwrp.NewFirewallRuleProcessor(node, mask, v6),
	}
	c.policyEndpointeBPFContext.Store(recheckID, BPFContext{
		ingressPgmInfo: goelf.BpfData{Program: progs.BpfProgram{ProgFD: p.ingressFD}, Maps: p.ingressMaps},
		egressPgmInfo:  goelf.BpfData{Program: progs.BpfProgram{ProgFD: p.egressFD}, Maps: p.egressMaps},
	})
	c.ingressProgToPodsMap.Store(p.ingressFD, map[string]struct{}{recheckPod: {}})
	c.egressProgToPodsMap.Store(p.egressFD, map[string]struct{}{recheckPod: {}})
	c.podToHostVeths.Store(recheckPod, []string{"lo"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.rechecker.Run(ctx, p.conntrack, v6) }()
	t.Cleanup(func() { cancel(); <-done })
	return &recheckHarness{T: t, client: c, progs: p, v6: v6,
		peer: netip.AddrPortFrom(fam.client.Addr(), 40001), pod: netip.AddrPortFrom(fam.pod.Addr(), 8080)}
}

func (h *recheckHarness) rule(port int32) []fwrp.EbpfFirewallRules {
	tcp := corev1.ProtocolTCP
	return []fwrp.EbpfFirewallRules{{IPCidr: v1alpha1.NetworkAddress(h.peer.Addr().String()), L4Info: []v1alpha1.Port{{Protocol: &tcp, Port: &port}}}}
}

func (h *recheckHarness) rules(ingress, egress []fwrp.EbpfFirewallRules) {
	h.Helper()
	require.NoError(h, h.client.UpdateEbpfMaps(recheckID, ingress, egress))
}

func (h *recheckHarness) state(key, ingress, egress int) {
	h.Helper()
	require.NoError(h, h.client.UpdatePodStateEbpfMaps(recheckID, key, ingress, true, false))
	require.NoError(h, h.client.UpdatePodStateEbpfMaps(recheckID, key, egress, false, true))
}

func (h *recheckHarness) in(flags uint8) uint32 {
	v, _ := testRun(h.T, h.progs.ingressFD, tcpSegment{src: h.peer, dst: h.pod, seq: 1, flags: flags}.packet())
	return v
}

func (h *recheckHarness) out(flags uint8) uint32 {
	v, _ := testRun(h.T, h.progs.egressFD, tcpSegment{src: h.pod, dst: h.peer, seq: 9, flags: flags}.packet())
	return v
}

func (h *recheckHarness) flowValues() []uint64 {
	h.Helper()
	keys, err := h.progs.conntrack.GetAllMapKeys()
	require.NoError(h, err)
	var values []uint64
	for _, k := range keys {
		var v utils.ConntrackVal
		key := []byte(k)
		if h.progs.conntrack.GetMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&v))) == nil {
			values = append(values, v.Value)
		}
	}
	return values
}

// waitFor polls on the test goroutine, so a failure cannot outlive the test's maps.
func (h *recheckHarness) waitFor(msg string, cond func() bool) {
	h.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	require.Fail(h, "timed out waiting", msg)
}

func (h *recheckHarness) waitMarked() {
	h.Helper()
	h.waitFor("flows marked", func() bool {
		values := h.flowValues()
		for _, v := range values {
			if v < 253 {
				return false
			}
		}
		return len(values) > 0
	})
}

func (h *recheckHarness) neverMarked(d time.Duration) {
	h.Helper()
	time.Sleep(d)
	for _, v := range h.flowValues() {
		assert.Less(h, v, uint64(253), "flow must not be marked")
	}
}

func TestPolicyChangeRechecksFlowsKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	const ok, drop = uint32(tcActOK), uint32(tcActShot)
	const syn, ack = uint8(tcpFlagSyn), uint8(tcpFlagAck)
	for _, fam := range []family{
		{"v4", netip.MustParseAddrPort("10.0.0.1:443"), netip.MustParseAddrPort("10.0.1.2:40000"), EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.MustParseAddrPort("[fd00::1]:443"), netip.MustParseAddrPort("[fd00:1::2]:40000"), EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	} {
		run := func(name string, f func(h *recheckHarness)) {
			t.Run(fam.name+"/"+name, func(t *testing.T) {
				h := newRecheckHarness(t, dir, fam)
				h.state(CLUSTER_POLICY_POD_STATE_MAP_KEY, DEFAULT_ALLOW, DEFAULT_ALLOW)
				f(h)
			})
		}
		run("ingress rule removed", func(h *recheckHarness) {
			h.rules(h.rule(8080), nil)
			h.state(POD_STATE_MAP_KEY, POLICIES_APPLIED, DEFAULT_ALLOW)
			time.Sleep(1200 * time.Millisecond)
			require.Equal(h, ok, h.in(syn))
			h.rules(h.rule(8080), nil)
			h.state(POD_STATE_MAP_KEY, POLICIES_APPLIED, DEFAULT_ALLOW)
			h.neverMarked(1200 * time.Millisecond)
			h.rules(h.rule(9090), nil)
			h.waitMarked()
			assert.Equal(h, drop, h.in(ack), "peer after its port is removed")
			assert.Equal(h, ok, h.out(ack), "pod egress allows everything")
			assert.Equal(h, drop, h.in(ack), "peer cannot reopen the flow")
			h.rules(h.rule(8080), nil)
			assert.Equal(h, ok, h.in(ack), "rule restored")
		})
		run("egress rule removed", func(h *recheckHarness) {
			h.rules(nil, h.rule(40001))
			h.state(POD_STATE_MAP_KEY, DEFAULT_ALLOW, POLICIES_APPLIED)
			require.Equal(h, ok, h.out(syn))
			h.waitMarked() // setup writes, processed late
			require.Equal(h, ok, h.out(ack))
			h.rules(nil, nil)
			h.waitMarked()
			assert.Equal(h, drop, h.out(ack))
			assert.Equal(h, ok, h.in(ack))
			assert.Equal(h, drop, h.out(ack), "pod cannot reopen the flow")
		})
		run("restored flow survives a later deny on the replying side", func(h *recheckHarness) {
			h.rules(nil, h.rule(40001))
			h.state(POD_STATE_MAP_KEY, DEFAULT_ALLOW, POLICIES_APPLIED)
			require.Equal(h, ok, h.out(syn))
			h.waitMarked()
			h.rules(nil, nil)
			require.Equal(h, drop, h.out(ack))
			require.Equal(h, ok, h.in(ack), "allowed by the pod's own ingress")
			h.rules(nil, h.rule(40001))
			require.Equal(h, ok, h.out(ack), "rule restored")
			h.state(POD_STATE_MAP_KEY, DEFAULT_DENY, POLICIES_APPLIED)
			h.waitMarked()
			require.Equal(h, ok, h.out(ack))
			for range 3 {
				assert.Equal(h, ok, h.in(ack), "reply to an allowed flow")
			}
		})
		run("cluster policy deny added", func(h *recheckHarness) {
			h.state(POD_STATE_MAP_KEY, DEFAULT_ALLOW, DEFAULT_ALLOW)
			time.Sleep(1200 * time.Millisecond)
			h.state(CLUSTER_POLICY_POD_STATE_MAP_KEY, POLICIES_APPLIED, POLICIES_APPLIED)
			require.Equal(h, ok, h.in(syn))
			h.waitMarked()
			require.Equal(h, ok, h.in(ack), "no cluster rule yet")
			deny := h.rule(8080)
			deny[0].Action, deny[0].Priority = v1alpha1.ClusterNetworkPolicyRuleActionDeny, 10
			require.NoError(h, h.client.UpdateClusterPolicyEbpfMaps(recheckID, deny, nil))
			h.waitMarked()
			assert.Equal(h, drop, h.in(ack))
			assert.Equal(h, ok, h.out(ack))
			assert.Equal(h, drop, h.in(ack))
		})
		run("other interfaces untouched", func(h *recheckHarness) {
			h.state(POD_STATE_MAP_KEY, DEFAULT_ALLOW, DEFAULT_ALLOW)
			time.Sleep(1200 * time.Millisecond)
			require.Equal(h, ok, h.in(syn))
			keys, err := h.progs.conntrack.GetAllMapKeys()
			require.NoError(h, err)
			other := []byte(keys[0])
			binary.NativeEndian.PutUint32(other[len(other)-4:], 9999)
			val := utils.ConntrackVal{Value: 7}
			require.NoError(h, h.progs.conntrack.CreateUpdateMapEntry(uintptr(unsafe.Pointer(&other[0])), uintptr(unsafe.Pointer(&val)), 0))
			h.state(POD_STATE_MAP_KEY, DEFAULT_DENY, DEFAULT_ALLOW)
			h.waitFor("only the pod's flow marked", func() bool {
				v := h.flowValues()
				return len(v) == 2 && v[0]+v[1] == 253+7
			})
		})
		run("rule removed under traffic", func(h *recheckHarness) {
			h.rules(h.rule(8080), nil)
			h.state(POD_STATE_MAP_KEY, POLICIES_APPLIED, DEFAULT_ALLOW)
			require.Equal(h, ok, h.in(syn))
			var stop atomic.Bool
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(2)
				go func() {
					defer wg.Done()
					for !stop.Load() {
						h.in(ack)
					}
				}()
				go func() {
					defer wg.Done()
					for !stop.Load() {
						h.out(ack)
					}
				}()
			}
			time.Sleep(200 * time.Millisecond)
			h.rules(nil, nil)
			time.Sleep(2500 * time.Millisecond)
			for range 2000 {
				if !assert.Equal(h, drop, h.in(ack), "peer packets keep dropping while the pod sends") {
					break
				}
			}
			stop.Store(true)
			wg.Wait()
		})
	}
}
