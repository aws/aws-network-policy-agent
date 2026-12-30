package conntrack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	goebpfmaps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// Keep in sync with pkg/ebpf/c/ct_recheck.h.
	ctValRecheck = 253

	// Groups a burst of policy updates into one scan.
	recheckBatch = 10 * time.Millisecond
	// Lets packets being evaluated against the old rules finish before a scan.
	recheckSettle = 10 * time.Millisecond
	// Minimum time between scans, so policy churn cannot keep a CPU busy.
	recheckInterval = time.Second
)

// Rechecker marks tracked flows so the datapath evaluates them again after a
// policy change. The zero value accepts requests; Run processes them.
type Rechecker struct {
	mu      sync.Mutex
	pending map[string]struct{}
	wake    chan struct{}
}

// Request asks for the flows of the given host veths to be marked. Call it after
// the new rules or pod state are in the kernel.
func (r *Rechecker) Request(hostVeths ...string) {
	if len(hostVeths) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		r.pending = make(map[string]struct{})
	}
	for _, name := range hostVeths {
		r.pending[name] = struct{}{}
	}
	select {
	case r.wakeLocked() <- struct{}{}:
	default:
	}
}

// Run marks requested flows until ctx is done.
func (r *Rechecker) Run(ctx context.Context, conntrackMap goebpfmaps.BpfMap, enableIPv6 bool) {
	keySize := unsafe.Sizeof(utils.ConntrackKey{})
	if enableIPv6 {
		keySize = unsafe.Sizeof(utils.ConntrackKeyV6{})
	}
	r.mu.Lock()
	wake := r.wakeLocked()
	r.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
		time.Sleep(recheckBatch)
		hostVeths := r.take()
		time.Sleep(recheckSettle)
		if err := markFlows(conntrackMap, keySize, hostVeths); err != nil {
			log().Errorf("Failed to mark flows for a policy recheck, will retry: %v", err)
			r.Request(hostVeths...)
		}
		time.Sleep(recheckInterval)
	}
}

func (r *Rechecker) wakeLocked() chan struct{} {
	if r.wake == nil {
		r.wake = make(chan struct{}, 1)
	}
	return r.wake
}

func (r *Rechecker) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	hostVeths := make([]string, 0, len(r.pending))
	for name := range r.pending {
		hostVeths = append(hostVeths, name)
	}
	r.pending = nil
	return hostVeths
}

func markFlows(conntrackMap goebpfmaps.BpfMap, keySize uintptr, hostVeths []string) error {
	ifindexes, err := resolveIfindexes(hostVeths)
	if err != nil || len(ifindexes) == 0 {
		return err
	}
	keys, err := keysForIfindexes(conntrackMap, keySize, ifindexes)
	if err != nil {
		return fmt.Errorf("list flows: %w", err)
	}
	marked := 0
	var errs []error
	for key := range keys {
		ok, err := markFlow(conntrackMap, []byte(key))
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			marked++
		}
	}
	log().Infof("Marked flows for a policy recheck: %d flows on %d interfaces", marked, len(ifindexes))
	return errors.Join(errs...)
}

// resolveIfindexes skips interfaces that no longer exist: their pod is gone.
func resolveIfindexes(hostVeths []string) (map[uint32]struct{}, error) {
	ifindexes := make(map[uint32]struct{}, len(hostVeths))
	for _, name := range hostVeths {
		link, err := netlink.LinkByName(name)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("look up %s: %w", name, err)
		}
		ifindexes[uint32(link.Attrs().Index)] = struct{}{}
	}
	return ifindexes, nil
}

// keysForIfindexes returns a set because the kernel restarts the walk when the
// current key is deleted under it.
func keysForIfindexes(conntrackMap goebpfmaps.BpfMap, keySize uintptr, ifindexes map[uint32]struct{}) (map[string]struct{}, error) {
	keys := make(map[string]struct{})
	key := make([]byte, keySize)
	next := make([]byte, len(key))
	// The SDK takes addresses as uintptr, which do not follow a moved stack.
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&key[0])
	pinner.Pin(&next[0])
	err := conntrackMap.GetFirstMapEntry(uintptr(unsafe.Pointer(&next[0])))
	for err == nil {
		key, next = next, key
		// The ifindex is the last field of both the IPv4 and the IPv6 key.
		if _, ok := ifindexes[binary.NativeEndian.Uint32(key[len(key)-4:])]; ok {
			keys[string(key)] = struct{}{}
		}
		err = conntrackMap.GetNextMapEntry(uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(&next[0])))
	}
	if errors.Is(err, unix.ENOENT) {
		return keys, nil
	}
	return nil, err
}

// markFlow reports whether it marked the flow.
func markFlow(conntrackMap goebpfmaps.BpfMap, key []byte) (bool, error) {
	value := new(utils.ConntrackVal)
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&key[0])
	pinner.Pin(value)
	keyPtr, valuePtr := uintptr(unsafe.Pointer(&key[0])), uintptr(unsafe.Pointer(value))

	// A failed read means the flow is gone: the SDK does not wrap ENOENT.
	if conntrackMap.GetMapEntry(keyPtr, valuePtr) != nil {
		return false, nil
	}
	// At or above ctValRecheck the flow is already marked, awaiting its opener, or
	// denied. Marking it again would restart the replying side's grace period.
	if value.Value >= ctValRecheck {
		return false, nil
	}
	value.Value = ctValRecheck
	err := conntrackMap.CreateUpdateMapEntry(keyPtr, valuePtr, unix.BPF_EXIST)
	if err == nil {
		return true, nil
	}
	if conntrackMap.GetMapEntry(keyPtr, valuePtr) != nil {
		return false, nil // removed since it was listed
	}
	return false, err
}
