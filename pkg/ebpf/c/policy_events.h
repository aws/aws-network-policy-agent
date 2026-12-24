#ifndef __POLICY_EVENTS_H
#define __POLICY_EVENTS_H
// Policy event helpers shared by the four TC programs
// (tc.{v4,v6}{ingress,egress}.bpf.c).
//
// Requires the includer to define struct bpf_map_def_pvt before including this
// file. The maps below are only declared here. policy_events is defined and
// pinned globally by the events programs; policy_events_drop_count_map and
// aws_tc_config are defined by tc.shared.bpf.c. Every TC program therefore
// shares one map of each. Do not define them with SEC("maps") in a TC program:
// that creates a private copy per attached pod.

#include "tc_shared.h"

struct bpf_map_def_pvt policy_events;

struct bpf_map_def_pvt policy_events_drop_count_map;

#define POLICY_EVENTS_DROP_KEY_INGRESS 0
#define POLICY_EVENTS_DROP_KEY_EGRESS  1
#define NPA_ETH_P_ARP 0x0608U

// Value of struct tc_config.policy_event_scope when ACCEPT events are skipped.
#define POLICY_EVENT_SCOPE_DENY 1

struct bpf_map_def_pvt aws_tc_config;

// Called before each ACCEPT write. Returns 0 when the agent has set the scope to
// deny-only. A missing config entry fails open: the ACCEPT event is still written.
static __always_inline int policy_scope_allows_accept(void) {
	__u32 key = TC_CONFIG_KEY;
	struct tc_config *config = bpf_map_lookup_elem(&aws_tc_config, &key);
	return !(config && config->policy_event_scope == POLICY_EVENT_SCOPE_DENY);
}

// Writes a DENY record to the ring buffer; on failure counts the drop per
// direction. A missing map entry fails open (no count). Takes the record as
// void * because the record layout differs between the v4 and v6 programs.
// is_egress is passed by pointer so it is only read on the failure path.
static __always_inline void __emit_deny_event(void *evt, __u32 len, const __u8 *is_egress) {
	if (bpf_ringbuf_output(&policy_events, evt, len, 0) != 0) {
		__u32 key = *is_egress ? POLICY_EVENTS_DROP_KEY_EGRESS : POLICY_EVENTS_DROP_KEY_INGRESS;
		__u64 *cnt = bpf_map_lookup_elem(&policy_events_drop_count_map, &key);
		if (cnt) {
			*cnt += 1; // per-CPU slot: no atomic needed
		}
	}
}

// evt is a pointer to the program's struct data_t.
#define emit_deny_event(evt) __emit_deny_event((evt), sizeof(*(evt)), &(evt)->is_egress)


// Verdict for a v4 packet too short to hold its L4 header. A packet at fragment
// offset 0 is a first fragment or an unfragmented packet, so the header should
// be there: allowing it would skip the policy lookup altogether, so drop it. A
// later fragment has no L4 header by design, and dropping it would lose the
// whole datagram, so it keeps passing.
#define IPV4_FRAG_OFFSET_BITS 0x1fff
static __always_inline int ipv4_short_l4_verdict(struct iphdr *ip)
{
	// frag_off is big-endian; __builtin_bswap16 resolves at compile time and
	// needs no BPF helper, so this header can be included early.
	if (__builtin_bswap16(ip->frag_off) & IPV4_FRAG_OFFSET_BITS) {
		return BPF_OK;
	}
	return BPF_DROP;
}

// For frames the program does not parse, keep DEFAULT_ALLOW pods unchanged and
// fail closed once either namespaced or cluster policy is active. Missing state
// is treated as not default-allow, matching the IP policy path's fail-closed
// behavior for absent pod-state entries.
#define unparsed_l2_verdict(pod_state_map) ({					\
	int __verdict = BPF_DROP;						\
	__u32 __network_policy_key = 0;					\
	__u32 __cluster_policy_key = 1;					\
	struct pod_state *__pst = bpf_map_lookup_elem(&(pod_state_map), &__network_policy_key); \
	struct pod_state *__cluster_pst = bpf_map_lookup_elem(&(pod_state_map), &__cluster_policy_key); \
	if (__pst && __cluster_pst &&					\
	    __pst->state == DEFAULT_ALLOW &&				\
	    __cluster_pst->state == DEFAULT_ALLOW) {			\
		__verdict = BPF_OK;					\
	}								\
	__verdict;							\
})

#endif
