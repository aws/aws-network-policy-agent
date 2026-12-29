#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define BPF_F_NO_PREALLOC 1
#define ETH_HLEN 14
#define BPF_MAP_ID_INGRESS_MAP 2
#define MAX_RULES 256
#define MIN_RULES 128
#define PIN_GLOBAL_NS 2
#define RESERVED_IP_PROTOCOL 255
#define ANY_IP_PROTOCOL 254
#define ANY_PORT 0
#define MAX_PORT_PROTOCOL 24
#define POLICIES_APPLIED 0
#define DEFAULT_ALLOW 1
#define DEFAULT_DENY 2
#define ERROR_TIER 0
#define ADMIN_TIER 1
#define NETWORK_POLICY_TIER 2
#define BASELINE_TIER 3
#define DEFAULT_TIER 4
#define ACTION_DENY 0
#define ACTION_ALLOW 1
#define ACTION_PASS 2
#define CT_VERDICT_DENY 0
#define CT_VERDICT_ALLOW 1
#define CT_OWNER_INGRESS 1
#define CT_OWNER_EGRESS 2
#define CURRENT_DIRECTION CT_OWNER_EGRESS
#define OPPOSITE_DIRECTION CT_OWNER_INGRESS
#define MAX_RULE_PRIORITY 65536
#define ADMIN_TIER_PRIORITY_LIMIT 1000
#define NETWORK_POLICY_TIER_PRIORITY 1500
#define CT_VAL_DEFAULT_ALLOW 0
#define CT_VAL_DEFAULT_ALLOW_DEFAULT_ALLOW 2
#define CT_VAL_DEFAULT_ALLOW_DEFAULT_DENY 3
#define CT_VAL_DEFAULT_ALLOW_POLICIES_APPLIED 8
#define CT_VAL_POLICIES_APPLIED_DEFAULT_ALLOW 9
#define CT_VAL_POLICIES_APPLIED_DEFAULT_DENY 11
#define CT_VAL_POLICIES_APPLIED_POLICIES_APPLIED 10

#define GET_CT_VAL(a, b) \
    ((a) == DEFAULT_ALLOW && (b) == DEFAULT_ALLOW ? CT_VAL_DEFAULT_ALLOW_DEFAULT_ALLOW : \
     (a) == DEFAULT_ALLOW && (b) == DEFAULT_DENY  ? CT_VAL_DEFAULT_ALLOW_DEFAULT_DENY  : \
     (a) == DEFAULT_ALLOW && (b) == POLICIES_APPLIED ? CT_VAL_DEFAULT_ALLOW_POLICIES_APPLIED : \
     (a) == POLICIES_APPLIED && (b) == DEFAULT_ALLOW ? CT_VAL_POLICIES_APPLIED_DEFAULT_ALLOW : \
     (a) == POLICIES_APPLIED && (b) == DEFAULT_DENY  ? CT_VAL_POLICIES_APPLIED_DEFAULT_DENY  : \
	 (a) == POLICIES_APPLIED && (b) == POLICIES_APPLIED ? CT_VAL_POLICIES_APPLIED_POLICIES_APPLIED : \
     CT_VAL_POLICIES_APPLIED_POLICIES_APPLIED)

struct bpf_map_def_pvt {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
	__u32 pinning;
	__u32 inner_map_fd;
};

struct keystruct
{
  __u32 prefix_len;
  __u8 ip[4];
};

struct lpm_trie_key {
    __u32 prefixlen;
    __u32 ip;
};

struct lpm_trie_val {
    __u32 protocol;
    __u32 start_port;
    __u32 end_port;
};

struct lpm_cp_trie_val {
    __u32 protocol;
	__u32 priority;
    __u32 start_port;
    __u32 end_port;
};

struct conntrack_key {
   __u32 src_ip;
   __u16 src_port;
   __u32 dest_ip;
   __u16 dest_port;
   __u8  protocol;
   __u32 owner_ip;
   __u32 ifindex;
};

struct conntrack_value {
   __u64 val; // the pod's network policy and cluster policy state pair
   __u64 last_seen; // monotonic ns when the datapath last saw this flow
   __u32 np_generation; // namespaced policy generation for the selected pod
   __u32 cp_generation; // cluster policy generation for the selected pod
   __u8 owner_direction; // hook direction whose policy opened this flow
   __u8 verdict; // CT_VERDICT_ALLOW or CT_VERDICT_DENY under that policy
   __u8 opener_unknown; // first seen without its SYN, so either side may have opened it
   __u8 pad[5];
};

struct data_t {
	__u32  src_ip;
	__u32  src_port;
	__u32  dest_ip;
	__u32  dest_port;
	__u32  protocol;
	__u32  verdict;
	__u32 packet_sz;
	__u8 is_egress;
	__u8 tier;
};

struct bpf_map_def_pvt SEC("maps") cp_egress_map = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct lpm_trie_key),
	.value_size = sizeof(struct lpm_cp_trie_val[MAX_PORT_PROTOCOL]),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
	.pinning = PIN_GLOBAL_NS,
};

struct bpf_map_def_pvt SEC("maps") egress_map = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct lpm_trie_key),
	.value_size = sizeof(struct lpm_trie_val[MAX_PORT_PROTOCOL]),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
	.pinning = PIN_GLOBAL_NS,
};

struct pod_state {
    __u8 state; // 0 => POLICIES_APPLIED, 1 => DEFAULT_ALLOW, 2 => DEFAULT_DENY
	__u8 pad[3];
	__u32 generation;
};

struct bpf_map_def_pvt SEC("maps") egress_pod_state_map = {
    .type        = BPF_MAP_TYPE_HASH,
    .key_size    = sizeof(__u32), // network policy key 0, cluster policy key 1
    .value_size  = sizeof(struct pod_state),
    .max_entries = 2,
	.map_flags = BPF_F_NO_PREALLOC,
    .pinning     = PIN_GLOBAL_NS,
};

// Copies of the ingress program's maps, for rechecking flows ingress policy opened. The
// names differ from the originals because both programs pin under the same prefix.
struct bpf_map_def_pvt SEC("maps") cp_ingress_map_mirror = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct lpm_trie_key),
	.value_size = sizeof(struct lpm_cp_trie_val[MAX_PORT_PROTOCOL]),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
	.pinning = PIN_GLOBAL_NS,
};

struct bpf_map_def_pvt SEC("maps") ingress_map_mirror = {
	.type = BPF_MAP_TYPE_LPM_TRIE,
	.key_size = sizeof(struct lpm_trie_key),
	.value_size = sizeof(struct lpm_trie_val[MAX_PORT_PROTOCOL]),
	.max_entries = 65536,
	.map_flags = BPF_F_NO_PREALLOC,
	.pinning = PIN_GLOBAL_NS,
};

struct bpf_map_def_pvt SEC("maps") ingress_pod_state_map_mirror = {
    .type        = BPF_MAP_TYPE_HASH,
    .key_size    = sizeof(__u32),
    .value_size  = sizeof(struct pod_state),
    .max_entries = 2,
	.map_flags = BPF_F_NO_PREALLOC,
    .pinning     = PIN_GLOBAL_NS,
};

struct bpf_map_def_pvt aws_conntrack_map;
#include "policy_events.h"

// tc.shared.bpf.o's maps, declared without a definition so the loader links
// them to the agent's pinned copies instead of creating new ones.
struct bpf_map_def_pvt aws_tc_config;
struct bpf_map_def_pvt aws_tcp_reset_pending;

#include "rst_on_deny.h"

static __always_inline void record_conntrack(struct conntrack_key *flow_key, __u64 last_seen,
		struct pod_state *clusterpolicy_pst, struct pod_state *pst, __u8 owner_direction, __u8 verdict, bool opener_unknown) {
	struct conntrack_value flow_val = {};
	flow_val.val = GET_CT_VAL(clusterpolicy_pst->state, pst->state);
	flow_val.last_seen = last_seen;
	flow_val.np_generation = pst->generation;
	flow_val.cp_generation = clusterpolicy_pst->generation;
	flow_val.owner_direction = owner_direction;
	flow_val.verdict = verdict;
	flow_val.opener_unknown = opener_unknown;
	bpf_map_update_elem(&aws_conntrack_map, flow_key, &flow_val, 0); // 0 - BPF_ANY
}

// Reports whether the entry's verdict was reached under the policies now applied
// to owner_direction. pst and clusterpolicy_pst are that direction's state.
static __always_inline bool conntrack_entry_current(struct conntrack_value *flow_val,
		struct pod_state *clusterpolicy_pst, struct pod_state *pst, __u8 owner_direction) {
	return clusterpolicy_pst != NULL && pst != NULL &&
		flow_val->val == GET_CT_VAL(clusterpolicy_pst->state, pst->state) &&
		flow_val->np_generation == pst->generation &&
		flow_val->cp_generation == clusterpolicy_pst->generation &&
		flow_val->owner_direction == owner_direction;
}

static __always_inline int evaluateClusterPolicyByLookUpMap(void *cp_map, struct keystruct trie_key, struct conntrack_key flow_key, __u32 *admin_tier_priority, __u8 *baseline_tier_action, __u32 *baseline_tier_priority) {

	__u32 admin_tier_action = ACTION_PASS;
	*baseline_tier_action = ACTION_PASS;
	*admin_tier_priority = MAX_RULE_PRIORITY;
	*baseline_tier_priority = MAX_RULE_PRIORITY;

	struct lpm_cp_trie_val *trie_val = bpf_map_lookup_elem(cp_map, &trie_key);

	if (trie_val == NULL) {
		// No cluster policy rules exist, so we pass by default
		return ACTION_PASS;
	}

	for (int i = 0; i < MAX_PORT_PROTOCOL; i++, trie_val++){

		__u32 priority = trie_val->priority/10;
		__u32 action = trie_val->priority%10;

		if ((trie_val->protocol == ANY_IP_PROTOCOL) || (trie_val->protocol == flow_key.protocol &&
					((trie_val->start_port == ANY_PORT) || (flow_key.dest_port == trie_val->start_port) ||
						(trie_val->end_port > 0 && flow_key.dest_port >= trie_val->start_port && flow_key.dest_port <= trie_val->end_port)))) {
			// Update admin tier
			if (priority < *admin_tier_priority || 
			(priority == *admin_tier_priority && action < admin_tier_action)) {
				*admin_tier_priority = priority;
				admin_tier_action = action;
			}

			// Update baseline tier
			if (priority > ADMIN_TIER_PRIORITY_LIMIT &&
				(priority < *baseline_tier_priority ||
				(priority == *baseline_tier_priority && action < *baseline_tier_action))) {
				*baseline_tier_priority = priority;
				*baseline_tier_action = action;
			}
		}
	}

	return admin_tier_action;
}

static __always_inline int evaluateNamespacePolicyByLookUpMap(void *policy_map, struct keystruct trie_key, struct conntrack_key flow_key, int pod_state) {
	//Check if it's in the allowed list
	struct lpm_trie_val *trie_val = bpf_map_lookup_elem(policy_map, &trie_key);

	if (trie_val == NULL) {
		if (pod_state != POLICIES_APPLIED) {
			// No namespace policy rules exist, so we pass to baseline rules. The pod is in default-allow or default-deny state
			return ACTION_PASS;
		}
		return ACTION_DENY;
	}

	for (int i = 0; i < MAX_PORT_PROTOCOL; i++, trie_val++){
		if (trie_val->protocol == RESERVED_IP_PROTOCOL || trie_val->protocol == 0) {
			return ACTION_DENY;
		}
		
		// 1. ANY_IP_PROTOCOL:
		//    - If the rule specifies ANY_IP_PROTOCOL (i.e., applies to all L4 protocols),
		//    - Then match if:
		//        - start_port is ANY_PORT → rule applies to all ports
		//        - OR l4_dst_port is exactly the start_port
		//        - OR l4_dst_port falls within (start_port, end_port] range
		//
		// 2. Specific Protocol Match:
		//    - If trie_val->protocol matches the packet's IP protocol (e.g., TCP or UDP),
		//    - Then apply the same port match logic as above.

		if ((trie_val->protocol == ANY_IP_PROTOCOL && 
			((trie_val->start_port == ANY_PORT) || (flow_key.dest_port == trie_val->start_port) ||
			(flow_key.dest_port > trie_val->start_port && flow_key.dest_port <= trie_val->end_port))) || 
			(trie_val->protocol == flow_key.protocol &&
			((trie_val->start_port == ANY_PORT) || (flow_key.dest_port == trie_val->start_port) ||
			(flow_key.dest_port > trie_val->start_port && flow_key.dest_port <= trie_val->end_port)))) {
			return ACTION_ALLOW;
		}
	}
	return ACTION_DENY;
}

static __always_inline int evaluateFlow(void *cp_map, void *policy_map, struct keystruct trie_key,
		struct conntrack_key flow_key, struct data_t *evt, int pod_state) {

		__u32 admin_tier_priority;
		__u8 baseline_tier_action;
		__u32 baseline_tier_priority;
		int effective_action;

		// 1. Lookup Cluster Network Policy
		//    a. If matched, return the highest priority (lowest numerical value) action from admin tier
		//       and the highest priority action (lowest numerical value > ADMIN_TIER_PRIORITY_LIMIT) from baseline tier
		// 2. Evaluate admin tier action:
		//    a. Admin Tier rules from both the above
		//       We enforce the lowest priority action. Deny always takes precedence on same priority.
		//    b. If no match or admin tier action is PASS, proceed to check namespace scoped network policy
		// 3. Lookup Namespace Scoped Network Policy
		//    a. If a namespace scoped DNS rule is found from 1a, enforce that action. (DNS rules get priority at Namespace scoped level only if there are rules defined at Namespace scoped policy level)
		//    b. If not, evaluate namespace scoped network policy rules and return the action
		//    c. If no match, proceed to evaluate based on baseline tier action from cluster policy
		// 4. Evaluate baseline tier action
		//    a. Baseline Tier rules are compared from 1a and 1b. IPCache rules are always action ALLOW since PASS will always have lowest priority (65536).
		//       We enforce the lowest priority action. Deny always takes precedence on same priority.
		//    b. If no match found, proceed to default pod actions 
		// 5. If baseline tier action is PASS, enforce default pod policy (DEFAULT_ALLOW or DEFAULT_DENY)

		
		int admin_tier_action = evaluateClusterPolicyByLookUpMap(cp_map, trie_key, flow_key, &admin_tier_priority, &baseline_tier_action, &baseline_tier_priority);
		if (admin_tier_priority <= ADMIN_TIER_PRIORITY_LIMIT) {
			// Enforce the lowest priority action. Deny always takes precedence on same priority
			effective_action = admin_tier_action;
			switch (effective_action) {
			case ACTION_DENY: {
				evt->verdict = 0;
				evt->tier = ADMIN_TIER;
				emit_deny_event(evt);
				return BPF_DROP;
			}
			case ACTION_ALLOW: {
				evt->verdict = 1;
				evt->tier = ADMIN_TIER;
				if (policy_scope_allows_accept()) {
					bpf_ringbuf_output(&policy_events, evt, sizeof(*evt), 0);
				}
				return BPF_OK;
			}
			default:
				break; // ACTION_PASS
			}
		}

		int verdict = evaluateNamespacePolicyByLookUpMap(policy_map, trie_key, flow_key, pod_state);

		switch (verdict){
		case ACTION_ALLOW:{
			evt->verdict = 1;
			evt->tier = NETWORK_POLICY_TIER;
			if (policy_scope_allows_accept()) {
				bpf_ringbuf_output(&policy_events, evt, sizeof(*evt), 0);
			}
			return BPF_OK;
		}
		case ACTION_DENY:{
			evt->verdict = 0;
			evt->tier = NETWORK_POLICY_TIER;
			emit_deny_event(evt);
			return BPF_DROP;
		}
		case ACTION_PASS:
			// Enforce DNS rules at Baseline level only if the policy is defined at Baseline tier priority
			// If no DNS rules and Baseline rules are defined (minimum_dns_cache_priority = baseline_tier_priority == MAX_RULE_PRIORITY), 
			// effective action is baseline tier (PASS)
			effective_action = baseline_tier_action;
			switch (effective_action) {
			case ACTION_DENY: {
				evt->verdict = 0;
				evt->tier = BASELINE_TIER;
				emit_deny_event(evt);
				return BPF_DROP;
			}
			case ACTION_ALLOW: {
				evt->verdict = 1;
				evt->tier = BASELINE_TIER;
				if (policy_scope_allows_accept()) {
					bpf_ringbuf_output(&policy_events, evt, sizeof(*evt), 0);
				}
				return BPF_OK;
			}
			case ACTION_PASS: {
				switch (pod_state) {
				case DEFAULT_ALLOW: {
					evt->verdict = 1;
					evt->tier = DEFAULT_TIER;
					if (policy_scope_allows_accept()) {
						bpf_ringbuf_output(&policy_events, evt, sizeof(*evt), 0);
					}
					return BPF_OK;
					}
				case DEFAULT_DENY: {
					evt->verdict = 0;
					evt->tier = DEFAULT_TIER;
					emit_deny_event(evt);
					return BPF_DROP;
					}
				}
			}
		}
	}
	return BPF_DROP;
}

// Reports whether either side may have opened the flow. Without a SYN to go by,
// a non-TCP flow first seen while no policy applied to the pod could be either's.
// If policy then denies it, its entry is deleted: a stored deny would block the
// replies if the other side opened the flow.
static __always_inline bool opener_unknown(struct conntrack_value *val, __u8 protocol) {
	return val->opener_unknown ||
		(protocol != IPPROTO_TCP && val->val == CT_VAL_DEFAULT_ALLOW_DEFAULT_ALLOW);
}

// Returns the verdict for a packet of a known flow, evaluating it again if the
// policies of the direction that opened the flow have changed. A deny is always
// evaluated again, so that each denied packet is logged.
static __always_inline int conntrack_verdict_or_recheck(void *cp_map, void *policy_map, struct keystruct trie_key,
	struct conntrack_key flow_key, struct conntrack_value *flow_val, struct pod_state *clusterpolicy_pst,
	struct pod_state *pst, struct data_t *evt, __u8 owner_direction) {
	if (flow_val->verdict == CT_VERDICT_ALLOW &&
			conntrack_entry_current(flow_val, clusterpolicy_pst, pst, owner_direction)) {
		flow_val->last_seen = bpf_ktime_get_ns();
		return BPF_OK;
	}
	if (clusterpolicy_pst == NULL || pst == NULL) {
		evt->verdict = 0;
		evt->tier = ERROR_TIER;
		emit_deny_event(evt);
		return BPF_DROP;
	}

	bool unknown_opener = opener_unknown(flow_val, flow_key.protocol);
	int ret = evaluateFlow(cp_map, policy_map, trie_key, flow_key, evt, pst->state);
	if (ret == BPF_OK) {
		record_conntrack(&flow_key, bpf_ktime_get_ns(), clusterpolicy_pst, pst, owner_direction, CT_VERDICT_ALLOW, unknown_opener);
	} else if (unknown_opener) {
		bpf_map_delete_elem(&aws_conntrack_map, &flow_key);
	} else {
		// last_seen is kept, so denied packets don't keep the entry from being cleaned up.
		record_conntrack(&flow_key, flow_val->last_seen, clusterpolicy_pst, pst, owner_direction, CT_VERDICT_DENY, false);
	}
	return ret;
}

SEC("tc_cls")
int handle_egress(struct __sk_buff *skb)
{
	struct keystruct trie_key;
	__u32 l4_src_port = 0;
	__u32 l4_dst_port = 0;
	struct conntrack_key flow_key;
	struct conntrack_value *flow_val;
	struct conntrack_key reverse_flow_key;
	bool is_tcp_rst = false;
	struct conntrack_value *reverse_flow_val;
	bool is_tcp_syn = false;
	void *data_end = (void *)(long)skb->data_end;
	void *data = (void *)(long)skb->data;
	__u8 src_ip[4];

	__builtin_memset(&flow_key, 0, sizeof(flow_key));
	__builtin_memset(&src_ip, 0, sizeof(src_ip));
	__builtin_memset(&reverse_flow_key, 0, sizeof(reverse_flow_key));

	/* Linearize the L2+L3+L4 headers so a packet whose headers sit in
	 * non-linear skb frags reaches the policy evaluator: the verifier can
	 * read only [skb->data, skb->data_end), which covers only the linear
	 * region. The pre-check keeps already-linear packets on the direct
	 * fast path, so the helper (and its clone-copy / allocation via
	 * skb_ensure_writable) only runs when needed. Fail closed on helper
	 * error, then re-derive data/data_end. */
	__u32 need = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr);
	if (need > skb->len)
		need = skb->len;
	if (data + need > data_end) {
		if (bpf_skb_pull_data(skb, need) < 0)
			return BPF_DROP;
		data_end = (void *)(long)skb->data_end;
		data = (void *)(long)skb->data;
	}

	struct ethhdr *ether = data;
	if (data + sizeof(*ether) > data_end) {
		goto unparsed;
	}

	if (ether->h_proto == 0x08U) {  // htons(ETH_P_IP) -> 0x08U // IPv4 packets
		data += sizeof(*ether);
		struct iphdr *ip = data;
		struct tcphdr *l4_tcp_hdr = data + sizeof(struct iphdr);
		struct udphdr *l4_udp_hdr = data + sizeof(struct iphdr);
		struct sctphdr *l4_sctp_hdr = data + sizeof(struct iphdr);

		if (data + sizeof(*ip) > data_end) {
			goto unparsed;
		}
		if (ip->version != 4) {
			goto unparsed;
		}

		// IP options move the transport header, so it is read from where ihl puts it.
		// An ihl below 5 is malformed and leaves the ports at 0.
		if (ip->ihl != 5) {
			if (ip->ihl > 5) {
				__u32 l4_off = ETH_HLEN + ip->ihl * 4;
				if (ip->protocol == IPPROTO_TCP) {
					struct tcphdr th;
					if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) == 0) {
						l4_src_port = bpf_ntohs(th.source);
						l4_dst_port = bpf_ntohs(th.dest);
						is_tcp_syn = th.syn && !th.ack;
						is_tcp_rst = th.rst;
					}
				} else if (ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_SCTP) {
					__be16 ports[2];
					if (bpf_skb_load_bytes(skb, l4_off, ports, sizeof(ports)) == 0) {
						l4_src_port = bpf_ntohs(ports[0]);
						l4_dst_port = bpf_ntohs(ports[1]);
					}
				}
			}
		} else {
			switch (ip->protocol) {
				case IPPROTO_TCP:
					if (data + sizeof(*ip) + sizeof(*l4_tcp_hdr) > data_end) {
						return ipv4_short_l4_verdict(ip);
					}
					l4_src_port = (((((unsigned short)(l4_tcp_hdr->source) & 0xFF)) << 8) | (((unsigned short)(l4_tcp_hdr->source) & 0xFF00) >> 8));
					l4_dst_port = (((((unsigned short)(l4_tcp_hdr->dest) & 0xFF)) << 8) | (((unsigned short)(l4_tcp_hdr->dest) & 0xFF00) >> 8));
					// The ingress program's RST for a denied SYN passes
					// unevaluated, so it reaches the client even when the pod's
					// egress denies everything.
					if (l4_tcp_hdr->rst &&
					    is_pending_reset_v4(skb, ip->saddr, ip->daddr, l4_tcp_hdr->source, l4_tcp_hdr->dest)) {
						return BPF_OK;
					}
					is_tcp_rst = l4_tcp_hdr->rst;
					is_tcp_syn = l4_tcp_hdr->syn && !l4_tcp_hdr->ack;
					break;
				case IPPROTO_UDP:
					if (data + sizeof(*ip) + sizeof(*l4_udp_hdr) > data_end) {
						return ipv4_short_l4_verdict(ip);
					}
					l4_src_port = (((((unsigned short)(l4_udp_hdr->source) & 0xFF)) << 8) | (((unsigned short)(l4_udp_hdr->source) & 0xFF00) >> 8));
					l4_dst_port = (((((unsigned short)(l4_udp_hdr->dest) & 0xFF)) << 8) | (((unsigned short)(l4_udp_hdr->dest) & 0xFF00) >> 8));
					break;
				case IPPROTO_SCTP:
					if (data + sizeof(*ip) + sizeof(*l4_sctp_hdr) > data_end) {
						return ipv4_short_l4_verdict(ip);
					}
					l4_src_port = (((((unsigned short)(l4_sctp_hdr->source) & 0xFF)) << 8) | (((unsigned short)(l4_sctp_hdr->source) & 0xFF00) >> 8));
					l4_dst_port = (((((unsigned short)(l4_sctp_hdr->dest) & 0xFF)) << 8) | (((unsigned short)(l4_sctp_hdr->dest) & 0xFF00) >> 8));
					break;
			}
		}

		// Only the first fragment of a datagram carries the L4 header, so for a
		// fragment with a non-zero offset the bytes read above are payload, not
		// ports or flags. Discard what they produced. Ports of 0 match only
		// a rule that applies to any port, so the fragment is still delivered
		// wherever policy allows the peer on any port, as it is today.
		// Dropping it instead would lose the whole datagram, since the receiver
		// cannot reassemble without it. is_tcp_syn and is_tcp_rst are reset too:
		// left set from payload bytes, is_tcp_syn could force a reverse-flow hit
		// that is really an established response through full re-evaluation with
		// the now-zeroed ports, and is_tcp_rst could suppress flow creation for a
		// packet that was never actually a RST.
		if (bpf_ntohs(ip->frag_off) & IPV4_FRAG_OFFSET_BITS) {
			l4_src_port = 0;
			l4_dst_port = 0;
			is_tcp_syn = false;
			is_tcp_rst = false;
		}

		trie_key.prefix_len = 32;
		trie_key.ip[0] = ip->daddr & 0xff;
		trie_key.ip[1] = (ip->daddr >> 8) & 0xff;
		trie_key.ip[2] = (ip->daddr >> 16) & 0xff;
		trie_key.ip[3] = (ip->daddr >> 24) & 0xff;

		src_ip[0] = ip->saddr & 0xff;
		src_ip[1] = (ip->saddr >> 8) & 0xff;
		src_ip[2] = (ip->saddr >> 16) & 0xff;
		src_ip[3] = (ip->saddr >> 24) & 0xff;

		// Check for an existing flow in the conntrack table
		flow_key.src_ip = ip->saddr;
		flow_key.src_port = l4_src_port;
		flow_key.dest_ip = ip->daddr;
		flow_key.dest_port = l4_dst_port;
		flow_key.protocol = ip->protocol;
		flow_key.owner_ip = ip->saddr;
		// ifindex scopes conntrack entries to this pod's veth, preventing cross-pod poisoning
		flow_key.ifindex = skb->ifindex;

		struct data_t evt = {};
		evt.src_ip = flow_key.src_ip;
		evt.src_port = flow_key.src_port;
		evt.dest_ip = flow_key.dest_ip;
		evt.dest_port = flow_key.dest_port;
		evt.protocol = flow_key.protocol;
		evt.is_egress = 1;
		evt.packet_sz = skb->len;

		__u32 NETWORK_POLICY_KEY = 0; 
		__u32 CLUSTER_NETWORK_POLICY_KEY = 1;

		struct pod_state *clusterpolicy_pst = bpf_map_lookup_elem(&egress_pod_state_map, &CLUSTER_NETWORK_POLICY_KEY);
		struct pod_state *pst = bpf_map_lookup_elem(&egress_pod_state_map, &NETWORK_POLICY_KEY);
		struct pod_state *opposite_clusterpolicy_pst = bpf_map_lookup_elem(&ingress_pod_state_map_mirror, &CLUSTER_NETWORK_POLICY_KEY);
		struct pod_state *opposite_pst = bpf_map_lookup_elem(&ingress_pod_state_map_mirror, &NETWORK_POLICY_KEY);

		// There should always be an entry in pod_state_map. pst returned in above line should never be null.
		if ((pst == NULL) || (clusterpolicy_pst == NULL)) {
			evt.verdict = 0;
			evt.tier = ERROR_TIER;
			emit_deny_event(&evt);
			return BPF_DROP;
		}

		// Check if it's an existing flow
		flow_val = bpf_map_lookup_elem(&aws_conntrack_map, &flow_key);

		if (flow_val != NULL) {
			if (is_tcp_syn) {
				flow_val->opener_unknown = 0;
			}
			return conntrack_verdict_or_recheck(&cp_egress_map, &egress_map, trie_key, flow_key, flow_val,
				clusterpolicy_pst, pst, &evt, CURRENT_DIRECTION);
		}

		//Check for the reverse flow entry in the conntrack table
		reverse_flow_key.src_ip = ip->daddr;
		reverse_flow_key.src_port = l4_dst_port;
		reverse_flow_key.dest_ip = ip->saddr;
		reverse_flow_key.dest_port = l4_src_port;
		reverse_flow_key.protocol = ip->protocol;
		reverse_flow_key.owner_ip = ip->saddr;
		reverse_flow_key.ifindex = skb->ifindex; // same veth for both directions in TC

		//Check if it's a response packet
		reverse_flow_val = bpf_map_lookup_elem(&aws_conntrack_map, &reverse_flow_key);

		bool record_flow = true;
		// A SYN without ACK opens a connection, so it is evaluated even when its
		// reversed tuple is a flow: the key has no direction or TCP state.
		if (reverse_flow_val != NULL && is_tcp_syn && reverse_flow_val->verdict == CT_VERDICT_DENY) {
			bpf_map_delete_elem(&aws_conntrack_map, &reverse_flow_key);
		} else if (reverse_flow_val != NULL && reverse_flow_val->verdict == CT_VERDICT_DENY &&
				conntrack_entry_current(reverse_flow_val, opposite_clusterpolicy_pst, opposite_pst, OPPOSITE_DIRECTION)) {
			// A flow denied to its opener doesn't stop this side from sending what
			// its own policy allows, but that records no flow.
			record_flow = false;
		} else if (reverse_flow_val != NULL && !is_tcp_syn) {
			return conntrack_verdict_or_recheck(&cp_ingress_map_mirror, &ingress_map_mirror, trie_key,
				reverse_flow_key, reverse_flow_val, opposite_clusterpolicy_pst, opposite_pst, &evt, OPPOSITE_DIRECTION);
		}

		// If we reach here, it means it's a new flow or a non-matching response.
		// With TCP reset on deny on, a RST is evaluated but starts no flow. The
		// ingress program's RST can reach here as the pod's own (its pending
		// entry overwritten by a second SYN on the tuple, or evicted), and a flow
		// recorded for it would let the client's packets on that tuple in as
		// replies, without ingress evaluation. The flag is read only for RSTs.
		int verdict = evaluateFlow(&cp_egress_map, &egress_map, trie_key, flow_key, &evt, pst->state);
		if (verdict == BPF_OK && record_flow && !(is_tcp_rst && tcp_reset_on_deny_enabled())) {
			record_conntrack(&flow_key, bpf_ktime_get_ns(), clusterpolicy_pst, pst, CURRENT_DIRECTION, CT_VERDICT_ALLOW,
				flow_key.protocol == IPPROTO_TCP && !is_tcp_syn);
		}
		return verdict;
	}
	if (ether->h_proto == NPA_ETH_P_ARP) {
		return BPF_OK;
	}

unparsed:
	return unparsed_l2_verdict(egress_pod_state_map);
}

const volatile __u32 NPA_FILE_VERSION = 3;
char _license[] SEC("license") = "GPL";
