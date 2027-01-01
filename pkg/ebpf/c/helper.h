#ifndef __HELPERS_H
#define __HELPERS_H

#ifndef BPF_F_NO_PREALLOC
enum {
	BPF_F_NO_PREALLOC = 1,
	BPF_F_NO_COMMON_LRU = 2,
	BPF_F_NUMA_NODE = 4,
	BPF_F_RDONLY = 8,
	BPF_F_WRONLY = 16,
	BPF_F_STACK_BUILD_ID = 32,
	BPF_F_ZERO_SEED = 64,
	BPF_F_RDONLY_PROG = 128,
	BPF_F_WRONLY_PROG = 256,
	BPF_F_CLONE = 512,
	BPF_F_MMAPABLE = 1024,
	BPF_F_PRESERVE_ELEMS = 2048,
	BPF_F_INNER_MAP = 4096,
};
#endif

#define NPA_IPPROTO_HOPOPTS 0
#define NPA_IPPROTO_ROUTING 43
#define NPA_IPPROTO_FRAGMENT 44
#define NPA_IPPROTO_ICMPV6 58
#define NPA_IPPROTO_DSTOPTS 60

#define NPA_ETH_HLEN 14
#define IPV6_EXT_WALK_LIMIT 8
#define IPV6_FRAGMENT_HDR_LEN 8
#define TCP_FLAGS_OFFSET 13
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8
#define SCTP_MIN_HDR_LEN 12

// How far parse_ipv6_l4 got. SHORT: a header runs past the packet.
// UNRESOLVED: still on an extension header after IPV6_EXT_WALK_LIMIT.
#define IPV6_L4_OK 0
#define IPV6_L4_LATER_FRAGMENT 1
#define IPV6_L4_SHORT 2
#define IPV6_L4_UNRESOLVED 3

struct ipv6_l4_info {
	__u8 protocol;
	__u8 status;
	__u16 offset;
	__u16 src_port;
	__u16 dst_port;
	__u8 tcp_flags;
};

static __always_inline bool ipv6_is_ext_header(__u8 protocol)
{
	return protocol == NPA_IPPROTO_HOPOPTS ||
	       protocol == NPA_IPPROTO_ROUTING ||
	       protocol == NPA_IPPROTO_DSTOPTS ||
	       protocol == NPA_IPPROTO_FRAGMENT;
}

static __always_inline __u16 ipv6_l4_min_len(__u8 protocol)
{
	switch (protocol) {
	case IPPROTO_TCP:
		return TCP_MIN_HDR_LEN;
	case IPPROTO_UDP:
		return UDP_HDR_LEN;
	case IPPROTO_SCTP:
		return SCTP_MIN_HDR_LEN;
	default:
		return 0;
	}
}

static __always_inline void parse_ipv6_l4(struct __sk_buff *skb, struct ipv6hdr *ip, struct ipv6_l4_info *info)
{
	__u8 protocol = ip->nexthdr;
	__u16 offset = sizeof(*ip);

	info->protocol = protocol;
	info->status = IPV6_L4_OK;
	info->offset = offset;
	info->src_port = 0;
	info->dst_port = 0;
	info->tcp_flags = 0;

	for (int i = 0; i < IPV6_EXT_WALK_LIMIT; i++) {
		info->protocol = protocol;
		info->offset = offset;

		if (!ipv6_is_ext_header(protocol)) {
			break;
		}

		if (protocol == NPA_IPPROTO_FRAGMENT) {
			__u8 frag[4];
			if (bpf_skb_load_bytes(skb, NPA_ETH_HLEN + offset, frag, sizeof(frag)) != 0 ||
			    NPA_ETH_HLEN + offset + IPV6_FRAGMENT_HDR_LEN > skb->len) {
				info->status = IPV6_L4_SHORT;
				return;
			}

			__u16 frag_off = ((__u16)frag[2] << 8) | frag[3];
			protocol = frag[0];
			offset += IPV6_FRAGMENT_HDR_LEN;

			// Only the first fragment carries the transport header and ports.
			if ((frag_off & 0xfff8) != 0) {
				info->protocol = protocol;
				info->offset = offset;
				info->status = IPV6_L4_LATER_FRAGMENT;
				return;
			}
			continue;
		}

		__u8 ext[2];
		if (bpf_skb_load_bytes(skb, NPA_ETH_HLEN + offset, ext, sizeof(ext)) != 0) {
			info->status = IPV6_L4_SHORT;
			return;
		}

		__u32 ext_len = ((__u32)ext[1] + 1) * 8;
		if (NPA_ETH_HLEN + offset + ext_len > skb->len) {
			info->status = IPV6_L4_SHORT;
			return;
		}

		protocol = ext[0];
		offset += ext_len;
	}

	info->protocol = protocol;
	info->offset = offset;

	if (ipv6_is_ext_header(protocol)) {
		info->status = IPV6_L4_UNRESOLVED;
		return;
	}

	__u16 l4_len = ipv6_l4_min_len(protocol);
	if (l4_len == 0) {
		return;
	}
	if (NPA_ETH_HLEN + offset + l4_len > skb->len) {
		info->status = IPV6_L4_SHORT;
		return;
	}

	__be16 ports[2];
	if (bpf_skb_load_bytes(skb, NPA_ETH_HLEN + offset, ports, sizeof(ports)) != 0) {
		info->status = IPV6_L4_SHORT;
		return;
	}
	info->src_port = bpf_ntohs(ports[0]);
	info->dst_port = bpf_ntohs(ports[1]);

	if (protocol == IPPROTO_TCP) {
		(void)bpf_skb_load_bytes(skb, NPA_ETH_HLEN + offset + TCP_FLAGS_OFFSET, &info->tcp_flags,
					 sizeof(info->tcp_flags));
	}
}

// Flags parse_ipv6_l4 couldn't read stay 0, so such a packet is not a SYN.
static __always_inline bool ipv6_l4_is_tcp_syn(const struct ipv6_l4_info *info)
{
	return info->protocol == IPPROTO_TCP &&
	       (info->tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
}

#endif
