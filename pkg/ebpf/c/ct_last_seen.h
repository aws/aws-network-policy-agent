#ifndef __CT_LAST_SEEN_H
#define __CT_LAST_SEEN_H

// Refreshes last_seen once per GC pass rather than on every packet: only while
// it is older than the pass start the GC published in ct_stamp_after. A failed
// config lookup stamps every packet, as before.
static __always_inline void refresh_last_seen(__u64 *last_seen) {
	__u32 key = TC_CONFIG_KEY;
	struct tc_config *config = bpf_map_lookup_elem(&aws_tc_config, &key);
	if (config == NULL || *last_seen < config->ct_stamp_after)
		*last_seen = bpf_ktime_get_ns();
}

#endif // __CT_LAST_SEEN_H
