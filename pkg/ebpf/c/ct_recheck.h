#ifndef __CT_RECHECK_H
#define __CT_RECHECK_H
#define CT_VAL_RECHECK 253 // set by the agent after a policy change
#define CT_VAL_PENDING 254 // a reply was seen, the opener has not been rechecked yet
#define CT_VAL_DENIED 255  // the opener is no longer allowed
#define CT_RECHECK_GRACE_NS 10000000000LL

static __always_inline bool ct_accept_reply(struct conntrack_value *v)
{
	__u64 now = bpf_ktime_get_ns();

	if (v->val == CT_VAL_DENIED)
		return false;
	if (v->val == CT_VAL_PENDING)
		return (__s64)(now - v->last_seen) < CT_RECHECK_GRACE_NS;
	// Stamped first: another CPU that sees PENDING must not read the old time.
	v->last_seen = now;
	barrier();
	if (v->val == CT_VAL_RECHECK)
		v->val = CT_VAL_PENDING;
	return true;
}

static __always_inline void ct_mark_denied(struct conntrack_value *v)
{
	v->val = CT_VAL_DENIED;
	v->last_seen = bpf_ktime_get_ns();
}
#endif
