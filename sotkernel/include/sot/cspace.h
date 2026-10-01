/* sot/cspace.h · the CSpace of a sotOs child (M4). Replaces sotutils_{mint,copy}_cap_to_process and the slot convention of
 * sotutils_configure_process_custom: slot 1 its own CNode, 2 its fault endpoint, 3 its VSpace, 4 (an ASID pool: unused here, left
 * empty), 5 its TCB, 6 and 7 reserved (scheduling context, reply object: not used on this kernel), and from SOT_CS_FIRST_FREE
 * on, whatever the parent gives it, in order. The children (orch, procd, ...) find their capabilities by these numbers. */
#ifndef SOT_CSPACE_H
#define SOT_CSPACE_H

#include <sot/proc.h>

#define SOT_CS_NULL	0
#define SOT_CS_CNODE	1
#define SOT_CS_FAULT_EP	2
#define SOT_CS_VSPACE	3
#define SOT_CS_ASID	4
#define SOT_CS_TCB	5
#define SOT_CS_SC	6
#define SOT_CS_REPLY	7
#define SOT_CS_FIRST_FREE 8

static inline int
sot_cs__copy(sot_proc_t *p, uint64_t dst, uint64_t src, uint64_t rights, uint64_t badge)
{
	struct sot_cnode_op op;

	op.dst_cnode = p->cnode;
	op.dst_idx = dst;
	op.src_cnode = SOT_CNODE_SELF;
	op.src_idx = src;
	op.rights = rights;
	op.badge = badge;
	return SOT_OBJ_FN(SOT_OBJ_CNODE_COPY, (uint64_t)&op, 0, 0, 0) < 0 ? -1 : 0;
}

/* Fill slots 1..7 of a freshly created child. `fault_src` is a slot of OURS holding the endpoint its faults go to (0 = none).
 * `asid_src` (0 = none) is a slot of OURS copied into slot 4: a transitional capability orch needs to build its guests' address spaces,
 * gone with the compat layer. `cs_slots` is the number of slots its CNode has. 0 or -1 (and then the caller destroys the process). */
static inline int
sot_cs_init(sot_proc_t *p, uint64_t cs_slots, uint64_t fault_src, uint64_t asid_src)
{
	p->cs_slots = cs_slots;
	if (sot_cs__copy(p, SOT_CS_CNODE, p->cnode, SOT_R | SOT_W | SOT_X | SOT_GRANT, SOT_KEEP_BADGE) != 0)
		return -1;
	if (fault_src && sot_cs__copy(p, SOT_CS_FAULT_EP, fault_src, SOT_W, SOT_KEEP_BADGE) != 0)
		return -1;
	if (asid_src && sot_cs__copy(p, SOT_CS_ASID, asid_src, SOT_R | SOT_W | SOT_X | SOT_GRANT, SOT_KEEP_BADGE) != 0)
		return -1;
	if (sot_cs__copy(p, SOT_CS_VSPACE, p->vspace, SOT_R | SOT_W | SOT_X, SOT_KEEP_BADGE) != 0)
		return -1;
	if (sot_cs__copy(p, SOT_CS_TCB, p->tcb, SOT_R | SOT_W | SOT_X, SOT_KEEP_BADGE) != 0)
		return -1;
	p->next_slot = SOT_CS_FIRST_FREE;
	return 0;
}

/* Give the child a capability of ours (src, a slot in OUR CNode) with `rights`, carrying `badge` (SOT_KEEP_BADGE = the source's).
 * Returns its slot in the child's CNode, or 0 on failure (slot 0 is never a valid result). */
static inline uint64_t
sot_cs_give(sot_proc_t *p, uint64_t src, uint64_t rights, uint64_t badge)
{
	uint64_t slot = p->next_slot;

	if (slot >= p->cs_slots || sot_cs__copy(p, slot, src, rights, badge) != 0)
		return 0;
	p->next_slot = slot + 1;
	return slot;
}

#endif
