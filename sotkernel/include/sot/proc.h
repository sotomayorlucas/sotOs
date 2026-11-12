/* sot/proc.h · a child process as libsot sees it (M4, first piece). Replaces the parts of sotutils_process_t that root uses to
 * share memory with a child: its VSpace capability and the address ranges handed out in it.
 * sot_proc_map_frames maps frames WE already own into the child with narrower rights (shared memory, read-only rings). */
#ifndef SOT_PROC_H
#define SOT_PROC_H

#include <sot/mem.h>

typedef struct {
	uint64_t	vspace;		/* slot of the child's VSpace capability in OUR CNode */
	uint64_t	cnode;		/* slot of the child's CNode capability */
	uint64_t	tcb;		/* slot of the child's TCB */
	uint64_t	fault_ep;	/* slot of the endpoint its faults arrive on */
	uint64_t	next_slot;	/* next free slot of the CHILD's CNode (sot/cspace.h) */
	uint64_t	cs_slots;	/* how many slots that CNode has */
	uint64_t	entry, ipcbuf_va, stack_top, stack_pages;	/* filled by sot_spawn_configure (sot/spawn.h) */
	const uint8_t	*img;		/* the ELF image it was loaded from (program headers are copied from it at launch) */
	size_t		img_len;
	uint64_t	fault_src;	/* our slot of its fault endpoint, 0 = none */
	uint64_t	win[2];		/* our slots of the two top stack frames, where launch writes argv/env/auxv */
	sot_vareserve_t	va;		/* ranges handed out in the CHILD's space */
} sot_proc_t;

/* Map `n` frames we own (frames[i] are slots in our CNode) at va.. in the child, each through a derived capability carrying only
 * `rights`. All or nothing. On success the derived slots are in out[] (n entries) so sot_proc_unmap_frames can undo it;
 * our own frame capabilities are untouched, so the same frame can be shared with several children and kept ourselves. */
static inline int
sot_proc_map_frames(sot_mem_t *m, sot_proc_t *p, uint64_t va, const uint64_t *frames, uint64_t n, uint64_t rights, uint64_t *out)
{
	uint64_t i;

	if (n == 0 || sot_vareserve_at(&p->va, va, n * SOT_VA_PAGE) != 0)
		return -1;
	for (i = 0; i < n; i++) {
		if (sot_slots_alloc(&m->slots, &out[i]) != 0)
			goto undo;
		if (SOT_OBJ_FN(SOT_OBJ_COPY, frames[i], out[i], rights, 0) < 0) {
			(void)sot_slots_free(&m->slots, out[i]);
			goto undo;
		}
		if (SOT_OBJ_FN(SOT_OBJ_MAP, out[i], va + i * SOT_VA_PAGE, rights, p->vspace) < 0) {
			sot_frame_drop(m, out[i]);
			goto undo;
		}
	}
	return 0;
undo:
	while (i-- > 0) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va + i * SOT_VA_PAGE, p->vspace, 0, 0);
		sot_frame_drop(m, out[i]);
	}
	(void)sot_vareserve_free(&p->va, va);
	return -1;
}

static inline void
sot_proc_unmap_frames(sot_mem_t *m, sot_proc_t *p, uint64_t va, uint64_t n, const uint64_t *out)
{
	for (uint64_t i = 0; i < n; i++) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va + i * SOT_VA_PAGE, p->vspace, 0, 0);
		sot_frame_drop(m, out[i]);
	}
	(void)sot_vareserve_free(&p->va, va);		/* the range was reserved in the CHILD's table, not ours */
}


static inline void
sot_proc__zero(sot_proc_t *p)
{
	unsigned char *b = (unsigned char *)p;

	for (size_t i = 0; i < sizeof(*p); i++)
		b[i] = 0;
}

/* ---- creating the child's kernel objects: a CNode (1 page), a VSpace (`vs_pages` pages of table pool) and a TCB.
 * All or nothing; the slots come from m->slots and the memory from m->ut. ---- */
static inline int
sot_proc__obj(sot_mem_t *m, uint64_t type, uint64_t pages, uint64_t *slot)
{
	struct sot_retype rt;
	uint64_t s;

	if (sot_slots_alloc(&m->slots, &s) != 0)
		return -1;
	rt.src = m->ut;
	rt.type = type;
	rt.pages = pages;
	rt.dst_cnode = SOT_CNODE_SELF;
	rt.dst_idx = s;
	if (SOT_OBJ_FN(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0) < 0) {
		(void)sot_slots_free(&m->slots, s);
		return -1;
	}
	*slot = s;
	return 0;
}

static inline void
sot_proc_destroy(sot_mem_t *m, sot_proc_t *p)
{
	if (p->tcb)
		sot_frame_drop(m, p->tcb);
	if (p->vspace)
		sot_frame_drop(m, p->vspace);
	if (p->cnode)
		sot_frame_drop(m, p->cnode);
	p->tcb = p->vspace = p->cnode = 0;
	p->va.n = 0;
}

static inline int
sot_proc_create_sized(sot_mem_t *m, sot_proc_t *p, uint64_t cnode_pages, uint64_t vs_pages, sot_va_range_t *va_storage, size_t va_cap)
{
	sot_proc__zero(p);
	sot_vareserve_init(&p->va, va_storage, va_cap);
	if (sot_proc__obj(m, SOT_T_CNODE, cnode_pages, &p->cnode) != 0)
		goto fail;
	if (sot_proc__obj(m, SOT_T_VSPACE, vs_pages, &p->vspace) != 0)
		goto fail;
	if (sot_proc__obj(m, SOT_T_TCB, 1, &p->tcb) != 0)
		goto fail;
	return 0;
fail:
	sot_proc_destroy(m, p);
	return -1;
}

static inline int
sot_proc_create(sot_mem_t *m, sot_proc_t *p, uint64_t vs_pages, sot_va_range_t *va_storage, size_t va_cap)
{
	return sot_proc_create_sized(m, p, 1, vs_pages, va_storage, va_cap);
}

/* Configure the thread (its CNode, VSpace, entry, stack) and start it.  `fault` is a slot IN THE CHILD'S CNODE (0 = none). */
static inline int
sot_proc_start2(sot_proc_t *p, uint64_t entry, uint64_t sp, uint64_t prio, uint64_t fault, uint64_t ipcbuf, int resume)
{
	struct sot_tcb_cfg cfg;

	cfg.mask = SOT_CFG_ALL;
	cfg.cnode = p->cnode;
	cfg.vspace = p->vspace;
	cfg.fault = fault;
	cfg.prio = prio;
	cfg.flags = 0;
	cfg.entry = entry;
	cfg.sp = sp;
	cfg.arg = 0;
	cfg.ipcbuf = ipcbuf;
	cfg.tls = 0;
	if (SOT_OBJ_FN(SOT_OBJ_TCB_CONFIGURE, p->tcb, (uint64_t)&cfg, 0, 0) < 0)
		return -1;
	if (!resume)
		return 0;
	return SOT_OBJ_FN(SOT_OBJ_TCB_RESUME, p->tcb, 0, 0, 0) < 0 ? -1 : 0;
}

static inline int
sot_proc_start(sot_proc_t *p, uint64_t entry, uint64_t sp, uint64_t prio, uint64_t fault)
{
	return sot_proc_start2(p, entry, sp, prio, fault, 0, 1);
}

/* Fresh pages in the CHILD's space (its stack, heap): sot_map_new_in with the child's range table in place of ours. */
static inline int
sot_proc_map_new(sot_mem_t *m, sot_proc_t *p, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)
{
	sot_vareserve_t own = m->va;
	int rc;

	m->va = p->va;
	rc = sot_map_new_in(m, p->vspace, va, pages, rights, slots_out);
	p->va = m->va;
	m->va = own;
	return rc;
}

#endif
