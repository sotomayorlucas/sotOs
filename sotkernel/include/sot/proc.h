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

#endif
