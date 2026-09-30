/*
 * objs.c -- SOT_SYS_OBJ: arenas, retype, capability copy/delete/revoke, frame mapping.
 *
 * Rules kept here (the model does not know about page tables):
 *   M1  a user mapping of a frame exists only while the capability that created it still resolves (I5): every
 *       delete, revoke and kill ends with a sweep that unmaps the records whose capability no longer does;
 *   M2  every page a retype hands out is zero (Z), for real, before the capability reaches the caller;
 *   M3  W^X: a mapping asking for both is refused with -EINVAL, never mapped;
 *   M4  a slot names a capability by kern.c's 64-bit id and is re-resolved through k_lookup() on every use, so a
 *       killed arena cannot be reached through a slot that was filled before.
 * Delete is NOT part of the L1-verified model yet: it splices the derivation tree by hand (children move to the
 * deleted capability's parent), which is what keeps a later revoke of an ancestor reaching them.  Tested, not proved.
 */
#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

#include "cpu.h"
#include "idt.h"
#include "ipc.h"
#include "objs.h"
#include "percpu.h"
#include "sched.h"
#include "smp.h"
#include "uspace.h"
#include "../../arena.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kern.h"
#include "../../kprintf.h"
#include "../../kstring.h"
#include "../../overflow.h"

#define MAX_MAP		256

struct mrec {
	struct uas	*m_as;			/* NULL = free */
	uint64_t	m_va;
	uint64_t	m_cid;
	uint64_t	m_npages;
};

static struct mrec mtab[MAX_MAP];
static uint64_t pool_phys;
static struct cspace root_cs;
static int booted;

uint64_t obj_phys(void) { return pool_phys; }
struct cspace *obj_root_cspace(void) { return &root_cs; }

void
obj_boot(void)
{
	KASSERT(!booted);
	k_init(cpus_expected);
	pool_phys = (uint64_t)boot_alloc((uint64_t)MEM_PAGES * PAGE, 4096);	/* zeroed, and the model starts 'D': conservative */
	memset(&root_cs, 0, sizeof(root_cs));
	root_cs.slot[SOT_ROOT_UNTYPED_SLOT].type = CS_UNTYPED;
	memset(mtab, 0, sizeof(mtab));
	booted = 1;
}

static struct kcap *
kcap_find(uint64_t cid)
{
	if (cid == 0)
		return NULL;
	for (unsigned i = 0; i < MAX_CAPS; i++)
		if (kst.ks_cap[i].kc_id == cid)
			return &kst.ks_cap[i];
	return NULL;
}

static struct cap_slot *
slot_at(struct tcb *cur, uint64_t idx)
{
	return (cur->cs == NULL || idx >= CS_SLOTS) ? NULL : &cur->cs->slot[idx];
}

/* A live arena the slot names, or NULL (M4 for arenas: the epoch the slot was made in must still be current). */
static struct arena *
arena_of(struct cap_slot *s, uint32_t *aid)
{
	struct arena *a;

	if (s == NULL || s->type != CS_ARENA || s->obj == 0 || s->obj > kst.ks_narena)
		return NULL;
	a = &arena_tab[s->obj];
	if (a->a_state != A_LIVE || a->a_epoch != s->cid)
		return NULL;
	*aid = s->obj;
	return a;
}

/* The capability an OBJ slot names, provided it still resolves. */
static struct kcap *
obj_cap(struct cap_slot *s)
{
	struct kcap *c;

	if (s == NULL || s->type != CS_OBJ || (c = kcap_find(s->cid)) == NULL || k_lookup(s->cid) == NULL)
		return NULL;
	return c;
}

/* M1: unmap every record whose capability no longer resolves. */
static void
sweep(void)
{
	for (unsigned i = 0; i < MAX_MAP; i++) {
		struct mrec *m = &mtab[i];

#ifdef MUT_OBJ_NO_SWEEP
		continue;
#endif
		if (m->m_as == NULL || (kcap_find(m->m_cid) != NULL && k_lookup(m->m_cid) != NULL))
			continue;
		for (uint64_t p = 0; p < m->m_npages; p++)
			uas_unmap(m->m_as, m->m_va + p * PAGE);
		m->m_as = NULL;
	}
}

static int
free_slot(struct cap_slot *s)
{
	return s != NULL && s->type == CS_NONE;
}

static int64_t
do_delete(struct cap_slot *s)
{
	struct kcap *c;

	if (s->type == CS_OBJ) {
		if ((c = kcap_find(s->cid)) != NULL) {
			for (unsigned i = 0; i < MAX_CAPS; i++)		/* splice: children now hang from our parent */
#ifdef MUT_OBJ_NO_SPLICE
				if (0)
#else
				if (kst.ks_cap[i].kc_id != 0 && kst.ks_cap[i].kc_parent == c->kc_id)
#endif
					kst.ks_cap[i].kc_parent = c->kc_parent;
			c->kc_id = 0;
		}
	} else if (s->type != CS_ARENA && s->type != CS_EP && s->type != CS_NF && s->type != CS_THREAD) {
		return -SOT_EINVAL;
	}
	*s = (struct cap_slot){ 0 };
	sweep();
	return 0;
}

struct trapframe *
obj_syscall(struct trapframe *tf, struct tcb *cur)
{
	uint64_t op = tf->rdi, a1 = tf->rsi, a2 = tf->rdx, a3 = tf->r8, a4 = tf->r9;
	int64_t r = -SOT_EINVAL;
	struct cap_slot *s, *d;
	struct arena *ar;
	struct kcap *c;
	uint32_t aid;
	unsigned cpu = this_cpu()->cpu_id;

	if (!booted || cur == NULL || cur->cs == NULL) {
		tf->rax = (uint64_t)-SOT_EINVAL;
		return tf;
	}
	switch (op) {
	case SOT_OBJ_ARENA: {
		int64_t id;

		s = slot_at(cur, a1);
		d = slot_at(cur, a3);
		if (s == NULL || s->type != CS_UNTYPED || !free_slot(d))
			break;
		if ((id = k_arena_create(a2)) < 0) {
			r = -SOT_ENOMEM;
			break;
		}
		*d = (struct cap_slot){ .type = CS_ARENA, .obj = (uint32_t)id, .cid = arena_tab[id].a_epoch };
		r = id;
		break;
	}
	case SOT_OBJ_RETYPE: {
		int64_t cid;

		s = slot_at(cur, a1);
		d = slot_at(cur, a4);
		if ((ar = arena_of(s, &aid)) == NULL || !free_slot(d) || a2 != T_FRAME || a3 == 0)
			break;			/* only frames are backed by real memory so far */
		k_enter_kernel(cpu, aid);
		if ((cid = k_retype(aid, (unsigned)a2, a3)) < 0) {
			r = -SOT_ENOMEM;
			break;
		}
		c = kcap_find((uint64_t)cid);
		KASSERT(c != NULL);
#ifndef MUT_OBJ_NO_ZERO
		memset((void *)(pool_phys + c->kc_h.h_off), 0, a3 * PAGE);	/* M2, for real */
#endif
		*d = (struct cap_slot){ .type = CS_OBJ, .obj = aid, .cid = (uint64_t)cid };
		r = 0;
		break;
	}
	case SOT_OBJ_COPY: {
		int64_t n;

		s = slot_at(cur, a1);
		d = slot_at(cur, a2);
		if (obj_cap(s) == NULL || !free_slot(d))
			break;
		if ((n = k_derive(s->cid, (unsigned)(a3 & 7))) < 0) {
			r = -SOT_ENOMEM;
			break;
		}
		*d = (struct cap_slot){ .type = CS_OBJ, .obj = s->obj, .cid = (uint64_t)n };
		r = 0;
		break;
	}
	case SOT_OBJ_DELETE:
		if ((s = slot_at(cur, a1)) != NULL && s->type != CS_NONE && s->type != CS_UNTYPED)
			r = do_delete(s);
		break;
	case SOT_OBJ_REVOKE:
		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_OBJ && kcap_find(s->cid) != NULL) {
			k_revoke(s->cid);
			sweep();
			r = 0;
		}
		break;
	case SOT_OBJ_MAP: {
		struct kobj *o;
		uint64_t size, np, pa, npages, prot = a3 & 7;
		unsigned slotfree = MAX_MAP;

		s = slot_at(cur, a1);
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_FRAME)
			break;
		if ((prot & UP_R) == 0 || (prot & ~(uint64_t)c->kc_rights) != 0 || ((prot & UP_W) && (prot & UP_X)))
			break;			/* M3, and no more than the capability allows */
		size = o->k_size;
		npages = size / PAGE;
		if ((a2 & 0xFFF) || !user_range_ok(a2, size) || cur->as == NULL)
			break;
		for (np = 0; np < npages; np++)
			if (uas_pte(cur->as, a2 + np * PAGE) & 1)
				break;
		if (np != npages) {
			r = -SOT_EEXIST;
			break;
		}
		for (unsigned i = 0; i < MAX_MAP; i++)
			if (mtab[i].m_as == NULL) {
				slotfree = i;
				break;
			}
		if (slotfree == MAX_MAP) {
			r = -SOT_ENOMEM;
			break;
		}
		pa = pool_phys + o->k_off;
		k_enter_kernel(cpu, s->obj);
		k_touch(s->cid);
		for (np = 0; np < npages; np++)
			uas_map(cur->as, a2 + np * PAGE, pa + np * PAGE, (unsigned)prot);
		mtab[slotfree] = (struct mrec){ cur->as, a2, s->cid, npages };
		r = 0;
		break;
	}
	case SOT_OBJ_UNMAP:
		for (unsigned i = 0; i < MAX_MAP; i++)
			if (mtab[i].m_as == cur->as && mtab[i].m_va == a1) {
				for (uint64_t p = 0; p < mtab[i].m_npages; p++)
					uas_unmap(cur->as, a1 + p * PAGE);
				mtab[i].m_as = NULL;
				r = 0;
				break;
			}
		if (r != 0)
			r = -SOT_ENOENT;
		break;
	case SOT_OBJ_KILL:
		s = slot_at(cur, a1);
		if ((ar = arena_of(s, &aid)) == NULL)
			break;
		k_arena_kill(aid);
		k_ipi_handler(cpu);		/* this CPU is in the kernel, at a safe point: it acknowledges at once */
		sweep();			/* M1: the arena's frames disappear from every address space */
		r = 0;
		break;
	case SOT_OBJ_REAP:
		s = slot_at(cur, a1);
		if (s == NULL || s->type != CS_ARENA || s->obj == 0 || s->obj > kst.ks_narena ||
		    arena_tab[s->obj].a_state != A_DYING)
			break;
		k_arena_reap(s->obj);
		if (arena_tab[s->obj].a_state == A_DYING) {
			r = -SOT_EAGAIN;
			break;
		}
		*s = (struct cap_slot){ 0 };
		r = 0;
		break;
	case SOT_OBJ_INFO: {
		struct kobj *o;

		s = slot_at(cur, a1);
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL)
			break;
		tf->rdx = o->k_size;
		r = (int64_t)(o->k_type | (uint64_t)c->kc_rights << 8);
		break;
	}
	}
	(void)a4;
	tf->rax = (uint64_t)r;
	return tf;
}
