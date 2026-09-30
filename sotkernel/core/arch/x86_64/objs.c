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
static struct kcap *kcap_find(uint64_t cid);
static struct cspace root_cs;
static int booted;

/* ipc.c: the memory of an object of `type` that a capability with at least `rights` still names. */
void *
obj_payload(uint64_t cid, unsigned type, unsigned rights)
{
	struct kcap *c = kcap_find(cid);
	struct kobj *o = k_lookup(cid);

	if (c == NULL || o == NULL || o->k_type != type || (rights & ~(unsigned)c->kc_rights) != 0)
		return NULL;
	return (void *)(pool_phys + o->k_off);
}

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

static int
is_obj_slot(const struct cap_slot *s)
{
	return s != NULL && s->cid != 0 && (s->type == CS_OBJ || s->type == CS_EP || s->type == CS_NF);
}

/* The capability an OBJ slot names, provided it still resolves. */
static struct kcap *
obj_cap(struct cap_slot *s)
{
	struct kcap *c;

	if (!is_obj_slot(s) || (c = kcap_find(s->cid)) == NULL || k_lookup(s->cid) == NULL)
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

	if (is_obj_slot(s)) {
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
		if ((ar = arena_of(s, &aid)) == NULL || !free_slot(d) || a3 == 0 ||
		    (a2 != T_FRAME && a2 != T_ENDPOINT && a2 != T_NOTIFICATION && a2 != T_TCB))
			break;			/* the types with a payload in the arena's memory */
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
		*d = (struct cap_slot){ .type = a2 == T_ENDPOINT ? CS_EP : a2 == T_NOTIFICATION ? CS_NF : CS_OBJ, .obj = aid,
		    .cid = (uint64_t)cid };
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
		*d = (struct cap_slot){ .type = s->type, .obj = s->obj, .cid = (uint64_t)n, .badge = a4 };
		r = 0;
		break;
	}
	case SOT_OBJ_DELETE:
		if ((s = slot_at(cur, a1)) != NULL && s->type != CS_NONE && s->type != CS_UNTYPED)
			r = do_delete(s);
		break;
	case SOT_OBJ_REVOKE:
		s = slot_at(cur, a1);
		if (is_obj_slot(s) && kcap_find(s->cid) != NULL) {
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
	case SOT_OBJ_TCB_START: {
		struct kobj *o;
		struct tcb *t;
		struct tref *ref;
		struct cap_slot *fs;

		s = slot_at(cur, a1);
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_TCB || !(c->kc_rights & 2) ||
		    cur->as == NULL || !user_range_ok(a2, 1) || !user_range_ok(a3, 1) || (a3 & 7))
			break;
		ref = (struct tref *)(pool_phys + o->k_off);
		if ((a4 & 0xFF) == 0 || (a4 & 0xFF) > 20 || (a4 >> 17) != 0)
			break;
		fs = slot_at(cur, (a4 >> SOT_START_FAULT_SHIFT) & 0xFF);
		if ((a4 >> SOT_START_FAULT_SHIFT) & 0xFF) {		/* a fault endpoint: a live endpoint we may send to */
			if (fs == NULL || fs->type != CS_EP || obj_payload(fs->cid, T_ENDPOINT, 2) == NULL)
				break;
		} else if (a4 & SOT_START_INTERCEPT) {
			break;						/* intercepting with nobody to ask */
		}
		if (ref->gen != 0 && tref_get(*ref) != NULL) {
			r = -SOT_EEXIST;
			break;
		}
		k_enter_kernel(cpu, s->obj);
		t = thread_create_user(cur->as, a2, a3, (unsigned)(a4 & 0xFF));
		t->cs = cur->cs;
		if ((a4 >> SOT_START_FAULT_SHIFT) & 0xFF) {
			t->fault_cid = fs->cid;
			t->fault_badge = fs->badge;
			t->intercept = (a4 & SOT_START_INTERCEPT) != 0;
		}
		*ref = tref_of(t);
		r = 0;
		break;
	}
	case SOT_OBJ_KILL: {
		uint64_t lo, hi;

		s = slot_at(cur, a1);
		if ((ar = arena_of(s, &aid)) == NULL)
			break;
		lo = pool_phys + ar->a_base;
		hi = pool_phys + ar->a_end;
		for (unsigned i = 0; i < kst.ks_nobj[aid]; i++) {	/* the cell's threads die with it */
			struct kobj *o = &kst.ks_obj[aid][i];
			struct tcb *t;

			if (o->k_type != T_TCB)
				continue;
			t = tref_get(*(struct tref *)(pool_phys + o->k_off));
			if (t == cur)
				r = -SOT_EBUSY;
		}
		if (r == -SOT_EBUSY)
			break;			/* a thread cannot kill the arena it runs in: nothing was touched */
		for (unsigned i = 0; i < kst.ks_nobj[aid]; i++) {
			struct kobj *o = &kst.ks_obj[aid][i];
			struct tcb *t;

			if (o->k_type == T_TCB && (t = tref_get(*(struct tref *)(pool_phys + o->k_off))) != NULL)
#ifndef MUT_OBJ_NO_TCBKILL
				thread_kill(t);
#else
				(void)t;
#endif
		}
		for (uint32_t id = 0; id < MAX_THREADS; id++) {		/* whoever waits on a dead endpoint learns it */
			struct tcb *t = sched_tcb(id);

			if (t == NULL || t->state != TS_BLOCKED || t->wait_obj < lo || t->wait_obj >= hi)
				continue;
			if (t->wait_kind == W_RECV || t->wait_kind == W_SEND || t->wait_kind == W_NOTIFY ||
			    (t->wait_kind == W_CALL_REPLY && t->reply_from.gen == 0)) {
#ifndef MUT_OBJ_NO_WAKE
				t->faulted = 0;
				t->saved->rax = (uint64_t)-SOT_EPIPE;
				sched_wake(t);
#endif
			}
		}
		k_arena_kill(aid);
		k_ipi_handler(cpu);		/* this CPU is in the kernel, at a safe point: it acknowledges at once */
		sweep();			/* M1: the arena's frames disappear from every address space */
		r = 0;
		break;
	}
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
	case SOT_OBJ_REGS_READ:
	case SOT_OBJ_REGS_WRITE: {
		struct kobj *o;
		struct tcb *t;
		struct sot_regs rg;
		struct trapframe *f;

		s = slot_at(cur, a1);
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_TCB)
			break;
		t = tref_get(*(struct tref *)(pool_phys + o->k_off));
		if (t == NULL || t == cur || !t->faulted || t->state != TS_BLOCKED) {
			r = -SOT_EBUSY;			/* only a thread parked on its fault handler has registers to show */
			break;
		}
		f = t->saved;
		if (op == SOT_OBJ_REGS_READ) {
			if (!(c->kc_rights & 1))
				break;
			rg = (struct sot_regs){ f->rax, f->rbx, f->rcx, f->rdx, f->rsi, f->rdi, f->rbp, f->r8, f->r9, f->r10, f->r11,
			    f->r12, f->r13, f->r14, f->r15, f->rip, f->rsp, f->rflags };
			r = copy_to_user(a2, &rg, sizeof(rg)) == 0 ? 0 : -SOT_EFAULT;
			break;
		}
		if (!(c->kc_rights & 2))
			break;
		if (copy_from_user(&rg, a2, sizeof(rg)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
#ifndef MUT_OBJ_NO_RIPCHECK
		if (!user_range_ok(rg.rip, 1) || !user_range_ok(rg.rsp, 1))
			break;
#endif				/* never a kernel or non-canonical address into a user frame */
		f->rax = rg.rax; f->rbx = rg.rbx; f->rcx = rg.rcx; f->rdx = rg.rdx; f->rsi = rg.rsi; f->rdi = rg.rdi;
		f->rbp = rg.rbp; f->r8 = rg.r8; f->r9 = rg.r9; f->r10 = rg.r10; f->r11 = rg.r11; f->r12 = rg.r12;
		f->r13 = rg.r13; f->r14 = rg.r14; f->r15 = rg.r15; f->rip = rg.rip; f->rsp = rg.rsp;
		f->rflags = (rg.rflags & 0x8D5) | 0x202;
		r = 0;
		break;
	}
	case SOT_OBJ_STAT:
		r = sched_user_threads();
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
