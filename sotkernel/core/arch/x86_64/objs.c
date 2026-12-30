/*
 * objs.c -- SOT_SYS_OBJ: arenas, retype, capability copy/delete/revoke (inside one CNode or between two), frame
 * mapping into any address space the caller holds, thread configuration and start.
 *
 * Rules kept here (the model does not know about page tables, CNodes or threads):
 *   M1  a user mapping of a frame exists only while the capability that created it still resolves (I5): every
 *       delete, revoke and kill ends with a sweep that unmaps the records whose capability no longer does;
 *   M2  every page a retype hands out is zero (Z), for real, before the capability reaches the caller;
 *   M3  W^X: a mapping asking for both is refused with -EINVAL, never mapped;
 *   M4  a slot names a capability by kern.c's 64-bit id and is re-resolved through k_lookup() on every use, so a
 *       killed arena cannot be reached through a slot that was filled before;
 *   M5  killing an arena ends every thread that runs on anything inside it: its own TCB object, its CNode, its
 *       VSpace; a CNode's capabilities are given back (their kern.c slots are not left to leak);
 *   M6  the registers of ANOTHER thread (never the caller's own) are visible/settable: of a thread that has not started, or whose saved
 *       frame is valid because it is not running -- stopped, waiting for IPC or for its fault handler, or preempted and queued.  That
 *       holds while the scheduler runs on one CPU; with threads on several CPUs this must be restricted to threads that are not running.
 *       A written rip/rsp must be a user address.
 * Delete is NOT part of the L1-verified model yet: it splices the derivation tree by hand (children move to the
 * deleted capability's parent), which is what keeps a later revoke of an ancestor reaching them.  Tested, not proved.
 */
#ifndef SOTK_T0
#define SOTK_T0 25000
#endif
#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

#include "cpu.h"
#include "idt.h"
#include "mem.h"
#include "irq.h"
#include "memmap.h"
#include "ipc.h"
#include "objs.h"
#include "percpu.h"
#include "regcheck.h"
#include "sched.h"
#include "smp.h"
#include "sync.h"
#include "uspace.h"
#ifdef SOTK_VMX
#include "vmx.h"
#endif
#include "../../arena.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kern.h"
#include "../../kprintf.h"
#include "../../kstring.h"
#include "../../overflow.h"

#ifndef MAX_MAP
#define MAX_MAP		65536		/* mappings alive at once, kernel-wide */
#endif
#define MAP_HASH	(1u << 14)
#ifndef ROOT_SLOTS
#define ROOT_SLOTS	1024		/* the root task's capability space (a production image builds it with 1 << 17) */
#endif
#define SELF		(~0ULL)

#ifndef MAX_DEVCAPS
#define MAX_DEVCAPS	4096
#endif
#define DEV_TAG		(1ULL << 63)		/* never a kern.c id: those are small */
#define DK_IOPORT	1
#define DK_FRAME	2

struct devcap {
	uint64_t	base;			/* IOPort: first port; DevFrame: physical address */
	uint64_t	n;			/* IOPort: last port; DevFrame: pages */
	uint32_t	gen, parent, child, next;	/* 0 = none in every link (entry 0 is never used) */
	uint8_t		kind;
};
static struct devcap dtab[MAX_DEVCAPS];
static uint32_t dfree;

static int64_t	dev_slot(struct cap_slot *, unsigned, uint64_t, uint64_t, uint32_t);


/*
 * One record per mapped frame run.  It is on three chains: by capability id (delete/revoke of that capability finds it in
 * O(1)), by (space, va) (unmap by address), and by address space (a dead space's records are dropped without touching its
 * tables).  Slot 0 of the table is never used: 0 means "none" in every link.
 */
struct mrec {
	struct uas	*m_as;			/* NULL = free record (m_hcid then links the free list) */
	uint64_t	m_va, m_cid;
	uint32_t	m_npages;
	uint32_t	m_hcid, m_hva;		/* next in the by-cid / by-(space,va) hash chains */
	uint32_t	m_vnext, m_vprev;	/* the space's chain */
};

/* payload of a T_VSPACE object: page 0 is this header, page 1 the PML4, the rest the table pool */
struct vsobj {
	struct uas	as;
};

/* payload of a T_TCB object (one page) */
struct tcbobj {
	struct tref	ref;			/* the scheduler thread; gen 0 = none yet */
	struct cspace	cs;
	struct uas	*as;
	uint64_t	cs_cid, vs_cid, fault_cid, fault_badge;
	uint64_t	entry, sp, arg, ipcbuf, tls;
	uint8_t		prio, intercept, configured, regs_valid;
	uint32_t	flags;			/* TCB flags as set: 1 = FPU disabled, 2 = Linux ABI (syscalls become faults), 4 = compat32, 8 = fault-frame layout, 16 = virtual TSC */
	/* El PERFIL DE CPU como quedo puesto · se copia al hilo al arrancarlo y al reconfigurarlo (ver cpuid.c).  Vive aqui y no solo
	 * en el hilo porque un TCB se configura ANTES de tener hilo, igual que el resto de esta estructura. */
	uint8_t		cpuprof, cpu_hide_hv;
	uint32_t	cpu_sig;
	char		cpu_brand[48];
	struct sot_regs	regs;			/* the registers a not-yet-started thread will begin with (WriteRegisters before Resume) */
	uint8_t		fpu_valid;		/* FPU_WRITE before Resume: the thread begins with `fpu` instead of the clean state */
	uint8_t		fpu[512] __attribute__((aligned(16)));
};
_Static_assert(sizeof(struct tcbobj) <= 4096, "a TCB object is one page");
_Static_assert(MAX_THREADS == SOT_MAX_THREADS, "the ABI says how many threads there are");
_Static_assert(sizeof(struct vsobj) <= 4096, "a VSpace header is one page");
_Static_assert(sizeof(struct cap_slot) == 32, "128 slots per page");

static struct mrec mtab[MAX_MAP];
static uint32_t mfree, hcid[MAP_HASH], hva[MAP_HASH];
static uint64_t pool_virt, pool_paddr;		/* the pool's kernel address (direct map) and its physical address */
/* Untyped budgets: an untyped capability names a budget, in pages; an arena created from it is charged to it and refunds it when
 * it is reaped.  The root task holds the whole pool; it splits budgets off for the processes it wants to limit. */
#define MAX_UT		1024
#define UT_ARENAS	16		/* arenas a budget may own (the objects made by retyping a budget) */
#ifndef UT_ARENA_PAGES
#define UT_ARENA_PAGES	8192		/* how big a budget's arena is made when the newest is full: 32 MiB */
#endif
static struct { uint64_t left, total; uint8_t used; uint8_t narenas; uint32_t arenas[UT_ARENAS]; } ut_tab[MAX_UT];
static uint16_t arena_ut[ARENA_MAX];		/* which budget an arena was charged to */
static struct cap_slot root_slots[ROOT_SLOTS];
static struct cspace root_cs = { root_slots, ROOT_SLOTS };
static int booted;

/* ipc.c: the memory of an object of `type` that a capability with at least `rights` still names. */
void *
obj_payload(uint64_t cid, unsigned type, unsigned rights)
{
	struct kcap *c = k_cap(cid);
	struct kobj *o = k_lookup(cid);

	if (c == NULL || o == NULL || o->k_type != type || (rights & ~(unsigned)c->kc_rights) != 0)
		return NULL;
	return (void *)(pool_virt + o->k_off);
}

uint64_t obj_phys(void) { return pool_paddr; }
struct cspace *obj_root_cspace(void) { return &root_cs; }

void
obj_boot(void)
{
	KASSERT(!booted);
	k_init(cpus_expected);
	pool_virt = (uint64_t)boot_alloc((uint64_t)MEM_PAGES * PAGE, 4096);	/* zeroed, and the model starts 'D': conservative */
	pool_paddr = v2p((void *)pool_virt);
	memset(root_slots, 0, sizeof(root_slots));
	memset(ut_tab, 0, sizeof(ut_tab));
	ut_tab[0].used = 1;
	ut_tab[0].left = ut_tab[0].total = MEM_PAGES;
	root_slots[SOT_ROOT_UNTYPED_SLOT] = (struct cap_slot){ .type = CS_UNTYPED, .obj = 0 };
	root_slots[SOT_ROOT_CNODE_SLOT].type = CS_ROOTCNODE;
	root_slots[SOT_ROOT_VSPACE_SLOT].type = CS_ROOTVSPACE;
	memset(dtab, 0, sizeof(dtab));
	for (uint32_t i = 1; i < MAX_DEVCAPS; i++)
		dtab[i].next = i + 1 < MAX_DEVCAPS ? i + 1 : 0;
	dfree = 1;
	KASSERT(dev_slot(&root_slots[SOT_ROOT_IOPORT_SLOT], DK_IOPORT, 0, 0xFFFF, 0) == 0);
	root_slots[SOT_ROOT_IRQCTL_SLOT].type = CS_IRQCTL;
	root_slots[SOT_ROOT_DEVMEM_SLOT].type = CS_DEVMEM;
	memset(mtab, 0, sizeof(mtab));
	memset(hcid, 0, sizeof(hcid));
	memset(hva, 0, sizeof(hva));
	for (uint32_t i = 1; i < MAX_MAP; i++)
		mtab[i].m_hcid = i + 1 < MAX_MAP ? i + 1 : 0;
	mfree = 1;
	booted = 1;
}

static struct cap_slot *
slot_in(struct cspace *cs, uint64_t idx)
{
	return (cs == NULL || idx >= cs->n) ? NULL : &cs->slot[idx];
}

static struct cap_slot *
slot_at(struct tcb *cur, uint64_t idx)
{
	return slot_in(cur->cs, idx);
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

	if (!is_obj_slot(s) || (c = k_cap(s->cid)) == NULL || k_lookup(s->cid) == NULL)
		return NULL;
	return c;
}

/* The payload of the object of `type` a slot names, with at least `rights`; NULL otherwise. */
static void *
slot_payload(struct cap_slot *s, unsigned type, unsigned rights)
{
	return is_obj_slot(s) ? obj_payload(s->cid, type, rights) : NULL;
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

/* The CNode a slot names (SELF = the caller's own space), as a view of its payload. */
static struct cspace *
cn_resolve(struct tcb *cur, uint64_t sl, unsigned need, struct cspace *tmp)
{
	struct cap_slot *s;
	struct kobj *o;
	void *pl;

	if (sl == SELF)
		return cur->cs;
	s = slot_at(cur, sl);
	if (s != NULL && s->type == CS_ROOTCNODE)
		return &root_cs;
	if ((pl = slot_payload(s, T_CNODE, need)) == NULL || (o = k_lookup(s->cid)) == NULL)
		return NULL;
	tmp->slot = pl;
	tmp->n = (uint32_t)(o->k_size / sizeof(struct cap_slot));
	return tmp;
}

/* The address space a slot names (SELF = the caller's own). */
static struct uas *
vs_resolve(struct tcb *cur, uint64_t sl)
{
	struct vsobj *v;

	if (sl == SELF)
		return cur->as;
	if (slot_at(cur, sl) != NULL && slot_at(cur, sl)->type == CS_ROOTVSPACE)
		return cur->as;			/* a capability for the caller's own space */
	v = slot_payload(slot_at(cur, sl), T_VSPACE, 2);
	return v == NULL ? NULL : &v->as;
}

static unsigned
hcid_of(uint64_t cid)
{
	return (unsigned)((cid * 0x9E3779B97F4A7C15ULL) >> 50) % MAP_HASH;
}

static unsigned
hva_of(const struct uas *as, uint64_t va)
{
	return (unsigned)((((uint64_t)as >> 4) ^ (va >> 12)) * 0x9E3779B97F4A7C15ULL >> 50) % MAP_HASH;
}

/* Record a mapping of `npages` pages at `va` in `as` made by capability `cid`.  0 = the table is full. */
static int
mrec_add(struct uas *as, uint64_t va, uint64_t cid, uint64_t npages)
{
	uint32_t i = mfree;
	struct mrec *m;

	if (i == 0)
		return -1;
	m = &mtab[i];
	mfree = m->m_hcid;
	*m = (struct mrec){ .m_as = as, .m_va = va, .m_cid = cid, .m_npages = (uint32_t)npages };
	m->m_hcid = hcid[hcid_of(cid)];
	hcid[hcid_of(cid)] = i;
	m->m_hva = hva[hva_of(as, va)];
	hva[hva_of(as, va)] = i;
	m->m_vnext = as->mhead;
	if (as->mhead != 0)
		mtab[as->mhead].m_vprev = i;
	as->mhead = i;
	return 0;
}

static void
chain_remove(uint32_t *head, uint32_t idx, size_t off_next)
{
	for (uint32_t *pp = head; *pp != 0; pp = (uint32_t *)((char *)&mtab[*pp] + off_next))
		if (*pp == idx) {
			*pp = *(uint32_t *)((char *)&mtab[idx] + off_next);
			return;
		}
}

/* Forget a record (its pages are already unmapped, or its space is gone). */
static void
mrec_drop(uint32_t i)
{
	struct mrec *m = &mtab[i];

	chain_remove(&hcid[hcid_of(m->m_cid)], i, offsetof(struct mrec, m_hcid));
	chain_remove(&hva[hva_of(m->m_as, m->m_va)], i, offsetof(struct mrec, m_hva));
	if (m->m_vprev != 0)
		mtab[m->m_vprev].m_vnext = m->m_vnext;
	else
		m->m_as->mhead = m->m_vnext;
	if (m->m_vnext != 0)
		mtab[m->m_vnext].m_vprev = m->m_vprev;
	*m = (struct mrec){ 0 };
	m->m_hcid = mfree;
	mfree = i;
}

static void
mrec_unmap(uint32_t i)
{
	struct mrec *m = &mtab[i];

	for (uint64_t p = 0; p < m->m_npages; p++)
		uas_unmap(m->m_as, m->m_va + p * PAGE);
	mrec_drop(i);
}

/* M1: everything capability `cid` mapped goes away. */
static void
unmap_cid(uint64_t cid)
{
#ifdef MUT_OBJ_NO_SWEEP
	return;
#endif
	for (uint32_t i = hcid[hcid_of(cid)], next; i != 0; i = next) {
		next = mtab[i].m_hcid;
		if (mtab[i].m_cid == cid)
			mrec_unmap(i);
	}
}

/* M1 for a revoke: every capability derived from `cid` is about to die.  Visit them (pre-order, no stack) without changing
 * the tree. */
static void
unmap_descendants(uint64_t cid)
{
	struct kcap *root = k_cap(cid), *n;

	if (root == NULL || root->kc_child == 0)
		return;
	n = &kst.ks_cap[root->kc_child - 1];
	for (unsigned steps = 0; steps < 2 * MAX_CAPS + 2; steps++) {
		unmap_cid(n->kc_id);
		if (n->kc_child != 0) {
			n = &kst.ks_cap[n->kc_child - 1];
			continue;
		}
		while (n->kc_next == 0) {
			n = k_cap(n->kc_parent);
			if (n == NULL || n == root)
				return;
		}
		n = &kst.ks_cap[n->kc_next - 1];
	}
}

/* M1 for a kill: the arena's objects stop resolving, so what any capability into it mapped goes away. */
static void
unmap_arena(uint32_t aid)
{
	for (unsigned steps = 0, k = kst.ks_acap[aid]; k != 0 && steps < MAX_CAPS; steps++, k = kst.ks_cap[k - 1].kc_anext)
		unmap_cid(kst.ks_cap[k - 1].kc_id);
}

/* Records of an address space that is going away: its tables die with it, nothing to unmap. */
static void
drop_space(struct uas *as)
{
	while (as->mhead != 0)
		mrec_drop(as->mhead);
}

static int
free_slot(struct cap_slot *s)
{
	return s != NULL && s->type == CS_NONE;
}

/*
 * K1 · device capabilities (IOPort, DevFrame) are revocable.  They are not arena objects, so they do not live in kern.c's
 * derivation tree; this is a small one of their own.  A slot names an entry by (index, generation): a dead entry bumps its
 * generation, so every slot that still names it stops working at once, wherever it is.  An entry is a child of the one it was
 * copied/minted/issued from.  Deleting a capability unmaps what IT mapped and hands its children to its parent (as kern.c's
 * delete does); revoking one kills every descendant and everything they mapped.  A device mapping is recorded under
 * DEV_TAG | gen << 32 | index, so it dies with the capability that made it, not with the space or an explicit UNMAP only.
 */
/* The live entry a slot names, if it is a device capability of `kind` and still alive. */
static struct devcap *
dev_of(const struct cap_slot *s, unsigned kind)
{
	unsigned want = kind == DK_IOPORT ? CS_IOPORT : CS_DEVFRAME;

	if (s == NULL || s->type != want || s->obj == 0 || s->obj >= MAX_DEVCAPS)
		return NULL;
	if (dtab[s->obj].kind != kind || dtab[s->obj].gen != s->gen)
		return NULL;
	return &dtab[s->obj];
}

static uint64_t
dev_tag(uint32_t i)
{
	return DEV_TAG | (uint64_t)dtab[i].gen << 32 | i;
}

/* A new entry under `parent` (0 = a root).  0 = the table is full. */
static uint32_t
dev_new(unsigned kind, uint64_t base, uint64_t n, uint32_t parent)
{
	uint32_t i = dfree;

	if (i == 0)
		return 0;
	dfree = dtab[i].next;
	dtab[i] = (struct devcap){ .base = base, .n = n, .gen = dtab[i].gen, .parent = parent, .kind = (uint8_t)kind };
	if (parent != 0) {
		dtab[i].next = dtab[parent].child;
		dtab[parent].child = i;
	}
	return i;
}

/* Fill a slot with a fresh entry; -SOT_ENOMEM if the table is full. */
static int64_t
dev_slot(struct cap_slot *d, unsigned kind, uint64_t base, uint64_t n, uint32_t parent)
{
	uint32_t i = dev_new(kind, base, n, parent);

	if (i == 0)
		return -SOT_ENOMEM;
	*d = (struct cap_slot){ .type = kind == DK_IOPORT ? CS_IOPORT : CS_DEVFRAME, .obj = i, .gen = dtab[i].gen };
	return 0;
}

static void
dev_unlink(uint32_t i)
{
	uint32_t *pp = dtab[i].parent != 0 ? &dtab[dtab[i].parent].child : NULL;

	for (unsigned steps = 0; pp != NULL && *pp != 0 && steps < MAX_DEVCAPS; steps++, pp = &dtab[*pp].next)
		if (*pp == i) {
			*pp = dtab[i].next;
			return;
		}
}

/* Delete entry i: what it mapped goes, its children move to its parent, and every slot naming it goes stale. */
static void
dev_free(uint32_t i)
{
	uint32_t c = dtab[i].child;

#ifndef MUT_DEV_NO_SWEEP
	unmap_cid(dev_tag(i));
#endif
	dev_unlink(i);
	for (unsigned steps = 0; c != 0 && steps < MAX_DEVCAPS; steps++) {	/* splice the children into the parent */
		uint32_t nx = dtab[c].next;

		dtab[c].parent = dtab[i].parent;
		dtab[c].next = dtab[i].parent != 0 ? dtab[dtab[i].parent].child : 0;
		if (dtab[i].parent != 0)
			dtab[dtab[i].parent].child = c;
		c = nx;
	}
	dtab[i] = (struct devcap){ .gen = dtab[i].gen + 1, .next = dfree };
	dfree = i;
}

/* Revoke: every descendant of i dies (leaves first, so nobody is spliced), i itself stays. */
static void
dev_revoke(uint32_t i)
{
#ifdef MUT_DEV_NO_REVOKE
	return;
#endif
	for (unsigned steps = 0; dtab[i].child != 0 && steps < MAX_DEVCAPS; steps++) {
		uint32_t n = dtab[i].child;

		for (unsigned d = 0; dtab[n].child != 0 && d < MAX_DEVCAPS; d++)
			n = dtab[n].child;
		dev_free(n);
	}
}

static int
is_dev_slot(const struct cap_slot *s)
{
	return s != NULL && (s->type == CS_IOPORT || s->type == CS_DEVFRAME);
}

/* Remove the capability a slot holds (its kern.c entry too) and empty the slot. */
static int64_t
slot_delete(struct cap_slot *s)
{
	if (is_dev_slot(s)) {
		struct devcap *d = dev_of(s, s->type == CS_IOPORT ? DK_IOPORT : DK_FRAME);

		if (d != NULL)
			dev_free(s->obj);			/* K1: what it mapped goes with it; a stale slot is just emptied */
	} else if (is_obj_slot(s)) {
		struct kcap *me = k_cap(s->cid);
		struct kobj *o = me != NULL ? k_lookup(s->cid) : NULL;

		if (o != NULL && o->k_type == T_TCB) {		/* deleting the last capability to a TCB destroys the thread */
			int others = 0;
			uint32_t k = kst.ks_acap[me->kc_h.h_arena];

			for (unsigned steps = 0; k != 0 && steps < MAX_CAPS; steps++) {
				const struct kcap *e = &kst.ks_cap[k - 1];

				if (e != me && e->kc_h.h_off == me->kc_h.h_off && e->kc_h.h_epoch == me->kc_h.h_epoch)
					others = 1;
				k = e->kc_anext;
			}
			if (!others) {
				struct tcbobj *tb = (struct tcbobj *)(pool_virt + o->k_off);
				struct tcb *t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;

				if (t != NULL && t != sched_current && !t->kernel)
					thread_kill(t);
			}
		}
		unmap_cid(s->cid);				/* what this capability mapped goes with it */
#ifdef MUT_OBJ_NO_SPLICE
		k_revoke(s->cid);				/* a defect: the children die with their parent */
#endif
		k_delete(s->cid);				/* children move to its parent (verified operation) */
	} else if (s->type == CS_NONE) {
		return -SOT_EINVAL;
	}
	*s = (struct cap_slot){ 0 };
	return 0;
}

/* Derive a capability from src into dst (which must be empty): the new one is a child of src (revocable by it). */
static int64_t
slot_copy(struct cap_slot *dst, struct cap_slot *src, uint64_t rights, uint64_t badge)
{
	int64_t n;

	if (src != NULL && src->type == CS_UNTYPED && src->obj < MAX_UT && ut_tab[src->obj].left != ut_tab[src->obj].total)
		return -SOT_EBUSY;			/* an untyped that has been used cannot be copied (revoke first) */
	if (is_dev_slot(src) && free_slot(dst)) {	/* K1: a copy is a child, revocable by the original */
		unsigned k = src->type == CS_IOPORT ? DK_IOPORT : DK_FRAME;
		struct devcap *d = dev_of(src, k);

		return d == NULL ? -SOT_EINVAL : dev_slot(dst, k, d->base, d->n, src->obj);
	}
	if (src != NULL && free_slot(dst) && (src->type == CS_DEVMEM ||
	    src->type == CS_IRQCTL || src->type == CS_UNTYPED || src->type == CS_ARENA || src->type == CS_ROOTCNODE || src->type == CS_ROOTVSPACE || src->type == CS_DUMMY || src->type == CS_IRQ)) {
		*dst = *src;				/* authority that is not an arena object: copied as it is (not revocable) */
		return 0;
	}
	if (obj_cap(src) == NULL || !free_slot(dst))
		return -SOT_EINVAL;
	if ((n = k_derive(src->cid, (unsigned)(rights & 7))) < 0)
		return -SOT_ENOMEM;
	*dst = (struct cap_slot){ .type = src->type, .obj = src->obj, .cid = (uint64_t)n,
	    .badge = (src->type == CS_EP || src->type == CS_NF) ? (badge == SOT_KEEP_BADGE ? src->badge : badge) : 0,
	    .gen = (src->gen & 1) && (rights & SOT_GRANT) ? 1 : 0 };	/* grant can be kept or dropped, never gained */
	return 0;
}

int
obj_xfer(struct tcb *from, uint64_t sidx, struct tcb *to, uint64_t didx)
{
	struct cap_slot *src = slot_in(from->cs, sidx), *dst = slot_in(to->cs, didx);

	if (src == NULL || dst == NULL || (src->type != CS_EP && src->type != CS_NF && src->type != CS_OBJ))
		return -SOT_EINVAL;
	return (int)slot_copy(dst, src, 7 | (src->gen & 1 ? SOT_GRANT : 0), src->badge);	/* same rights, same badge, same grant */
}

/* Does a kernel address lie inside [lo, hi)? */
static int
within(const void *p, uint64_t lo, uint64_t hi)
{
	return (uint64_t)p >= lo && (uint64_t)p < hi;
}

/* Start the scheduler thread a configured TCB object describes, or wake a suspended one. */
static int64_t
tcb_resume(struct tcbobj *tb, unsigned cpu, uint32_t tcb_aid)
{
	struct tcb *t;
	struct trapframe *f;

	if (tb->ref.gen != 0 && (t = tref_get(tb->ref)) != NULL) {
		if (!t->suspended)
			return -SOT_EEXIST;
		thread_resume(t);
		return 0;
	}
	if (!tb->configured || tb->cs.slot == NULL || tb->as == NULL || tb->prio == 0 || (tb->entry == 0 && !tb->regs_valid))
		return -SOT_EINVAL;
	if ((tb->cs_cid != 0 && k_lookup(tb->cs_cid) == NULL) || (tb->vs_cid != 0 && k_lookup(tb->vs_cid) == NULL) ||
	    (tb->fault_cid != 0 && k_lookup(tb->fault_cid) == NULL))
		return -SOT_EINVAL;			/* something it was configured with has died since */
	k_enter_kernel(cpu, tcb_aid);
	if ((t = thread_create_user(tb->as, tb->entry, tb->sp, tb->prio)) == NULL)
		return -SOT_ENOMEM;			/* no thread slot left: a guest can ask for any number of them */
	f = t->saved;
	if (tb->regs_valid) {
		f->rax = tb->regs.rax; f->rbx = tb->regs.rbx; f->rcx = tb->regs.rcx; f->rdx = tb->regs.rdx;
		f->rsi = tb->regs.rsi; f->rdi = tb->regs.rdi; f->rbp = tb->regs.rbp; f->r8 = tb->regs.r8;
		f->r9 = tb->regs.r9; f->r10 = tb->regs.r10; f->r11 = tb->regs.r11; f->r12 = tb->regs.r12;
		f->r13 = tb->regs.r13; f->r14 = tb->regs.r14; f->r15 = tb->regs.r15;
		f->rip = tb->regs.rip;
		f->rsp = tb->regs.rsp;
		f->rflags = rflags_user(tb->regs.rflags);
	} else {
		f->rdi = tb->arg;
	}
	t->cs = &tb->cs;
	t->fault_cid = tb->fault_cid;
	t->fault_badge = tb->fault_badge;
	t->intercept = tb->intercept;
	t->fmt = (tb->flags & 8) != 0;
	t->vtsc = (tb->flags & 16) != 0;
	t->cpuprof = tb->cpuprof;		/* el perfil de CPU · que procesador ve su CPUID (cpuid.c) */
	t->cpu_hide_hv = tb->cpu_hide_hv;
	t->cpu_sig = tb->cpu_sig;
	for (int i = 0; i < 48; ++i)
		t->cpu_brand[i] = tb->cpu_brand[i];
	if (tb->flags & 4) {			/* sot_TCBFlag_compat32: a 32-bit thread */
		t->compat32 = 1;
		f->cs = 0x1B;
		f->ss = 0x4B;
	}
	t->ipcbuf = tb->ipcbuf;
	t->fs_base = tb->tls;
	t->gs_base = tb->regs_valid ? tb->regs.gs_base : 0;
	if (tb->fpu_valid)
		memcpy(t->fpu, tb->fpu, sizeof(t->fpu));	/* FPU_WRITE before Resume (a forked child's SSE registers) */
	tb->ref = tref_of(t);
	return 0;
}

/* Destroy an arena and everything in it: M5 (its threads, CNodes, VSpaces), the waiters on its endpoints, and M1 (its mappings). */
static int64_t
do_kill(struct tcb *cur, unsigned cpu, uint32_t aid)
{
	struct arena *ar = &arena_tab[aid];
	uint64_t lo = pool_virt + ar->a_base, hi = pool_virt + ar->a_end;

	/* a thread cannot end itself this way: nothing is touched then */
	for (uint32_t id = 0; id < MAX_THREADS; id++) {
		struct tcb *t = sched_tcb(id);

		if (t == NULL || t->state == TS_FREE || t->kernel || t->as == NULL)
			continue;
		if (t == cur && (within(t->as, lo, hi) || (t->cs != NULL && (within(t->cs, lo, hi) || within(t->cs->slot, lo, hi)))))
			return -SOT_EBUSY;
	}
	for (uint32_t id = 0; id < MAX_THREADS; id++) {
		struct tcb *t = sched_tcb(id);

		if (t == NULL || t->state == TS_FREE || t->kernel || t == cur || t->as == NULL)
			continue;
		if (within(t->as, lo, hi) || (t->cs != NULL && (within(t->cs, lo, hi) || within(t->cs->slot, lo, hi))))
#ifndef MUT_OBJ_NO_TCBKILL
			thread_kill(t);
#else
			;
#endif
	}
	for (struct kobj *o = k_obj_first(aid); o != NULL; o = k_obj_next(aid, o)) {	/* a TCB object dies with its arena, whatever spaces it runs in */
		if (o->k_type == T_TCB) {
			struct tcbobj *tb = (struct tcbobj *)(pool_virt + o->k_off);
			struct tcb *t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;

#ifndef MUT_OBJ_NO_TCBKILL
			if (t != NULL && t != cur && !t->kernel)
				thread_kill(t);
#else
			(void)t;
#endif
		}
	}
	for (struct kobj *o = k_obj_first(aid); o != NULL; o = k_obj_next(aid, o)) {	/* a dead CNode's capabilities are given back */
#ifdef MUT_OBJ_KEEP_CNODE_CAPS
		if (0) {
#else
		if (o->k_type == T_CNODE) {
#endif
			struct cap_slot *sl = (struct cap_slot *)(pool_virt + o->k_off);

			for (uint64_t k = 0; k < o->k_size / sizeof(*sl); k++)
				if (sl[k].type != CS_NONE && sl[k].type != CS_ARENA)
					(void)slot_delete(&sl[k]);
		}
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
	unmap_arena(aid);		/* M1: the arena's frames disappear from every address space */
	for (struct kobj *o = k_obj_first(aid); o != NULL; o = k_obj_next(aid, o))
		if (o->k_type == T_VSPACE)		/* ...and the mappings IN its address spaces are forgotten with them */
			drop_space(&((struct vsobj *)(pool_virt + o->k_off))->as);
	return 0;
}

/* Give an arena's memory back: it must have been killed.  Refunds the budget it was charged to. */
static int64_t
do_reap(uint32_t aid)
{
	if (aid == 0 || aid > kst.ks_narena || arena_tab[aid].a_state != A_DYING)
		return -SOT_EINVAL;
	k_arena_reap(aid);
	if (arena_tab[aid].a_state == A_DYING)
		return -SOT_EAGAIN;
	ut_tab[arena_ut[aid]].left += (arena_tab[aid].a_end - arena_tab[aid].a_base) / PAGE;	/* the budget gets its pages back */
	return 0;
}

/* One object of `type` and `pages` pages in arena `aid`, its capability into slot d. */
static int64_t
do_retype(unsigned cpu, uint32_t aid, uint64_t type, uint64_t pages, struct cap_slot *d)
{
	int64_t cid;
	uint8_t st;
	struct kcap *c;

	if (!free_slot(d) || pages == 0 || pages > MEM_PAGES)
		return -SOT_EINVAL;
	switch (type) {
	case T_FRAME:
	case T_TCB:
	case T_ENDPOINT:
	case T_NOTIFICATION:
	case T_CNODE:
		break;
	case T_VSPACE:
		if (pages < 2)
			return -SOT_EINVAL;		/* header + PML4 at least */
		break;
	default:
		return -SOT_EINVAL;
	}
	k_enter_kernel(cpu, aid);
	if ((cid = k_retype(aid, (unsigned)type, pages)) < 0)
		return -SOT_ENOMEM;
	c = k_cap((uint64_t)cid);
	KASSERT(c != NULL);
#ifndef MUT_OBJ_NO_ZERO
	memset((void *)(pool_virt + c->kc_h.h_off), 0, pages * PAGE);	/* M2, for real */
#endif
	if (type == T_VSPACE) {
		struct vsobj *v = (struct vsobj *)(pool_virt + c->kc_h.h_off);

		uas_init_pool(&v->as, pool_virt + c->kc_h.h_off + PAGE, pages - 1);
	}
	st = type == T_ENDPOINT ? CS_EP : type == T_NOTIFICATION ? CS_NF : CS_OBJ;
	*d = (struct cap_slot){ .type = st, .obj = aid, .cid = (uint64_t)cid, .gen = (st == CS_EP || st == CS_NF) ? 1 : 0 };
	return 0;
}

/* A budget: retype out of it.  The budget keeps arenas of its own (made on demand); an object goes into the newest
 * one that has room. */
static int64_t
ut_retype(unsigned cpu, unsigned ut, uint64_t type, uint64_t pages, struct cap_slot *d)
{
	int64_t r = -SOT_ENOMEM;

	for (unsigned tries = 0; tries < 2; tries++) {
		if (ut_tab[ut].narenas > 0) {
			uint32_t aid = ut_tab[ut].arenas[ut_tab[ut].narenas - 1];

			if (arena_tab[aid].a_state == A_LIVE) {
				r = do_retype(cpu, aid, type, pages, d);
				if (r != -SOT_ENOMEM)
					return r;
			}
		}
		if (tries == 0) {			/* the newest arena is full (or there is none): make another */
			uint64_t want = pages > UT_ARENA_PAGES ? pages : UT_ARENA_PAGES;
			int64_t id = -1;

			if (ut_tab[ut].narenas == UT_ARENAS)
				return -SOT_ENOMEM;
			while (want >= pages) {
				if (ut_tab[ut].left >= want && (id = k_arena_create(want)) > 0)
					break;
				if (want == pages)
					return -SOT_ENOMEM;
				want = want / 2 > pages ? want / 2 : pages;
			}
			ut_tab[ut].left -= want;
			arena_ut[id] = (uint16_t)ut;
			ut_tab[ut].arenas[ut_tab[ut].narenas++] = (uint32_t)id;
		}
	}
	return r;
}

/* Revoke on an untyped that is really an arena: everything in it dies, and the slot gets a fresh empty arena of the same
 * size out of the same budget. */
static int64_t
arena_reset(struct tcb *cur, unsigned cpu, struct cap_slot *s)
{
	uint32_t aid;
	uint64_t np;
	int64_t id, r;
	unsigned ut;

	if (arena_of(s, &aid) == NULL)
		return -SOT_EINVAL;
	ut = arena_ut[aid];
	np = (arena_tab[aid].a_end - arena_tab[aid].a_base) / PAGE;
	if ((r = do_kill(cur, cpu, aid)) != 0 || (r = do_reap(aid)) != 0)
		return r;
	if (ut_tab[ut].left < np || (id = k_arena_create(np)) < 0)
		return -SOT_ENOMEM;			/* the slot keeps naming the dead arena: everything through it fails */
	ut_tab[ut].left -= np;
	arena_ut[id] = (uint16_t)ut;
	*s = (struct cap_slot){ .type = CS_ARENA, .obj = (uint32_t)id, .cid = arena_tab[id].a_epoch };
	return 0;
}

/* Revoke on an untyped: every object made from it goes, and the memory is free again. */
static int64_t
ut_reset(struct tcb *cur, unsigned cpu, unsigned ut)
{
	unsigned keep = 0;
	int busy = 0;

	for (unsigned i = 0; i < ut_tab[ut].narenas; i++) {
		uint32_t aid = ut_tab[ut].arenas[i];

#ifdef MUT_UT_RESET_FORGETS
		if (arena_tab[aid].a_state == A_LIVE && do_kill(cur, cpu, aid) == 0)
			(void)do_reap(aid);
		continue;
#endif
		if (arena_tab[aid].a_state == A_LIVE && do_kill(cur, cpu, aid) == 0)
			(void)do_reap(aid);
		else if (arena_tab[aid].a_state == A_DYING)
			(void)do_reap(aid);
		if (arena_tab[aid].a_state != A_FREE) {		/* could not be ended (the caller runs in it) or not yet acknowledged: still this budget's, keep it */
			ut_tab[ut].arenas[keep++] = aid;
			busy = 1;
		}
	}
#ifdef MUT_UT_RESET_FORGETS
	keep = 0;
	busy = 0;
#endif
	ut_tab[ut].narenas = (uint8_t)keep;
	return busy ? -SOT_EBUSY : 0;
}

struct trapframe *
obj_syscall(struct trapframe *tf, struct tcb *cur)
{
	uint64_t op = tf->rdi, a1 = tf->rsi, a2 = tf->rdx, a3 = tf->r8, a4 = tf->r9;
	int64_t r = -SOT_EINVAL;
	struct cap_slot *s, *d;
	struct kcap *c;
	uint32_t aid;
	unsigned cpu = this_cpu()->cpu_id;

	KASSERT(bkl_mine());			/* K2: object calls change shared state */

	if (!booted || cur == NULL || cur->cs == NULL) {
		tf->rax = (uint64_t)-SOT_EINVAL;
		return tf;
	}
	switch (op) {
	case SOT_OBJ_ARENA: {
		int64_t id;

		s = slot_at(cur, a1);
		d = slot_at(cur, a3);
		if (s == NULL || s->type != CS_UNTYPED || s->obj >= MAX_UT || !ut_tab[s->obj].used || !free_slot(d))
			break;
		if (a2 == 0 || ut_tab[s->obj].left < a2 || (id = k_arena_create(a2)) < 0) {
			r = -SOT_ENOMEM;
			break;
		}
		ut_tab[s->obj].left -= a2;
		arena_ut[id] = (uint16_t)s->obj;
		*d = (struct cap_slot){ .type = CS_ARENA, .obj = (uint32_t)id, .cid = arena_tab[id].a_epoch };
		r = id;
		break;
	}
	case SOT_OBJ_RETYPE:
		s = slot_at(cur, a1);
		d = slot_at(cur, a4);
		if (arena_of(s, &aid) != NULL)
			r = do_retype(cpu, aid, a2, a3, d);
		break;
	case SOT_OBJ_RETYPE2: {
		/* Retype: from an arena or a budget, into a slot of any CNode we may write */
		struct sot_retype rt;
		struct cspace dtmp, *dc;

		if (copy_from_user(&rt, a1, sizeof(rt)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		s = slot_at(cur, rt.src);
		if ((dc = cn_resolve(cur, rt.dst_cnode, 2, &dtmp)) == NULL)
			break;
		d = slot_in(dc, rt.dst_idx);
		if (s == NULL || d == NULL)
			break;
		if (s->type == CS_ARENA) {
			if (arena_of(s, &aid) != NULL)
				r = do_retype(cpu, aid, rt.type, rt.pages, d);
		} else if (s->type == CS_UNTYPED && s->obj < MAX_UT && ut_tab[s->obj].used) {
			r = ut_retype(cpu, s->obj, rt.type, rt.pages, d);
#ifdef SOTK_TRACE_COPY
			if (r != 0)
				kprintf("ut_retype ut=%u type=%lu pages=%lu -> %ld (left %lu, arenas %u, dst idx %lu cnode %lx)\n", (unsigned)s->obj, rt.type, rt.pages, r, ut_tab[s->obj].left, ut_tab[s->obj].narenas, rt.dst_idx, rt.dst_cnode);
#endif
		}
		break;
	}
	case SOT_OBJ_UT_RESET:
		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_UNTYPED && s->obj < MAX_UT && ut_tab[s->obj].used) {
			r = ut_reset(cur, cpu, s->obj);
		}
		break;
	case SOT_OBJ_ARENA_RESET:
		r = arena_reset(cur, cpu, slot_at(cur, a1));
		break;
	case SOT_OBJ_UT_SPLIT: {
		unsigned id;

		s = slot_at(cur, a1);
		d = slot_at(cur, a3);
		if (s == NULL || s->type != CS_UNTYPED || s->obj >= MAX_UT || !ut_tab[s->obj].used || !free_slot(d) || a2 == 0)
			break;
		if (ut_tab[s->obj].left < a2) {
			r = -SOT_ENOMEM;
			break;
		}
		for (id = 1; id < MAX_UT && ut_tab[id].used; id++)
			;
		if (id == MAX_UT) {
			r = -SOT_ENOMEM;
			break;
		}
		ut_tab[s->obj].left -= a2;
		ut_tab[id].used = 1;
		ut_tab[id].left = ut_tab[id].total = a2;
		*d = (struct cap_slot){ .type = CS_UNTYPED, .obj = id };
		r = 0;
		break;
	}
	case SOT_OBJ_UT_INFO:
		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_UNTYPED && s->obj < MAX_UT && ut_tab[s->obj].used)
			r = (int64_t)ut_tab[s->obj].left;
		break;
	case SOT_OBJ_COPY:
		r = slot_copy(slot_at(cur, a2), slot_at(cur, a1), a3, a4);
		break;
	case SOT_OBJ_DELETE:
		if ((s = slot_at(cur, a1)) != NULL && s->type != CS_NONE)
			r = slot_delete(s);
		break;
	case SOT_OBJ_REVOKE:
		s = slot_at(cur, a1);
		if (is_dev_slot(s)) {
			if (dev_of(s, s->type == CS_IOPORT ? DK_IOPORT : DK_FRAME) != NULL) {
				dev_revoke(s->obj);
				r = 0;
			}
		} else if (is_obj_slot(s) && k_cap(s->cid) != NULL) {
			unmap_descendants(s->cid);
			k_revoke(s->cid);
			r = 0;
		}
		break;
	case SOT_OBJ_CNODE_COPY:
	case SOT_OBJ_CNODE_DELETE:
	case SOT_OBJ_CNODE_REVOKE: {
		struct sot_cnode_op co;
		struct cspace dtmp, stmp, *dc, *sc;

		if (copy_from_user(&co, a1, sizeof(co)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		if (op == SOT_OBJ_CNODE_COPY) {
			dc = cn_resolve(cur, co.dst_cnode, 2, &dtmp);
			sc = cn_resolve(cur, co.src_cnode, 1, &stmp);
			if (dc != NULL && sc != NULL)
				r = slot_copy(slot_in(dc, co.dst_idx), slot_in(sc, co.src_idx), co.rights, co.badge);
#ifdef SOTK_TRACE_COPY
			if (slot_in(sc, co.src_idx) != NULL && slot_in(sc, co.src_idx)->type == CS_IRQ)
				kprintf("copy IRQ handler gsi %u -> cnode %lu idx %lu: %ld\n", slot_in(sc, co.src_idx)->obj, co.dst_cnode, co.dst_idx, r);
#endif
			break;
		}
		dc = cn_resolve(cur, co.dst_cnode, 2, &dtmp);
		s = slot_in(dc, co.dst_idx);
		if (s == NULL)
			break;
		if (op == SOT_OBJ_CNODE_DELETE) {
			if (s->type != CS_NONE)
				r = slot_delete(s);
		} else if (s->type == CS_UNTYPED && s->obj < MAX_UT && ut_tab[s->obj].used) {
			r = ut_reset(cur, cpu, s->obj);		/* revoke on an untyped destroys everything made from it */
		} else if (s->type == CS_ARENA) {
			r = arena_reset(cur, cpu, s);
		} else if (is_dev_slot(s)) {
			if (dev_of(s, s->type == CS_IOPORT ? DK_IOPORT : DK_FRAME) != NULL) {
				dev_revoke(s->obj);
				r = 0;
			}
		} else if (is_obj_slot(s) && k_cap(s->cid) != NULL) {
			unmap_descendants(s->cid);
			k_revoke(s->cid);
			r = 0;
		}
		break;
	}
	case SOT_OBJ_MAP: {
		struct kobj *o;
		struct uas *as;
		uint64_t size, np, pa, npages, prot = a3 & 7;

		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_DEVFRAME) {	/* MMIO: read/write, uncached, never executable */
			struct uas *das = vs_resolve(cur, a4);
			struct devcap *dv = dev_of(s, DK_FRAME);
			uint64_t dn;

			prot &= UP_R | UP_W;			/* device memory is never executable: callers ask for it by default and get it without X */
			if (dv == NULL || das == NULL || (prot & UP_R) == 0 || (a2 & 0xFFF) ||
			    !user_range_ok(a2, dv->n * PAGE))
				break;
			for (dn = 0; dn < dv->n; dn++)
				if (uas_pte(das, a2 + dn * PAGE) & 1)
					break;
			if (dn != dv->n) {
				r = -SOT_EEXIST;
				break;
			}
			if (mfree == 0) {
				r = -SOT_ENOMEM;
				break;
			}
			for (dn = 0; dn < dv->n; dn++)
				if (uas_map(das, a2 + dn * PAGE, dv->base + dn * PAGE, (unsigned)prot | UP_DEV) != 0)
					break;
			if (dn != dv->n) {
				while (dn-- > 0)
					uas_unmap(das, a2 + dn * PAGE);
				r = -SOT_ENOMEM;
				break;
			}
			(void)mrec_add(das, a2, dev_tag(s->obj), dv->n);
			r = 0;
			break;
		}
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_FRAME)
			break;
		if (a3 & SOT_MAP_REMAP)
			prot &= (uint64_t)c->kc_rights | UP_X;	/* the mapping gets the rights both the capability and the request have */
		if ((prot & UP_R) == 0 || (prot & ~(uint64_t)c->kc_rights) != 0)
			break;			/* no more than the capability allows */
		size = o->k_size;
		npages = size / PAGE;
		if ((as = vs_resolve(cur, a4)) == NULL || (a2 & 0xFFF) || !user_range_ok(a2, size))
			break;
		if ((prot & UP_W) && (prot & UP_X) && !as->allow_wx)
			break;			/* M3: W^X, unless the space's owner said this space is a guest that needs RWX */
		for (uint32_t i = (a3 & SOT_MAP_REMAP) ? hva[hva_of(as, a2)] : 0; i != 0; i = mtab[i].m_hva)	/* mapping a frame again at the address it is */
			if (mtab[i].m_as == as && mtab[i].m_va == a2 && mtab[i].m_cid == s->cid) {	/* already at is a remap: new rights */
				mrec_unmap(i);
				break;
			}
		for (np = 0; np < npages; np++)
			if (uas_pte(as, a2 + np * PAGE) & 1)
				break;
		if (np != npages) {
			r = -SOT_EEXIST;
			break;
		}
		if (mfree == 0) {
			r = -SOT_ENOMEM;
			break;
		}
		pa = pool_paddr + o->k_off;
		k_enter_kernel(cpu, s->obj);
		k_touch(s->cid);
		for (np = 0; np < npages; np++)
			if (uas_map(as, a2 + np * PAGE, pa + np * PAGE, (unsigned)prot | (((prot & UP_W) && (prot & UP_X)) ? UP_WX : 0)) != 0)
				break;
		if (np != npages) {		/* out of table pages: undo what was mapped, leave nothing half done */
			while (np-- > 0)
				uas_unmap(as, a2 + np * PAGE);
			r = -SOT_ENOMEM;
			break;
		}
		(void)mrec_add(as, a2, s->cid, npages);
#ifdef SOTK_TRACE_SYS
		if (sched_ticks > SOTK_T0 && a2 >= 0x40000000UL && a2 < 0x40200000UL) {
			static unsigned nm;

			if (nm++ < 400)
				kprintf("map t%u as=%p va=%lx n=%lu prot=%lu\n", cur->id, (void *)as, (unsigned long)a2, (unsigned long)npages, (unsigned long)prot);
		}
#endif
		r = 0;
		break;
	}
	case SOT_OBJ_UNMAP: {
		struct uas *as = vs_resolve(cur, a2);

		if (as == NULL)
			break;
		r = -SOT_ENOENT;
		for (uint32_t i = hva[hva_of(as, a1)]; i != 0; i = mtab[i].m_hva)
			if (mtab[i].m_as == as && mtab[i].m_va == a1) {
				mrec_unmap(i);
				r = 0;
				break;
			}
		break;
	}
	case SOT_OBJ_UNMAP_FRAME:			/* everything this frame capability mapped */
		s = slot_at(cur, a1);
		if (obj_cap(s) != NULL) {
			unmap_cid(s->cid);
			r = 0;
		}
		break;
	case SOT_OBJ_TCB_CONFIGURE: {
		/* Only the fields named in cfg.mask change (a TCB is configured in pieces).  Nothing changes unless all of
		 * them are valid. */
		struct sot_tcb_cfg cfg;
		struct tcbobj *tb;
		struct cap_slot *cn = NULL, *vs = NULL, *fs = NULL;
		struct cspace tmp, *csv = NULL;
		struct uas *as = NULL;
		struct tcb *live;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, 2)) == NULL)
			break;
		if (copy_from_user(&cfg, a2, sizeof(cfg)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		live = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if ((cfg.mask & ~(uint64_t)SOT_CFG_ALL) != 0 || (cfg.flags & ~(uint64_t)(SOT_TCB_INTERCEPT | SOT_TCB_SOTFAULT | SOT_TCB_VTSC)) != 0)
			break;
		if ((cfg.mask & SOT_CFG_SPACE) && live != NULL && (live == cur || !(cfg.flags & SOT_TCB_SOTFAULT))) {
			r = -SOT_EEXIST;		/* the spaces of a started thread do not change (its controller may re-set them: exec) */
			break;
		}
		if ((cfg.mask & SOT_CFG_PRIO) && (cfg.prio == 0 || cfg.prio > 20))
			break;
		if ((cfg.mask & SOT_CFG_CTX) && (!user_range_ok(cfg.entry, 1) || !user_range_ok(cfg.sp, 1) || (cfg.sp & 7)))
			break;
		if (cfg.mask & SOT_CFG_IPCBUF) {
			if (cfg.ipcbuf != 0 && (!user_range_ok(cfg.ipcbuf, sizeof(struct sot_ipcbuf)) || (cfg.ipcbuf & 7) ||
			    (cfg.ipcbuf & 0xFFF) + sizeof(struct sot_ipcbuf) > 4096))
				break;
		}
		if ((cfg.mask & SOT_CFG_TLS) && !fs_base_ok(cfg.tls))
			break;
		if (cfg.mask & SOT_CFG_SPACE) {
			if ((csv = cn_resolve(cur, cfg.cnode, 3, &tmp)) == NULL || (as = vs_resolve(cur, cfg.vspace)) == NULL)
				break;
			if (cfg.cnode != SELF)
				cn = slot_at(cur, cfg.cnode);
			if (cfg.vspace != SELF)
				vs = slot_at(cur, cfg.vspace);
			if (cfg.fault != 0) {			/* a live endpoint we may send to: named in the NEW cspace */
				fs = slot_in(csv, cfg.fault);
				if (fs == NULL || fs->type != CS_EP || obj_payload(fs->cid, T_ENDPOINT, 2) == NULL)
					break;
			} else if (cfg.flags & SOT_TCB_INTERCEPT) {
				break;				/* intercepting with nobody to ask */
			}
		}
		if (cfg.mask & SOT_CFG_SPACE) {
			tb->cs = *csv;
			tb->as = as;
			tb->cs_cid = cn != NULL ? cn->cid : 0;
			tb->vs_cid = vs != NULL ? vs->cid : 0;
			tb->fault_cid = fs != NULL ? fs->cid : 0;
			tb->fault_badge = fs != NULL ? fs->badge : 0;
			if (!(cfg.flags & SOT_TCB_SOTFAULT))
				tb->intercept = (cfg.flags & SOT_TCB_INTERCEPT) != 0;	/* setting the space leaves the flags alone */
			if (cfg.flags & SOT_TCB_SOTFAULT)
				tb->flags |= 8;
			if (cfg.flags & SOT_TCB_VTSC)
				tb->flags |= 16;
			if (live != NULL) {			/* re-set under a stopped thread: it continues in the new spaces */
				live->as = tb->as;
				live->cs = &tb->cs;
				live->fault_cid = tb->fault_cid;
				live->fault_badge = tb->fault_badge;
				live->fmt = (tb->flags & 8) != 0;
				live->vtsc = (tb->flags & 16) != 0;
			}
		}
		if (cfg.mask & SOT_CFG_PRIO) {
			tb->prio = (uint8_t)cfg.prio;
			if (live != NULL)
				thread_set_prio(live, (unsigned)cfg.prio);
		}
		if (cfg.mask & SOT_CFG_CTX) {
			tb->entry = cfg.entry;
			tb->sp = cfg.sp;
			tb->arg = cfg.arg;
		}
		if (cfg.mask & SOT_CFG_IPCBUF) {
			tb->ipcbuf = cfg.ipcbuf;
			if (live != NULL)
				live->ipcbuf = cfg.ipcbuf;
		}
		if (cfg.mask & SOT_CFG_TLS) {
			tb->tls = cfg.tls;
			if (live != NULL)
				live->fs_base = cfg.tls;
		}
		if (cfg.mask & SOT_CFG_CPUPROF) {
			/* El PERFIL DE CPU · con 0 se quita, y el hilo vuelve a ver el procesador del anfitrion sin que CPUID le falle.
			 * `brand` se copia con el NUL al final puesto a mano: una marca sin terminar se leeria hasta donde haya ceros. */
			struct sot_cpu_profile cp;

			tb->cpuprof = 0;
			tb->cpu_hide_hv = 0;
			tb->cpu_sig = 0;
			for (int i = 0; i < 48; ++i)
				tb->cpu_brand[i] = 0;
			if (cfg.cpu_profile != 0) {
				if (copy_from_user(&cp, cfg.cpu_profile, sizeof(cp)) != 0) {
					r = -SOT_EFAULT;
					break;
				}
				tb->cpuprof = 1;
				tb->cpu_hide_hv = cp.hide_hv != 0;
				tb->cpu_sig = cp.sig;
				for (int i = 0; i < 47; ++i)
					tb->cpu_brand[i] = cp.brand[i];
			}
			if (live != NULL) {
				live->cpuprof = tb->cpuprof;
				live->cpu_hide_hv = tb->cpu_hide_hv;
				live->cpu_sig = tb->cpu_sig;
				for (int i = 0; i < 48; ++i)
					live->cpu_brand[i] = tb->cpu_brand[i];
			}
		}
		tb->configured = 1;
		r = 0;
		break;
	}
	case SOT_OBJ_TCB_RESUME: {
		struct tcbobj *tb;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, 2)) != NULL)
			r = tcb_resume(tb, cpu, s->obj);
		break;
	}
	case SOT_OBJ_TCB_START: {
		/* the short form: run a thread in the caller's own space and cspace.  r9 = prio | fault slot << 8 | INTERCEPT */
		struct sot_tcb_cfg cfg = { .mask = SOT_CFG_ALL, .cnode = SELF, .vspace = SELF, .fault = (a4 >> SOT_START_FAULT_SHIFT) & 0xFF,
		    .prio = a4 & 0xFF, .flags = (a4 & SOT_START_INTERCEPT) ? SOT_TCB_INTERCEPT : 0, .entry = a2, .sp = a3 };
		struct tcbobj *tb;
		struct cap_slot *fs;

		if ((a4 >> 17) != 0 || (tb = slot_payload(slot_at(cur, a1), T_TCB, 2)) == NULL)
			break;
		if (cfg.prio == 0 || cfg.prio > 20 || !user_range_ok(a2, 1) || !user_range_ok(a3, 1) || (a3 & 7))
			break;
		if (tb->ref.gen != 0 && tref_get(tb->ref) != NULL) {
			r = -SOT_EEXIST;
			break;
		}
		if (cfg.fault != 0) {
			fs = slot_at(cur, cfg.fault);
			if (fs == NULL || fs->type != CS_EP || obj_payload(fs->cid, T_ENDPOINT, 2) == NULL)
				break;
			tb->fault_cid = fs->cid;
			tb->fault_badge = fs->badge;
		} else if (cfg.flags & SOT_TCB_INTERCEPT) {
			break;
		} else {
			tb->fault_cid = tb->fault_badge = 0;
		}
		tb->cs = *cur->cs;
		tb->as = cur->as;
		tb->cs_cid = tb->vs_cid = 0;
		tb->intercept = (cfg.flags & SOT_TCB_INTERCEPT) != 0;
		tb->prio = (uint8_t)cfg.prio;
		tb->entry = a2;
		tb->sp = a3;
		tb->arg = 0;
		tb->ipcbuf = 0;
		tb->tls = 0;
#ifndef MUT_TCB_START_KEEPS_REGS
		tb->regs_valid = 0;			/* the short form names an entry and a stack: registers written earlier by REGS_WRITE are not what it runs with */
#endif
		tb->configured = 1;
		r = tcb_resume(tb, cpu, slot_at(cur, a1)->obj);
		break;
	}
	case SOT_OBJ_KILL:
		s = slot_at(cur, a1);
		if (arena_of(s, &aid) != NULL)
			r = do_kill(cur, cpu, aid);
		break;
	case SOT_OBJ_REAP:
		s = slot_at(cur, a1);
		/* The slot must be the one that named this life of the arena: KILL moved the epoch on by exactly one (or the arena is retired
		 * at EPOCH_MAX).  Without it a stale slot could finish the reap of a later owner's arena of the same id.  (No way to hold such a slot
		 * exists with the current operations -- arena capabilities cannot be copied -- so this is a guard, not a tested fix.) */
		if (s != NULL && s->type == CS_ARENA && s->obj != 0 && s->obj <= kst.ks_narena &&
		    (arena_tab[s->obj].a_epoch == s->cid + 1 || (arena_tab[s->obj].a_epoch == EPOCH_MAX && s->cid >= EPOCH_MAX - 1))) {
			r = do_reap(s->obj);
			if (r == 0)
				*s = (struct cap_slot){ 0 };
		}
		break;
	case SOT_OBJ_REGS_READ:
	case SOT_OBJ_REGS_WRITE: {
		/* M6: the registers of another thread, with a capability for its TCB: a thread that has not started (they are what it
		 * will begin with) or one that is not running (stopped, waiting for IPC, waiting for its fault handler). */
		struct tcbobj *tb;
		struct tcb *t;
		struct sot_regs rg;
		struct trapframe *f = NULL;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, op == SOT_OBJ_REGS_READ ? 1 : 2)) == NULL)
			break;
		t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (t == cur) {
			r = -SOT_EBUSY;
			break;
		}
		if (t != NULL)
			f = t->saved;
		if (op == SOT_OBJ_REGS_READ) {
			if (f != NULL)
				rg = (struct sot_regs){ f->rax, f->rbx, f->rcx, f->rdx, f->rsi, f->rdi, f->rbp, f->r8, f->r9, f->r10, f->r11,
				    f->r12, f->r13, f->r14, f->r15, f->rip, f->rsp, f->rflags, t->fs_base, t->gs_base };
			else if (tb->regs_valid)
				rg = tb->regs;
			else
				rg = (struct sot_regs){ .rdi = tb->arg, .rip = tb->entry, .rsp = tb->sp, .rflags = 0x202 };
			if (f == NULL)
				rg.fs_base = tb->tls;
			r = copy_to_user(a2, &rg, sizeof(rg)) == 0 ? 0 : -SOT_EFAULT;
			break;
		}
		if (copy_from_user(&rg, a2, sizeof(rg)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		if (!regs_user_ok(&rg))
			break;				/* K4: regcheck.h, proved by cbmc_regs.c: nothing accepted here can fault in ring 0 */
		if (f == NULL) {
			tb->tls = rg.fs_base;
			tb->regs = rg;			/* not started: these are its initial registers */
			tb->regs_valid = 1;
			r = 0;
			break;
		}
		f->rax = rg.rax; f->rbx = rg.rbx; f->rcx = rg.rcx; f->rdx = rg.rdx; f->rsi = rg.rsi; f->rdi = rg.rdi;
		f->rbp = rg.rbp; f->r8 = rg.r8; f->r9 = rg.r9; f->r10 = rg.r10; f->r11 = rg.r11; f->r12 = rg.r12;
		f->r13 = rg.r13; f->r14 = rg.r14; f->r15 = rg.r15; f->rip = rg.rip; f->rsp = rg.rsp;
#ifdef SOTK_TRACE_SYS
		if (tb->ref.gen != 0 && tref_get(tb->ref) != NULL && tref_get(tb->ref)->fmt) {
			static unsigned nret;

			if (sched_ticks > SOTK_T0 && nret++ < 3000)
				kprintf("ret t%u rax=%lx rip=%lx fs=%lx gs=%lx\n", tref_get(tb->ref)->id, (unsigned long)rg.rax, (unsigned long)rg.rip, (unsigned long)rg.fs_base, (unsigned long)rg.gs_base);
		}
#endif
		f->rflags = rg.rflags;
		t->dbg_w[0] = rg.rip; t->dbg_w[1] = rg.rax; t->dbg_w[2] = rg.rsp; t->dbg_w[3] = rg.rflags;
		f->err = 1;				/* written registers come back through iretq: SYSRET would overwrite rcx and r11 (the same is forced here) */
		t->fs_base = rg.fs_base;
		t->gs_base = rg.gs_base;
		r = 0;
		break;
	}
	case SOT_OBJ_TCB_FLAGS: {
		struct tcbobj *tb;
		struct tcb *live;

		if ((tb = slot_payload(slot_at(cur, a1), T_TCB, 2)) == NULL)
			break;
		if ((a3 = (tb->flags & ~(uint32_t)a2) | (uint32_t)a3) & ~31u)
			break;				/* unknown flags */
		if ((a3 & 2) && tb->fault_cid == 0)
			break;				/* the Linux ABI needs a fault endpoint to send the syscalls to */
		tb->flags = (uint32_t)a3;
		tb->intercept = (tb->flags & 2) != 0;
		live = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (live != NULL) {
			live->intercept = tb->intercept;
			live->fmt = (tb->flags & 8) != 0;
			live->vtsc = (tb->flags & 16) != 0;
			live->compat32 = (tb->flags & 4) != 0;
			live->saved->cs = live->compat32 ? 0x1B : 0x2B;
			live->saved->ss = live->compat32 ? 0x4B : 0x23;
		}
		r = (int64_t)tb->flags;
		break;
	}
	case SOT_OBJ_TCB_SUSPEND: {
		struct tcbobj *tb;
		struct tcb *t;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, 2)) == NULL)
			break;
		t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (t == NULL || t == cur) {
			r = t == cur ? -SOT_EBUSY : -SOT_EINVAL;
			break;
		}
		thread_suspend(t);
		r = 0;
		break;
	}
	case SOT_OBJ_FPU_READ:
	case SOT_OBJ_FPU_WRITE: {
		/* The x87/SSE state of a thread that is not running (its FXSAVE area is saved when it is switched away from), or the state
		 * a not-yet-started thread will begin with.  Reading a not-started thread nobody wrote is EINVAL: it has no state yet. */
		struct tcbobj *tb;
		struct tcb *t;
		uint8_t *area;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, op == SOT_OBJ_FPU_READ ? 1 : 2)) == NULL)
			break;
		t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (t == cur) {
			r = -SOT_EBUSY;
			break;
		}
		area = t != NULL ? t->fpu : tb->fpu;
		if (op == SOT_OBJ_FPU_READ) {
			if (t == NULL && !tb->fpu_valid)
				break;
			r = copy_to_user(a2, area, 512) == 0 ? 0 : -SOT_EFAULT;
			break;
		}
		if (copy_from_user(area, a2, 512) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		area[27] = 0;					/* MXCSR bits 16..31 are reserved: FXRSTOR would #GP in ring 0 */
		area[26] = 0;
		if (t == NULL)
			tb->fpu_valid = 1;
		r = 0;
		break;
	}
	case SOT_OBJ_TCB_PROBES: {
		/* SOLO LECTURA · cuantas veces el hilo pregunto por el hipervisor (RDTSC/RDTSCP y CPUID) y el kernel se lo
		 * emulo.  No se limpian: son acumulativos, asi que quien muestrea de a saltos saca el delta contra su
		 * lectura anterior y no pierde ninguna pregunta.
		 *
		 * Un TCB SIN HILO VIVO da error, no cero: «no hay a quien preguntarle» no es «no pregunto nada», y
		 * contestar cero los confunde -- un hilo que sondeo y despues salio se leeria como uno que nunca sondeo,
		 * que es exactamente la lectura que no se puede dar.  Quien quiera las cuentas de un hilo tiene que
		 * leerlas MIENTRAS vive.  Lectura de permiso 2 (la misma que SUSPEND): quien controla el hilo puede mirar
		 * lo que hizo. */
		struct tcbobj *tb;
		struct tcb *t;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, 2)) == NULL)
			break;
		t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (t == NULL)
			break;				/* queda -SOT_EINVAL: no hay hilo, no hay cuentas */
		r = (int64_t)(((uint64_t)t->probe_cpuid << 32) | (uint64_t)t->probe_rdtsc);
		break;
	}
	case SOT_OBJ_TCB_CPUTIME: {
		/* SOLO LECTURA · nanosegundos de CPU que el hilo lleva ejecutados: los ciclos que sched_switch le fue cerrando
		 * (tsc_run), mas los del tramo abierto si es el hilo que esta corriendo ahora.  Es la cuenta que un Linux lleva en
		 * utime: orch la suma por proceso para times/getrusage/clock_gettime, y por hilo para CLOCK_THREAD_CPUTIME_ID.
		 * Un TCB sin hilo vivo es error, como en TCB_PROBES: «no hay a quien medirle» no es cero.  Permiso 2. */
		struct tcbobj *tb;
		struct tcb *t;
		uint64_t cyc;
		extern uint64_t tsc_hz;

		s = slot_at(cur, a1);
		if ((tb = slot_payload(s, T_TCB, 2)) == NULL)
			break;
		t = tb->ref.gen != 0 ? tref_get(tb->ref) : NULL;
		if (t == NULL || tsc_hz == 0)
			break;
		cyc = t->tsc_run;
		if (t == cur && this_cpu()->switch_tsc != 0)
			cyc += rdtsc() - this_cpu()->switch_tsc;
		r = (int64_t)((cyc / tsc_hz) * 1000000000ULL + (cyc % tsc_hz) * 1000000000ULL / tsc_hz);
		break;
	}
#ifdef SOTK_VMX
	case SOT_OBJ_VM_MAP:
	case SOT_OBJ_VM_SET:
	case SOT_OBJ_VM_GET:
	case SOT_OBJ_VM_RUN:
	case SOT_OBJ_VM_PROT: {
		struct kobj *o;

		s = slot_at(cur, a1);
		if (s == NULL || s->type != CS_DEVMEM) {		/* the authority to run guests is the one to name device memory */
			r = -SOT_EPERM;
			break;
		}
		if (op == SOT_OBJ_VM_MAP) {
			d = slot_at(cur, a2);
			if (obj_cap(d) == NULL || (o = k_lookup(d->cid)) == NULL || o->k_type != T_FRAME) {
				r = -SOT_EINVAL;
				break;
			}
			r = a4 < o->k_size ? vm_map(pool_paddr + o->k_off + a4, o->k_size - a4, a3) : -SOT_EINVAL;	/* a4: where in the frame to start */
		} else if (op == SOT_OBJ_VM_PROT) {
			r = vm_prot(a2, a3, a4);
		} else {
			r = vm_op(op, a2);
		}
		break;
	}
#endif
	case SOT_OBJ_FRAME_ADDR: {
		struct kobj *o;

		s = slot_at(cur, a1);
		if (obj_cap(s) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_FRAME)
			break;
		r = (int64_t)(pool_paddr + o->k_off);	/* physical: the kernel is identity-mapped, and this is what a DMA engine needs */
		break;
	}
	case SOT_OBJ_SET_FAULTFRAME: {
		struct kobj *o;

		if (a1 == ~0ULL) {			/* clear */
			cur->ffcid = 0;
			r = 0;
			break;
		}
		s = slot_at(cur, a1);
		if ((c = obj_cap(s)) == NULL || (o = k_lookup(s->cid)) == NULL || o->k_type != T_FRAME)
			break;
#ifndef MUT_FF_NO_WRITE_CHECK
		if ((c->kc_rights & UP_W) == 0)
			break;				/* the kernel writes into it on the handler's behalf: it must be a frame the handler could write */
#endif
		if (o->k_size < SOT_FAULTFRAME_WORDS * 8)
			break;
		k_enter_kernel(cpu, s->obj);
		k_touch(s->cid);			/* the kernel writes it from now on: not 'fresh' any more (Z) */
		cur->ffcid = s->cid;
#ifdef MUT_FF_STALE_USE
		cur->ffva = pool_virt + o->k_off;
#endif
		r = 0;
		break;
	}
	case SOT_OBJ_SET_IPCBUF:
		if (user_range_ok(a1, sizeof(struct sot_ipcbuf)) && !(a1 & 7) && (a1 & 0xFFF) + sizeof(struct sot_ipcbuf) <= 4096) {
			cur->ipcbuf = a1;
			r = 0;
		}
		break;
	case SOT_OBJ_IOPORT_IN:
	case SOT_OBJ_IOPORT_OUT: {
		uint64_t port = a2, size = a3;

		struct devcap *io = dev_of(slot_at(cur, a1), DK_IOPORT);

		if (io == NULL || (size != 1 && size != 2 && size != 4) || port + size - 1 > 0xFFFF ||
#ifdef MUT_IO_NO_RANGE
		    0) {
#else
		    port < io->base || port + size - 1 > io->n) {
#endif
			r = -SOT_EPERM;
			break;
		}
		if (op == SOT_OBJ_IOPORT_OUT) {
			if (size == 1)
				__asm__ volatile("outb %0, %1" :: "a"((uint8_t)a4), "Nd"((uint16_t)port));
			else if (size == 2)
				__asm__ volatile("outw %0, %1" :: "a"((uint16_t)a4), "Nd"((uint16_t)port));
			else
				__asm__ volatile("outl %0, %1" :: "a"((uint32_t)a4), "Nd"((uint16_t)port));
			r = 0;
		} else if (size == 1) {
			uint8_t v;

			__asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"((uint16_t)port));
			r = v;
		} else if (size == 2) {
			uint16_t v;

			__asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"((uint16_t)port));
			r = v;
		} else {
			uint32_t v;

			__asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"((uint16_t)port));
			r = v;
		}
		break;
	}
	case SOT_OBJ_ISSUE: {
		/* Issue an IO-port or IRQ capability: make it and put it in a slot of ANY cspace we can write */
		struct sot_issue is;
		struct cspace dtmp, *dc;
		struct cap_slot *sc, *dslot;

		if (copy_from_user(&is, a1, sizeof(is)) != 0) {
			r = -SOT_EFAULT;
			break;
		}
		sc = slot_at(cur, is.src);
		dc = cn_resolve(cur, is.dst_cnode, 2, &dtmp);
		dslot = slot_in(dc, is.dst_idx);
		if (sc == NULL || !free_slot(dslot))
			break;
		if (is.kind == SOT_ISSUE_IOPORT) {
			struct devcap *io = dev_of(sc, DK_IOPORT);

			if (io == NULL || is.a > is.b || is.b > 0xFFFF || is.a < io->base || is.b > io->n)
				break;
			r = dev_slot(dslot, DK_IOPORT, is.a, is.b, sc->obj);	/* K1: revocable by the capability it came from */
		} else if (is.kind == SOT_ISSUE_IRQ) {
			if (sc->type != CS_IRQCTL || (is.a & 0xFF) >= IRQ_GSI_MAX)
				break;
			*dslot = (struct cap_slot){ .type = CS_IRQ, .obj = (uint32_t)(is.a & 0xFF), .gen = (uint32_t)((is.a >> 8) & 3), .cid = 0 };
			r = 0;
		}
		break;
	}
	case SOT_OBJ_IOPORT_MINT:
		s = slot_at(cur, a1);
		d = slot_at(cur, a2);
		{
			struct devcap *io = dev_of(s, DK_IOPORT);

			if (io == NULL || !free_slot(d) || a3 > a4 || a4 > 0xFFFF || a3 < io->base || a4 > io->n)
				break;
			r = dev_slot(d, DK_IOPORT, a3, a4, s->obj);
		}
		break;
	case SOT_OBJ_DEVFRAME: {
		uint64_t end;

		s = slot_at(cur, a1);
		d = slot_at(cur, a4);
		if (s == NULL || s->type != CS_DEVMEM || !free_slot(d) || (a2 & 0xFFF) || a3 == 0 || a3 > 256 || a2 >= (1ULL << 46) ||
		    ck_add(a2, a3 * PAGE, &end))
			break;
		for (unsigned i = 0; i < memmap_n; i++)		/* never RAM: that is what arenas are for */
#ifdef MUT_DEV_ALLOW_RAM
			if (0)
#else
			if (memmap[i].type == MEM_RAM && a2 < memmap[i].base + memmap[i].size && memmap[i].base < end)
#endif
				r = -SOT_EPERM;
		if (a2 < 0xFEC01000ULL && end > 0xFEC00000ULL)	/* the I/O APIC and the local APIC are the kernel's */
			r = -SOT_EPERM;
		if (a2 < 0xFEE01000ULL && end > 0xFEE00000ULL)
			r = -SOT_EPERM;
		if (a2 < 0x100000)				/* the legacy hole: BIOS, VGA, option ROMs */
			r = -SOT_EPERM;
		if (r == -SOT_EPERM)
			break;
		r = dev_slot(d, DK_FRAME, a2, a3, 0);
		break;
	}
	case SOT_OBJ_IRQ_BIND: {
		struct cap_slot *nf;
		unsigned gsi = (unsigned)(a2 & 0xFF);
		int rc;

		s = slot_at(cur, a1);
		nf = slot_at(cur, a3);
		d = slot_at(cur, a4);
		if (s == NULL || s->type != CS_IRQCTL || !free_slot(d) || nf == NULL || nf->type != CS_NF ||
		    obj_payload(nf->cid, T_NOTIFICATION, 2) == NULL)
			break;
		rc = irq_bind(gsi, (unsigned)((a2 >> 8) & 1), (unsigned)((a2 >> 9) & 1), nf->cid, nf->badge);
		if (rc == -2) {
			r = -SOT_EEXIST;		/* the line already has an owner */
			break;
		}
		if (rc != 0)
			break;
		*d = (struct cap_slot){ .type = CS_IRQ, .obj = gsi, .gen = (uint32_t)((a2 >> 8) & 3), .cid = 1 };	/* gen keeps level | active_low << 1, as IRQ_GET does: a later IRQ_CLEAR + IRQ_SET rebinds the line the same way */
		r = 0;
		break;
	}
	case SOT_OBJ_IRQ_GET:
		s = slot_at(cur, a1);
		d = slot_at(cur, a3);
		if (s == NULL || s->type != CS_IRQCTL || !free_slot(d) || (a2 & 0xFF) >= IRQ_GSI_MAX)
			break;
		*d = (struct cap_slot){ .type = CS_IRQ, .obj = (uint32_t)(a2 & 0xFF), .gen = (uint32_t)((a2 >> 8) & 3), .cid = 0 };
		r = 0;
		break;
	case SOT_OBJ_IRQ_SET: {
		struct cap_slot *nf;
		int rc;

		s = slot_at(cur, a1);
		nf = slot_at(cur, a2);
		if (s == NULL || s->type != CS_IRQ || nf == NULL || nf->type != CS_NF ||
		    obj_payload(nf->cid, T_NOTIFICATION, 2) == NULL)
			break;
		rc = irq_bind(s->obj, s->gen & 1, (s->gen >> 1) & 1, nf->cid, nf->badge);
		if (rc == -2) {
			r = -SOT_EEXIST;
			break;
		}
		if (rc != 0)
			break;
		s->cid = 1;
		r = 0;
		break;
	}
	case SOT_OBJ_IRQ_CLEAR:
		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_IRQ) {
			irq_unbind(s->obj);		/* the line is unbound and free (another IRQ_BIND may take it; this handler's IRQ_SET then gets EEXIST) */
			r = 0;
		}
		break;
	case SOT_OBJ_IRQ_ACK:
		s = slot_at(cur, a1);
		if (s != NULL && s->type == CS_IRQ && irq_ack(s->obj) == 0)
			r = 0;
		break;
	case SOT_OBJ_SAVE_CALLER:			/* keep the caller's reply for later, serve another meanwhile */
		d = slot_at(cur, a1);
		if (!free_slot(d) || cur->reply_to.gen == 0)
			break;
		*d = (struct cap_slot){ .type = CS_REPLY, .obj = cur->reply_to.id, .gen = cur->reply_to.gen };
		cur->reply_to = (struct tref){ 0, 0 };
		r = 0;
		break;
	case SOT_OBJ_SET_TLS:
		if (fs_base_ok(a1)) {
			cur->fs_base = a1;
			wrmsr(0xC0000100, a1);
			r = 0;
		}
		break;
	case SOT_OBJ_VS_ALLOW_WX: {
		struct uas *as = vs_resolve(cur, a1);

		if (as != NULL) {
			as->allow_wx = a2 != 0;
			r = 0;
		}
		break;
	}
	case SOT_OBJ_SLOT_TYPE:				/* 0 = empty; otherwise the kind of thing the slot holds (sot_DebugCapIdentify) */
		s = slot_at(cur, a1);
		r = (s == NULL || s->type == CS_NONE) ? 0 : 1 + (int64_t)s->type;
		break;
	case SOT_OBJ_DUMMY:
		d = slot_at(cur, a1);
		if (free_slot(d)) {
			*d = (struct cap_slot){ .type = CS_DUMMY };
			r = 0;
		}
		break;
	case SOT_OBJ_TCB_BIND_SELF: {			/* the calling thread gets a TCB object: the initial thread's */
		struct tcbobj *tb = slot_payload(slot_at(cur, a1), T_TCB, 2);

		if (tb == NULL || tb->ref.gen != 0 || cur->cs == NULL || cur->as == NULL)
			break;
		tb->cs = *cur->cs;
		tb->as = cur->as;
		tb->prio = cur->prio;
		tb->configured = 1;
		tb->ref = tref_of(cur);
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
	(void)d;
	tf->rax = (uint64_t)r;
	return tf;
}
