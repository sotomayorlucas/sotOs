/*
 * uspace.c -- user page tables.  The kernel half is PML4[256..511] copied from the kernel's own tables (entries
 * without the U bit, so ring 3 cannot touch any of it); user mappings live in the lower slots and carry the
 * U bit at every level.  Table pages come from the space's own pool when it has one (uas_init_pool: a VSpace
 * object), else from boot_alloc (uas_init: spaces made before the allocator freezes).
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "mem.h"
#include "smp.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../overflow.h"

#define P	(1ULL << 0)
#define W	(1ULL << 1)
#define U	(1ULL << 2)
#define NX	(1ULL << 63)
#define ADDR	0x000FFFFFFFFFF000ULL

static int pcid_wrapped;				/* once a PCID has been handed out twice, two live spaces may share a tag */

static void
uas_common(struct uas *as)
{
	static uint16_t next_pcid = 1;			/* 0 is the kernel's */

	as->pcid = next_pcid;
	if (next_pcid == 4095)
		pcid_wrapped = 1;
	next_pcid = (uint16_t)(next_pcid % 4095 + 1);	/* 1..4095 */
	as->flushed = 0;
	as->mhead = 0;
	as->allow_wx = 0;
	for (unsigned i = 256; i < 512; i++)		/* the kernel's half, supervisor only, shared by every space */
		as->pml4[i] = ((const uint64_t *)p2v(kernel_cr3 & ADDR))[i];
}

void
uas_init(struct uas *as)
{
	as->pool_next = as->pool_end = 0;
	as->pml4 = boot_alloc(4096, 4096);
	uas_common(as);
}

void
uas_init_pool(struct uas *as, uint64_t mem, uint64_t pages)
{
	KASSERT(pages >= 1 && (mem & 0xFFF) == 0);
	as->pml4 = (uint64_t *)mem;				/* a kernel virtual address */
	as->pool_next = mem + 4096;
	as->pool_end = mem + pages * 4096;
	uas_common(as);
}

static uint64_t *
table_page(struct uas *as)
{
	uint64_t *p;

	if (as->pool_end == 0)
		return boot_alloc(4096, 4096);
	if (as->pool_next + 4096 > as->pool_end)
		return NULL;
	p = (uint64_t *)as->pool_next;
	as->pool_next += 4096;
	return p;
}

static uint64_t *
next_table(struct uas *as, uint64_t *tab, unsigned idx)
{
	if (!(tab[idx] & P)) {
		uint64_t *n = table_page(as);

		if (n == NULL)
			return NULL;
		tab[idx] = v2p(n) | P | W | U;		/* upper levels grant; the leaf decides */
	}
	KASSERT(!(tab[idx] & (1ULL << 7)));
	return p2v(tab[idx] & ADDR);
}

int
uas_map(struct uas *as, uint64_t va, uint64_t pa, unsigned prot)
{
	uint64_t *pdpt, *pd, *pt, e;

	KASSERT(!((prot & UP_W) && (prot & UP_X)) || (prot & UP_WX));	/* W^X, unless the space's owner waived it */
	KASSERT(!((prot & UP_DEV) && (prot & UP_X)));
	pa = any2p(pa);						/* callers may hand over what boot_alloc returned */
	KASSERT((prot & UP_R) != 0 && (va & 0xFFF) == 0 && (pa & 0xFFF) == 0);
	KASSERT(user_range_ok(va, 4096));			/* never the kernel's half */
	if ((pdpt = next_table(as, as->pml4, (va >> 39) & 511)) == NULL ||
	    (pd = next_table(as, pdpt, (va >> 30) & 511)) == NULL || (pt = next_table(as, pd, (va >> 21) & 511)) == NULL)
		return -1;
	e = pa | P | U;
	if (prot & UP_W)
		e |= W;
	if (!(prot & UP_X))
		e |= NX;
	if (prot & UP_DEV)
		e |= (1ULL << 4) | (1ULL << 3);	/* PCD | PWT: strong uncached */
	KASSERT(!(pt[(va >> 12) & 511] & P));
	pt[(va >> 12) & 511] = e;
	return 0;
}

uint64_t
uas_pte(const struct uas *as, uint64_t va)
{
	const uint64_t *tab = as->pml4;

	for (int shift = 39; shift >= 21; shift -= 9) {
		uint64_t e = tab[(va >> shift) & 511];

		if (!(e & P) || (e & (1ULL << 7)))
			return 0;
		tab = p2v(e & ADDR);
	}
	return tab[(va >> 12) & 511];
}

void
uas_unmap(struct uas *as, uint64_t va)
{
	uint64_t *tab = as->pml4;

	KASSERT(user_range_ok(va, 4096) && (va & 0xFFF) == 0);
	for (int shift = 39; shift >= 21; shift -= 9) {
		uint64_t e = tab[(va >> shift) & 511];

		if (!(e & P))
			return;
		tab = p2v(e & ADDR);
	}
	tab[(va >> 12) & 511] = 0;
	/* Other PCIDs may cache it too, and this space may not be the one loaded: the next load of it must flush. */
	as->flushed = 0;
	__asm__ volatile("invlpg (%0)" :: "r"(va) : "memory");
	if ((read_cr3() & ADDR) == v2p(as->pml4))
		uas_switch(as);				/* loaded now: reload with a flush (flushed == 0) */
}

uint64_t
uas_cr3(const struct uas *as)
{
	return v2p(as->pml4);
}

/*
 * CR3 with PCID: bits 11:0 = the space's PCID, bit 63 = do NOT flush.  The first load of a PCID must flush,
 * because entries of an earlier, destroyed space that used the same PCID may still be in the TLB.
 */
void
uas_switch(struct uas *as)
{
	uint64_t v = v2p(as->pml4);

	if (pcid_enabled) {
		v |= as->pcid;
		if (as->flushed && !pcid_wrapped)
			v |= 1ULL << 63;
	}
	as->flushed = 1;
	write_cr3(v);
}

int
user_range_ok(uint64_t va, uint64_t len)
{
	uint64_t end;

	if (ck_add(va, len, &end))
		return 0;
	/* User space is [USER_BASE, USER_TOP]: the lower half minus a null-pointer guard.  The kernel lives ABOVE
	 * USER_TOP, in the upper half: accepting an address there would let a user pointer make the kernel copy kernel
	 * memory out (SMAP only stops the kernel reading USER pages; kernel pages are fair game for a supervisor load). */
	return va >= USER_BASE && va <= USER_TOP && (len == 0 || end - 1 <= USER_TOP);
}

/*
 * The kernel reads and writes user memory through the page tables (uas_copy), never through the user's own addresses: a
 * pointer into an unmapped page, a page without the U bit, or a read-only page for a write is refused with -1 instead of
 * faulting in ring 0, and there is nothing for SMAP to be switched off for.  `current_as()` is the space of whoever made the
 * system call.
 */
int
copy_from_user(void *dst, uint64_t user_src, uint64_t n)
{
	return uas_copy(current_as(), user_src, dst, n, 0);
}

int
copy_to_user(uint64_t user_dst, const void *src, uint64_t n)
{
	return uas_copy(current_as(), user_dst, (void *)(uintptr_t)src, n, 1);
}

/* Read (write = 0) or write (write = 1) `n` bytes at `va` in another address space, page by page through its tables.
 * Every page must be present, user-accessible and, for a write, writable: the kernel never copies where the owner could not. */
int
uas_copy(struct uas *as, uint64_t va, void *buf, uint64_t n, int write)
{
	uint8_t *b = buf;

	if (!user_range_ok(va, n))
		return -1;
	while (n > 0) {
		uint64_t pte = uas_pte(as, va & ~0xFFFULL), off = va & 0xFFF, chunk = 4096 - off;
		uint8_t *p;

		if (!(pte & P) || !(pte & U) || (write && !(pte & W)))
			return -1;
		if (chunk > n)
			chunk = n;
		p = (uint8_t *)p2v((pte & ADDR) + off);
		for (uint64_t i = 0; i < chunk; i++) {
			if (write)
				p[i] = b[i];
			else
				b[i] = p[i];
		}
		b += chunk;
		va += chunk;
		n -= chunk;
	}
	return 0;
}
