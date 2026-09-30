/*
 * uspace.c -- user page tables.  The kernel half is PML4[0] copied from the kernel's own tables (entries
 * without the U bit, so ring 3 cannot touch any of it); user mappings live in the other slots and carry the
 * U bit at every level.  Table pages come from boot_alloc: F5 runs before the allocator freezes; the retype
 * based allocation of page tables belongs to F4.
 */
#include <stdint.h>

#include "cpu.h"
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

void
uas_init(struct uas *as)
{
	static uint16_t next_pcid = 1;			/* 0 is the kernel's */

	as->pml4 = boot_alloc(4096, 4096);
	as->pcid = next_pcid;
	next_pcid = (uint16_t)(next_pcid % 4095 + 1);	/* 1..4095: reused with a flush on first load */
	as->flushed = 0;
	as->pml4[0] = ((uint64_t *)kernel_cr3)[0];	/* the kernel, supervisor only */
}

static uint64_t *
next_table(uint64_t *tab, unsigned idx)
{
	if (!(tab[idx] & P))
		tab[idx] = (uint64_t)boot_alloc(4096, 4096) | P | W | U;	/* upper levels grant; the leaf decides */
	KASSERT(!(tab[idx] & (1ULL << 7)));
	return (uint64_t *)(tab[idx] & ADDR);
}

void
uas_map(struct uas *as, uint64_t va, uint64_t pa, unsigned prot)
{
	uint64_t *pdpt, *pd, *pt, e;

	KASSERT(!((prot & UP_W) && (prot & UP_X)));	/* W^X, always */
	KASSERT((prot & UP_R) != 0 && (va & 0xFFF) == 0 && (pa & 0xFFF) == 0);
	KASSERT(user_range_ok(va, 4096) && ((va >> 39) & 511) != 0);	/* never the kernel's PML4 slot */
	pdpt = next_table(as->pml4, (va >> 39) & 511);
	pd = next_table(pdpt, (va >> 30) & 511);
	pt = next_table(pd, (va >> 21) & 511);
	e = pa | P | U;
	if (prot & UP_W)
		e |= W;
	if (!(prot & UP_X))
		e |= NX;
	KASSERT(!(pt[(va >> 12) & 511] & P));
	pt[(va >> 12) & 511] = e;
}

uint64_t
uas_pte(const struct uas *as, uint64_t va)
{
	const uint64_t *tab = as->pml4;

	for (int shift = 39; shift >= 21; shift -= 9) {
		uint64_t e = tab[(va >> shift) & 511];

		if (!(e & P) || (e & (1ULL << 7)))
			return 0;
		tab = (const uint64_t *)(e & ADDR);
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
		tab = (uint64_t *)(e & ADDR);
	}
	tab[(va >> 12) & 511] = 0;
	/* Other PCIDs may cache it too, and this space may not be the one loaded: the next load of it must flush. */
	as->flushed = 0;
	__asm__ volatile("invlpg (%0)" :: "r"(va) : "memory");
	if ((read_cr3() & ADDR) == (uint64_t)as->pml4)
		uas_switch(as);				/* loaded now: reload with a flush (flushed == 0) */
}

uint64_t
uas_cr3(const struct uas *as)
{
	return (uint64_t)as->pml4;
}

/*
 * CR3 with PCID: bits 11:0 = the space's PCID, bit 63 = do NOT flush.  The first load of a PCID must flush,
 * because entries of an earlier, destroyed space that used the same PCID may still be in the TLB.
 */
void
uas_switch(struct uas *as)
{
	uint64_t v = (uint64_t)as->pml4;

	if (pcid_enabled) {
		v |= as->pcid;
		if (as->flushed)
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
	/* User space is [USER_BASE, USER_TOP].  The kernel is identity-mapped BELOW USER_BASE, in the same lower half:
	 * accepting any lower-half address would let a user pointer make the kernel copy kernel memory out (SMAP
	 * only stops the kernel reading USER pages; kernel pages are fair game for a supervisor-mode load). */
	return va >= USER_BASE && va <= USER_TOP && (len == 0 || end - 1 <= USER_TOP);
}

/* SMAP forbids the kernel to read user memory unless AC is set: stac/clac bracket the copy only. */
int
copy_from_user(void *dst, uint64_t user_src, uint64_t n)
{
	uint8_t *d = dst;
	const volatile uint8_t *s = (const volatile uint8_t *)user_src;
	int smap = (read_cr4() & CR4_SMAP) != 0;

	if (!user_range_ok(user_src, n))
		return -1;
	if (smap)
		__asm__ volatile(".byte 0x0f, 0x01, 0xcb" ::: "memory");	/* stac */
	for (uint64_t i = 0; i < n; i++)
		d[i] = s[i];
	if (smap)
		__asm__ volatile(".byte 0x0f, 0x01, 0xca" ::: "memory");	/* clac */
	return 0;
}

int
copy_to_user(uint64_t user_dst, const void *src, uint64_t n)
{
	const uint8_t *sp = src;
	volatile uint8_t *d = (volatile uint8_t *)user_dst;
	int smap = (read_cr4() & CR4_SMAP) != 0;

	if (!user_range_ok(user_dst, n))
		return -1;
	if (smap)
		__asm__ volatile(".byte 0x0f, 0x01, 0xcb" ::: "memory");	/* stac */
	for (uint64_t i = 0; i < n; i++)
		d[i] = sp[i];
	if (smap)
		__asm__ volatile(".byte 0x0f, 0x01, 0xca" ::: "memory");	/* clac */
	return 0;
}
