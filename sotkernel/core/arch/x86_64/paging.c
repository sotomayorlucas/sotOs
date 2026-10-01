/*
 * paging.c -- identity-mapped kernel tables built from the linker's section symbols:
 *   image .text = R+X, .rodata = R, .data/.bss = R+W+NX;  other RAM = R+W+NX;  everything else absent.
 * No mapping is ever writable and executable.  wx_audit() walks the live tables to prove it, and it is
 * run against the boot tables too (which do violate W^X) so the auditor is known to be able to fail.
 */
#include <stdint.h>

#include "cpu.h"
#include "mem.h"
#include "memmap.h"
#include "paging.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define P	(1ULL << 0)
#define W	(1ULL << 1)
#define PS	(1ULL << 7)
#define NX	(1ULL << 63)
#define ADDR_MASK	0x000FFFFFFFFFF000ULL
#define PAGE_SZ		4096ULL
#define HUGE_SZ		(2ULL << 20)

extern char __text_start[], __text_end[], __rodata_start[], __rodata_end[], __data_start[], __data_end[];

static uint64_t
walk_level(const uint64_t *tab, unsigned level, uint64_t eff_w, uint64_t eff_nx, struct wx_report *r)
{
	uint64_t bad = 0;

	for (unsigned i = 0; i < 512; i++) {
		uint64_t e = tab[i];
		uint64_t w = eff_w & ((e & W) != 0), nx = eff_nx | ((e & NX) != 0);

		if (!(e & P))
			continue;
		if (level == 1 || (e & PS)) {			/* leaf: a 4 KiB, 2 MiB or 1 GiB page */
			r->leaves++;
			if (w && !nx) {
				r->writable_exec++;
				bad++;
			}
		} else {
			bad += walk_level(p2v(e & ADDR_MASK), level - 1, w, nx, r);
		}
	}
	return bad;
}

void
wx_audit(uint64_t cr3, struct wx_report *r)
{
	r->leaves = 0;
	r->writable_exec = 0;
	(void)walk_level(p2v(cr3 & ADDR_MASK), 4, 1, 0, r);
}

static uint64_t *
table_below(uint64_t *tab, unsigned idx)
{
	if (!(tab[idx] & P)) {
		uint64_t *t = boot_alloc(PAGE_SZ, PAGE_SZ);

		tab[idx] = v2p(t) | P | W;		/* upper levels grant; the leaf decides */
	}
	KASSERT(!(tab[idx] & PS));
	return p2v(tab[idx] & ADDR_MASK);
}

/* Map the page (or 2 MiB page) at virtual address `va` to physical `pa`. */
static void
map_page(uint64_t *pml4, uint64_t va, uint64_t pa, uint64_t flags, uint64_t huge)
{
	uint64_t *pdpt = table_below(pml4, (va >> 39) & 511);
	uint64_t *pd = table_below(pdpt, (va >> 30) & 511);

	if (huge) {
		KASSERT(!(pd[(va >> 21) & 511] & P));
		pd[(va >> 21) & 511] = pa | flags | P | PS;
	} else {
		uint64_t *pt = table_below(pd, (va >> 21) & 511);

		KASSERT(!(pt[(va >> 12) & 511] & P));
		pt[(va >> 12) & 511] = pa | flags | P;
	}
}

/* what an image page must be, by section */
static uint64_t
image_flags(uint64_t va)
{
	if (va >= (uint64_t)__text_start && va < (uint64_t)__text_end)
#ifdef SELFTEST_WX_BUG
		return W;				/* deliberately wrong: .text writable AND executable */
#else
		return 0;				/* R+X */
#endif
	if (va >= (uint64_t)__rodata_start && va < (uint64_t)__rodata_end)
		return NX;				/* R */
	return W | NX;					/* .data, .bss, and the page tables' own RAM */
}

void
paging_init(void)
{
	uint64_t *pml4 = boot_alloc(PAGE_SZ, PAGE_SZ);
	uint64_t img_va = (uint64_t)__text_start, img_end = ((uint64_t)__data_end + PAGE_SZ - 1) & ~(PAGE_SZ - 1);
	uint64_t img_lo = v2p(__text_start), img_hi = img_lo + (img_end - img_va);

	/* the kernel image, at its own addresses, each section with its own permissions */
	for (uint64_t va = img_va; va < img_end; va += PAGE_SZ)
		map_page(pml4, va, va - KERNEL_VMA, image_flags(va), 0);

	/* all RAM at PHYS_MAP, writable and never executable -- except the image's own pages, which have exactly one mapping */
	for (unsigned i = 0; i < memmap_n; i++) {
		uint64_t lo, hi;

		if (memmap[i].type != MEM_RAM)
			continue;
		lo = (memmap[i].base + PAGE_SZ - 1) & ~(PAGE_SZ - 1);
		hi = (memmap[i].base + memmap[i].size) & ~(PAGE_SZ - 1);
		if (lo < 0x100000)
			lo = 0x100000;			/* the first MiB stays unmapped: null and real-mode leftovers */
		for (uint64_t pa = lo; pa < hi; ) {
			uint64_t next = pa + PAGE_SZ;
			int in_image = pa < img_hi && next > img_lo;

			if (in_image) {
				pa = next;
				continue;
			}
			if ((pa & (HUGE_SZ - 1)) == 0 && pa + HUGE_SZ <= hi && !(pa < img_hi && pa + HUGE_SZ > img_lo)) {
				map_page(pml4, PHYS_MAP + pa, pa, W | NX, 1);
				pa += HUGE_SZ;
				continue;
			}
			map_page(pml4, PHYS_MAP + pa, pa, W | NX, 0);
			pa = next;
		}
	}
	write_cr3(v2p(pml4));
}

/* A range of device memory (a framebuffer, maybe above 4 GiB) in the direct map, uncached; returns the virtual address of `phys`. */
void *
paging_map_mmio_range(uint64_t phys, uint64_t bytes)
{
	uint64_t *pml4 = p2v(read_cr3() & ADDR_MASK);
	uint64_t lo = phys & ~(PAGE_SZ - 1), hi = (phys + bytes + PAGE_SZ - 1) & ~(PAGE_SZ - 1);

	KASSERT(hi > lo && hi < (1ULL << 46));
	for (uint64_t pa = lo; pa < hi; pa += PAGE_SZ) {
		uint64_t va = PHYS_MAP + pa;
		uint64_t *pdpt = table_below(pml4, (va >> 39) & 511);
		uint64_t *pd = table_below(pdpt, (va >> 30) & 511);
		uint64_t *pt = table_below(pd, (va >> 21) & 511);

		if (!(pt[(va >> 12) & 511] & P))
			pt[(va >> 12) & 511] = pa | P | W | NX | (1ULL << 4) | (1ULL << 3);	/* PCD | PWT */
	}
	return (void *)(PHYS_MAP + phys);
}

/* One uncached, supervisor, NX page of device memory in the direct map; returns its virtual address.  The tables are shared by
 * every address space (they share the upper half). */
void *
paging_map_mmio(uint64_t phys)
{
	uint64_t *pml4 = p2v(read_cr3() & ADDR_MASK);
	uint64_t va = PHYS_MAP + phys;
	uint64_t *pdpt = table_below(pml4, (va >> 39) & 511);
	uint64_t *pd = table_below(pdpt, (va >> 30) & 511);
	uint64_t *pt = table_below(pd, (va >> 21) & 511);

	KASSERT((phys & 0xFFF) == 0 && phys < 0x100000000ULL);
	if (!(pt[(va >> 12) & 511] & P))
		pt[(va >> 12) & 511] = phys | P | W | NX | (1ULL << 4) | (1ULL << 3);	/* PCD | PWT */
	return (void *)va;
}
