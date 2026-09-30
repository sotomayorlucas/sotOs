/*
 * mem.h -- the kernel's address space.  The kernel image is linked in the top 2 GiB (KERNEL_VMA), all of RAM is mapped at
 * PHYS_MAP (the direct map), and the whole lower half is the user's: a Linux binary linked at 0x400000 finds its own address
 * free.  "Physical" and "virtual" are different numbers from here on: page-table entries hold physical addresses, the
 * kernel dereferences the virtual ones.
 */
#ifndef SOTK_MEM_H
#define SOTK_MEM_H

#include <stdint.h>

#define PHYS_MAP	0xFFFF800000000000ULL		/* virtual = physical + PHYS_MAP, for RAM the kernel uses */
#define KERNEL_VMA	0xFFFFFFFF80000000ULL		/* the image: virtual = physical + KERNEL_VMA */

static inline void *p2v(uint64_t pa) { return (void *)(pa + PHYS_MAP); }

/* Physical address of a kernel virtual address (image or direct map). */
static inline uint64_t
v2p(const void *p)
{
	uint64_t v = (uint64_t)p;

	return v >= KERNEL_VMA ? v - KERNEL_VMA : v - PHYS_MAP;
}

/* For code that is handed either (a page-table entry wants physical, callers pass what boot_alloc returned): a value below
 * the direct map is already physical. */
static inline uint64_t
any2p(uint64_t x)
{
	return x < PHYS_MAP ? x : (x >= KERNEL_VMA ? x - KERNEL_VMA : x - PHYS_MAP);
}

#endif /* SOTK_MEM_H */
