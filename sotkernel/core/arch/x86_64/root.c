/*
 * root.c -- load the first user program.  The boot module is an ELF64 executable; it is untrusted input, so
 * every offset, size and address in it is checked before it is used, no segment may be writable AND
 * executable, and nothing may be mapped outside the user half or over anything else.
 */
#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

#include "cpu.h"
#include "mem.h"
#include "memmap.h"
#include "objs.h"
#include "percpu.h"
#include "portal.h"
#include "sched.h"
#include "smp.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"
#include "../../overflow.h"
#include "../../kern.h"

extern uint64_t tsc_hz;

struct elf64_ehdr {
	uint8_t ident[16];
	uint16_t type, machine;
	uint32_t version;
	uint64_t entry, phoff, shoff;
	uint32_t flags;
	uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
} __attribute__((packed));

struct elf64_phdr {
	uint32_t type, flags;
	uint64_t offset, vaddr, paddr, filesz, memsz, align;
} __attribute__((packed));

#define PT_LOAD	1
#define PF_X	1
#define PF_W	2
#define PF_R	4
#define MAX_SEGS 16

/* 0 on success.  Fills *entry. */
static int
elf_load_user(const uint8_t *img, uint64_t len, struct uas *as, uint64_t *entry)
{
	const struct elf64_ehdr *eh = (const void *)img;
	uint64_t seg_lo[MAX_SEGS], seg_hi[MAX_SEGS], phend;
	unsigned nseg = 0;

	if (len < sizeof(*eh) || img[0] != 0x7F || img[1] != 'E' || img[2] != 'L' || img[3] != 'F' ||
	    img[4] != 2 || img[5] != 1 || eh->type != 2 || eh->machine != 62 || eh->phentsize != sizeof(struct elf64_phdr) ||
	    eh->phnum == 0 || eh->phnum > 32)
		return -1;
	if (ck_mul(eh->phnum, sizeof(struct elf64_phdr), &phend) || ck_add(eh->phoff, phend, &phend) || phend > len)
		return -1;
	for (unsigned i = 0; i < eh->phnum; i++) {
		const struct elf64_phdr *ph = (const void *)(img + eh->phoff + i * sizeof(*ph));
		uint64_t lo, hi, foff_end, npages;
		unsigned prot = 0;

		if (ph->type != PT_LOAD || ph->memsz == 0)
			continue;
		if (nseg == MAX_SEGS || ph->filesz > ph->memsz || ck_add(ph->offset, ph->filesz, &foff_end) || foff_end > len)
			return -1;
		lo = ph->vaddr & ~4095ULL;
		if (ck_add(ph->vaddr, ph->memsz, &hi) || ck_align_up(hi, 4096, &hi) || !user_range_ok(lo, hi - lo))
			return -1;				/* outside [USER_BASE, USER_TOP], or the sum overflows */
		if ((ph->flags & PF_W) && (ph->flags & PF_X))
			return -1;				/* W^X: refuse the image, do not map it */
		if (ph->flags & PF_R)
			prot |= UP_R;
		if (ph->flags & PF_W)
			prot |= UP_W | UP_R;
		if (ph->flags & PF_X)
			prot |= UP_X | UP_R;
		if (prot == 0)
			return -1;
		for (unsigned k = 0; k < nseg; k++)
			if (lo < seg_hi[k] && seg_lo[k] < hi)
				return -1;			/* overlaps an earlier segment */
		seg_lo[nseg] = lo;
		seg_hi[nseg++] = hi;

		npages = (hi - lo) / 4096;
		for (uint64_t p = 0; p < npages; p++) {
			uint8_t *page = boot_alloc(4096, 4096);		/* zeroed: .bss and the padding are free */
			uint64_t va = lo + p * 4096;

			for (uint64_t b = 0; b < 4096; b++) {		/* copy the part of the file that lands in this page */
				uint64_t addr = va + b;

				if (addr >= ph->vaddr && addr - ph->vaddr < ph->filesz)
					page[b] = img[ph->offset + (addr - ph->vaddr)];
			}
			uas_map(as, va, (uint64_t)page, prot);
		}
	}
	if (nseg == 0)
		return -1;
	{
		int ok = 0;

		for (unsigned k = 0; k < nseg; k++)		/* the entry point must be inside a loaded segment */
			if (eh->entry >= seg_lo[k] && eh->entry < seg_hi[k])
				ok = 1;
		if (!ok || !user_range_ok(eh->entry, 1))
			return -1;
	}
	*entry = eh->entry;
	return 0;
}

void
root_run(uint64_t ram_top)
{
	static struct uas root_as;
	struct sot_bootinfo *bi;
	struct tcb *t;
	uint64_t entry;
	uint8_t *stack;

	KASSERT(nmodules > 0);
	obj_boot();						/* the object pool comes out of RAM before the root task is told what RAM is left */
	uas_init(&root_as);
	if (elf_load_user(p2v(modules[0].base), modules[0].size, &root_as, &entry) != 0) {
		kprintf("root: the boot module is not a loadable ELF64 executable: refused\n");
		return;
	}
	stack = boot_alloc(SOT_ROOT_STACK_PAGES * 4096, 4096);
	for (unsigned i = 0; i < SOT_ROOT_STACK_PAGES; i++)
		uas_map(&root_as, SOT_ROOT_STACK_TOP - (SOT_ROOT_STACK_PAGES - i) * 4096ULL, (uint64_t)stack + i * 4096ULL,
		    UP_R | UP_W);

	bi = boot_alloc(4096, 4096);
	bi->magic = SOT_BOOTINFO_MAGIC;
	bi->version = SOT_BOOTINFO_VERSION;
	bi->ncpu = cpus_online;
	bi->tsc_hz = tsc_hz;
	bi->pool_paddr = obj_phys();
	bi->pool_pages = MEM_PAGES;
	bi->root_slots = obj_root_cspace()->n;
	for (unsigned i = 0; i < freemap_n && bi->nregions < SOT_MAX_REGIONS; i++) {
		uint64_t base = freemap[i].base, end = base + freemap[i].size;

		if (i == freemap_heap && base <= bootalloc_mark() && bootalloc_mark() < end)
			base = bootalloc_mark();		/* what the kernel already used is not the root task's */
		if (i == freemap_heap)
			end = ram_top;				/* nor is the end of the heap range */
		if (end > base)
			bi->regions[bi->nregions++] = (struct sot_region){ base, end - base, 1, 0 };
	}
	uas_map(&root_as, SOT_BOOTINFO_VA, (uint64_t)bi, UP_R);

	sched_init_once();
	sched_start_timer();
	t = thread_create_user(&root_as, entry, SOT_ROOT_STACK_TOP - 8, 20);
	KASSERT(t != NULL);
	t->cs = obj_root_cspace();
	t->saved->rdi = SOT_BOOTINFO_VA;			/* argument 0: the boot info */
	kprintf("root: module %lx (%lu bytes) loaded, entry %lx, starting\n", modules[0].base, modules[0].size, entry);
#ifdef ROOT_WAIT_FOREVER		/* production: the root task is the system, the kernel outlives it */
	sched_wait_all_user();
	kprintf("root: exited\n");
#else
	if (!sched_wait_all_user_until(5000))
		kprintf("root: still running after 5 s (a long-lived root is fine; this test image exits at once)\n");
	else
		kprintf("root: exited\n");
#endif
	kprintf("spec: %lu switches away from a guest fenced (IBPB on guest exit %s, eIBRS %s)\n", guest_exits_fenced,
	    guest_exit_ibpb ? "on" : "off", eibrs_on ? "on" : "not offered by this CPU");
#ifdef SOTK_VMX
	{
		void vmx_vm_report(void);

		vmx_vm_report();
	}
#endif
	sched_active = 0;
	wrmsr(0x832, 1u << 16);
}
