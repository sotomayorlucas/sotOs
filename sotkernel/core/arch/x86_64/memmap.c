/* memmap.c -- parse struct hvm_start_info (Xen PVH boot protocol) into a fixed table. */
#include <stdint.h>

#include "memmap.h"
#include "../../kprintf.h"

struct hvm_start_info {
	uint32_t magic;			/* 0x336ec578 */
	uint32_t version;
	uint32_t flags;
	uint32_t nr_modules;
	uint64_t modlist_paddr;
	uint64_t cmdline_paddr;
	uint64_t rsdp_paddr;
	uint64_t memmap_paddr;		/* version >= 1 */
	uint32_t memmap_entries;
	uint32_t reserved;
} __attribute__((packed));

struct hvm_memmap_entry {
	uint64_t addr;
	uint64_t size;
	uint32_t type;
	uint32_t reserved;
} __attribute__((packed));

#define HVM_MAGIC	0x336ec578u

struct boot_module modules[MODULES_MAX];
unsigned nmodules;
struct mem_region memmap[MEMMAP_MAX];
unsigned memmap_n;
uint64_t rsdp_hint;			/* hvm_start_info.rsdp_paddr, 0 if the loader gave none */
struct fb_info fbinfo;
char boot_cmdline[128];
uint32_t boot_proto_kernel;
static uint8_t rsdp_copy[36] __attribute__((aligned(16)));	/* Multiboot2 hands over a copy of the RSDP inside its (reusable) info block */

/* Multiboot2 boot information: a size, then 8-aligned tags {type, size, ...} up to type 0. */
struct mb2_tag { uint32_t type, size; };

static int
memmap_parse_mb2(uint64_t info)
{
	const uint8_t *p = (const uint8_t *)info;
	uint32_t total = *(const uint32_t *)p;
	uint64_t off = 8;

	while (off + sizeof(struct mb2_tag) <= total) {
		const struct mb2_tag *t = (const struct mb2_tag *)(p + off);

		if (t->type == 0)
			break;
		if (t->type == 6 && t->size >= 16) {			/* memory map: entry_size, entry_version, entries */
			uint32_t esz = *(const uint32_t *)(p + off + 8);
			const uint8_t *e = p + off + 16;

			for (uint32_t n = (t->size - 16) / (esz ? esz : 24); n > 0 && memmap_n < MEMMAP_MAX; n--, e += esz) {
				memmap[memmap_n].base = *(const uint64_t *)e;
				memmap[memmap_n].size = *(const uint64_t *)(e + 8);
				memmap[memmap_n].type = *(const uint32_t *)(e + 16);
				memmap_n++;
			}
		} else if (t->type == 3 && t->size >= 16 && nmodules < MODULES_MAX) {	/* module: start, end, string */
			uint32_t lo = *(const uint32_t *)(p + off + 8), hi = *(const uint32_t *)(p + off + 12);

			modules[nmodules++] = (struct boot_module){ lo, hi - lo };
		} else if (t->type == 1) {				/* command line */
			unsigned n = 0;

			for (; n < sizeof boot_cmdline - 1 && n + 8 < t->size && p[off + 8 + n] != 0; n++)
				boot_cmdline[n] = (char)p[off + 8 + n];
			boot_cmdline[n] = 0;
		} else if ((t->type == 14 || t->type == 15) && t->size >= 8 + 20) {	/* ACPI RSDP, old / new: a copy of the table */
			unsigned n = t->size - 8 < sizeof rsdp_copy ? t->size - 8 : (unsigned)sizeof rsdp_copy;

			for (unsigned i = 0; i < n; i++)
				rsdp_copy[i] = p[off + 8 + i];
			rsdp_hint = (uint64_t)rsdp_copy;
		} else if (t->type == 8 && t->size >= 8 + 22) {		/* framebuffer: addr, pitch, width, height, bpp, type */
			fbinfo.addr = *(const uint64_t *)(p + off + 8);
			fbinfo.pitch = *(const uint32_t *)(p + off + 16);
			fbinfo.width = *(const uint32_t *)(p + off + 20);
			fbinfo.height = *(const uint32_t *)(p + off + 24);
			fbinfo.bpp = p[off + 28];
			fbinfo.valid = p[off + 29] == 1 && fbinfo.bpp == 32 && fbinfo.width != 0 && fbinfo.height != 0 && fbinfo.pitch >= fbinfo.width * 4;
		}
		off += (t->size + 7) & ~7ULL;
	}
	return memmap_n == 0 ? -1 : 0;
}

int
memmap_parse(uint64_t start_info, uint32_t proto)
{
	const struct hvm_start_info *si = (const struct hvm_start_info *)start_info;
	const struct hvm_memmap_entry *e;

	boot_proto_kernel = proto;
	if (proto == 2)
		return memmap_parse_mb2(start_info);

	if (si->magic != HVM_MAGIC || si->version < 1 || si->memmap_paddr == 0)
		return -1;
	if (si->memmap_entries == 0 || si->memmap_entries > MEMMAP_MAX)
		return -1;
	e = (const struct hvm_memmap_entry *)si->memmap_paddr;
	for (unsigned i = 0; i < si->memmap_entries; i++) {
		memmap[i].base = e[i].addr;
		memmap[i].size = e[i].size;
		memmap[i].type = e[i].type;
	}
	memmap_n = si->memmap_entries;
	rsdp_hint = si->rsdp_paddr;
	if (si->cmdline_paddr != 0 && si->cmdline_paddr < 0x100000000ULL) {	/* QEMU -append: the boot identity map reaches it */
		const char *c = (const char *)si->cmdline_paddr;
		unsigned n = 0;

		for (; n < sizeof boot_cmdline - 1 && c[n] != 0; n++)
			boot_cmdline[n] = c[n];
		boot_cmdline[n] = 0;
	}
	if (si->nr_modules > 0 && si->modlist_paddr != 0) {
		const struct { uint64_t paddr, size, cmdline, reserved; } *m = (const void *)si->modlist_paddr;

		for (unsigned i = 0; i < si->nr_modules && nmodules < MODULES_MAX; i++)
			modules[nmodules++] = (struct boot_module){ m[i].paddr, m[i].size };
	}
	return 0;
}

void
memmap_print(void)
{
	for (unsigned i = 0; i < memmap_n; i++)
		kprintf("  memmap[%u] %lx..%lx %s\n", i, memmap[i].base, memmap[i].base + memmap[i].size,
		    memmap[i].type == MEM_RAM ? "RAM" : "reserved");
}

struct mem_region freemap[FREEMAP_MAX];
unsigned freemap_n, freemap_heap;

static void
freemap_cut(uint64_t lo, uint64_t hi)
{
	for (unsigned i = 0; i < freemap_n; i++) {
		uint64_t b = freemap[i].base, e = b + freemap[i].size;

		if (hi <= b || lo >= e)
			continue;
		if (lo > b && hi < e && freemap_n < FREEMAP_MAX) {		/* a hole in the middle: two ranges */
			freemap[freemap_n++] = (struct mem_region){ hi, e - hi, MEM_RAM };
			freemap[i].size = lo - b;
		} else if (lo > b) {
			freemap[i].size = lo - b;
		} else if (hi < e) {
			freemap[i].base = hi;
			freemap[i].size = e - hi;
		} else {
			freemap[i].size = 0;
		}
	}
}

#define BOOT_MAP_END	0x100000000ULL
#ifdef MUT_HEAP_ABOVE_4G
#define HEAP_OK(i)	1
#else
#define HEAP_OK(i)	(freemap[i].base + freemap[i].size <= BOOT_MAP_END)
#endif

/* Free RAM = the memory map's RAM above 1 MiB, minus the kernel image (1 MiB .. kernel_end) and the boot modules; then pick the heap: the
 * range that starts at the end of the kernel image if it is big enough for the object pool (what QEMU's layout gives), else the largest. */
void
freemap_build(uint64_t kernel_end)
{
	uint64_t need = (uint64_t)MEM_PAGES * 4096 + (4ULL << 20), best = 0;

	freemap_n = 0;
	for (unsigned i = 0; i < memmap_n; i++) {
		uint64_t b = memmap[i].base, e = b + memmap[i].size;

		if (memmap[i].type != MEM_RAM || e <= 0x100000)
			continue;
		if (b < 0x100000)
			b = 0x100000;
		if (freemap_n < FREEMAP_MAX)
			freemap[freemap_n++] = (struct mem_region){ b, e - b, MEM_RAM };
	}
	freemap_cut(0x100000, kernel_end);
	for (unsigned i = 0; i < nmodules; i++)
		freemap_cut(modules[i].base & ~4095ULL, (modules[i].base + modules[i].size + 4095) & ~4095ULL);
	/* The heap is used before the kernel's own page tables exist, through the boot map, which ends at 4 GiB: it must lie below that.
	 * On a machine with more RAM than that the largest range is the one above, and choosing it was a page fault on the first
	 * allocation (seen on a real machine as a black screen: its framebuffer is up there too).  A range across the line is split. */
#ifndef MUT_HEAP_ABOVE_4G
	for (unsigned i = 0, n = freemap_n; i < n; i++) {
		uint64_t b = freemap[i].base, e = b + freemap[i].size;

		if (b < BOOT_MAP_END && e > BOOT_MAP_END && freemap_n < FREEMAP_MAX) {
			freemap[freemap_n++] = (struct mem_region){ BOOT_MAP_END, e - BOOT_MAP_END, MEM_RAM };
			freemap[i].size = BOOT_MAP_END - b;
		}
	}
#endif
	freemap_heap = FREEMAP_MAX;
	for (unsigned i = 0; i < freemap_n; i++)
		if (freemap[i].size >= need && freemap[i].base == kernel_end && HEAP_OK(i))
			freemap_heap = i;
	if (freemap_heap == FREEMAP_MAX)
		for (unsigned i = 0; i < freemap_n; i++)
			if (freemap[i].size > best && HEAP_OK(i)) {
				best = freemap[i].size;
				freemap_heap = i;
			}
}
