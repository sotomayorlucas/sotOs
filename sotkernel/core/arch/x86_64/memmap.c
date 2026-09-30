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

int
memmap_parse(uint64_t start_info)
{
	const struct hvm_start_info *si = (const struct hvm_start_info *)start_info;
	const struct hvm_memmap_entry *e;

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
