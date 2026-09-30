/* memmap.h -- the physical memory map handed over by the boot protocol (PVH). */
#ifndef SOTK_MEMMAP_H
#define SOTK_MEMMAP_H

#include <stdint.h>

#define MEMMAP_MAX	32
#define MEM_RAM		1

struct mem_region {
	uint64_t	base;
	uint64_t	size;
	uint32_t	type;		/* MEM_RAM = usable */
};

extern struct mem_region memmap[MEMMAP_MAX];
extern unsigned memmap_n;
extern uint64_t rsdp_hint;

#define MODULES_MAX	4
struct boot_module {
	uint64_t base;
	uint64_t size;
};
extern struct boot_module modules[MODULES_MAX];
extern unsigned nmodules;

int	memmap_parse(uint64_t start_info);	/* 0 = ok; copies the map into kernel memory */
void	memmap_print(void);

#endif /* SOTK_MEMMAP_H */
