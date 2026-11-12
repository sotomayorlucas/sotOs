/* memmap.h -- the physical memory map handed over by the boot protocol (PVH). */
#ifndef SOTK_MEMMAP_H
#define SOTK_MEMMAP_H

#include <stdint.h>

#define MEMMAP_MAX	128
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

/* What the loader told us besides memory: the kernel command line and, on machines without a serial port, a framebuffer. */
struct fb_info {
	uint64_t	addr;
	uint32_t	pitch, width, height, bpp;
	int		valid;
};
/* RAM that is neither the kernel image nor a boot module, as ranges: the boot allocator takes its heap from one of them and the root task is
 * given the rest.  (On a PC the loader may put the modules right after the kernel, so "the end of the region" is not the heap's end.) */
#define FREEMAP_MAX	(MEMMAP_MAX * 3)
extern struct mem_region freemap[FREEMAP_MAX];
extern unsigned freemap_n, freemap_heap;
void	freemap_build(uint64_t kernel_end);
extern struct fb_info fbinfo;
extern char boot_cmdline[128];
extern uint32_t boot_proto_kernel;	/* 1 = PVH (QEMU, Xen), 2 = Multiboot2 (GRUB on real hardware) */

int	memmap_parse(uint64_t start_info, uint32_t proto);	/* 0 = ok; copies everything it needs into kernel memory */
void	memmap_print(void);

#endif /* SOTK_MEMMAP_H */
