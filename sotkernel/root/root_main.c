/*
 * root_main.c -- the first user program: the smallest possible root task.  It proves the whole boot path works:
 * the kernel found the module, loaded it as an ELF with W^X segments, gave it a stack and a boot-info page, and
 * jumped to ring 3.  Later this is where orch starts.
 */
#include <sot.h>

void
_start_c(const struct sot_bootinfo *bi)
{
	uint64_t ram = 0;

	if (bi->magic != SOT_BOOTINFO_MAGIC || bi->version != SOT_BOOTINFO_VERSION) {
		sot_puts("root: BAD BOOTINFO\n");
		sot_exit(1);
	}
	for (uint32_t i = 0; i < bi->nregions; i++)
		if (bi->regions[i].type == 1)
			ram += bi->regions[i].size;
	sot_puts("root: hello from the root task; ");
	sot_puthex(ram >> 20);
	sot_puts(" MiB of RAM handed over in ");
	sot_puthex(bi->nregions);
	sot_puts(" region(s), ");
	sot_puthex(bi->ncpu);
	sot_puts(" CPU(s)\n");
	sot_exit(0);
}
