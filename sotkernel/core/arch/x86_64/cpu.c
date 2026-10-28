/* cpu.c -- per-CPU protections that every processor must turn on identically. */
#include <stdint.h>

#include "cpu.h"
#include "portal.h"

int pcid_enabled;
int fsgsbase_enabled;

void
cpu_enable_protections(void)
{
	uint32_t r7[4] = { 0, 0, 0, 0 }, m[4];
	uint64_t cr4 = read_cr4();

	cpuid(0, 0, m);
	if (m[0] >= 7)
		cpuid(7, 0, r7);
	if (r7[1] & (1u << 7))
		cr4 |= CR4_SMEP;
	if (r7[1] & (1u << 20))
		cr4 |= CR4_SMAP;
	if (r7[2] & (1u << 2))
		cr4 |= CR4_UMIP;
	if (r7[1] & 1u) {
		cr4 |= 1ULL << 16;		/* FSGSBASE: user code sets its own TLS pointer (wrfsbase); the scheduler keeps it per thread */
		fsgsbase_enabled = 1;
	}
	cpuid(1, 0, m);
	if ((m[2] & (1u << 17)) && !(cr4 & CR4_PCIDE)) {
		cr4 |= CR4_PCIDE;		/* needs CR3[11:0] == 0, true for the kernel's tables */
		pcid_enabled = 1;
	}
	cr4 |= (1ULL << 9) | (1ULL << 10);	/* OSFXSR | OSXMMEXCPT: user code may use SSE (the kernel itself never does) */
	spec_cpu_init();			/* K5: enhanced IBRS on, on every CPU that has it */
	write_cr4(cr4);
	{
		uint64_t cr0 = read_cr0();

		cr0 &= ~(1ULL << 2);		/* EM off: no emulation */
		cr0 |= 1ULL << 1;		/* MP on */
		__asm__ volatile("mov %0, %%cr0" :: "r"(cr0));
		__asm__ volatile("fninit");
	}
}
