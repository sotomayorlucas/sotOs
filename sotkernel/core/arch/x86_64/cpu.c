/* cpu.c -- per-CPU protections that every processor must turn on identically. */
#include <stdint.h>

#include "cpu.h"

int pcid_enabled;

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
	cpuid(1, 0, m);
	if ((m[2] & (1u << 17)) && !(cr4 & CR4_PCIDE)) {
		cr4 |= CR4_PCIDE;		/* needs CR3[11:0] == 0, true for the kernel's tables */
		pcid_enabled = 1;
	}
	write_cr4(cr4);
}
