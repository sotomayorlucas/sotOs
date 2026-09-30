#include <stdint.h>

#include "apic.h"
#include "cpu.h"

#define MSR_X2APIC_EOI	0x80B
#define MSR_X2APIC_SVR	0x80F
#define MSR_X2APIC_ICR	0x830

int
x2apic_init(void)
{
	uint32_t r[4];

	cpuid(1, 0, r);
	if (!(r[2] & (1u << 21)))
		return -1;
	wrmsr(MSR_APIC_BASE, rdmsr(MSR_APIC_BASE) | (1ULL << 11) | (1ULL << 10));	/* enable + x2APIC mode */
	wrmsr(MSR_X2APIC_SVR, 0x1FF);		/* software enable, spurious vector 0xFF */
	return 0;
}

/* The x2APIC ID from CPUID leaf 0xB: readable BEFORE this CPU has enabled its APIC (an AP starts with it off,
 * and rdmsr 0x802 would #GP). */
uint32_t
apic_id(void)
{
	uint32_t r[4];

	cpuid(0xB, 0, r);
	return r[3];
}

void
apic_ipi(uint32_t dest, uint32_t icr_low)
{
	wrmsr(MSR_X2APIC_ICR, ((uint64_t)dest << 32) | icr_low);
}

void
apic_eoi(void)
{
	wrmsr(MSR_X2APIC_EOI, 0);
}
