#include <stdint.h>

#include "apic.h"
#include "cpu.h"
#include "../../kprintf.h"

#define MSR_X2APIC_EOI	0x80B
#define MSR_X2APIC_SVR	0x80F
#define MSR_X2APIC_ICR	0x830

int
x2apic_init(void)
{
	uint32_t r[4];

	uint64_t base;

	cpuid(1, 0, r);
	if (!(r[2] & (1u << 21))) {
		kprintf("apic: this CPU has no x2APIC (CPUID.1:ECX[21] = 0): the kernel needs it, stopping\n");
		return -1;
	}
	base = rdmsr(MSR_APIC_BASE);
	if (!(base & (1ULL << 11)))		/* the SDM does not allow going from "APIC disabled" straight to x2APIC mode: enable first */
		wrmsr(MSR_APIC_BASE, base | (1ULL << 11));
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

/*
 * The legacy 8259 PICs power up mapped over vectors 8..15 -- on top of the CPU exceptions -- and the PIT
 * (IRQ0) is already ticking.  With the x2APIC in charge we remap them out of the way (0x20..0x2F) and mask
 * every line; otherwise the first `sti` delivers "vector 8" and the IDT reads it as a double fault.
 */
void
pic_disable(void)
{
	outb(0x20, 0x11); outb(0xA0, 0x11);		/* ICW1: init, ICW4 needed */
	outb(0x21, 0x20); outb(0xA1, 0x28);		/* ICW2: vector offsets */
	outb(0x21, 0x04); outb(0xA1, 0x02);		/* ICW3: cascade */
	outb(0x21, 0x01); outb(0xA1, 0x01);		/* ICW4: 8086 mode */
	outb(0x21, 0xFF); outb(0xA1, 0xFF);		/* mask everything */
}
