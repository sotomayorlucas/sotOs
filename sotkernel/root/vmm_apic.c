/*
 * vmm_apic.c -- one local APIC (xAPIC mode, memory-mapped at 0xFEE00000) and one I/O APIC (0xFEC00000, 24 pins).
 *
 * One CPU, so "delivery" is only: set the vector's bit in the LAPIC's IRR.  What the LAPIC adds over the 8259 is priority (TPR, the
 * vector in service) and its own timer; the I/O APIC routes a device line to a vector, edge or level (a level pin stays asserted
 * until the guest's EOI).  The timer counts bus clocks of BUS_HZ, derived from the TSC.
 */
#include "vmm.h"


#define BUS_HZ		((uint64_t)SOT_VM_CRYSTAL_HZ)
#define L(o)		lreg[(o) >> 2]

static uint32_t lreg[0x400 >> 2];
static int timer_on;
uint32_t st_fire, st_eoi, st_pend, st_poll;
static uint64_t timer_next, timer_period;

static int
lapic_enabled(void)
{
	return (L(0xF0) & 0x100) != 0;
}

int apic_active(void) { return lapic_enabled(); }

/* Does the 8259's INTR line reach the CPU?  With the local APIC off, directly.  With it on, only through LINT0 programmed as ExtINT
 * (the "virtual wire" a BIOS sets up) and not masked. */
int
apic_extint_ok(void)
{
	return !lapic_enabled() || (!(L(0x350) & 0x10000) && ((L(0x350) >> 8) & 7) == 7);
}

void
apic_init(void)
{
	L(0x30) = 0x00050014;						/* version 0x14, six LVT entries */
	L(0xE0) = 0xFFFFFFFF;
	L(0xF0) = 0xFF;
	for (uint32_t o = 0x2F0; o <= 0x370; o += 0x10)
		L(o) = 0x10000;						/* every LVT entry masked */
}

static void
irr_set(unsigned v, int level)
{
	L(0x200 + (v / 32) * 16) |= 1u << (v % 32);
	if (level)
		L(0x180 + (v / 32) * 16) |= 1u << (v % 32);			/* TMR */
	else
		L(0x180 + (v / 32) * 16) &= ~(1u << (v % 32));
}

static int
highest(uint32_t base)
{
	for (int i = 7; i >= 0; i--) {
		uint32_t w = L(base + (uint32_t)i * 16);

		if (w)
			return i * 32 + 31 - __builtin_clz(w);
	}
	return -1;
}

void
apic_msi(unsigned vec)							/* a message-signalled interrupt: the vector goes straight to the IRR */
{
	irr_set(vec & 0xFF, 0);
}

int
apic_irr_cls(void)							/* 1 + the class of the highest vector waiting, 0 = none */
{
	int v = highest(0x200);

	return v < 0 ? 0 : (v >> 4) + 1;
}

int
apic_pending(void)
{
	int v, isr, ppr;

	if (!lapic_enabled())
		return -1;
	v = highest(0x200);
	if (v < 0)
		return -1;
	isr = highest(0x100);
	ppr = (int)(L(0x80) & 0xF0);
	if (isr >= 0 && (isr & 0xF0) > ppr)
		ppr = isr & 0xF0;
	return (v & 0xF0) > ppr ? v : -1;
}

void
apic_taken(int vec)
{
	L(0x200 + ((uint32_t)vec / 32) * 16) &= ~(1u << (vec % 32));
	L(0x100 + ((uint32_t)vec / 32) * 16) |= 1u << (vec % 32);
}

static uint32_t
timer_div(void)
{
	uint32_t d = (L(0x3E0) & 3) | ((L(0x3E0) & 8) >> 1);

	return d == 7 ? 1 : 1u << (d + 1);
}

/* bus clocks -> TSC ticks and back, without a 128-bit product (count * div reaches 2^39, tsc_hz is 2^32) */
static uint64_t
bus_to_tsc(uint64_t bus)
{
	return (bus / BUS_HZ) * tsc_hz + (bus % BUS_HZ) * tsc_hz / BUS_HZ;
}

static uint64_t
tsc_to_bus(uint64_t t)
{
	return (t / tsc_hz) * BUS_HZ + (t % tsc_hz) * BUS_HZ / tsc_hz;
}

static uint64_t
timer_ticks(uint32_t count)
{
	return bus_to_tsc((uint64_t)count * timer_div());
}

uint64_t
apic_deadline(void)
{
	return timer_on ? timer_next : 0;
}

void
apic_poll(void)
{
	uint64_t now;

	if (!timer_on)
		return;
	now = rdtsc();
	st_poll++;
	if (now < timer_next)
		return;
	st_fire++;
	if (!(L(0x320) & 0x10000))
		irr_set(L(0x320) & 0xFF, 0);
	if (((L(0x320) >> 17) & 3) == 1) {					/* periodic */
		timer_next += timer_period;
		if (timer_next < now)
			timer_next = now + timer_period;
	} else {
		timer_on = 0;
		L(0x390) = 0;
	}
}

uint32_t
lapic_read(uint32_t off)
{
	off &= 0xFF0;
#ifndef MUT_LAPIC_READ_NO_BOUND
	if (off >= sizeof(lreg))						/* the window is a page, the registers end at 0x400: the rest reads zero, not what follows lreg */
		return 0;
#endif
	if (off == 0x390) {							/* current count */
		uint64_t now = rdtsc();

		if (!timer_on || now >= timer_next)
			return 0;
		return (uint32_t)(tsc_to_bus(timer_next - now) / timer_div());
	}
	if (off == 0xA0) {							/* PPR */
		int isr = highest(0x100), ppr = (int)(L(0x80) & 0xF0);

		return isr >= 0 && (isr & 0xF0) > ppr ? (uint32_t)(isr & 0xF0) : (uint32_t)ppr;
	}
	return L(off);
}

void ioapic_eoi(unsigned vec);

void
lapic_write(uint32_t off, uint32_t v)
{
	off &= 0xFF0;

	switch (off) {
	case 0x20: L(0x20) = v & 0xFF000000u; break;
	case 0x80: L(0x80) = v & 0xFF; break;
	case 0xB0: {								/* EOI */
		int isr = highest(0x100);

		st_eoi++;
		if (isr >= 0) {
			L(0x100 + ((uint32_t)isr / 32) * 16) &= ~(1u << (isr % 32));
			if (L(0x180 + ((uint32_t)isr / 32) * 16) & (1u << (isr % 32)))
				ioapic_eoi((unsigned)isr);
		}
		break;
	}
	case 0xD0: L(0xD0) = v & 0xFF000000u; break;
	case 0xE0: L(0xE0) = v | 0x0FFFFFFFu; break;
	case 0xF0: L(0xF0) = v & 0x13FF; break;
	case 0x280: L(0x280) = 0; break;
	case 0x2F0: case 0x320: case 0x330: case 0x340: case 0x350: case 0x360: case 0x370:
		/* vector 7:0, delivery mode 10:8, mask 16; the timer adds its mode (18:17), LINT0/1 their polarity and trigger (15:13) */
		L(off) = v & (off == 0x320 ? 0x000700FFu : (off == 0x350 || off == 0x360) ? 0x0001A7FFu : 0x000107FFu);
		if (off == 0x320 && ((v >> 17) & 3) > 1)
			L(off) &= ~0x60000u;					/* no TSC-deadline mode: it is not in CPUID */
		break;
	case 0x300: {								/* ICR low: only an IPI to ourselves means anything with one CPU */
		unsigned mode = (v >> 8) & 7, shorthand = (v >> 18) & 3;

		L(0x300) = v & ~0x1000u;					/* delivery status: always idle */
		if (mode == 0 && (shorthand == 1 || shorthand == 2 || (shorthand == 0 && (L(0x310) >> 24) == 0)))
			irr_set(v & 0xFF, 0);
		break;
	}
	case 0x310: L(0x310) = v; break;
	case 0x380:
		L(0x380) = v;
		if (v == 0) {
			timer_on = 0;
		} else {
			timer_period = timer_ticks(v);
			timer_next = rdtsc() + timer_period;
			timer_on = 1;
		}
		break;
	case 0x3E0: L(0x3E0) = v & 0xB; break;
	}
}

/* ---- the I/O APIC ---- */
#define NPIN	24
static uint32_t io_sel, io_lines;
uint64_t io_wl[64]; uint32_t io_wn;
static uint64_t redir[NPIN];

static void
ioapic_deliver(unsigned pin)
{
	uint64_t e = redir[pin];
	int level = (e >> 15) & 1;

	if ((e >> 16) & 1)
		return;								/* masked */
	if (((e >> 8) & 7) > 1)
		return;								/* NMI, SMI, INIT, ExtINT: nothing with one CPU */
	irr_set(e & 0xFF, level);
	if (level)
		redir[pin] |= 1ULL << 14;					/* remote IRR, until the EOI */
}

void
ioapic_irq(unsigned gsi, int level)
{
	uint32_t bit;

	if (gsi >= NPIN)
		return;
	bit = 1u << gsi;
	if (level && !(io_lines & bit)) {
		io_lines |= bit;
		if (!((redir[gsi] >> 15) & 1) || !((redir[gsi] >> 14) & 1))
			ioapic_deliver(gsi);					/* edge: on the rising edge; level: unless one is in service */
	} else if (!level) {
		io_lines &= ~bit;
	}
}

void
ioapic_eoi(unsigned vec)
{
	for (unsigned p = 0; p < NPIN; p++)
		if (((redir[p] >> 14) & 1) && (redir[p] & 0xFF) == vec) {
			redir[p] &= ~(1ULL << 14);
			if (io_lines & (1u << p))
				ioapic_deliver(p);				/* still asserted: again */
		}
}

uint32_t
ioapic_read(uint32_t off)
{
	off &= 0xFF;
	if (off == 0x00)
		return io_sel;
	if (off != 0x10)
		return 0;
	if (io_sel == 0 || io_sel == 2)
		return 0;
	if (io_sel == 1)
		return ((NPIN - 1) << 16) | 0x20;
	if (io_sel >= 0x10 && io_sel < 0x10 + 2 * NPIN) {
		uint64_t e = redir[(io_sel - 0x10) / 2];

		return (io_sel & 1) ? (uint32_t)(e >> 32) : (uint32_t)e;
	}
	return 0;
}

void
ioapic_write(uint32_t off, uint32_t v)
{
	off &= 0xFF;
	if (off == 0x10 && io_sel >= 0x10 && io_wn < 64) io_wl[io_wn++] = ((uint64_t)io_sel << 32) | v;
	if (off == 0x00) {
		io_sel = v & 0xFF;
	} else if (off == 0x40) {
		ioapic_eoi(v & 0xFF);
	} else if (off == 0x10 && io_sel >= 0x10 && io_sel < 0x10 + 2 * NPIN) {
		unsigned p = (io_sel - 0x10) / 2;

		if (io_sel & 1) {
			redir[p] = (redir[p] & 0xFFFFFFFFULL) | ((uint64_t)v << 32);
		} else {
			uint64_t keep = redir[p] & ((1ULL << 12) | (1ULL << 14));		/* delivery status and remote IRR are read-only */

			redir[p] = (redir[p] & ~0xFFFFFFFFULL) | (v & ~((1u << 12) | (1u << 14))) | keep;
			/* Unmasked a level pin that is high: deliver it -- unless it is already delivered and waiting for its EOI.  A guest that
			 * masks the pin at the top of its handler and unmasks it at the bottom (Linux does, for a threaded handler) rewrites
			 * this entry with remote IRR still set; delivering then put the vector in the IRR a second time, and the guest took
			 * one interrupt more after its EOI.  The EOI is what delivers again, if the line is still high. */
			if (!((v >> 16) & 1) && (io_lines & (1u << p)) && ((v >> 15) & 1)
#ifndef MUT_IOAPIC_UNMASK_IGNORES_RIRR
			    && !((redir[p] >> 14) & 1)
#endif
			    )
				ioapic_deliver(p);
		}
	}
}

uint64_t ioapic_redir(unsigned p) { return p < NPIN ? redir[p] : 0; }
