/* Host unit · the VMM's local APIC and I/O APIC (sotkernel/root/vmm_apic.c), with no guest and no kernel.
 *
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -I sotkernel/include \
 *         src/test/vmm_apic_unit/vmm_apic_unit.c -o /tmp/vmm_apic_unit && /tmp/vmm_apic_unit
 *
 * The model is compiled INTO this file, so its statics can be reset between cases, behind a vmm.h that is this file's: a clock the
 * test moves by hand in place of rdtsc.  What is asserted is what a guest sees through the two register windows -- priority, the
 * timer, edge and level pins -- with the sequences Linux and Windows drive them with.
 *
 * -DMUT_LAPIC_READ_NO_BOUND brings back the defect the first case is about, and -DMUT_IOAPIC_UNMASK_IGNORES_RIRR the one the last
 * case is about: the test must die on each. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define VMM_H					/* the model's own vmm.h stays out: what it needs from it is below */
#define SOT_VM_CRYSTAL_HZ 25000000		/* sotkernel/include/sotk/abi.h; pinned again in main() */
uint64_t tsc_hz;
static uint64_t now_tsc;
static uint64_t rdtsc(void) { return now_tsc; }
void ioapic_irq(unsigned gsi, int level);
uint64_t ioapic_redir(unsigned p);

#include "../../../sotkernel/root/vmm_apic.c"

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-apic-unit] FAIL · %s:%d · %s\n", __FILE__, __LINE__, #c); return 1; } } while (0)

static void
reset(void)
{
	memset(lreg, 0, sizeof(lreg));
	memset(redir, 0, sizeof(redir));
	io_sel = io_lines = io_wn = 0;
	timer_on = 0;
	timer_next = timer_period = 0;
	now_tsc = 1000000;
	tsc_hz = 1000000000ULL;			/* 1 GHz: one bus clock (25 MHz) is 40 TSC ticks */
	apic_init();
}

static void enable(void) { lapic_write(0xF0, 0x1FF); }

static void
redir_set(unsigned pin, uint64_t e)
{
	ioapic_write(0x00, 0x10 + 2 * pin + 1);
	ioapic_write(0x10, (uint32_t)(e >> 32));
	ioapic_write(0x00, 0x10 + 2 * pin);
	ioapic_write(0x10, (uint32_t)e);
}

int
main(void)
{
	/* ---- 1 · the register window is one page and the model has 0x400 bytes of registers.  A read past them is a read of the
	 * monitor's own memory handed to the guest: under ASan the unbounded version dies right here. */
	reset();
	for (uint32_t off = 0x400; off < 0x1000; off += 4)
		CHECK(lapic_read(off) == 0);
	CHECK(lapic_read(0x3F0) == 0);				/* the last register inside */
	lapic_write(0xFF0, 0xFFFFFFFFu);			/* a write past them is dropped */
	lapic_write(0x400, 0xFFFFFFFFu);
	CHECK(lapic_read(0x30) == 0x00050014);

	/* ---- 2 · reset state: off, version, every LVT entry masked; the 8259 reaches the CPU while the LAPIC is off */
	reset();
	CHECK(!apic_active());
	CHECK(apic_extint_ok());
	for (uint32_t o = 0x2F0; o <= 0x370; o += 0x10)
		CHECK(lapic_read(o) == 0x10000);
	apic_msi(0x41);
	CHECK(apic_pending() == -1);				/* a disabled LAPIC delivers nothing */
	CHECK(apic_irr_cls() == 5);				/* ...but the vector waits */
	enable();
	CHECK(apic_active());
	CHECK(apic_pending() == 0x41);
	CHECK(!apic_extint_ok());				/* LAPIC on and LINT0 masked: the 8259 is cut off */
	lapic_write(0x350, 0x700);				/* LINT0 = ExtINT, unmasked: the virtual wire */
	CHECK(apic_extint_ok());
	lapic_write(0x350, 0x10700);
	CHECK(!apic_extint_ok());

	/* ---- 3 · priority: the class in service blocks its own class and the ones below, not the ones above */
	reset(); enable();
	apic_msi(0x41);
	CHECK(apic_pending() == 0x41);
	apic_taken(0x41);
	CHECK(apic_pending() == -1);
	CHECK(lapic_read(0xA0) == 0x40);			/* PPR follows the vector in service */
	apic_msi(0x35);
	CHECK(apic_pending() == -1);				/* a lower class waits */
	apic_msi(0x4F);
	CHECK(apic_pending() == -1);				/* the same class waits */
	apic_msi(0x51);
	CHECK(apic_pending() == 0x51);				/* a higher class preempts */
	apic_taken(0x51);
	lapic_write(0xB0, 0);					/* EOI ends the HIGHEST in service: 0x51 */
	CHECK(lapic_read(0xA0) == 0x40);
	CHECK(apic_pending() == -1);				/* 0x41 is still in service: 0x4F keeps waiting */
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == 0x4F);
	apic_taken(0x4F); lapic_write(0xB0, 0);
	CHECK(apic_pending() == 0x35);
	apic_taken(0x35); lapic_write(0xB0, 0);
	CHECK(apic_pending() == -1 && apic_irr_cls() == 0);
	lapic_write(0xB0, 0);					/* an EOI with nothing in service changes nothing */
	CHECK(lapic_read(0xA0) == 0);

	/* ---- 4 · the task priority: what Windows raises and lowers as its IRQL */
	reset(); enable();
	lapic_write(0x80, 0x50);
	apic_msi(0x45); apic_msi(0x5F);
	CHECK(apic_pending() == -1);				/* class 5 and below are held */
	apic_msi(0x61);
	CHECK(apic_pending() == 0x61);
	lapic_write(0x80, 0);
	apic_taken(0x61); lapic_write(0xB0, 0);
	CHECK(apic_pending() == 0x5F);
	lapic_write(0x80, 0x1FF);
	CHECK(lapic_read(0x80) == 0xFF);			/* eight bits */

	/* ---- 5 · what the registers keep */
	reset(); enable();
	lapic_write(0x320, 0xFFFFFFFFu);
	CHECK(lapic_read(0x320) == 0x000100FF);			/* mode 3 is not a mode, and TSC-deadline is not announced: one-shot */
	lapic_write(0x320, 0x20000 | 0x30);
	CHECK(lapic_read(0x320) == 0x20030);			/* periodic stays */
	lapic_write(0x320, 0x40000 | 0x30);
	CHECK(lapic_read(0x320) == 0x30);			/* TSC-deadline asked for: refused */
	lapic_write(0x370, 0xFFFFFFFFu);
	CHECK(lapic_read(0x370) == 0x000107FF);
	lapic_write(0x20, 0xFFFFFFFFu);
	CHECK(lapic_read(0x20) == 0xFF000000u);
	lapic_write(0x30, 0);
	CHECK(lapic_read(0x30) == 0x00050014);			/* the version is not writable */
	lapic_write(0x300, 0x000C4000 | 0x1000 | 0x77);		/* ICR, all-but-self: nobody else exists */
	CHECK(apic_pending() == -1);
	CHECK(!(lapic_read(0x300) & 0x1000));			/* delivery status always idle */
	lapic_write(0x300, 0x00040000 | 0x77);			/* self */
	CHECK(apic_pending() == 0x77);
	apic_taken(0x77); lapic_write(0xB0, 0);
	lapic_write(0x310, 0x01000000); lapic_write(0x300, 0x66);	/* to APIC ID 1: not us */
	CHECK(apic_pending() == -1);
	lapic_write(0x310, 0); lapic_write(0x300, 0x66);	/* to APIC ID 0: us */
	CHECK(apic_pending() == 0x66);

	/* ---- 6 · the timer, one-shot.  Divide by 1 (0xB), 1000 bus clocks = 40000 TSC ticks at 1 GHz. */
	reset(); enable();
	lapic_write(0x3E0, 0xB);
	lapic_write(0x320, 0xEF);
	CHECK(apic_deadline() == 0);
	lapic_write(0x380, 1000);
	CHECK(apic_deadline() == now_tsc + 40000);
	CHECK(lapic_read(0x390) == 1000);
	now_tsc += 20000;
	CHECK(lapic_read(0x390) == 500);
	apic_poll();
	CHECK(apic_pending() == -1);				/* not yet */
	now_tsc += 19999;
	apic_poll();
	CHECK(apic_pending() == -1);
	now_tsc += 1;
	apic_poll();
	CHECK(apic_pending() == 0xEF);
	CHECK(apic_deadline() == 0 && lapic_read(0x390) == 0);	/* one shot: over */
	apic_taken(0xEF); lapic_write(0xB0, 0);
	now_tsc += 1000000;
	apic_poll();
	CHECK(apic_pending() == -1);				/* and it does not fire again */

	/* ---- 7 · the divider: 0..6 are 2..128, 7 is 1 (the encoding skips bit 2) */
	{
		static const struct { uint32_t reg, div; } d[] = { {0x0, 2}, {0x1, 4}, {0x2, 8}, {0x3, 16}, {0x8, 32}, {0x9, 64}, {0xA, 128}, {0xB, 1} };

		for (unsigned i = 0; i < sizeof(d) / sizeof(d[0]); i++) {
			reset(); enable();
			lapic_write(0x3E0, d[i].reg);
			lapic_write(0x320, 0x10000 | 0x40);
			lapic_write(0x380, 100);
			CHECK(apic_deadline() == now_tsc + 100ULL * d[i].div * 40);
			CHECK(lapic_read(0x390) == 100);
		}
		lapic_write(0x3E0, 0xFF);
		CHECK(lapic_read(0x3E0) == 0xB);		/* bit 2 does not exist */
	}

	/* ---- 8 · periodic, masked and stopped */
	reset(); enable();
	lapic_write(0x3E0, 0xB);
	lapic_write(0x320, 0x20000 | 0x30);
	lapic_write(0x380, 1000);
	{
		uint64_t due = apic_deadline();

		for (int k = 0; k < 3; k++) {
			now_tsc = due + 123;			/* the monitor polls late, as it always does */
			apic_poll();
			CHECK(apic_pending() == 0x30);
			apic_taken(0x30); lapic_write(0xB0, 0);
			due += 40000;
			CHECK(apic_deadline() == due);		/* re-armed from the previous EXPIRY, not from the poll: no drift */
		}
		now_tsc = due - 40000;
	}
	now_tsc += 10 * 40000 + 7;				/* the monitor was away for ten periods: ONE interrupt, and the next from now */
	apic_poll();
	CHECK(apic_pending() == 0x30);
	apic_taken(0x30); lapic_write(0xB0, 0);
	CHECK(apic_deadline() == now_tsc + 40000);
	apic_poll();
	CHECK(apic_pending() == -1);
	lapic_write(0x320, 0x20000 | 0x10000 | 0x30);		/* masked: it keeps counting and delivers nothing */
	now_tsc += 40000;
	apic_poll();
	CHECK(apic_pending() == -1 && apic_deadline() != 0);
	lapic_write(0x380, 0);					/* an initial count of zero stops it */
	CHECK(apic_deadline() == 0);
	now_tsc += 400000;
	apic_poll();
	CHECK(apic_pending() == -1);

	/* ---- 9 · the I/O APIC's own registers */
	reset(); enable();
	ioapic_write(0x00, 1);
	CHECK(ioapic_read(0x00) == 1);
	CHECK(ioapic_read(0x10) == ((23u << 16) | 0x20));	/* 24 pins, version 0x20: the one with an EOI register */
	redir_set(5, 0xAB00000000000000ULL | 0x55);
	CHECK(ioapic_redir(5) == (0xAB00000000000000ULL | 0x55));
	ioapic_write(0x00, 0x10 + 2 * 5 + 1);
	CHECK(ioapic_read(0x10) == 0xAB000000u);
	ioapic_write(0x00, 0x10 + 2 * 24);			/* pin 24 does not exist */
	ioapic_write(0x10, 0x1234);
	CHECK(ioapic_read(0x10) == 0);
	ioapic_write(0x00, 0x10 + 2 * 23);
	CHECK(ioapic_read(0x10) == 0);				/* and writing it did not land on pin 23 */
	CHECK(ioapic_read(0x20) == 0);

	/* ---- 10 · an edge pin: one interrupt per rising edge */
	reset(); enable();
	redir_set(4, 0x34);
	ioapic_irq(4, 1);
	CHECK(apic_pending() == 0x34);
	apic_taken(0x34);
	ioapic_irq(4, 1);					/* still high: no new edge */
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == -1);
	CHECK(!(ioapic_redir(4) & (1ULL << 14)));		/* an edge pin has no remote IRR */
	ioapic_irq(4, 0); ioapic_irq(4, 1);
	CHECK(apic_pending() == 0x34);
	apic_taken(0x34); lapic_write(0xB0, 0);
	redir_set(4, 0x10000 | 0x34);				/* masked: the edge is lost, as on the chip */
	ioapic_irq(4, 0); ioapic_irq(4, 1);
	CHECK(apic_pending() == -1);
	ioapic_irq(24, 1); ioapic_irq(99, 1);			/* a line that does not exist */
	CHECK(apic_pending() == -1);
	redir_set(6, 0x400 | 0x36);				/* NMI delivery: nothing with one CPU */
	ioapic_irq(6, 1);
	CHECK(apic_pending() == -1);

	/* ---- 11 · a level pin: held by remote IRR until the EOI, and again if the line is still high */
	reset(); enable();
	redir_set(9, 0x8000 | 0x39);
	ioapic_irq(9, 1);
	CHECK(apic_pending() == 0x39);
	CHECK(ioapic_redir(9) & (1ULL << 14));			/* remote IRR */
	apic_taken(0x39);
	ioapic_irq(9, 1);
	CHECK(apic_irr_cls() == 0);				/* nothing new while it is in service */
	ioapic_irq(9, 0); ioapic_irq(9, 1);			/* not even if the line drops and comes back: remote IRR holds it */
	CHECK(apic_irr_cls() == 0);
	lapic_write(0xB0, 0);					/* the device did not drop the line: the interrupt comes back */
	CHECK(apic_pending() == 0x39);
	apic_taken(0x39);
	ioapic_irq(9, 0);					/* this time the handler quietened the device */
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == -1);
	CHECK(!(ioapic_redir(9) & (1ULL << 14)));
	ioapic_irq(9, 1);
	CHECK(apic_pending() == 0x39);
	apic_taken(0x39);
	ioapic_write(0x00, 0x10 + 2 * 9);
	ioapic_write(0x10, 0x8000 | 0x10000 | 0x39);		/* the guest masks it mid-service: remote IRR is not the guest's to clear */
	CHECK(ioapic_redir(9) & (1ULL << 14));
	ioapic_write(0x40, 0x39);				/* the I/O APIC's own EOI register (version 0x20) */
	CHECK(!(ioapic_redir(9) & (1ULL << 14)));
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == -1);				/* masked and high: waits */
	ioapic_write(0x10, 0x8000 | 0x39);			/* unmasked while high: delivered */
	CHECK(apic_pending() == 0x39);

	/* ---- 12 · a level interrupt's EOI reaches the I/O APIC only for a level vector (TMR) */
	reset(); enable();
	redir_set(3, 0x8000 | 0x60);
	ioapic_irq(3, 1);
	apic_taken(0x60);
	apic_msi(0x60);						/* the same vector arrives as an edge: TMR clears */
	apic_taken(0x60);
	lapic_write(0xB0, 0);
	CHECK(ioapic_redir(3) & (1ULL << 14));			/* so this EOI is not broadcast */

	/* ---- 13 · a level pin rewritten while its interrupt is in service (mask at the top of the handler, unmask at the bottom): the
	 * unmask must not deliver the vector a second time; the EOI does, if the device still holds the line. */
	reset(); enable();
	redir_set(9, 0x8000 | 0x39);
	ioapic_irq(9, 1);
	apic_taken(0x39);
	ioapic_write(0x00, 0x10 + 2 * 9);
	ioapic_write(0x10, 0x8000 | 0x10000 | 0x39);		/* masked */
	ioapic_write(0x10, 0x8000 | 0x39);			/* unmasked: line high, remote IRR set */
	CHECK(apic_irr_cls() == 0);				/* nothing new in the IRR */
	CHECK(ioapic_redir(9) & (1ULL << 14));
	ioapic_irq(9, 0);					/* the handler quietened the device */
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == -1);				/* one interrupt, one handler run */
	CHECK(!(ioapic_redir(9) & (1ULL << 14)));
	ioapic_irq(9, 1);					/* and the pin still works afterwards */
	CHECK(apic_pending() == 0x39);
	apic_taken(0x39);
	ioapic_write(0x10, 0x8000 | 0x39);			/* rewritten in service with the line STILL high at the EOI: delivered once, by the EOI */
	CHECK(apic_irr_cls() == 0);
	lapic_write(0xB0, 0);
	CHECK(apic_pending() == 0x39);

	if (SOT_VM_CRYSTAL_HZ != 25000000) return 1;
	printf("[vmm-apic-unit] ALL PASS · %d checks\n", checks);
	return 0;
}
