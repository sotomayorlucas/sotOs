/* Host unit · the VMM's 8259 pair and channel 0 of its 8254 (sotkernel/root/vmm_pic.h), with no guest and no kernel.
 *
 * The header is compiled into this file with a clock the test moves by hand and an I/O APIC that only counts.  The clock runs at the
 * PIT's own rate (1193182 Hz), so one TSC tick is one count.  What is asserted is what a guest sees through ports 0x20/0x21, 0xA0/0xA1,
 * 0x40 and 0x43, and which vector the monitor would inject.
 *
 * -DMUT_PIC_NO_PRIORITY (a lower-priority line interrupts one in service), -DMUT_PIC_LEVEL (a line held high asks again),
 * -DMUT_PIT_ONESHOT_REPEATS (mode 0 fires like a rate generator), -DMUT_PIT_READ_LOW_ONLY (a two-byte read gives the low byte twice),
 * -DMUT_PIT_LATCH_REPROGRAMS (the latch command is taken for a mode) and -DMUT_PIT_LATE_WRAPS (a read after the deadline subtracts the
 * wrong way round) must each make it die. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t tsc_hz, now_tsc;
#define rdtsc() (now_tsc)
static uint32_t u_irq4;
static unsigned apic_up[24], apic_down[24];
static void ioapic_irq(unsigned gsi, int level) { (level ? apic_up : apic_down)[gsi % 24]++; }

#include "../../../sotkernel/root/vmm_pic.h"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-pic-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static void
init(struct pic *p, uint8_t base, int ic4)
{
	pic_write(p, 0, (uint8_t)(0x10 | (ic4 ? 1 : 0)));	/* ICW1 */
	pic_write(p, 1, base);					/* ICW2: the vector base */
	pic_write(p, 1, p == &pic0 ? 0x04 : 0x02);		/* ICW3: the cascade */
	if (ic4)
		pic_write(p, 1, 0x01);				/* ICW4: 8086 mode */
}

static void
reset(void)
{
	memset(&pic0, 0, sizeof(pic0));
	memset(&pic1, 0, sizeof(pic1));
	memset(&pit, 0, sizeof(pit));
	memset(apic_up, 0, sizeof(apic_up));
	memset(apic_down, 0, sizeof(apic_down));
	line_prev = 0;
	u_irq4 = 0;
	now_tsc = 9000000;
	tsc_hz = PIT_HZ;
}

static void pulse(unsigned irq) { pic_line(irq, 1); pic_line(irq, 0); }

int
main(void)
{
	/* initialisation, the way a BIOS and then Linux do it: ICW1..ICW4, and only after them does port 0x21 mean the mask */
	reset();
	init(&pic0, 0x08, 1);
	CHECK(pic0.base == 0x08 && pic0.icw == 0 && pic_read(0x21) == 0);
	pic_write(&pic0, 1, 0xFB);
	CHECK(pic_read(0x21) == 0xFB);
	init(&pic0, 0x30, 1);					/* again, to another base: the mask and what was waiting are cleared */
	CHECK(pic0.base == 0x30 && pic_read(0x21) == 0 && pic_read(0x20) == 0);
	pic_write(&pic0, 0, 0x10);				/* without ICW4: three bytes, and the fourth is already the mask */
	pic_write(&pic0, 1, 0x20);
	pic_write(&pic0, 1, 0x04);
	pic_write(&pic0, 1, 0xAA);
	CHECK(pic0.base == 0x20 && pic_read(0x21) == 0xAA);
	pic_write(&pic0, 0, 0x11);				/* the base keeps only its high five bits */
	pic_write(&pic0, 1, 0x47);
	CHECK(pic0.base == 0x40);

	/* a line: an edge asks once, however long it stays high; the vector is the base plus the line */
	reset();
	init(&pic0, 0x20, 1);
	CHECK(pic_pending() == -1);
	pic_line(4, 1);
	CHECK(pic_pending() == 0x24 && pic_read(0x20) == 0x10);
	pic_taken(0x24);
	CHECK(pic_pending() == -1 && pic_read(0x20) == 0);
	pic_line(4, 1);						/* still high: no new edge */
	pic_write(&pic0, 0, 0x20);
	CHECK(pic_pending() == -1);
	pic_line(4, 0);
	pic_line(4, 1);
	CHECK(pic_pending() == 0x24 && u_irq4 == 3);

	/* the mask hides a request without losing it */
	reset();
	init(&pic0, 0x20, 1);
	pic_write(&pic0, 1, 0x02);
	pulse(1);
	CHECK(pic_pending() == -1 && pic_read(0x20) == 0x02);
	pic_write(&pic0, 1, 0x00);
	CHECK(pic_pending() == 0x21);

	/* priority: line 0 before line 4; one in service holds back the lower ones and lets a higher one through */
	reset();
	init(&pic0, 0x20, 1);
	pulse(4);
	pulse(1);
	CHECK(pic_pending() == 0x21);
	pic_taken(0x21);
	CHECK(pic_pending() == -1);				/* line 4 waits for the end of line 1's handler */
	pulse(0);
	CHECK(pic_pending() == 0x20);				/* line 0 does not */
	pic_taken(0x20);
	pic_write(&pic0, 0, 0x0B);				/* OCW3: read the in-service register */
	CHECK(pic_read(0x20) == 0x03);
	pic_write(&pic0, 0, 0x0A);				/* and back to the request register */
	CHECK(pic_read(0x20) == 0x10);
	pic_write(&pic0, 0, 0x20);				/* non-specific EOI: the highest in service, line 0 */
	pic_write(&pic0, 0, 0x0B);
	CHECK(pic_read(0x20) == 0x02 && pic_pending() == -1);
	pic_write(&pic0, 0, 0x20);
	CHECK(pic_read(0x20) == 0x00 && pic_pending() == 0x24);

	/* specific EOI ends the line it names and no other */
	reset();
	init(&pic0, 0x20, 1);
	pulse(3);
	pic_taken(0x23);
	pulse(1);
	pic_taken(0x21);
	pic_write(&pic0, 0, 0x63);
	pic_write(&pic0, 0, 0x0B);
	CHECK(pic_read(0x20) == 0x02);

	/* the slave only remembers its mask; the lines also reach the I/O APIC, the timer's on pin 2 */
	init(&pic1, 0x28, 1);
	pic_write(&pic1, 1, 0xEF);
	CHECK(pic_read(0xA1) == 0xEF && pic_read(0xA0) == 0 && pic1.base == 0x28);
	reset();
	pulse(0);
	pulse(4);
	CHECK(apic_up[2] == 1 && apic_down[2] == 1 && apic_up[4] == 1 && apic_up[0] == 0);

	/* the PIT, mode 2 (rate generator), low byte then high: one interrupt on line 0 per reload, on the grid */
	reset();
	init(&pic0, 0x20, 1);
	pit_ctl(0x34);
	CHECK(pit.mode == 2 && pit.access == 3 && !pit.running);
	pit_data(0xE8);
	CHECK(!pit.running);					/* half a count starts nothing */
	pit_data(0x03);
	CHECK(pit.running && pit.reload == 1000 && pit.next_fire == now_tsc + 1000);
	now_tsc += 999;
	pit_poll();
	CHECK(pic_pending() == -1);
	CHECK(pit_read() == 1);					/* one count left, as the guest reads it */
	now_tsc += 1;
	pit_poll();
	CHECK(pic_pending() == 0x20 && apic_up[2] == 1);
	pic_taken(0x20);
	pic_write(&pic0, 0, 0x20);
	now_tsc += 1000;
	pit_poll();
	CHECK(pic_pending() == 0x20 && pit.next_fire == 9000000 + 3000);
	pic_taken(0x20);
	pic_write(&pic0, 0, 0x20);
	now_tsc += 50000;					/* the monitor was away for fifty periods: one interrupt, not a burst */
	pit_poll();
	pit_poll();
	CHECK(apic_up[2] == 3 && pit.next_fire == now_tsc + 1000);

	/* mode 3 (square wave) repeats the same way; modes 6 and 7 are 2 and 3; a count of 0 is 65536 */
	reset();
	pit_ctl(0x36);
	CHECK(pit.mode == 3);
	pit_data(0);
	pit_data(0);
	CHECK(pit.reload == 65536);
	now_tsc += 65536;
	pit_poll();
	now_tsc += 65536;
	pit_poll();
	CHECK(apic_up[2] == 2 && pit.running);
	pit_ctl(0x3C);
	CHECK(pit.mode == 2);
	pit_ctl(0x3E);
	CHECK(pit.mode == 3);

	/* mode 0 (one shot): once, and then it is still */
	reset();
	pit_ctl(0x30);
	pit_data(0x10);
	pit_data(0x00);
	now_tsc += 16;
	pit_poll();
	CHECK(apic_up[2] == 1 && !pit.running && pit_read() == 0);
	now_tsc += 1000;
	pit_poll();
	CHECK(apic_up[2] == 1);

	/* one-byte access: the low byte alone, or the high byte alone */
	reset();
	pit_ctl(0x14);
	pit_data(0x40);
	CHECK(pit.running && pit.reload == 0x40);
	pit_ctl(0x24);
	pit_data(0x02);
	CHECK(pit.reload == 0x200);
	tsc_hz = 4 * PIT_HZ;					/* another clock rate: four TSC ticks per count */
	pit_ctl(0x34);
	pit_data(100);
	pit_data(0);
	CHECK(pit.period == 400 && pit.next_fire == now_tsc + 400);

	/* ---- reading the count back ---- */
	/* low then high: the two bytes of what is left, alternating */
	reset();
	tsc_hz = PIT_HZ;
	pit_ctl(0x34);
	pit_data(0xE8);
	pit_data(0x03);						/* 1000 */
	now_tsc += 232;						/* 768 = 0x0300 left */
	CHECK(pit_read() == 0x00);
	CHECK(pit_read() == 0x03);
	now_tsc += 1;						/* 767 = 0x02FF */
	CHECK(pit_read() == 0xFF);
	CHECK(pit_read() == 0x02);
	/* without a latch each byte is live, as on the chip: the halves can belong to two counts */
	now_tsc += 255;						/* 512 = 0x0200 */
	CHECK(pit_read() == 0x00);
	now_tsc += 1;						/* 511 = 0x01FF */
	CHECK(pit_read() == 0x01);

	/* the latch command (control word with access 0): both bytes of one moment, and the programming survives it */
	{
		uint64_t fire = pit.next_fire;

		pit_ctl(0x00);
		CHECK(pit.mode == 2 && pit.access == 3 && pit.running && pit.next_fire == fire && pit.reload == 1000);
		now_tsc += 300;					/* 211 left by now */
		pit_ctl(0x00);					/* a second latch before the first is read: ignored */
		CHECK(pit_read() == 0xFF);
		now_tsc += 10;
		CHECK(pit_read() == 0x01);			/* 0x01FF, the count when it was latched */
		CHECK(pit_read() == 201);			/* and after it, live again */
		CHECK(pit_read() == 0);
		pit_data(0x10);					/* the write side was not disturbed either: low, high */
		pit_data(0x00);
		CHECK(pit.reload == 16 && pit.mode == 2);
	}

	/* a deadline that passed before anybody polled reads as nothing left, in both bytes, not as a difference that wrapped */
	reset();
	pit_ctl(0x34);
	pit_data(0xE8);
	pit_data(0x03);
	now_tsc += 1005;
	CHECK(pit_read() == 0 && pit_read() == 0);
	pit_ctl(0x00);						/* and a latch taken then holds the same nothing */
	now_tsc += 3;
	CHECK(pit_read() == 0 && pit_read() == 0);
	pit_poll();
	CHECK(pit.next_fire > now_tsc && pit_read() != 0);	/* polled: counting again */
	(void)pit_read();

	/* one byte at a time: the same byte at every read */
	reset();
	pit_ctl(0x14);
	pit_data(0x40);
	now_tsc += 1;						/* 0x3F */
	CHECK(pit_read() == 0x3F && pit_read() == 0x3F);
	pit_ctl(0x24);
	pit_data(0x02);						/* 0x0200 */
	now_tsc += 1;						/* 0x01FF */
	CHECK(pit_read() == 0x01 && pit_read() == 0x01);
	pit_ctl(0x00);						/* latched, a one-byte read lets go of it */
	now_tsc += 256;						/* 0x00FF */
	CHECK(pit_read() == 0x01 && pit_read() == 0x00);

	/* a control word starts the read over: the byte after it is the low one */
	reset();
	pit_ctl(0x34);
	pit_data(0x34);
	pit_data(0x12);						/* 0x1234 */
	CHECK(pit_read() == 0x34);				/* ...and the high byte is not read */
	pit_ctl(0x34);
	pit_data(0x78);
	pit_data(0x56);						/* 0x5678 */
	CHECK(pit_read() == 0x78 && pit_read() == 0x56);

	/* a full count reads as 0, the chip's 65536 */
	reset();
	pit_ctl(0x34);
	pit_data(0);
	pit_data(0);
	CHECK(pit_read() == 0 && pit_read() == 0);
	now_tsc += 1;
	CHECK(pit_read() == 0xFF && pit_read() == 0xFF);

	printf("[vmm-pic-unit] %lu checks passed\n", checks);
	return 0;
}
