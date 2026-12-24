/* Host unit · the VMM's HPET (sotkernel/root/vmm_mmio.c), with no guest and no kernel.
 *
 * The file is compiled INTO this one, whole, behind a vmm.h that is this file's: a clock the test moves by hand in place of rdtsc,
 * and an I/O APIC that only writes down which lines were pulsed.  The clock runs at the HPET's own rate, so one TSC tick is one HPET
 * tick and every number below can be read off directly.  What is asserted is what a guest sees through the register window, and
 * which interrupt lines fire when.
 *
 * -DMUT_HPET_32BIT_AS_64 compares all 64 bits of a timer in 32-bit mode (the defect Windows ran into after 2^32 ticks, five minutes):
 * the test must die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sotk/abi.h>

#define VMM_H
uint8_t *ram;
uint64_t tsc_hz;
static uint64_t now_tsc;
#define rdtsc() (now_tsc)
#define RAM_MIB_ 16
#define RAM_BYTES_ ((uint64_t)RAM_MIB_ << 20)
#define LAPIC_BASE 0xFEE00000ULL
#define IOAPIC_BASE 0xFEC00000ULL
static unsigned fired[32], nfired;
static void ioapic_irq(unsigned gsi, int level) { if (level) { fired[gsi & 31]++; nfired++; } }
static uint32_t lapic_read(uint32_t off) { (void)off; return 0; }
static void lapic_write(uint32_t off, uint32_t v) { (void)off; (void)v; }
static uint32_t ioapic_read(uint32_t off) { (void)off; return 0; }
static void ioapic_write(uint32_t off, uint32_t v) { (void)off; (void)v; }
static void sot_puts(const char *s) { (void)s; }
static void sot_puthex(uint64_t v) { (void)v; }
int mmio_exit(const struct sot_vm_run *run, struct sot_vm_run *next);
int guest_gva_to_gpa(const struct sot_vm_run *r, uint64_t va, uint64_t *pa);
void hpet_poll(void);
uint64_t hpet_deadline(void);
void hpet_dump(void);
int ahci_owns(uint64_t gpa) { (void)gpa; return 0; }
uint64_t ahci_read(uint64_t off) { (void)off; return 0; }
void ahci_write(uint64_t off, uint64_t v) { (void)off; (void)v; }
static void *gpa_ptr(uint64_t gpa, uint64_t n) { (void)gpa; (void)n; return NULL; }
uint64_t pci_ahci_bar(void) { return 0; }
int net_owns(uint64_t gpa) { (void)gpa; return 0; }
uint64_t pci_net_bar(void) { return 0; }
uint32_t net_read(uint32_t off) { (void)off; return 0; }
void net_write(uint32_t off, uint32_t v) { (void)off; (void)v; }

#include "../../../sotkernel/root/vmm_mmio.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-hpet-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

#define CFG	0x10
#define CNT	0xF0
#define TCFG(n)	(0x100 + 0x20 * (n))
#define TCMP(n)	(0x108 + 0x20 * (n))
#define T_INT	(1u << 2)
#define T_PER	(1u << 3)
#define T_SET	(1u << 6)
#define T_32	(1u << 8)
#define ROUTE(g) ((uint64_t)(g) << 9)

static void
reset(void)
{
	hpet_cfg = hpet_off = hpet_start = 0;
	memset(hpet_tcfg, 0, sizeof(hpet_tcfg));
	memset(hpet_tcmp, 0, sizeof(hpet_tcmp));
	memset(hpet_tper, 0, sizeof(hpet_tper));
	memset(hpet_arm, 0, sizeof(hpet_arm));
	memset(hpet_second, 0, sizeof(hpet_second));
	hpet_on = 0;
	memset(fired, 0, sizeof(fired));
	nfired = 0;
	now_tsc = 5000000;
	tsc_hz = HPET_FREQ;
}

int
main(void)
{
	/* the capabilities: three timers, a 64-bit counter, legacy routing, and the period in femtoseconds that matches HPET_FREQ */
	reset();
	CHECK((hpet_read(0x00, 8) >> 32) == 69841279ULL && (1000000000000000ULL + 69841279ULL / 2) / (hpet_read(0x00, 8) >> 32) == HPET_FREQ);
	CHECK(((hpet_read(0x00, 4) >> 8) & 0x1F) == 2 && (hpet_read(0x00, 4) & (1u << 13)) && (hpet_read(0x00, 4) & (1u << 15)));

	/* the counter: stopped it keeps its value, running it follows the clock, and stopping it again freezes what it reached */
	CHECK(hpet_read(CNT, 8) == 0);
	now_tsc += 1000;
	CHECK(hpet_read(CNT, 8) == 0);
	hpet_write(CNT, 8, 700);
	CHECK(hpet_read(CNT, 8) == 700);
	hpet_write(CFG, 8, 1);
	CHECK(hpet_read(CFG, 8) == 1 && hpet_read(CNT, 8) == 700);
	now_tsc += 300;
	CHECK(hpet_read(CNT, 8) == 1000);
	CHECK(hpet_read(CNT, 4) == 1000 && hpet_read(CNT + 4, 4) == 0);		/* read as two dwords, as a 32-bit guest does */
	hpet_write(CFG, 8, 0);
	now_tsc += 999;
	CHECK(hpet_read(CNT, 8) == 1000);
	hpet_write(CFG, 8, 1);
	now_tsc += 24;
	CHECK(hpet_read(CNT, 8) == 1024);
	tsc_hz = 3 * HPET_FREQ;								/* another clock rate: three TSC ticks to one of the HPET's */
	hpet_write(CNT, 8, 0);
	now_tsc += 3000;
	CHECK(hpet_read(CNT, 8) == 1000);

	/* one shot, comparator ahead of the counter: nothing until the counter reaches it, then once, on the route it was given */
	reset();
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(2), 8, T_INT | ROUTE(21));
	hpet_write(TCMP(2), 8, 500);
	CHECK(hpet_deadline() == now_tsc + 500);
	now_tsc += 499;
	hpet_poll();
	CHECK(nfired == 0 && hpet_deadline() == now_tsc + 1);
	now_tsc += 1;
	hpet_poll();
	CHECK(nfired == 1 && fired[21] == 1);
	now_tsc += 5000;
	hpet_poll();
	CHECK(nfired == 1 && hpet_deadline() == 0);					/* a one shot does not fire again, and asks for no wake-up */

	/* one shot, comparator already behind the counter (64-bit): it fires at once */
	reset();
	hpet_write(CNT, 8, 10000);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(2), 8, T_INT | ROUTE(22));
	hpet_write(TCMP(2), 8, 9000);
	CHECK(hpet_deadline() == now_tsc);
	hpet_poll();
	CHECK(nfired == 1 && fired[22] == 1);

	/* a timer whose interrupt is not enabled never fires and never asks for a wake-up; with the counter stopped nothing does */
	reset();
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(2), 8, ROUTE(21));
	hpet_write(TCMP(2), 8, 5);
	now_tsc += 100;
	hpet_poll();
	CHECK(nfired == 0 && hpet_deadline() == 0);
	hpet_write(TCFG(2), 8, T_INT | ROUTE(21));
	hpet_write(CFG, 8, 0);
	hpet_poll();
	CHECK(nfired == 0 && hpet_deadline() == 0);

	/* periodic, the way Windows and Linux program it: "set accumulator", then the first comparator, then the period */
	reset();
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | T_PER | T_SET | ROUTE(20));
	hpet_write(TCMP(0), 8, 100);
	hpet_write(TCMP(0), 8, 40);
	CHECK(!(hpet_read(TCFG(0), 8) & T_SET));					/* the bit clears itself once the comparator is written */
	now_tsc += 100;
	hpet_poll();
	CHECK(nfired == 1 && fired[20] == 1 && hpet_read(TCMP(0), 8) == 140);
	now_tsc += 39;
	hpet_poll();
	CHECK(nfired == 1);
	now_tsc += 1;
	hpet_poll();
	CHECK(nfired == 2 && hpet_read(TCMP(0), 8) == 180);
	now_tsc += 1000;								/* the monitor was away for 25 periods: one interrupt, and the comparator is ahead again */
	hpet_poll();
	CHECK(nfired == 3 && hpet_read(TCMP(0), 8) > hpet_read(CNT, 8) && hpet_read(TCMP(0), 8) - hpet_read(CNT, 8) <= 40);
	CHECK((hpet_read(TCMP(0), 8) - 100) % 40 == 0);					/* and still on the grid of the period */

	/* legacy replacement: timer 0 on the PIT's line and timer 1 on the RTC's, whatever their routes say */
	reset();
	hpet_write(CFG, 8, 3);
	hpet_write(TCFG(0), 8, T_INT | ROUTE(20));
	hpet_write(TCFG(1), 8, T_INT | ROUTE(21));
	hpet_write(TCFG(2), 8, T_INT | ROUTE(23));
	hpet_write(TCMP(0), 8, 10);
	hpet_write(TCMP(1), 8, 10);
	hpet_write(TCMP(2), 8, 10);
	now_tsc += 10;
	hpet_poll();
	CHECK(nfired == 3 && fired[2] == 1 && fired[8] == 1 && fired[23] == 1);

	/* the nearest of the three is the wake-up asked for */
	reset();
	hpet_write(CFG, 8, 1);
	for (unsigned n = 0; n < 3; n++)
		hpet_write(TCFG(n), 8, T_INT | ROUTE(20 + n));
	hpet_write(TCMP(0), 8, 900);
	hpet_write(TCMP(1), 8, 250);
	hpet_write(TCMP(2), 8, 600);
	CHECK(hpet_deadline() == now_tsc + 250);
	now_tsc += 250;
	hpet_poll();
	CHECK(fired[21] == 1 && nfired == 1 && hpet_deadline() == now_tsc + 350);

	/* 32-bit mode, the counter past 2^32: the guest writes the comparator as a dword, a little AHEAD of the low half of the counter.
	 * Compared over 64 bits that comparator is four billion ticks in the past and the timer fires on every poll, without end. */
	reset();
	hpet_write(CNT, 8, 0x100000000ULL + 1000);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | T_32 | ROUTE(20));
	hpet_write(TCMP(0), 4, 1500);
	CHECK(hpet_deadline() == now_tsc + 500);
	hpet_poll();
	CHECK(nfired == 0);
	now_tsc += 499;
	hpet_poll();
	CHECK(nfired == 0);
	now_tsc += 1;
	hpet_poll();
	CHECK(nfired == 1 && fired[20] == 1);

	/* 32-bit mode across the wrap of the low half: comparator just past zero while the counter is just below 2^32 */
	reset();
	hpet_write(CNT, 8, 0xFFFFFF00ULL);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | T_32 | ROUTE(20));
	hpet_write(TCMP(0), 4, 0x40);
	CHECK(hpet_deadline() == now_tsc + 0x140);
	now_tsc += 0x13F;
	hpet_poll();
	CHECK(nfired == 0);
	now_tsc += 1;
	hpet_poll();
	CHECK(nfired == 1);

	/* the same numbers in 64-bit mode mean what they say: a comparator of 0x40 with the counter at 0xFFFFFF00 is long past */
	reset();
	hpet_write(CNT, 8, 0xFFFFFF00ULL);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | ROUTE(20));
	hpet_write(TCMP(0), 8, 0x40);
	hpet_poll();
	CHECK(nfired == 1);
	reset();									/* and one ahead of a counter past 2^32 waits for all 64 bits */
	hpet_write(CNT, 8, 0x100000000ULL + 1000);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | ROUTE(20));
	hpet_write(TCMP(0), 8, 0x100000000ULL + 1500);
	now_tsc += 499;
	hpet_poll();
	CHECK(nfired == 0);
	now_tsc += 1;
	hpet_poll();
	CHECK(nfired == 1);

	/* periodic in 32-bit mode past 2^32: it keeps its period instead of firing on every poll */
	reset();
	hpet_write(CNT, 8, 0x300000000ULL);
	hpet_write(CFG, 8, 1);
	hpet_write(TCFG(0), 8, T_INT | T_PER | T_SET | T_32 | ROUTE(20));
	hpet_write(TCMP(0), 4, 100);
	hpet_write(TCMP(0), 4, 100);
	for (unsigned i = 0; i < 10; i++) {
		now_tsc += 50;
		hpet_poll();
	}
	CHECK(nfired == 5);

	/* the window: a register read or written in halves is the same register */
	reset();
	hpet_write(TCMP(1), 4, 0x89ABCDEF);
	hpet_write(TCMP(1) + 4, 4, 0x01234567);
	CHECK(hpet_read(TCMP(1), 8) == 0x0123456789ABCDEFULL && hpet_read(TCMP(1) + 4, 4) == 0x01234567);
	CHECK(hpet_read(TCFG(1), 8) >> 32 == 0x00F00000ULL);				/* the routes it may be given: 20 to 23 */
	CHECK(hpet_read(0x20, 8) == 0 && hpet_read(0x160, 8) == 0 && hpet_read(0x3F8, 8) == 0);	/* no fourth timer, nothing past the block */
	hpet_write(0x160, 8, ~0ULL);							/* and a write there changes nothing */
	CHECK(hpet_read(TCMP(1), 8) == 0x0123456789ABCDEFULL && hpet_read(CFG, 8) == 0);

	printf("[vmm-hpet-unit] %lu checks passed\n", checks);
	return 0;
}
