/* Host unit · channel 2 of the monitor's PIT and its gate on port 0x61 (sotkernel/root/vmm_pc.c): the counter a system reads to find
 * out how fast its own clock runs.  No guest, no kernel; the time is this file's (rdtsc() returns a variable).
 *
 * vmm_pc.c is compiled INTO this file behind a vmm.h that is this file's.  Everything goes through the ports, as a guest does it,
 * but the control word: port 0x43 is decoded in vmm_monitor.c, which hands channel 2's words to pit2_ctl().
 *
 *   what Linux does        quick_pit_calibrate(): the gate up, mode 0, a count of 0xFFFF, then the counter read two bytes at a time
 *                          until its high byte has gone down some hundred times; pit_calibrate_tsc(): a count of 50 ms and port
 *                          0x61 polled until the output rises;
 *   what the chip does     counts down through 0 and round from 0xFFFF in mode 0, with its output up from the first time it gets
 *                          there; reloads in modes 2 and 3; stops where it is while the gate is down, and (modes 2 and 3) starts
 *                          again from the count when it comes up; holds a latched count until it has been read, a second latch
 *                          changing nothing; reads one byte or two as the control word said;
 *   for how long           six hours after the count was written the arithmetic is still exact.
 *
 * Each of these three times over, with a TSC of 1193182000 Hz (a thousand of its ticks to one of the PIT's), 2996000000 Hz and
 * 1000000007 Hz.
 *
 * -DMUT_PIT2_READ_LOW_ONLY (every read gives the low byte, as it was), -DMUT_PIT2_LATCH_REPROGRAMS (the latch command taken for a
 * mode, as it was: the channel is left without a count), -DMUT_PIT2_GATE_IGNORED (the count runs with the gate down, as it did) and
 * -DMUT_PIT2_TICKS_OVERFLOW (elapsed * 1193182 in 64 bits) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#include "vmm_gpa.h"
#define RAM_LEN		0x10000ULL
static uint8_t *guest_ram;
uint64_t tsc_hz, guest_ram_bytes = RAM_LEN;
int guest_done, guest_off;
static uint64_t now;
static uint64_t rdtsc(void) { return now; }
static void ioapic_irq(unsigned gsi, int level) { (void)gsi; (void)level; }
static void kbd_irq(int level) { (void)level; }
static void apic_msi(unsigned vec) { (void)vec; }
void vmm_console_putc(char c) { (void)c; }
static void acpi_fwcfg(void) { }
static void smbios_fwcfg(void) { }			/* and so do the SMBIOS table's two (vmm_smbios_unit) */
static uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa_lookup(gpa, n, guest_ram, RAM_LEN, 0, 0, 0); }
void fwcfg_add(const char *name, const uint8_t *data, uint32_t len);
void fwcfg_add_rw(const char *name, uint8_t *data, uint32_t len);
int pc_io_in(uint32_t port, uint32_t size, uint32_t *v);
int pc_io_out(uint32_t port, uint32_t size, uint32_t v);
void pc_init(void);
void pc_pm_preset(uint32_t base);
void pit2_ctl(uint8_t v);
void pit2_write(uint8_t v);
uint32_t pit2_read(void);
int ahci_owns(uint64_t gpa);
void pci_ahci_irq(void);

#include "../../../sotkernel/root/vmm_pc.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-pit2-unit] FAIL line %d (TSC %llu Hz): %s\n", __LINE__, (unsigned long long)tsc_hz, #c); exit(1); } } while (0)

#define HZ		1193182ULL
static uint64_t t0;						/* the TSC when the count now running was written */

/* the first instant at which `ticks` of the PIT's clock have gone by since t0 */
static void
at(uint64_t ticks)
{
	now = t0 + (uint64_t)(((unsigned __int128)ticks * tsc_hz + HZ - 1) / HZ);
}

static uint32_t in(uint32_t port) { uint32_t v = 0xFFFFFFFFu; CHECK(pc_io_in(port, 1, &v) == 1); return v; }
static void out(uint32_t port, uint32_t v) { CHECK(pc_io_out(port, 1, v) == 1); }
static int output(void) { return (in(0x61) >> 5) & 1; }
static void gate(int on) { out(0x61, (in(0x61) & 0x0C) | (on ? 1 : 0)); }
static uint32_t pair(void) { uint32_t lo = in(0x42); return lo | in(0x42) << 8; }

/* a control word and a two-byte count, as of now */
static void
program(uint8_t ctl, uint32_t count)
{
	pit2_ctl(ctl);
	out(0x42, count & 0xFF);
	out(0x42, count >> 8);
	t0 = now;
}

static void
run(uint64_t hz)
{
	uint64_t t, prev;
	unsigned i, n;

	tsc_hz = hz;
	now += 12345678901ULL;					/* not the instant anything else happened at */

	/* ---- Linux's quick calibration: 0xFFFF in mode 0, and the counter read low then high */
	gate(1);
	program(0xB0, 0xFFFF);
	CHECK(pair() == 0xFFFF && output() == 0);
	at(1); CHECK(pair() == 0xFFFE);
	at(255); CHECK(pair() == 0xFF00);
	at(256); CHECK(pair() == 0xFEFF);			/* the high byte goes down every 256 ticks, which is what Linux times */
	for (t = 300; t < 60000; t += 137) {
		at(t);
		CHECK(pair() == 0xFFFF - t);
	}
	/* pit_expect_msb(), a read every ten ticks: the high byte is 0xFF - k for 25 or 26 reads in a row, for each k */
	program(0xB0, 0xFFFF);
	for (i = 0, prev = 0; i < 200; i++) {
		for (n = 0; ; n++, prev += 10) {
			at(prev);
			(void)in(0x42);
			if (in(0x42) != 0xFF - i)
				break;
		}
		CHECK(i == 0 ? n == 26 : n == 25 || n == 26);
	}

	/* ---- the end of the count: the output rises there and stays; the counter goes on, round from 0xFFFF */
	program(0xB0, 1000);
	at(999); CHECK(pair() == 1 && output() == 0);
	at(1000); CHECK(pair() == 0 && output() == 1);
	at(1001); CHECK(pair() == 0xFFFF && output() == 1);
	at(1000 + 65536); CHECK(pair() == 0 && output() == 1);
	/* Linux's slow calibration: 50 ms, and port 0x61 polled until the output rises */
	program(0xB0, 59659);
	for (t = 0; ; t += 100) {
		at(t);
		if (output())
			break;
	}
	CHECK(t == 59700);
	/* a count of 0 is 65536 */
	program(0xB0, 0);
	CHECK(pair() == 0);
	at(1); CHECK(pair() == 0xFFFF && output() == 0);
	at(65535); CHECK(pair() == 1 && output() == 0);
	at(65536); CHECK(pair() == 0 && output() == 1);

	/* ---- the latch: the count as it was then, until it is read; the programming is left alone */
	program(0xB0, 50000);
	at(100);
	pit2_ctl(0x80);
	at(1100);
	CHECK(pair() == 49900);					/* both bytes of the count at 100, read at 1100 */
	CHECK(pair() == 48900);					/* the next read is of the counter again */
	pit2_ctl(0x80);
	at(1200);
	pit2_ctl(0x80);						/* a second latch before the first is read changes nothing */
	at(1300);
	CHECK(pair() == 48900 && pair() == 48700);
	at(49999); CHECK(output() == 0);
	at(50000); CHECK(output() == 1);			/* ...and the count that was running ends when it would have */
	/* without a latch each byte is the counter's at the instant it is read */
	program(0xB0, 0x1234);
	at(0x34); CHECK(in(0x42) == 0x00);
	at(0x35); CHECK(in(0x42) == 0x11);

	/* ---- one byte at a time */
	pit2_ctl(0x90);						/* the low byte only: a count of 0x80 */
	out(0x42, 0x80); t0 = now;
	at(3); CHECK(in(0x42) == 0x7D && in(0x42) == 0x7D);
	at(0x80); CHECK(in(0x42) == 0 && output() == 1);
	pit2_ctl(0xA0);						/* the high byte only: a count of 0x1200 */
	out(0x42, 0x12); t0 = now;
	at(1); CHECK(in(0x42) == 0x11);
	at(0x200); CHECK(in(0x42) == 0x10 && in(0x42) == 0x10 && output() == 0);
	at(0x1200); CHECK(output() == 1);

	/* ---- the gate: down, the count stops where it is; up again, mode 0 goes on from there */
	program(0xB0, 20000);
	at(100); CHECK(pair() == 19900);
	gate(0);
	at(5100); CHECK(pair() == 19900 && output() == 0);
	at(30000); CHECK(pair() == 19900 && output() == 0);	/* the count's own length has gone by, and it is not done */
	gate(1); t0 = now;						/* a hundred ticks had been counted: 19900 to go */
	at(50); CHECK(pair() == 19850);
	at(19899); CHECK(output() == 0);
	at(19900); CHECK(output() == 1 && pair() == 0);
	at(19901); CHECK(pair() == 0xFFFF);
	/* a count written with the gate down waits for it */
	gate(0);
	program(0xB0, 3000);
	at(9000); CHECK(pair() == 3000 && output() == 0);
	gate(1); t0 = now;
	at(10); CHECK(pair() == 2990);
	at(3000); CHECK(output() == 1);

	/* ---- the two periodic modes: down to the bottom and from the count again; the gate coming up starts the period afresh */
	program(0xB4, 1000);					/* mode 2: by ones, from the count down to 1 */
	CHECK(pair() == 1000);
	at(1); CHECK(pair() == 999);
	at(999); CHECK(pair() == 1);
	at(1000); CHECK(pair() == 1000);
	at(2500); CHECK(pair() == 500);
	program(0xB6, 1000);					/* mode 3, the square wave: by twos, twice a period */
	CHECK(pair() == 1000 && output() == 1);
	at(1); CHECK(pair() == 998);
	at(499); CHECK(pair() == 2 && output() == 1);
	at(500); CHECK(pair() == 1000 && output() == 0);
	at(999); CHECK(pair() == 2 && output() == 0);
	at(1000); CHECK(pair() == 1000 && output() == 1);
	at(1300);
	gate(0);
	at(1800); CHECK(pair() == 400 && output() == 1);	/* stopped: the counter where it was, the output up */
	gate(1); t0 = now;
	CHECK(pair() == 1000 && output() == 1);
	at(500); CHECK(output() == 0);

	/* ---- six hours on, the count is still the right one */
	program(0xB0, 0xFFFF);
	now = t0 + 6ULL * 3600 * tsc_hz + 777;
	CHECK(pair() == (uint32_t)((0xFFFF - (uint64_t)(((unsigned __int128)(now - t0) * HZ) / tsc_hz)) & 0xFFFF) && output() == 1);
	gate(0);
}

int
main(void)
{
	uint32_t v = 0;

	guest_ram = malloc(RAM_LEN);
	if (!guest_ram)
		return 2;
	pc_init();
	tsc_hz = 1000000000ULL;
	CHECK(pc_io_in(0x42, 1, &v) == 1 && v == 0);		/* nothing programmed: zero, and the output down */
	CHECK(pc_io_in(0x61, 1, &v) == 1 && (v & 0x2F) == 0);
	run(1193182000ULL);
	run(2996000000ULL);
	run(1000000007ULL);
	printf("[vmm-pit2-unit] PASS · %lu comprobaciones, con tres frecuencias de TSC\n", checks);
	return 0;
}
