/* serial.c -- 16550 UART on COM1 (polling): the only console F1 needs. */
#include "cpu.h"
#include "../../kprintf.h"
#include "fbcon.h"

#define COM1	0x3F8

void
serial_init(void)
{
	outb(COM1 + 1, 0x00);		/* no interrupts */
	outb(COM1 + 3, 0x80);		/* DLAB */
	outb(COM1 + 0, 0x01);		/* 115200 baud */
	outb(COM1 + 1, 0x00);
	outb(COM1 + 3, 0x03);		/* 8N1 */
	outb(COM1 + 2, 0xC7);		/* FIFO on */
	outb(COM1 + 4, 0x0B);
}

char console_early[8192];		/* printed before the framebuffer was mapped; replayed by fbcon_init */
unsigned console_early_n;

/* The kernel's own measurements ("bench: ..." lines) scroll off a framebuffer long before the root task's result is shown: keep a copy, and
 * reprint it at the end of the boot (console_replay_bench), under the root task's output. */
static char bench_saved[2048], bench_line[160];
static unsigned bench_n, bench_ln, bench_replaying, bench_frozen;

static void
bench_capture(char c)
{
	if (bench_replaying || bench_frozen || c == '\r')
		return;
	if (c != '\n') {
		if (bench_ln < sizeof bench_line - 1)
			bench_line[bench_ln++] = c;
		return;
	}
	bench_line[bench_ln] = 0;
	if (bench_ln > 7 && bench_line[0] == 'b' && bench_line[1] == 'e' && bench_line[2] == 'n' && bench_line[3] == 'c' && bench_line[4] == 'h' &&
	    bench_n + bench_ln + 1 < sizeof bench_saved) {
		for (unsigned i = 0; i < bench_ln; i++)
			bench_saved[bench_n++] = bench_line[i];
		bench_saved[bench_n++] = '\n';
	}
	bench_ln = 0;
}

/* Called before the root task runs: what it prints is already on the screen, only the kernel's earlier lines need saving. */
void
console_bench_freeze(void)
{
	bench_frozen = 1;
}

void
console_replay_bench(void)
{
	if (bench_n == 0)
		return;
	bench_replaying = 1;
	console_putc('\n');
	for (const char *p = "--- the kernel's own measurements, printed earlier in this boot ---\n"; *p; p++)
		console_putc(*p);
	for (unsigned i = 0; i < bench_n; i++)
		console_putc(bench_saved[i]);
	bench_replaying = 0;
}

/* the bytes of one console character on COM1 (and the screen): what console_putc and a user write share */
void
console_putc_raw(char c)
{
	bench_capture(c);
	if (c == '\n')
		console_putc_raw('\r');
	while (!(inb(COM1 + 5) & 0x20))
		;
	outb(COM1, (uint8_t)c);
	if (fbcon_ready)
		fbcon_putc(c);
	else if (console_early_n < sizeof console_early)
		console_early[console_early_n++] = c;
}

/*
 * The framed channel (QEMU's debugcon, port 0xE9; absent on real hardware, where the port reads 0xFF).  COM1 is a byte stream every
 * writer shares: a line there does not say who printed it, and a line that is missing cannot be told from one that was never printed.
 * Here every console write is one record the KERNEL stamps:
 *     SOH seq:8hex SP slot:4hex '.' gen:4hex SP len:2hex STX payload ETX sum:2hex LF
 * seq counts records for the whole boot, and a record that could not be emitted still takes its number: loss is a gap.  The writer is
 * the thread's (slot, generation); FRAME_KERNEL is the kernel's own output.  tools/serial-frames.py reads it.
 */
#define DBGCON		0xE9
#define FRAME_MAX	128
#define FRAME_KERNEL	0xFFFF0000u

static int frame_on;
static uint32_t frame_seq, frame_busy;
static char kline[FRAME_MAX];
static unsigned kline_n;

void
frame_init(void)
{
	frame_on = inb(DBGCON) == 0xE9;		/* the device answers its own port number */
}

static void
frame_hex(uint32_t v, int digits)
{
	while (digits-- > 0)
		outb(DBGCON, (uint8_t)"0123456789abcdef"[(v >> (4 * digits)) & 15]);
}

/* 0 = this context may not emit now (it interrupted the holder, or a CPU died holding it): one sequence number is spent on what is lost */
static int
frame_lock(void)
{
	for (unsigned spins = 0; __atomic_exchange_n(&frame_busy, 1, __ATOMIC_ACQUIRE); spins++)
		if (spins > 1000000) {
#ifndef MUT_FRAME_SILENT_LOSS
			__atomic_fetch_add(&frame_seq, 1, __ATOMIC_RELAXED);
#endif
			return 0;
		}
	return 1;
}

static void
frame_emit(uint32_t writer, const char *buf, unsigned n)		/* with the lock held */
{
	uint8_t sum = 0;

	outb(DBGCON, 0x01);
	frame_hex(__atomic_fetch_add(&frame_seq, 1, __ATOMIC_RELAXED), 8);
	outb(DBGCON, ' ');
	frame_hex(writer >> 16, 4);
	outb(DBGCON, '.');
	frame_hex(writer & 0xFFFF, 4);
	outb(DBGCON, ' ');
	frame_hex(n, 2);
	outb(DBGCON, 0x02);
	for (unsigned i = 0; i < n; i++) {
		outb(DBGCON, (uint8_t)buf[i]);
		sum += (uint8_t)buf[i];
	}
	outb(DBGCON, 0x03);
	frame_hex(sum, 2);
	outb(DBGCON, '\n');
}

/* one write of a thread (SYS_WRITE, under the BKL): at most FRAME_MAX bytes, as the syscall already bounds it */
void
console_frame(uint32_t writer, const char *buf, unsigned n)
{
	if (!frame_on || n == 0 || n > FRAME_MAX || !frame_lock())
		return;
	frame_emit(writer, buf, n);
	__atomic_store_n(&frame_busy, 0, __ATOMIC_RELEASE);
}

/* the kernel's own output: its characters are gathered into lines, one record per line (or per FRAME_MAX bytes of a longer one) */
void
console_putc(char c)
{
	console_putc_raw(c);
	if (!frame_on || !frame_lock())
		return;
	kline[kline_n++] = c;
	if (c == '\n' || kline_n == FRAME_MAX) {
		frame_emit(FRAME_KERNEL, kline, kline_n);
		kline_n = 0;
	}
	__atomic_store_n(&frame_busy, 0, __ATOMIC_RELEASE);
}
