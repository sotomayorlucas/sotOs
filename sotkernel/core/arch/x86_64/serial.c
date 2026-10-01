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

void
console_putc(char c)
{
	bench_capture(c);
	if (c == '\n')
		console_putc('\r');
	while (!(inb(COM1 + 5) & 0x20))
		;
	outb(COM1, (uint8_t)c);
	if (fbcon_ready)
		fbcon_putc(c);
	else if (console_early_n < sizeof console_early)
		console_early[console_early_n++] = c;
}
