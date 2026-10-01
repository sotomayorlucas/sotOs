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

void
console_putc(char c)
{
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
