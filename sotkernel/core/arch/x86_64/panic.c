/* panic.c -- a KASSERT that fails ends here: report on the console, tell the test harness, halt. */
#include <stdarg.h>

#include "cpu.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#include "memmap.h"

#define QEMU_EXIT_PORT	0xF4		/* -device isa-debug-exit,iobase=0xf4,iosize=4 */

void
panic(const char *fmt, ...)
{
	va_list ap;

	__asm__ volatile("cli");
	kprintf("\nPANIC: ");
	va_start(ap, fmt);
	kvprintf(fmt, ap);
	va_end(ap);
	kprintf("\n");
	if (boot_proto_kernel != 2)
		outb(QEMU_EXIT_PORT, 0x11);	/* exit status 35 under QEMU; a real machine falls through to hlt */
	for (;;)
		__asm__ volatile("hlt");
}
