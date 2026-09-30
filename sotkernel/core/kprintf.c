/*
 * kprintf.c -- %c %s %d %u %x %lx %llx %p %% and nothing else.  Every length and width is bounded
 * by the buffer below; there is no state and no allocation.
 */
#include <stdarg.h>
#include <stdint.h>

#include "kprintf.h"

static void
putnum(uint64_t v, unsigned base, int neg)
{
	char buf[24];
	unsigned n = 0;

	do {
		buf[n++] = "0123456789abcdef"[v % base];
		v /= base;
	} while (v != 0 && n < sizeof(buf));
	if (neg)
		console_putc('-');
	while (n > 0)
		console_putc(buf[--n]);
}

void
kvprintf(const char *fmt, va_list ap)
{
	for (; *fmt; fmt++) {
		int lng = 0;

		if (*fmt != '%') {
			console_putc(*fmt);
			continue;
		}
		fmt++;
		while (*fmt == 'l') {
			lng++;
			fmt++;
		}
		switch (*fmt) {
		case 'c':
			console_putc((char)va_arg(ap, int));
			break;
		case 's': {
			const char *s = va_arg(ap, const char *);

			for (s = s ? s : "(null)"; *s; s++)
				console_putc(*s);
			break;
		}
		case 'd': {
			int64_t v = lng ? va_arg(ap, int64_t) : va_arg(ap, int);

			putnum(v < 0 ? -(uint64_t)v : (uint64_t)v, 10, v < 0);
			break;
		}
		case 'u':
			putnum(lng ? va_arg(ap, uint64_t) : va_arg(ap, unsigned), 10, 0);
			break;
		case 'x':
			putnum(lng ? va_arg(ap, uint64_t) : va_arg(ap, unsigned), 16, 0);
			break;
		case 'p':
			console_putc('0');
			console_putc('x');
			putnum((uint64_t)va_arg(ap, void *), 16, 0);
			break;
		case '%':
			console_putc('%');
			break;
		default:
			console_putc('%');
			if (*fmt == '\0')
				fmt--;
			else
				console_putc(*fmt);
			break;
		}
	}
}

void
kprintf(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	kvprintf(fmt, ap);
	va_end(ap);
}
