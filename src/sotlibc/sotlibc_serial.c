/*
 * sotlibc · the serial sink (sotKernel-only · NOT host-testable).
 *
 * A world-#3 native binary's stdout is the sotKernel debug serial (sot_putc),
 * NOT a Linux write(2)/fd.  sot_printf drives the host-free sot_vformat engine
 * (sotlibc.c) through this putchar.
 */
#include <sot/io.h>
#include "sotlibc/sotlibc.h"
#include <sot/types.h>

void sot_putchar(char c) { sot_putc(c); }

/* Gathered on the caller's stack and written a line at a time: see sot_linebuf (sot/io.h). */
int sot_printf(const char *fmt, ...) {
    struct sot_linebuf lb = { .n = 0 };
    va_list ap; va_start(ap, fmt);
    int n = sot_vformat(sot_linebuf_emit, &lb, fmt, ap);
    va_end(ap);
    sot_linebuf_flush(&lb);
    return n;
}
