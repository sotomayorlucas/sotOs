/*
 * sotlibc · the serial sink (seL4-only · NOT host-testable).
 *
 * A world-#3 native binary's stdout is the seL4 debug serial (sot_DebugPutChar),
 * NOT a Linux write(2)/fd.  sot_printf drives the host-free sot_vformat engine
 * (sotlibc.c) through this putchar.
 */
#include "sotlibc/sotlibc.h"
#include <sotapi/sotapi.h>

void sot_putchar(char c) { sot_DebugPutChar(c); }

static void serial_emit(char c, void *ctx) { (void)ctx; sot_DebugPutChar(c); }

int sot_printf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = sot_vformat(serial_emit, 0, fmt, ap);
    va_end(ap);
    return n;
}
