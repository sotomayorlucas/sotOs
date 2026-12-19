/*
 * sotcrt · the crt0 / C-runtime bridge for world-#3 NATIVE sotOs binaries.
 *
 * The sotKernel process startup (_start → TLS + IPC-buffer + auxv → main) is provided
 * by sotruntime (load-bearing · the sotKernel ABI).  sotcrt is the THIN layer on top
 * that bridges the few STANDARD C-runtime symbols a native binary (and the sotKernel
 * support libs) reference to sotlibc's sot_* implementations — so a world-#3
 * binary links sotcrt + sotlibc + sotapi + sotruntime and needs NO muslc (the
 * Linux libc the LUCAS guests use).  Add a bridge here only when the link reports
 * the symbol undefined (sotruntime already provides its own memcpy/memset/etc.).
 */
#include <sot/io.h>
#include "sotlibc/sotlibc.h"
#include <sot/types.h>
#include <stdarg.h>
#include <stddef.h>

/* the native binary's stdout is the sotKernel debug serial.  A call's output is gathered on its own stack and written a line at a
 * time (sot_linebuf): one sot_putc per character made every character a point where another writer's line could land. */

/* the standard-name libc symbols sotctl (and the sotKernel support libs) reference,
 * bridged to sotlibc's sot_* implementations. */
int vprintf(const char *fmt, va_list ap);
int printf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}
int vprintf(const char *fmt, va_list ap) {
    struct sot_linebuf lb = { .n = 0 };
    int n = sot_vformat(sot_linebuf_emit, &lb, fmt, ap);
    sot_linebuf_flush(&lb);
    return n;
}
int putchar(int c) { sot_putc((char)c); return c; }
int puts(const char *s) {
    struct sot_linebuf lb = { .n = 0 };
    while (*s) sot_linebuf_emit(*s++, &lb);
    sot_linebuf_emit('\n', &lb);
    sot_linebuf_flush(&lb);
    return 0;
}
int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = sot_vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    return sot_vsnprintf(buf, cap, fmt, ap);
}
unsigned long strtoul(const char *s, char **end, int base) {
    return sot_strtoul(s, end, base);
}
