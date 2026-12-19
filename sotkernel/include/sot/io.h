/* sot/io.h · ports, interrupts and the debug console for libsot (M6). Replaces sot_X86_IOPort_*, sot_IRQHandler_* and sot_DebugPutChar.
 * Every call is one kernel entry; none of them decodes anything in user space. */
#ifndef SOT_IO_H
#define SOT_IO_H

#include <stdint.h>
#include <sotk/abi.h>

#ifndef SOT_OBJ_FN
#include "../../libsot/sot.h"
#define SOT_OBJ_FN sot_obj
#endif

#ifdef SOT_HOST_IPC
#include <sot/types.h>
/* the host tests model ports at the legacy level (the stubs under tests/host) */
typedef struct { int error; uint32_t result; } sot_io_in_t;
#ifdef SOT_HOST_HAS_IOPORT
sot_X86_IOPort_In8_t sot_X86_IOPort_In8(sot_cap_t cap, uint16_t port);
static inline sot_io_in_t
sot_io_in8(uint64_t cap, uint16_t port)
{
	sot_X86_IOPort_In8_t r = sot_X86_IOPort_In8(cap, port);
	sot_io_in_t o = { r.error, r.result };

	return o;
}
#endif
#else
/* The result of reading a port: error != 0 when the capability does not cover the port. */
typedef struct { int error; uint32_t result; } sot_io_in_t;

static inline sot_io_in_t
sot_io_in(uint64_t cap, uint16_t port, unsigned size)
{
	int64_t rc = SOT_OBJ_FN(SOT_OBJ_IOPORT_IN, cap, port, size, 0);
	sot_io_in_t r = { rc < 0, rc < 0 ? 0 : (uint32_t)rc };

	return r;
}

/* 0, or -1 when the capability does not cover the port. */
static inline int
sot_io_out(uint64_t cap, uint16_t port, unsigned size, uint32_t val)
{
	return SOT_OBJ_FN(SOT_OBJ_IOPORT_OUT, cap, port, size, val) < 0 ? -1 : 0;
}

static inline sot_io_in_t sot_io_in8(uint64_t cap, uint16_t port)  { return sot_io_in(cap, port, 1); }
static inline sot_io_in_t sot_io_in16(uint64_t cap, uint16_t port) { return sot_io_in(cap, port, 2); }
static inline sot_io_in_t sot_io_in32(uint64_t cap, uint16_t port) { return sot_io_in(cap, port, 4); }
static inline int sot_io_out8(uint64_t cap, uint16_t port, uint8_t v)   { return sot_io_out(cap, port, 1, v); }
static inline int sot_io_out16(uint64_t cap, uint16_t port, uint16_t v) { return sot_io_out(cap, port, 2, v); }
static inline int sot_io_out32(uint64_t cap, uint16_t port, uint32_t v) { return sot_io_out(cap, port, 4, v); }

/* Unmask the line again (it stays masked while a signal is pending). */
static inline int sot_irq_ack(uint64_t handler) { return SOT_OBJ_FN(SOT_OBJ_IRQ_ACK, handler, 0, 0, 0) < 0 ? -1 : 0; }

/* Bind the handler to a notification (a slot with write rights) and unmask. */
static inline int sot_irq_set(uint64_t handler, uint64_t ntf) { return SOT_OBJ_FN(SOT_OBJ_IRQ_SET, handler, ntf, 0, 0) < 0 ? -1 : 0; }

/* An unbound handler for global interrupt `gsi` from the IRQ control capability, in the empty slot `dst`. */
static inline int
sot_irq_get(uint64_t ctl, unsigned gsi, int level, int active_low, uint64_t dst)
{
	return SOT_OBJ_FN(SOT_OBJ_IRQ_GET, ctl, (uint64_t)gsi | (level ? 1u << 8 : 0) | (active_low ? 1u << 9 : 0), dst, 0) < 0 ? -1 : 0;
}

/* One byte to the debug console (COM1). */
static inline void
sot_putc(char c)
{
	(void)sot_syscall3(SOT_SYS_WRITE, (uint64_t)&c, 1, 0);
}

/* The kernel takes at most this many bytes per console write, prints them without another writer in between, and records them as ONE
 * record of the framed channel (tools/serial-frames.py). */
#define SOT_CONSOLE_WRITE_MAX	128

/* `n` bytes to the debug console, in as few writes as the kernel allows: a line of up to SOT_CONSOLE_WRITE_MAX bytes cannot be torn. */
static inline void
sot_console_write(const char *p, uint64_t n)
{
	while (n > 0) {
		uint64_t k = n > SOT_CONSOLE_WRITE_MAX ? SOT_CONSOLE_WRITE_MAX : n;

		(void)sot_syscall3(SOT_SYS_WRITE, (uint64_t)p, k, 0);
		p += k;
		n -= k;
	}
}

/* A formatter's sink that gathers what it is given and writes it whole: start with n = 0, hand sot_linebuf_emit to the formatter with
 * the buffer as its context, and call sot_linebuf_flush at the end.  A full buffer or a newline writes what there is. */
struct sot_linebuf { unsigned n; char b[SOT_CONSOLE_WRITE_MAX]; };

static inline void
sot_linebuf_flush(struct sot_linebuf *lb)
{
	sot_console_write(lb->b, lb->n);
	lb->n = 0;
}

static inline void
sot_linebuf_emit(char c, void *ctx)
{
	struct sot_linebuf *lb = ctx;

	lb->b[lb->n++] = c;
	if (c == '\n' || lb->n == sizeof lb->b)
		sot_linebuf_flush(lb);
}

#endif /* SOT_HOST_IPC */

#endif
