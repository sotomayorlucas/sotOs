/* A stand-in for libsot/sot.h when vmm_net.c and vmm_trace.c are built for the host (tools/net_selftest.sh): the console is a buffer. */
#ifndef SOT_H
#define SOT_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sotk/abi.h>

extern char host_out[1 << 20];
extern size_t host_out_n;

static inline int64_t sot_write(const void *b, size_t n)
{
	if (host_out_n + n < sizeof(host_out)) {
		memcpy(host_out + host_out_n, b, n);
		host_out_n += n;
	}
	return (int64_t)n;
}

static inline size_t sot_strlen(const char *s) { return strlen(s); }
static inline void sot_puts(const char *s) { (void)sot_write(s, strlen(s)); }

static inline void
sot_puthex(uint64_t v)
{
	char b[19] = "0x";
	int n = 2;

	for (int sh = 60; sh >= 0; sh -= 4)
		b[n++] = "0123456789abcdef"[(v >> sh) & 15];
	(void)sot_write(b, (size_t)n);
}
#endif
