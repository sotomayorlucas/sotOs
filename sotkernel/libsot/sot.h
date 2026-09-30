/*
 * libsot -- the user-space side of the sotKernel ABI.  Freestanding, header-only, no dependency on anything.
 * Every kernel call is one `syscall` with the number in rax; results come back in rax (negative = -errno).
 */
#ifndef SOT_H
#define SOT_H

#include <stddef.h>
#include <stdint.h>

#include <sotk/abi.h>

static inline int64_t
sot_syscall3(uint64_t nr, uint64_t a, uint64_t b, uint64_t c)
{
	int64_t r;

	__asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
	return r;
}

static inline int64_t sot_write(const void *buf, size_t n) { return sot_syscall3(SOT_SYS_WRITE, (uint64_t)buf, n, 0); }
static inline void sot_yield(void) { (void)sot_syscall3(SOT_SYS_YIELD, 0, 0, 0); }
static inline void sot_sleep(uint64_t ticks) { (void)sot_syscall3(SOT_SYS_SLEEP, ticks, 0, 0); }

static inline __attribute__((noreturn)) void
sot_exit(int code)
{
	(void)sot_syscall3(SOT_SYS_EXIT, (uint64_t)code, 0, 0);
	for (;;)
		__asm__ volatile("ud2");
}

static inline size_t
sot_strlen(const char *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

static inline void sot_puts(const char *s) { (void)sot_write(s, sot_strlen(s)); }

static inline void
sot_puthex(uint64_t v)
{
	char b[19] = "0x";
	int n = 2;

	for (int sh = 60; sh >= 0; sh -= 4)
		b[n++] = "0123456789abcdef"[(v >> sh) & 15];
	(void)sot_write(b, (size_t)n);
}

static inline const struct sot_bootinfo *
sot_bootinfo(void)
{
	return (const struct sot_bootinfo *)SOT_BOOTINFO_VA;
}

#endif /* SOT_H */
