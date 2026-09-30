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

static inline int64_t
sot_syscall5(uint64_t nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
	int64_t r;
	register uint64_t r8 __asm__("r8") = d;
	register uint64_t r9 __asm__("r9") = e;

	__asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
	return r;
}

/* kernel objects: one call, the operation in the first argument (see SOT_OBJ_* in abi.h) */
static inline int64_t
sot_obj(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	return sot_syscall5(SOT_SYS_OBJ, op, a, b, c, d);
}

/* IPC: the message travels in registers (badge/slot in rdi, four words in rsi, rdx, r8, r9) */
struct sot_msg {
	uint64_t	badge;		/* recv: the sender's badge */
	uint64_t	w[4];
};

static inline int64_t
sot_ipc(uint64_t nr, uint64_t slot, struct sot_msg *m)
{
	int64_t r;
	register uint64_t r8 __asm__("r8") = m->w[2];
	register uint64_t r9 __asm__("r9") = m->w[3];
	uint64_t rdi = slot, rsi = m->w[0], rdx = m->w[1];

	__asm__ volatile("syscall" : "=a"(r), "+D"(rdi), "+S"(rsi), "+d"(rdx), "+r"(r8), "+r"(r9)
	    : "a"(nr) : "rcx", "r11", "memory");
	m->badge = rdi;
	m->w[0] = rsi;
	m->w[1] = rdx;
	m->w[2] = r8;
	m->w[3] = r9;
	return r;
}

static inline int64_t sot_call(uint64_t ep, struct sot_msg *m) { return sot_ipc(SOT_SYS_CALL, ep, m); }
static inline int64_t sot_send(uint64_t ep, struct sot_msg *m) { return sot_ipc(SOT_SYS_SEND, ep, m); }
static inline int64_t sot_recv(uint64_t ep, struct sot_msg *m) { return sot_ipc(SOT_SYS_RECV, ep, m); }
static inline int64_t sot_reply(struct sot_msg *m) { return sot_ipc(SOT_SYS_REPLY, 0, m); }
static inline int64_t sot_signal(uint64_t nf) { struct sot_msg m = { 0 }; return sot_ipc(SOT_SYS_SIGNAL, nf, &m); }
static inline int64_t sot_wait(uint64_t nf, uint64_t *word)
{
	struct sot_msg m = { 0 };
	int64_t r = sot_ipc(SOT_SYS_WAIT, nf, &m);

	*word = m.badge;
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
