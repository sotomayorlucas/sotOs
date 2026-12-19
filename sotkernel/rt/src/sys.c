/* The system-call layer of the C library (musl calls sot_vsyscall through __sysinfo): the few calls a sotOs program makes on its own
 * behalf. Programs have a static heap (brk and anonymous mmap both come from it), write to the debug console, and leave through the
 * kernel. Everything else a Linux program would ask for belongs to the guest ABI, which orch serves; here it is -ENOSYS. */
#include <bits/syscall.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#include <sotk/abi.h>
#include <sot/rt.h>
#include "rt.h"

#ifndef SOTRT_MORECORE_BYTES
#define SOTRT_MORECORE_BYTES 1048576
#endif
#define PAGE 4096

/* ---- the heap: one static area, brk grows up through it, anonymous mmap takes pages from its top ---- */
char morecore_area[SOTRT_MORECORE_BYTES] __attribute__((aligned(PAGE)));
static uintptr_t morecore_base = (uintptr_t)&morecore_area[0];
static uintptr_t morecore_top = (uintptr_t)&morecore_area[SOTRT_MORECORE_BYTES];

static long
sys_brk(va_list ap)
{
	uintptr_t newbrk = va_arg(ap, uintptr_t);

	if (!newbrk)
		return (long)morecore_base;
	if (newbrk < morecore_top && newbrk > (uintptr_t)&morecore_area[0]) {
		morecore_base = newbrk;
		return (long)newbrk;
	}
	return 0;
}

static long
sys_mmap(va_list ap)
{
	void *addr = va_arg(ap, void *);
	size_t length = va_arg(ap, size_t);
	int prot = va_arg(ap, int);
	int flags = va_arg(ap, int);
	size_t pages = (length + PAGE - 1) / PAGE;
	uintptr_t base;

	(void)addr;
	(void)prot;
	if (length == 0)
		return -EINVAL;
	if (!(flags & MAP_ANONYMOUS))
		return -ENOMEM;
	if (pages * PAGE > morecore_top)
		return -ENOMEM;
	base = morecore_top - pages * PAGE;
	if (base < morecore_base)
		return -ENOMEM;
	morecore_top = base;
	return (long)base;
}

/* ---- standard output ---- */
/* the kernel takes at most 128 bytes per write to the debug console (and none of a longer one) */
static size_t
console_write(void *data, size_t count)
{
	const char *p = data;
	size_t left = count;

	while (left > 0) {
		size_t n = left > 128 ? 128 : left;

		(void)sot_syscall3(SOT_SYS_WRITE, (uint64_t)p, n, 0);
		p += n;
		left -= n;
	}
	return count;
}

static write_buf_fn stdio_write = console_write;

write_buf_fn
sotrt_stdio_hook(write_buf_fn fn)
{
	write_buf_fn old = stdio_write;

	stdio_write = fn;
	return old;
}

static long
write_one(int fd, void *base, size_t len)
{
	if (fd != STDOUT_FILENO && fd != STDERR_FILENO)
		return -EBADF;
	return stdio_write == NULL ? (long)len : (long)stdio_write(base, len);
}

static long
sys_writev(va_list ap)
{
	int fd = va_arg(ap, int);
	struct iovec *iov = va_arg(ap, struct iovec *);
	int iovcnt = va_arg(ap, int);
	long long sum = 0;
	long ret = 0;

	if (iovcnt <= 0 || iovcnt > IOV_MAX)
		return -EINVAL;
	for (int i = 0; i < iovcnt; i++) {
		sum += (long long)iov[i].iov_len;
		if (sum > SSIZE_MAX)
			return -EINVAL;
	}
	if (!sum)
		return 0;
	/* The vectors are gathered and written together.  stdio hands a line over as two of them (what it had buffered, then the rest
	 * with the newline): written one by one, every line was two console writes, and another writer's line could land between
	 * its text and its newline. */
	char gather[128];
	size_t have = 0;

	for (int i = 0; i < iovcnt; i++) {
		const char *p = iov[i].iov_base;
		size_t left = iov[i].iov_len;

		while (left > 0) {
			size_t k = sizeof gather - have < left ? sizeof gather - have : left;

			memcpy(gather + have, p, k);
			have += k;
			p += k;
			left -= k;
			if (have == sizeof gather || (left == 0 && i == iovcnt - 1)) {
				long r = write_one(fd, gather, have);

				if (r < 0)
					return r;
				ret += r;
				have = 0;
			}
		}
	}
	if (have > 0) {		/* the last vectors were empty */
		long r = write_one(fd, gather, have);

		if (r < 0)
			return r;
		ret += r;
	}
	return ret;
}

static long
sys_write(va_list ap)
{
	int fd = va_arg(ap, int);
	void *buf = va_arg(ap, void *);
	size_t count = va_arg(ap, size_t);

	return count ? write_one(fd, buf, count) : 0;
}

/* ---- leaving ---- */
static long
sys_exit(va_list ap)
{
	int code = va_arg(ap, int);

	sotrt_exit(code);
}

/* ---- the C library's start-up ---- */
extern size_t __sysinfo;
extern void __init_libc(char const *const *envp, char const *pn);

long
sot_vsyscall(long sysnum, ...)
{
	va_list al;
	long ret;

	va_start(al, sysnum);
	switch (sysnum) {
	case __NR_brk:
		ret = sys_brk(al);
		break;
	case __NR_mmap:
		ret = sys_mmap(al);
		break;
	case __NR_munmap:			/* a freed region stays where it is: the area is not given back */
	case __NR_madvise:
	case __NR_rt_sigprocmask:
	case __NR_ioctl:
	case __NR_prlimit64:
	case __NR_set_thread_area:		/* the thread pointer was set at start; the library's own block is not installed */
		ret = 0;
		break;
	case __NR_mremap:
		ret = -ENOMEM;
		break;
	case __NR_write:
		ret = sys_write(al);
		break;
	case __NR_writev:
		ret = sys_writev(al);
		break;
	case __NR_sched_yield:
		(void)sot_syscall3(SOT_SYS_YIELD, 0, 0, 0);
		ret = 0;
		break;
	case __NR_exit:
	case __NR_exit_group:
		ret = sys_exit(al);
		break;
	case __NR_tgkill:
	case __NR_tkill:			/* a self kill: abort */
		sotrt_exit(134);
	case __NR_gettid:
	case __NR_getpid:
		ret = 0;
		break;
	case __NR_open:
	case __NR_openat:
	case __NR_access:
		ret = -ENOENT;			/* no file system */
		break;
	case __NR_close:
	case __NR_read:
	case __NR_readv:
	case __NR_lseek:
		ret = -EBADF;
		break;
	case __NR_set_tid_address:
	default:
		ret = -ENOSYS;
		break;
	}
	va_end(al);
	return ret;
}

/* musl reads __sysinfo for every system call: point it at the layer above before anything else runs, then start the library */
static void __attribute__((constructor(101)))
init_vsyscall(void)
{
	__sysinfo = (size_t)sot_vsyscall;
}

static void __attribute__((constructor(102), noinline))
init_libc(void)
{
	struct sot_ipcbuf *saved = sot__ipcbuf;

	__init_libc(sotrt_envp(), sotrt_argv()[0]);
	sot__ipcbuf = saved;
}
