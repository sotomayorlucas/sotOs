/*
 * init.c -- the first (and only) process of the Linux guest's initramfs.  Static, no libc.  It is what looks at the machine from the
 * inside: what the kernel says it is running on, what CPUID tells a user process, and what `rdtsc; cpuid; rdtsc` costs.  Every line
 * goes to /dev/kmsg, so it reaches the console through printk (the guest has no tty interrupts).  Then it asks for a reboot, which
 * the VMM reads as "the guest is done".
 */
typedef unsigned long u64;
typedef long i64;

static i64
sys(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e)
{
	i64 r;
	register i64 r10 __asm__("r10") = d;
	register i64 r8 __asm__("r8") = e;

	__asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
	return r;
}

static int kmsg = -1;
static char line[256];
static int len;

static void
put(const char *s)
{
	while (*s && len < (int)sizeof(line) - 2)
		line[len++] = *s++;
}

static void
num(u64 v)
{
	char b[24];
	int i = 23;

	b[i] = 0;
	do {
		b[--i] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	put(b + i);
}

static void
flush(void)
{
	line[len++] = '\n';
	sys(1, kmsg, (i64)line, len, 0, 0);
	len = 0;
}

static void
cpuid(unsigned leaf, unsigned *r)
{
	__asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0));
}

static u64
rdtsc(void)
{
	unsigned lo, hi;

	__asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
	return ((u64)hi << 32) | lo;
}

static int
has(const char *hay, i64 n, const char *needle)
{
	for (i64 i = 0; i < n; i++) {
		int j = 0;

		while (needle[j] && i + j < n && hay[i + j] == needle[j])
			j++;
		if (!needle[j])
			return 1;
	}
	return 0;
}

__attribute__((used, noreturn)) void cmain(void);
void
cmain(void)
{
	char buf[4096], uts[390];
	unsigned r[4];
	u64 best = ~0UL, sum = 0;
	i64 n;
	int fd;

	kmsg = (int)sys(2, (i64)"/dev/kmsg", 1, 0, 0, 0);
	put("<6>init: hello from the Linux guest, running on sotKernel's VMX module");
	flush();
#ifdef INIT_BENCH
	{						/* what a system call costs this process: 3000 getpid calls, timed by its own TSC (first, before the kernel starts to drop this process's log lines) */
		u64 t0, t;

		for (int i = 0; i < 300; i++)
			sys(39, 0, 0, 0, 0, 0);
		t0 = rdtsc();
		for (int i = 0; i < 3000; i++)
			sys(39, 0, 0, 0, 0, 0);
		t = rdtsc() - t0;
		put("<6>init: syscall bench: 3000 getpid calls, ");
		num(t);
		put(" ticks, ");
		num(t / 3000);
		put(" ticks per call");
		flush();
	}
#endif
	if (sys(63, (i64)uts, 0, 0, 0, 0) == 0) {
		put("<6>init: uname: ");
		put(uts + 65 * 0);
		put(" ");
		put(uts + 65 * 2);
		put(" ");
		put(uts + 65 * 4);
		flush();
	}
	sys(165, (i64)"proc", (i64)"/proc", (i64)"proc", 0, 0);
	fd = (int)sys(2, (i64)"/proc/cpuinfo", 0, 0, 0, 0);
	n = fd >= 0 ? sys(0, fd, (i64)buf, sizeof(buf) - 1, 0, 0) : -1;
	if (n > 0) {
		put("<6>init: /proc/cpuinfo flags: hypervisor ");
		put(has(buf, n, " hypervisor") ? "PRESENT" : "absent");
		put(", vmx ");
		put(has(buf, n, " vmx") ? "PRESENT" : "absent");
		put(", avx ");
		put(has(buf, n, " avx") ? "present" : "absent");
		flush();
		put("<6>init: /proc/cpuinfo flags: svm ");		/* AMD's extension; a line of its own so the one above reads as it did */
		put(has(buf, n, " svm") ? "PRESENT" : "absent");
		flush();
	}
	cpuid(0x80000001u, r);
	put("<6>init: CPUID 0x80000001:ECX svm=");
	num((r[2] >> 2) & 1);
	flush();
	cpuid(1, r);
	put("<6>init: CPUID.1:ECX hypervisor=");
	num((r[2] >> 31) & 1);
	put(" vmx=");
	num((r[2] >> 5) & 1);
	flush();
	cpuid(0x40000000, r);
	put("<6>init: CPUID 0x40000000 eax=");
	num(r[0]);
	flush();
	for (int i = 0; i < 256; i++) {
		u64 t0 = rdtsc(), t;

		cpuid(0, r);
		t = rdtsc() - t0;
		sum += t;
		if (t < best)
			best = t;
	}
	put("<6>init: rdtsc;cpuid;rdtsc from a Linux process: min ");
	num(best);
	put(" mean ");
	num(sum / 256);
	put(" ticks");
	flush();
#ifdef INIT_TICKS
	for (int i = 0; i < 40; i++) {			/* a clock the host can read from outside: this process's TSC every 100 ms (the pause test) */
		u64 t0 = rdtsc();

		put("<6>init: tick ");
		num((u64)i);
		put(" tsc ");
		num(t0);
		flush();
		while (rdtsc() - t0 < 300000000UL)	/* about 100 ms of this process's own clock, spinning: a sleep would need the guest's timers, which are not what is measured */
			;
	}
#endif
	put("<6>init: done, asking for a reboot");
	flush();
	sys(169, 0xfee1dead, 672274793, 0x01234567, 0, 0);	/* LINUX_REBOOT_CMD_RESTART */
	for (;;)
		sys(24, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n  and $-16, %rsp\n  call cmain\n  hlt\n");
