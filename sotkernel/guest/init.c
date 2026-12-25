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

/* ---- page protection from outside (SOT_OBJ_VM_PROT), seen from inside.  Only a monitor built for this test answers on port 0x5E8
 * (root/vmm_monitor.c, VMM_TEST_PROT); under any other this prints one line and does nothing.  The process finds the guest-physical frame
 * of a page of its own (/proc/self/pagemap), asks the monitor to take execute away from it, and calls into it: the monitor must see ONE
 * exit, an instruction fetch, at exactly that address, and the call must still return what the code returns. ---- */
static void outl(unsigned port, unsigned v) { __asm__ volatile("outl %0, %w1" :: "a"(v), "d"(port)); }
static unsigned inl(unsigned port) { unsigned v; __asm__ volatile("inl %w1, %0" : "=a"(v) : "d"(port)); return v; }
static unsigned ptv(unsigned i) { outl(0x5E8, i); return inl(0x5E8); }

static void
prot_test(void)
{
	static const unsigned char code[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };	/* mov $42, %eax; ret */
	volatile unsigned char *p;
	u64 ent = 0, pfn, fn;
	unsigned read_hits, hits, ret;
	int fd;

	if (sys(172, 3, 0, 0, 0, 0) != 0 || ptv(0) != 0x534F5450) {			/* iopl(3) */
		put("<6>init: prot: the monitor has no test port (not built with VMM_TEST_PROT): skipped");
		flush();
		return;
	}
	p = (volatile unsigned char *)sys(9, 0, 4096, 7, 0x22 | 0x2000 | 0x8000, -1);	/* mmap: rwx, private anonymous, locked, populated */
	fd = (int)sys(2, (i64)"/proc/self/pagemap", 0, 0, 0, 0);
	if ((i64)p < 0 || fd < 0 || sys(17, fd, (i64)&ent, 8, (i64)((u64)p / 4096 * 8), 0) != 8 || !(ent >> 63)) {
		put("<6>init: prot: could not find the page's frame");
		flush();
		return;
	}
	pfn = ent & ((1UL << 55) - 1);
	fn = (u64)p + 0x123;
	for (unsigned i = 0; i < sizeof(code); i++)
		p[0x123 + i] = code[i];
	ret = ((unsigned (*)(void))fn)();						/* before any protection: it is just code */
	outl(0x5E0, (unsigned)pfn);							/* no-execute */
	ret += p[0x123];								/* a read: allowed */
	p[0x800] = 1;									/* a write: allowed */
	read_hits = ptv(1);
	ret += ((unsigned (*)(void))fn)();						/* a fetch: one exit, then it runs */
	ret += ((unsigned (*)(void))fn)();						/* the monitor gave the page back: no second exit */
	hits = ptv(1);
	put("<6>init: prot nx: rc=");
	num(ptv(6));
	put(" read_hits=");
	num(read_hits);
	put(" hits=");
	num(hits);
	put(" rip_ok=");
	num((((u64)ptv(3) << 32) | ptv(2)) == fn);
	put(" gpa_ok=");
	num(ptv(4) == (unsigned)pfn);
	put(" qual=");
	num(ptv(5));
	put(" ret=");
	num(ret);
	put(" vmi=");									/* the monitor read this code through this process's page tables */
	num(ptv(14));
	flush();
	outl(0x5E4, (unsigned)pfn);							/* read-only */
	ret = p[0x800] + ((unsigned (*)(void))fn)();					/* a read and a fetch: allowed */
	read_hits = ptv(1) - hits;
	p[0x800] = 0x5A;								/* a write: one exit, then it lands */
	p[0x801] = 0x5B;
	put("<6>init: prot ro: rc=");
	num(ptv(6));
	put(" read_hits=");
	num(read_hits);
	put(" hits=");
	num(ptv(1) - hits);
	put(" gpa_ok=");
	num(ptv(4) == (unsigned)pfn);
	put(" qual=");
	num(ptv(5));
	put(" gla_ok=");
	num(ptv(9) ? ((((u64)ptv(8) << 32) | ptv(7)) & ~0xFFFUL) == (u64)p : 2);	/* 2: the CPU gave no linear address (AMD) */
	put(" ret=");
	num(ret);
	put(" value=");
	num((u64)p[0x800] + p[0x801]);
	flush();
	outl(0x5E0, 0xFFFFFFF);								/* a frame nothing maps: refused, nothing changes */
	put("<6>init: prot unmapped: rc=");
	num(ptv(6));
	flush();
}

/* ---- single-step from outside (`step` in SOT_OBJ_VM_RUN), seen from inside.  The monitor TRACES a page of this process: every
 * instruction in it costs an exit for the fetch and one for the step.  Three things must hold.  The monitor saw every instruction
 * (it reports the bytes whose instruction ran).  The process cannot time it: rdtsc around 64 traced NOPs.  And a process that
 * single-steps ITSELF over traced code (RFLAGS.TF, a SIGTRAP after each instruction) takes exactly the traps it takes untraced. ---- */
static unsigned trap_n;
static u64 trap_hash, trap_base;

static void
on_trap(int sig, void *info, void *uc)
{
	(void)sig; (void)info;
	trap_n++;
	trap_hash = trap_hash * 31 + (*(u64 *)((char *)uc + 168) - trap_base);		/* uc_mcontext's rip */
}

__asm__(".globl sig_return\nsig_return:\n  mov $15, %eax\n  syscall\n");
extern void sig_return(void);

static void
step_test(void)
{
	static const unsigned char tf_on[] = { 0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D };	/* pushfq; orq $0x100,(%rsp); popfq */
	static const unsigned char tf_off[] = { 0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D, 0xC3 };	/* pushfq; andq $~0x100,(%rsp); popfq; ret */
	struct { void *handler; u64 flags; void *restorer; u64 mask; } sa = { (void *)on_trap, 4 | 0x04000000, (void *)sig_return, 0 };
	volatile unsigned char *p;
	u64 ent = 0, plain = ~0UL, traced = ~0UL, h_plain;
	unsigned n = 0, n_plain, pfn, fetches, steps;
	int fd;

	if (ptv(0) != 0x534F5450)
		return;										/* prot_test said so already */
	p = (volatile unsigned char *)sys(9, 0, 4096, 7, 0x22 | 0x2000 | 0x8000, -1);
	fd = (int)sys(2, (i64)"/proc/self/pagemap", 0, 0, 0, 0);
	if ((i64)p < 0 || fd < 0 || sys(17, fd, (i64)&ent, 8, (i64)((u64)p / 4096 * 8), 0) != 8 || !(ent >> 63))
		return;
	pfn = (unsigned)(ent & ((1UL << 55) - 1));
	for (unsigned i = 0; i < 64; i++)
		p[0x200 + i] = 0x90;								/* 64 NOPs... */
	p[0x240] = 0xC3;									/* ...and ret */
	for (unsigned i = 0; i < sizeof(tf_on); i++)
		p[0x400 + n++] = tf_on[i];
	for (unsigned i = 0; i < 16; i++)
		p[0x400 + n++] = 0x90;
	for (unsigned i = 0; i < sizeof(tf_off); i++)
		p[0x400 + n++] = tf_off[i];
	for (int trial = 0; trial < 16; trial++) {						/* the best of 16: an interrupt in the middle is not the monitor's cost */
		u64 t0 = rdtsc(), t;

		((void (*)(void))((u64)p + 0x200))();
		t = rdtsc() - t0;
		if (t < plain)
			plain = t;
	}
	outl(0x5EC, pfn);
	for (int trial = 0; trial < 16; trial++) {
		u64 t0 = rdtsc(), t;

		((void (*)(void))((u64)p + 0x200))();
		t = rdtsc() - t0;
		if (t < traced)
			traced = t;
	}
	outl(0x5EC, 0xFFFFFFFFu);
	fetches = ptv(10);
	steps = ptv(13);
	put("<6>init: step trace: rc=");
	num(ptv(6));
	put(" fetches=");
	num(fetches);
	put(" steps_match=");
	num(steps == fetches);
	put(" all_seen=");
	num(ptv(11) == 0xFFFFFFFFu && ptv(12) == 0xFFFFFFFFu && fetches >= 16 * 65);
	put(" ticks_plain=");
	num(plain);
	put(" ticks_traced=");
	num(traced);
	put(" per_instruction=");
	num(traced > plain ? (traced - plain) / 65 : 0);
	flush();
	if (sys(13, 5, (i64)&sa, 0, 8, 0) != 0)							/* rt_sigaction(SIGTRAP) */
		return;
	trap_base = (u64)p;
	for (int i = 0; i < 100; i++)								/* a hundred times: a trap lost to an interrupt that arrives at the wrong moment is rare */
		((void (*)(void))((u64)p + 0x400))();
	n_plain = trap_n;
	h_plain = trap_hash;
	trap_n = 0;
	trap_hash = 0;
	outl(0x5EC, pfn);
	for (int i = 0; i < 100; i++)
		((void (*)(void))((u64)p + 0x400))();
	outl(0x5EC, 0xFFFFFFFFu);
	put("<6>init: step tf: traps_plain=");
	num(n_plain);
	put(" traps_traced=");
	num(trap_n);
	put(" same_addresses=");
	num(trap_hash == h_plain);
	put(" fetches=");
	num(ptv(10) - fetches);
	flush();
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
	{	/* the same, the way pafish and al-khaser measure it: ten samples with a pause before each, so every exit is a COLD one, and
		 * the MEAN must look like a CPU's (pafish: 0 < mean < 1000).  The minimum above cannot see what this sees.  The median is
		 * printed too: under a hypervisor below this one, a sample now and then carries that hypervisor's own delay, which nothing
		 * here can hide, and one such sample moves the mean and not the median. */
		u64 v[10], tot = 0, worst = 0;
		int back = 0;

		for (int i = 0; i < 10; i++) {
			u64 ts[2] = { 0, 200000000 }, t0, t1;

			sys(35, (long)ts, 0, 0, 0, 0);			/* nanosleep, 200 ms */
			t0 = rdtsc();
			cpuid(0, r);
			t1 = rdtsc();
			v[i] = t1 > t0 ? t1 - t0 : 0;
			if (t1 <= t0)
				back++;
			tot += v[i];
			if (v[i] > worst)
				worst = v[i];
		}
		for (int i = 1; i < 10; i++)
			for (int j = i; j > 0 && v[j - 1] > v[j]; j--) { u64 x = v[j]; v[j] = v[j - 1]; v[j - 1] = x; }
		put("<6>init: rdtsc;cpuid;rdtsc after a pause, ten times: median ");
		num((v[4] + v[5]) / 2);
		put(" mean ");
		num(tot / 10);
		put(" worst ");
		num(worst);
		put(" backwards ");
		num((u64)back);
		flush();
	}
	prot_test();
	step_test();
	put("<6>init: done, asking for a reboot");
	flush();
	sys(169, 0xfee1dead, 672274793, 0x01234567, 0, 0);	/* LINUX_REBOOT_CMD_RESTART */
	for (;;)
		sys(24, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n  and $-16, %rsp\n  call cmain\n  hlt\n");
