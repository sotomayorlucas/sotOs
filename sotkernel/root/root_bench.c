/*
 * root_bench.c -- cost of a guest syscall, three ways, in ONE boot (the same image runs under QEMU/KVM and on real hardware).
 *
 * A guest thread whose every syscall is a fault does N syscalls per mode and times each with RDTSC; the handler (the root
 * thread) answers them differently:
 *   A  the original path: the registers arrive through the IPC buffer, the answer is REGS_WRITE of the whole frame + a plain Reply
 *   B  SOT_REPLY_SYSRET: one Reply carries the result (registers still through the IPC buffer)
 *   C  SOT_REPLY_SYSRET + SOT_OBJ_SET_FAULTFRAME: the registers are written into a page the handler offered
 * Each iteration also includes the handler's Recv, so one sample = fault + Recv + answer + resume.  The samples are in TSC ticks of
 * the machine (not core clocks: with turbo they differ).  Prints min / p50 / p90 / p99 per mode and the RDTSC overhead.
 */
#include <sot.h>

#define N	8192
#define WARM	1024
#define NMODE	3
#define VA(n)	(0x0000008040000000ULL + (uint64_t)(n) * 0x1000)

void *memset(void *d, int c, size_t n) { uint8_t *p = d; while (n--) *p++ = (uint8_t)c; return d; }

static volatile uint64_t res[NMODE][N];
static uint64_t calib[N];
static uint8_t gstack[8192] __attribute__((aligned(16)));

static inline uint64_t
tsc(void)
{
	uint32_t lo, hi;

	__asm__ volatile("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi) : : "memory");
	return (uint64_t)hi << 32 | lo;
}

static void
putdec(uint64_t v)
{
	char b[21];
	int n = 21;

	do {
		b[--n] = (char)('0' + v % 10);
		v /= 10;
	} while (v != 0);
	(void)sot_write(b + n, (size_t)(21 - n));
}

static void
sort(uint64_t *a, unsigned n)		/* shell sort: no recursion, no allocation */
{
	for (unsigned gap = n / 2; gap > 0; gap /= 2)
		for (unsigned i = gap; i < n; i++) {
			uint64_t t = a[i];
			unsigned j = i;

			for (; j >= gap && a[j - gap] > t; j -= gap)
				a[j] = a[j - gap];
			a[j] = t;
		}
}

static void
report(const char *name, const uint64_t *s, unsigned n)
{
	sot_puts(name);
	sot_puts(": min "); putdec(s[0]);
	sot_puts("  p50 "); putdec(s[n / 2]);
	sot_puts("  p90 "); putdec(s[n * 9 / 10]);
	sot_puts("  p99 "); putdec(s[n * 99 / 100]);
	sot_puts("\n");
}

static void
guest(void)
{
	for (unsigned mode = 0; mode < NMODE; mode++) {
		(void)sot_syscall3(90 + mode, 0, 0, 0);			/* tells the handler a mode begins */
		for (unsigned i = 0; i < N + WARM; i++) {
			uint64_t t0 = tsc();

			(void)sot_syscall3(40 + mode, 1, 2, 3);
			uint64_t t1 = tsc();

			if (i >= WARM)
				res[mode][i - WARM] = t1 - t0;
		}
	}
	(void)sot_syscall3(200, 0, 0, 0);
	for (;;)
		;
}

static void
setup(uint64_t *ep_recv)
{
	struct sot_msg m = { 0 };
	(void)m;
	int64_t r[10];
	unsigned k = 0;

	r[k++] = sot_obj(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, 8, 50, 0);
	r[k++] = sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_ENDPOINT, 1, 51);
	r[k++] = sot_obj(SOT_OBJ_COPY, 51, 52, SOT_W, 9);
	r[k++] = sot_obj(SOT_OBJ_COPY, 51, 53, SOT_R, 0);
	r[k++] = sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_TCB, 1, 54);
	r[k++] = sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_FRAME, 1, 55);
	r[k++] = sot_obj(SOT_OBJ_MAP, 55, VA(0), SOT_R | SOT_W, SOT_CNODE_SELF);
	r[k++] = sot_obj(SOT_OBJ_SET_IPCBUF, VA(0), 0, 0, 0);
	r[k++] = sot_obj(SOT_OBJ_RETYPE, 50, SOT_T_FRAME, 1, 56);
	r[k++] = sot_obj(SOT_OBJ_MAP, 56, VA(1), SOT_R | SOT_W, SOT_CNODE_SELF);
	for (unsigned i = 0; i < k; i++)
		if (i == 0 ? r[i] <= 0 : r[i] != 0) {
			sot_puts("bench: setup step "); putdec(i); sot_puts(" failed: "); sot_puthex((uint64_t)r[i]); sot_puts("\n");
			sot_exit(1);
		}
	*ep_recv = 53;
}

void
_start_c(const struct sot_bootinfo *bi)
{
	struct sot_msg m = { 0 };
	struct sot_regs rg;
	volatile struct sot_ipcbuf *ib = (volatile struct sot_ipcbuf *)VA(0);
	volatile uint64_t *ff = (volatile uint64_t *)VA(1);
	uint64_t ep, mode = 0, p50[NMODE] = { 0 };
	(void)bi;

	setup(&ep);
	for (unsigned i = 0; i < N; i++) {		/* what a bare timestamp pair costs */
		uint64_t t0 = tsc();
		uint64_t t1 = tsc();

		calib[i] = t1 - t0;
	}
	sort(calib, N);
	sot_puts("bench: rdtsc pair: min "); putdec(calib[0]); sot_puts("  p50 "); putdec(calib[N / 2]); sot_puts("\n");

	if (sot_obj(SOT_OBJ_TCB_START, 54, (uint64_t)guest, (uint64_t)&gstack[8192 - 16], 10 | 52 << SOT_START_FAULT_SHIFT | SOT_START_INTERCEPT) != 0) {
		sot_puts("bench: cannot start the guest\n");
		sot_exit(1);
	}
	/* the first syscall arrives in the raw layout; switch the guest to the fault-frame layout (what LucAs uses), then go on */
	(void)sot_recv(ep, &m);
	(void)sot_obj(SOT_OBJ_REGS_READ, 54, (uint64_t)&rg, 0, 0);
	rg.rip = m.w[1] + 0;				/* raw layout: word 1 = rip, already after the syscall */
	(void)sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0);
	if ((sot_obj(SOT_OBJ_TCB_FLAGS, 54, 0, 10, 0) & 8) == 0) {
		sot_puts("bench: no fault-frame layout\n");
		sot_exit(1);
	}
	sot_reply(&m);

	for (;;) {
		uint64_t nr, rip;

		(void)sot_recv(ep, &m);
		if ((SOT_INFO_LABEL(m.w[0]) & SOT_FAULT_FRAME) != 0) {		/* the frame carries the registers */
			nr = ff[0];
			rip = ff[15];
		} else {
			nr = m.w[1];						/* rax: word 0 */
			rip = ib->mr[15];
		}
		if (nr >= 90 && nr < 90 + NMODE) {				/* a mode begins */
			mode = nr - 90;
			if (mode == 2 && sot_obj(SOT_OBJ_SET_FAULTFRAME, 56, 0, 0, 0) != 0) {
				sot_puts("bench: SET_FAULTFRAME failed\n");
				sot_exit(1);
			}
			m = (struct sot_msg){ .w = { SOT_INFO(SOT_REPLY_SYSRET, 1, 0), 0 } };
			(void)sot_reply(&m);
			continue;
		}
		if (nr == 200)
			break;
		if (mode == 0) {						/* A: the original answer: write the whole frame back, then a plain Reply */
			/* the frame as it came: MR0 rax, MR1 rbx, MR2 rcx (these three in registers: m.w[1..3]), MR3.. through the buffer */
			rg.rax = 0; rg.rbx = m.w[2]; rg.rcx = rip + 2; rg.rdx = ib->mr[3]; rg.rsi = ib->mr[4]; rg.rdi = ib->mr[5];
			rg.rbp = ib->mr[6]; rg.r8 = ib->mr[7]; rg.r9 = ib->mr[8]; rg.r10 = ib->mr[9]; rg.r11 = ib->mr[17];
			rg.r12 = ib->mr[11]; rg.r13 = ib->mr[12]; rg.r14 = ib->mr[13]; rg.r15 = ib->mr[14];
			rg.rip = rip + 2; rg.rsp = ib->mr[16]; rg.rflags = ib->mr[17];
			(void)sot_obj(SOT_OBJ_REGS_WRITE, 54, (uint64_t)&rg, 0, 0);
			m = (struct sot_msg){ .w = { SOT_INFO(0, 0, 0) } };
			(void)sot_reply(&m);
		} else {							/* B and C: one Reply with the result */
			m = (struct sot_msg){ .w = { SOT_INFO(SOT_REPLY_SYSRET, 1, 0), 0 } };
			(void)sot_reply(&m);
		}
	}

	sot_puts("\f");					/* a fresh page on a framebuffer console: the results stay on screen */
	sot_puts("bench: guest syscall round trip, TSC ticks (fault + recv + answer + resume), N=");
	putdec(N);
	sot_puts("\n");
	for (unsigned k = 0; k < NMODE; k++) {
		static uint64_t tmp[N];

		for (unsigned i = 0; i < N; i++)
			tmp[i] = res[k][i];
		sort(tmp, N);
		report(k == 0 ? "A original (REGS_WRITE + Reply)   " : k == 1 ? "B SOT_REPLY_SYSRET               " : "C SYSRET + shared fault frame     ", tmp, N);
		p50[k] = tmp[N / 2];
	}
	sot_puts("p50 vs A: B ");
	putdec(p50[0] > p50[1] ? (p50[0] - p50[1]) * 1000 / p50[0] : 0);
	sot_puts(" per mille faster, C ");
	putdec(p50[0] > p50[2] ? (p50[0] - p50[2]) * 1000 / p50[0] : 0);
	sot_puts(" per mille faster\n");
	sot_puts("bench: done\n");
	sot_exit(0);
}
