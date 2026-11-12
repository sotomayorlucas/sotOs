/*
 * vmm_trace.c -- the system calls of a Linux guest, seen from outside it (docs/vmi-design.md, phase 1).
 *
 * The kernel module turns every SYSCALL and SYSRET of the guest into SOT_VMEXIT_UD (EFER.SCE off, #UD intercepted).  Here the
 * instruction is read from the guest's memory through its own page tables, the call is written down at its entry (number in RAX,
 * arguments in RDI RSI RDX R10 R8 R9, the address space in CR3) and printed at its return with the result in RAX, matched by
 * (CR3, return address).  The kernel is then told which instruction it was, and runs it.  Nothing here is in the TCB.
 *
 * One line per call on the console:  sys: <process>[<cr3>] <name>(<args>) = <result>
 * Path arguments are read as strings from the guest; write()'s buffer is shown up to 40 bytes.
 *
 * Which process (phase 2, the light version): an address space (CR3) is named after the program an execve started in it.  A
 * successful execve does not come back through SYSRETQ and the new program runs in a CR3 not seen before, so the first unknown CR3
 * after an execve that did not return takes that program's name.  A heuristic -- two execs racing on one vCPU could swap names --
 * until the guest's own process list is read (task_struct, EPROCESS: docs/vmi-design.md, phase 2).
 */
#include "vmm.h"

static const char *const lx_name[] = {
	[0] = "read", [1] = "write", [2] = "open", [3] = "close", [4] = "stat", [5] = "fstat", [6] = "lstat", [7] = "poll",
	[8] = "lseek", [9] = "mmap", [10] = "mprotect", [11] = "munmap", [12] = "brk", [13] = "rt_sigaction",
	[14] = "rt_sigprocmask", [15] = "rt_sigreturn", [16] = "ioctl", [17] = "pread64", [18] = "pwrite64", [19] = "readv",
	[20] = "writev", [21] = "access", [22] = "pipe", [23] = "select", [24] = "sched_yield", [28] = "madvise", [32] = "dup",
	[33] = "dup2", [35] = "nanosleep", [39] = "getpid", [41] = "socket", [42] = "connect", [43] = "accept", [44] = "sendto",
	[45] = "recvfrom", [46] = "sendmsg", [47] = "recvmsg", [49] = "bind", [50] = "listen", [56] = "clone", [57] = "fork",
	[58] = "vfork", [59] = "execve", [60] = "exit", [61] = "wait4", [62] = "kill", [63] = "uname", [72] = "fcntl",
	[78] = "getdents", [79] = "getcwd", [80] = "chdir", [82] = "rename", [83] = "mkdir", [84] = "rmdir", [87] = "unlink",
	[89] = "readlink", [90] = "chmod", [92] = "chown", [95] = "umask", [96] = "gettimeofday", [97] = "getrlimit",
	[99] = "sysinfo", [102] = "getuid", [104] = "getgid", [105] = "setuid", [106] = "setgid", [107] = "geteuid",
	[108] = "getegid", [109] = "setpgid", [110] = "getppid", [111] = "getpgrp", [112] = "setsid", [137] = "statfs",
	[157] = "prctl", [158] = "arch_prctl", [165] = "mount", [166] = "umount2", [186] = "gettid", [202] = "futex",
	[217] = "getdents64", [218] = "set_tid_address", [228] = "clock_gettime", [230] = "clock_nanosleep",
	[231] = "exit_group", [232] = "epoll_wait", [257] = "openat", [262] = "newfstatat", [263] = "unlinkat",
	[270] = "pselect6", [271] = "ppoll", [273] = "set_robust_list", [281] = "epoll_pwait", [288] = "accept4",
	[293] = "pipe2", [302] = "prlimit64", [318] = "getrandom", [322] = "execveat", [332] = "statx", [334] = "rseq",
	[435] = "clone3", [439] = "faccessat2",
};
#define NNAMES	(sizeof(lx_name) / sizeof(lx_name[0]))

/* which argument (1-based) is a path to read from the guest, 0 = none */
static unsigned
path_arg(uint64_t nr)
{
	switch (nr) {
	case 2: case 4: case 6: case 21: case 59: case 80: case 82: case 83: case 84: case 87: case 89: case 90: case 92: case 137:
		return 1;
	case 257: case 262: case 263: case 322: case 332: case 439:
		return 2;
	}
	return 0;
}

struct pend {
	uint64_t cr3, ret, nr, a[6];
	int used;
};

/* the names of address spaces */
#define NPROC	64
static struct {
	uint64_t cr3;
	char name[24];
} procs[NPROC];
static unsigned nprocs;
static char exec_pending[24];		/* the program of the last execve that has not come back, "" = none */

static const char *
proc_name(uint64_t cr3)
{
	for (unsigned i = 0; i < nprocs && i < NPROC; i++)
		if (procs[i].cr3 == cr3)
			return procs[i].name;
	{
		unsigned k = nprocs++ % NPROC;			/* a new address space: it is what the pending execve started, or unknown */

		procs[k].cr3 = cr3;
		memcpy(procs[k].name, exec_pending[0] ? exec_pending : "?", sizeof(procs[k].name));
		exec_pending[0] = 0;
		return procs[k].name;
	}
}

/* the last component of a path in the guest, into exec_pending */
static void
note_exec(const struct sot_vm_run *r, uint64_t va)
{
	char path[96];
	uint64_t pa = 0;
	unsigned n = 0, base = 0;

	for (; n < sizeof(path) - 1; n++) {
		const uint8_t *b;

		if (n == 0 || ((va + n) & 0xFFF) == 0) {
			if (guest_gva_to_gpa(r, va + n, &pa) != 0)
				break;
		} else {
			pa++;
		}
		b = gpa_ptr(pa, 1);
		if (b == 0 || *b == 0)
			break;
		path[n] = (char)*b;
		if (*b == '/')
			base = n + 1;
	}
	path[n] = 0;
	n = 0;
	while (path[base + n] && n < sizeof(exec_pending) - 1) {
		exec_pending[n] = path[base + n];
		n++;
	}
	exec_pending[n] = 0;
}
static struct pend pend[32];
static unsigned pend_next;
uint64_t trace_calls, trace_returns, trace_lost;

/* ---- a line buffer, written to the console in one go ---- */
static char line[320];
static unsigned ll;

static void
lput(const char *s)
{
	while (*s && ll < sizeof(line) - 2)
		line[ll++] = *s++;
}

static void
lhex(uint64_t v)
{
	char t[19];
	int n = 0;

	lput("0x");
	do
		t[n++] = "0123456789abcdef"[v & 15];
	while ((v >>= 4) && n < 16);
	while (n)
		line[ll < sizeof(line) - 2 ? ll++ : ll] = t[--n];
}

static void
lnum(int64_t v)
{
	char t[21];
	int n = 0;
	uint64_t u = v < 0 ? (uint64_t)-v : (uint64_t)v;

	if (v < 0)
		lput("-");
	do
		t[n++] = (char)('0' + u % 10);
	while ((u /= 10) && n < 20);
	while (n)
		line[ll < sizeof(line) - 2 ? ll++ : ll] = t[--n];
}

/* a string (or the first bytes of a buffer) in the guest's memory, quoted; 0 = could not read it */
static int
lstr(const struct sot_vm_run *r, uint64_t va, uint64_t max, int is_buf)
{
	uint64_t pa = 0;

	lput("\"");
	for (uint64_t i = 0; i < max; i++) {
		const uint8_t *b;

		if (i == 0 || ((va + i) & 0xFFF) == 0) {
			if (guest_gva_to_gpa(r, va + i, &pa) != 0)
				break;
		} else {
			pa++;
		}
		b = gpa_ptr(pa, 1);
		if (b == 0 || (!is_buf && *b == 0))
			break;
		if (*b == '\n')
			lput("\\n");
		else if (*b < 0x20 || *b > 0x7E || *b == '"')
			lput(".");
		else {
			char ch[2] = { (char)*b, 0 };

			lput(ch);
		}
	}
	lput("\"");
	return 1;
}

static void
print_call(const struct sot_vm_run *r, const struct pend *p, int has_ret, uint64_t ret)
{
	unsigned pa = path_arg(p->nr), nargs = 3;

	ll = 0;
	lput("sys: ");
	lput(proc_name(p->cr3));
	lput("[");
	lhex(p->cr3);
	lput("] ");
	if (p->nr < NNAMES && lx_name[p->nr])
		lput(lx_name[p->nr]);
	else {
		lput("syscall_");
		lnum((int64_t)p->nr);
	}
	lput("(");
	if (p->nr == 9 || p->nr == 56 || p->nr == 202)
		nargs = 6;
	for (unsigned k = 0; k < nargs; k++) {
		if (k)
			lput(", ");
		if (r && pa == k + 1)
			lstr(r, p->a[k], 64, 0);
		else if (r && p->nr == 1 && k == 1)		/* write(fd, buf, n): the bytes */
			lstr(r, p->a[1], p->a[2] < 40 ? p->a[2] : 40, 1);
		else if (p->a[k] < 4096)
			lnum((int64_t)p->a[k]);
		else
			lhex(p->a[k]);
	}
	lput(")");
	if (has_ret) {
		lput(" = ");
		if ((int64_t)ret < 0 && (int64_t)ret > -4096)
			lnum((int64_t)ret);
		else if (ret < 4096)
			lnum((int64_t)ret);
		else
			lhex(ret);
	} else {
		lput(" = ?");
	}
	line[ll++] = '\n';
	line[ll] = 0;
	sot_puts(line);
}

int guest_fetch(const struct sot_vm_run *r, uint8_t *out, unsigned n);	/* vmm_mmio.c */

/* A SOT_VMEXIT_UD: what was it, and what the kernel should do with it */
uint32_t
trace_ud(const struct sot_vm_run *r)
{
	uint8_t c[4] = { 0, 0, 0, 0 };
	unsigned cpl = (r->cs_ar >> 5) & 3, l64 = (r->cs_ar >> 13) & 1;
	uint64_t cr3 = r->cr3 & 0x000FFFFFFFFFF000ULL;

	if (guest_fetch(r, c, 3) != 0)
		return SOT_VM_UD_DELIVER;
	if (cpl == 3 && l64 && c[0] == 0x0F && c[1] == 0x05) {	/* SYSCALL from 64-bit code */
		struct pend *p = &pend[pend_next++ % (sizeof(pend) / sizeof(pend[0]))];
		static const unsigned argreg[6] = { 7, 6, 2, 10, 8, 9 };	/* rdi rsi rdx r10 r8 r9 */

		if (p->used) {						/* the oldest never came back (execve, a signal, an IRET return) */
			print_call(0, p, 0, 0);
			trace_lost++;
		}
		p->used = 1;
		p->cr3 = cr3;
		p->ret = r->rip + 2;
		p->nr = r->gpr[0];
		for (unsigned k = 0; k < 6; k++)
			p->a[k] = r->gpr[argreg[k]];
		trace_calls++;
		(void)proc_name(cr3);					/* a new address space is named now, before an execve of its own */
		if (p->nr == 59 || p->nr == 322)			/* execve, execveat: the program a new address space will be */
			note_exec(r, p->nr == 59 ? p->a[0] : p->a[1]);
		if (p->nr == 60 || p->nr == 231) {			/* exit, exit_group: no return to wait for */
			print_call(r, p, 0, 0);
			p->used = 0;
		}
		return SOT_VM_UD_SYSCALL;
	}
	if (cpl == 0 && c[0] == 0x48 && c[1] == 0x0F && c[2] == 0x07) {	/* SYSRETQ */
		for (unsigned k = 0; k < sizeof(pend) / sizeof(pend[0]); k++) {
			struct pend *p = &pend[(pend_next - 1 - k) % (sizeof(pend) / sizeof(pend[0]))];

			if (p->used && p->cr3 == cr3 && p->ret == r->gpr[1]) {	/* rcx: where it returns to */
				print_call(r, p, 1, r->gpr[0]);
				if (p->nr == 59 || p->nr == 322)	/* an execve that came back failed: it started nothing */
					exec_pending[0] = 0;
				p->used = 0;
				trace_returns++;
				break;
			}
		}
		return SOT_VM_UD_SYSRET;
	}
	return SOT_VM_UD_DELIVER;				/* a real #UD (ud2, a 32-bit SYSCALL, a SYSRETL) */
}
