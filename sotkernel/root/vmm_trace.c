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

static const char *const lx_name[] __attribute__((unused)) = {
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

#ifdef VMM_GUEST_WINDOWS
#include "vmm_ntnames.h"						/* tools/gen_ntnames.py, from the ntdll.dll of the guest's build */
#define WINGUEST	1
#else
#define WINGUEST	0
#endif

/* the name of a system-call number of the guest, or 0 */
static const char *
sysname(uint64_t nr)
{
#ifdef VMM_GUEST_WINDOWS
	return nr < NT_NAMES ? nt_name[nr] : 0;
#else
	return nr < NNAMES ? lx_name[nr] : 0;
#endif
}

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


/* ---- who: the task behind a system call, read from outside (docs/vmi-design.md, phase 2) ----
 * The guest kernel carries its own type information (BTF, CONFIG_DEBUG_INFO_BTF): the layout of task_struct and mm_struct.  The monitor finds
 * that blob in the guest's memory once and learns the offsets of pid, tgid, comm, the list of tasks, mm and pgd.  Then it finds the boot task
 * (the one named "swapper/0"), which gives the base of the kernel's direct map (randomised) and the head of the list of tasks, and for each
 * address space a call comes from it walks that list for the task whose mm->pgd is the CR3.  No agent in the guest, no symbol file, nothing
 * per-CPU (a kernel may leave those variables out of its BTF). */
struct btf_hdr { uint16_t magic; uint8_t ver, flags; uint32_t hdr_len, type_off, type_len, str_off, str_len; };

extern uint64_t guest_ram_bytes;					/* vmm_main.c */

#define BTF_MAXID	(1u << 19)
static uint32_t tix[BTF_MAXID];						/* type id -> offset of its record in the type section */

static struct {
	int state;				/* 0 not tried, 1 found, -1 gave up */
	unsigned tries;
	uint32_t o_pid, o_tgid, o_comm, o_tasks, o_mm, o_pgd;	/* byte offsets: task_struct pid, tgid, comm, the list `tasks`, `mm`; mm_struct pgd */
	uint64_t base, init_pa;			/* the direct map's base; where the boot task is in guest memory */
} W;

struct task { char comm[16]; int32_t pid, tgid; };

static int
streq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

/* a guest virtual address through the page tables the kernel itself uses: with page-table isolation the CR3 of user mode has no kernel
 * mappings, but the two roots are the halves of one 8 KiB pair (kernel first) */
static int
kxlat(const struct sot_vm_run *r, uint64_t va, uint64_t *pa)
{
	struct sot_vm_run t = *r;

	t.cr3 = r->cr3 & 0x000FFFFFFFFFF000ULL;
	if (guest_gva_to_gpa(&t, va, pa) == 0)
		return 0;
	t.cr3 &= ~0x1000ULL;
	return guest_gva_to_gpa(&t, va, pa);
}

/* ---- BTF ---- */
static const uint8_t *btf_t, *btf_str;
static uint32_t btf_strlen;

static const char *
bname(uint32_t off)
{
	return off < btf_strlen ? (const char *)btf_str + off : "";
}

/* the byte offset of member `want` in struct `id`, looking inside anonymous structs and unions; -1 if absent */
static int64_t
member_off(uint32_t id, const char *want, unsigned depth)
{
	const uint8_t *t;
	uint32_t info, kind, vlen;

	if (id == 0 || id >= BTF_MAXID || depth > 6)
		return -1;
	t = btf_t + tix[id];
	info = *(const uint32_t *)(t + 4);
	kind = (info >> 24) & 0x1F;
	vlen = info & 0xFFFF;
	if (kind != 4 && kind != 5)
		return -1;
	for (uint32_t k = 0; k < vlen; k++) {
		const uint8_t *m = t + 12 + k * 12;
		uint32_t mn = *(const uint32_t *)m, mt = *(const uint32_t *)(m + 4), mo = *(const uint32_t *)(m + 8) & ((info >> 31) ? 0xFFFFFFu : 0xFFFFFFFFu);

		if (mn != 0 && streq(bname(mn), want))
			return mo / 8;
		if (mn == 0) {						/* an anonymous struct or union: its members count as ours */
			uint32_t ty = mt;

			for (unsigned g = 0; g < 8 && ty && ty < BTF_MAXID; g++) {	/* through typedef, volatile, const, restrict */
				uint32_t ki = (*(const uint32_t *)(btf_t + tix[ty] + 4) >> 24) & 0x1F;

				if (ki != 8 && ki != 9 && ki != 10 && ki != 11)
					break;
				ty = *(const uint32_t *)(btf_t + tix[ty] + 8);
			}
			{
				int64_t r = member_off(ty, want, depth + 1);

				if (r >= 0)
					return r + mo / 8;
			}
		}
	}
	return -1;
}

/* index the type section and learn the offsets; 0 = all found */
static int
btf_parse(const uint8_t *base, const struct btf_hdr *h)
{
	const uint8_t *t = base + h->hdr_len + h->type_off, *te = t + h->type_len;
	uint32_t id = 0, task_id = 0, mm_id = 0, task_vlen = 0, mm_vlen = 0;
	int64_t o;

	btf_t = t;
	btf_str = base + h->hdr_len + h->str_off;
	btf_strlen = h->str_len;
	while (t + 12 <= te && id + 1 < BTF_MAXID) {
		uint32_t name = *(const uint32_t *)t, info = *(const uint32_t *)(t + 4), kind = (info >> 24) & 0x1F, vlen = info & 0xFFFF, extra = 0;

		id++;
		tix[id] = (uint32_t)(t - btf_t);
		switch (kind) {
		case 1: case 14: case 17: extra = 4; break;
		case 3: extra = 12; break;
		case 4: case 5: case 15: case 19: extra = vlen * 12; break;
		case 6: case 13: extra = vlen * 8; break;
		default: break;
		}
		if (kind == 4 && streq(bname(name), "task_struct") && vlen > task_vlen) { task_id = id; task_vlen = vlen; }
		if (kind == 4 && streq(bname(name), "mm_struct") && vlen > mm_vlen) { mm_id = id; mm_vlen = vlen; }
		t += 12 + extra;
	}
	if (!task_id || !mm_id)
		return -1;
	if ((o = member_off(task_id, "pid", 0)) < 0) return -1;
	W.o_pid = (uint32_t)o;
	if ((o = member_off(task_id, "tgid", 0)) < 0) return -1;
	W.o_tgid = (uint32_t)o;
	if ((o = member_off(task_id, "comm", 0)) < 0) return -1;
	W.o_comm = (uint32_t)o;
	if ((o = member_off(task_id, "tasks", 0)) < 0) return -1;
	W.o_tasks = (uint32_t)o;
	if ((o = member_off(task_id, "mm", 0)) < 0) return -1;
	W.o_mm = (uint32_t)o;
	if ((o = member_off(mm_id, "pgd", 0)) < 0) return -1;
	W.o_pgd = (uint32_t)o;
	return 0;
}

/* look for the BTF blob in the kernel image around `anchor`, a guest physical address inside the image (the SYSRET instruction) */
static int
btf_locate(uint64_t anchor)
{
	uint64_t from = anchor > (32ULL << 20) ? anchor - (32ULL << 20) : 0, to = anchor + (160ULL << 20);

	if (to > guest_ram_bytes)
		to = guest_ram_bytes;
	for (uint64_t a = from; a + sizeof(struct btf_hdr) < to; a++) {
		const uint8_t *b = gpa_ptr(a, 2);
		const struct btf_hdr *h;

		if (b[0] != 0x9F || b[1] != 0xEB)
			continue;
		h = (const struct btf_hdr *)gpa_ptr(a, sizeof(*h));
		if (h->ver != 1 || h->hdr_len != 24 || h->type_off != 0 || h->str_off != h->type_len || h->str_len == 0 || h->str_len > (32u << 20) ||
		    h->type_len < 4096 || h->type_len > (64u << 20) || (h->type_len & 3) || a + h->hdr_len + h->type_len + h->str_len > guest_ram_bytes)
			continue;
		if (*(gpa_ptr(a + h->hdr_len + h->str_off, 1)) != 0)	/* the string section starts with the empty string */
			continue;
		if (btf_parse(gpa_ptr(a, h->hdr_len + h->type_len + h->str_len), h) == 0) {
			sot_puts("vmi: BTF of the guest kernel at "); sot_puthex(a);
			sot_puts(", task_struct pid/tgid/comm/tasks/mm at "); sot_puthex(W.o_pid); sot_puts("/"); sot_puthex(W.o_tgid); sot_puts("/");
			sot_puthex(W.o_comm); sot_puts("/"); sot_puthex(W.o_tasks); sot_puts("/"); sot_puthex(W.o_mm); sot_puts(", mm_struct pgd at "); sot_puthex(W.o_pgd); sot_puts("\n");
			return 0;
		}
	}
	return -1;
}

/* ---- the boot task, the direct map, the list of tasks ---- */
static int
printable_name(const uint8_t *c)
{
	return c && c[0] > 0x20 && c[0] < 0x7F && c[1] >= 0x20 && c[1] < 0x7F;
}

static uint64_t
rd64g(uint64_t pa)
{
	const uint8_t *q = gpa_ptr(pa, 8);

	return q ? *(const uint64_t *)q : 0;
}

/* the task "swapper/0" (pid 0, no mm, a list of tasks that points into the direct map): where it is, and the base of the direct map under
 * which the task that follows it has a readable name and a pid */
static int
tasks_find(void)
{
	static const char pat[] = "swapper/0";

	for (uint64_t y = 0; y + 16 <= guest_ram_bytes; y += 8) {
		const uint8_t *c = gpa_ptr(y, 16);
		uint64_t x, next;

		if (c == 0 || c[0] != 's' || c[8] != '0')
			continue;
		{
			unsigned k = 0;

			while (pat[k] && c[k] == (uint8_t)pat[k])
				k++;
			if (pat[k] || c[9] != 0)
				continue;
		}
		if (y < W.o_comm)
			continue;
		x = y - W.o_comm;
		if (x + W.o_tasks + 16 > guest_ram_bytes || *(const int32_t *)gpa_ptr(x + W.o_pid, 4) != 0 || rd64g(x + W.o_mm) != 0)
			continue;
		next = rd64g(x + W.o_tasks);
		if (next < 0xFFFF800000000000ULL)
			continue;
		for (uint64_t b = next & ~0x3FFFFFFFULL; b >= 0xFFFF800000000000ULL && next - b < guest_ram_bytes; b -= 0x40000000ULL) {
			uint64_t t = next - W.o_tasks - b;			/* the next task's place in guest memory */
			int32_t pid;

			if (t + W.o_comm + 16 > guest_ram_bytes)
				continue;
			pid = *(const int32_t *)gpa_ptr(t + W.o_pid, 4);
			if (pid > 0 && pid < 4194304 && printable_name(gpa_ptr(t + W.o_comm, 16))) {
				W.init_pa = x;
				W.base = b;
				sot_puts("vmi: boot task at "); sot_puthex(x); sot_puts(", direct map at "); sot_puthex(b); sot_puts("\n");
				return 0;
			}
		}
	}
	return -1;
}

#define NWHO	128
static struct { uint64_t cr3, tpa; struct task t; } who[NWHO];		/* tpa: where the task was in guest memory when it was found */
static unsigned nwho;

/* the task behind an address space: the one on the list whose mm->pgd is this CR3 (PTI: the user root is the second half of the pair) */
static int
find_task(const struct sot_vm_run *r, struct task *out)
{
	uint64_t want = r->cr3 & 0x000FFFFFFFFFF000ULL, x = W.init_pa;

	if (W.state != 1)
		return -1;
	for (unsigned i = 0; i < nwho && i < NWHO; i++)
		if (who[i].cr3 == want) {
			/* the page may have been freed and used for another process's page tables: the task found for it must still be that task, with this pgd */
			uint64_t t = who[i].tpa, mm = rd64g(t + W.o_mm), pgd;

			if (*(const int32_t *)gpa_ptr(t + W.o_pid, 4) == who[i].t.pid && *(const int32_t *)gpa_ptr(t + W.o_tgid, 4) == who[i].t.tgid &&
			    mm >= W.base && mm - W.base + W.o_pgd + 8 <= guest_ram_bytes && (pgd = rd64g(mm - W.base + W.o_pgd)) >= W.base &&
			    ((pgd - W.base) & ~0x1FFFULL) == (want & ~0x1FFFULL)) {
				*out = who[i].t;
				return 0;
			}
			who[i].cr3 = 0;						/* stale: look it up again */
		}
	for (unsigned n = 0; n < 16384; n++) {
		uint64_t next = rd64g(x + W.o_tasks), t, mm, pgd;

		if (next < W.base || (t = next - W.base - W.o_tasks) + W.o_comm + 16 > guest_ram_bytes)
			return -1;
		if (t == W.init_pa)
			break;
		x = t;
		mm = rd64g(x + W.o_mm);
		if (mm < W.base || mm - W.base + W.o_pgd + 8 > guest_ram_bytes)
			continue;						/* a kernel thread */
		pgd = rd64g(mm - W.base + W.o_pgd);
		if (pgd >= W.base && ((pgd - W.base) & ~0x1FFFULL) == (want & ~0x1FFFULL)) {
			struct task k;

			k.pid = *(const int32_t *)gpa_ptr(x + W.o_pid, 4);
			k.tgid = *(const int32_t *)gpa_ptr(x + W.o_tgid, 4);
			for (unsigned i = 0; i < 16; i++)
				k.comm[i] = (char)*gpa_ptr(x + W.o_comm + i, 1);
			k.comm[15] = 0;
			{
				unsigned slot = nwho % NWHO;

				for (unsigned i = 0; i < nwho && i < NWHO; i++)
					if (who[i].cr3 == 0)
						slot = i;				/* reuse a stale entry first */
				who[slot].cr3 = want;
				who[slot].tpa = x;
				who[slot].t = k;
				if (slot == nwho % NWHO)
					nwho++;
			}
			*out = k;
			return 0;
		}
	}
	return -1;
}

/* 8 bytes of the guest's memory at a virtual address of the current address space, or 0 */
static uint64_t __attribute__((unused))
rd64u(const struct sot_vm_run *r, uint64_t va)
{
	uint64_t pa;
	const uint8_t *q;

	if (guest_gva_to_gpa(r, va, &pa) != 0 || (q = gpa_ptr(pa, 8)) == 0)
		return 0;
	return *(const uint64_t *)q;
}

struct pend {
	uint64_t cr3, ret, nr, a[6];
	int used, has_task;
	struct task task;
};


/* ---- the system-call policy (docs/vmi-design.md): what the monitor does with a call before the guest's kernel hears of it ----
 * One rule per line, first match wins:   <action> <syscall|*> [<errno>] [<glob>]        (# starts a comment)
 *   deny    the call does not run: the guest sees it return -errno (EPERM by default) at once
 *   pause   the guest is held stopped (the operator resumes it with 0x14 on the console); the call goes on
 *   allow   the call goes on, and no later rule is looked at
 * <syscall> is a name (open, execve, ptrace ...), a number or *.  <glob> (with * wildcards) is matched against the path the call names (open, openat, execve, unlink,
 * rename, stat ... : the arguments the trace prints as paths); a rule with no glob matches the call whatever it names. */
enum { SA_ALLOW, SA_DENY, SA_PAUSE };
struct srule {
	int16_t nr;				/* -1 = any */
	uint8_t action;
	uint32_t err;
	char pat[72];
};
#define NSRULE	48
#ifdef VMM_SYSPOL
static struct srule srules[NSRULE];
static unsigned nsrules;
#endif
uint64_t trace_ud_ret;				/* what a denied call returns: vmm_main.c hands it to the kernel with SOT_VM_UD_SKIP */
int trace_blocked;				/* set while the event of a denied call is written */

#ifdef VMM_SYSPOL
static int
glob(const char *p, const char *s)
{
	for (;;) {
		if (*p == '*') {
			while (*p == '*')
				p++;
			if (!*p)
				return 1;
			for (; *s; s++)
				if (glob(p, s))
					return 1;
			return 0;
		}
		if (*p != *s)
			return 0;
		if (!*p)
			return 1;
		p++;
		s++;
	}
}

static void
sp_string(const struct sot_vm_run *r, uint64_t va, char *out, unsigned max)
{
	uint64_t pa = 0;
	unsigned i = 0;

	for (; va && i + 1 < max; i++) {
		const uint8_t *b;

		if (i == 0 || ((va + i) & 0xFFF) == 0) {
			if (guest_gva_to_gpa(r, va + i, &pa) != 0)
				break;
		} else {
			pa++;
		}
		b = gpa_ptr(pa, 1);
		if (b == 0 || *b == 0)
			break;
		out[i] = (char)*b;
	}
	out[i] = 0;
}

static int
tok_is(const char *a, unsigned an, const char *b)
{
	unsigned i = 0;

	for (; i < an && b[i]; i++)
		if (a[i] != b[i])
			return 0;
	return i == an && b[i] == 0;
}

static int
errno_of(const char *a, unsigned an)
{
	static const struct { const char *n; int v; } e[] = {
		{ "EPERM", 1 }, { "ENOENT", 2 }, { "EIO", 5 }, { "EBADF", 9 }, { "EAGAIN", 11 }, { "EACCES", 13 }, { "EEXIST", 17 }, { "EINVAL", 22 },
		{ "ENOSYS", 38 }, { "ENETUNREACH", 101 }, { "ETIMEDOUT", 110 }, { "ECONNREFUSED", 111 },
	};

	for (unsigned i = 0; i < sizeof(e) / sizeof(e[0]); i++)
		if (tok_is(a, an, e[i].n))
			return e[i].v;
	return -1;
}

void
syspol_load(const char *p, unsigned n)
{
	nsrules = 0;
	for (unsigned i = 0; i < n && nsrules < NSRULE;) {
		const char *tok[4];
		unsigned tl[4], nt = 0;

		while (i < n && p[i] != '\n') {
			while (i < n && (p[i] == ' ' || p[i] == '\t' || p[i] == '\r'))
				i++;
			if (i >= n || p[i] == '\n' || p[i] == '#')
				break;
			tok[nt] = p + i;
			while (i < n && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n')
				i++;
			tl[nt] = (unsigned)(p + i - tok[nt]);
			if (nt < 4)
				nt++;
		}
		while (i < n && p[i] != '\n')
			i++;
		i++;
		if (nt >= 2) {
			struct srule *q = &srules[nsrules];
			int act = tok_is(tok[0], tl[0], "deny") ? SA_DENY : tok_is(tok[0], tl[0], "pause") ? SA_PAUSE : tok_is(tok[0], tl[0], "allow") ? SA_ALLOW : -1;
			unsigned k = 2;

			if (act < 0)
				continue;
			memset(q, 0, sizeof(*q));
			q->action = (uint8_t)act;
			q->err = 1;
			q->nr = -1;
			if (!(tl[1] == 1 && tok[1][0] == '*')) {
				unsigned v = 0;
				int found = -1;

				if (tok[1][0] >= '0' && tok[1][0] <= '9') {
					for (unsigned c = 0; c < tl[1]; c++)
						v = v * 10 + (unsigned)(tok[1][c] - '0');
					found = (int)v;
				} else {
					for (unsigned c = 0; c < NNAMES; c++)
						if (lx_name[c] && tok_is(tok[1], tl[1], lx_name[c]))
							found = (int)c;
				}
				if (found < 0)
					continue;						/* a call this table does not know: the rule is ignored */
				q->nr = (int16_t)found;
			}
			if (k < nt && errno_of(tok[k], tl[k]) > 0) {
				q->err = (uint32_t)errno_of(tok[k], tl[k]);
				k++;
			}
			if (k < nt && tl[k] < sizeof(q->pat))
				for (unsigned c = 0; c < tl[k]; c++)
					q->pat[c] = tok[k][c];
			nsrules++;
		}
	}
}

static int
syspol_eval(const struct sot_vm_run *r, const struct pend *p, uint64_t *ret)
{
	char path[128];
	int have = 0;

	for (unsigned i = 0; i < nsrules; i++) {
		const struct srule *q = &srules[i];

		if (q->nr >= 0 && (uint64_t)q->nr != p->nr)
			continue;
		if (q->pat[0]) {
			unsigned pa = path_arg(p->nr);

			if (!pa)
				continue;
			if (!have) {
				sp_string(r, p->a[pa - 1], path, sizeof(path));
				have = 1;
			}
			if (!glob(q->pat, path))
				continue;
		}
		if (q->action == SA_DENY)
			*ret = (uint64_t)-(int64_t)q->err;
		return q->action;
	}
	return SA_ALLOW;
}

extern const uint8_t syspol_img[], syspol_img_end[];		/* vmm_blobs.S: the policy file given at build time (SYS_POLICY=) */

void
syspol_init(void)
{
	syspol_load((const char *)syspol_img, (unsigned)(syspol_img_end - syspol_img));
	if (nsrules) {
		sot_puts("vmm: system-call policy: ");
		sot_puthex(nsrules);
		sot_puts(" rules\n");
	}
}

/* the operator's console ("sys ..."): a rule in front of the others, the rules as text, none */
int
syspol_add(const char *text, unsigned n)
{
	static struct srule old[NSRULE];
	unsigned on = nsrules, k;

	memcpy(old, srules, sizeof(old));
	syspol_load(text, n);
	k = nsrules;
	if (k == 0) {
		memcpy(srules, old, sizeof(old));
		nsrules = on;
		return -1;
	}
	for (unsigned i = 0; i < on && k < NSRULE; i++)
		srules[k++] = old[i];
	nsrules = k;
	return 0;
}

void syspol_clear(void) { nsrules = 0; }

int
syspol_text(unsigned i, char *out, unsigned max)
{
	static const char *const an[] = { "allow", "deny", "pause" };
	unsigned o = 0;
	const char *s;
	char d[12];
	unsigned nd = 0, v;

	if (i >= nsrules)
		return -1;
	for (s = an[srules[i].action]; *s && o + 1 < max; s++)
		out[o++] = *s;
	if (o + 1 < max)
		out[o++] = ' ';
	if (srules[i].nr < 0) {
		if (o + 1 < max)
			out[o++] = '*';
	} else {
		for (s = lx_name[srules[i].nr]; s && *s && o + 1 < max; s++)
			out[o++] = *s;
	}
	if (srules[i].action == SA_DENY) {
		if (o + 1 < max)
			out[o++] = ' ';
		v = srules[i].err;
		while (v) {
			d[nd++] = (char)('0' + v % 10);
			v /= 10;
		}
		while (nd && o + 1 < max)
			out[o++] = d[--nd];
	}
	if (srules[i].pat[0]) {
		if (o + 1 < max)
			out[o++] = ' ';
		for (s = srules[i].pat; *s && o + 1 < max; s++)
			out[o++] = *s;
	}
	out[o] = 0;
	return 0;
}
#else
void syspol_init(void) {}
int syspol_add(const char *text, unsigned n) { (void)text; (void)n; return -1; }
void syspol_clear(void) {}
int syspol_text(unsigned i, char *out, unsigned max) { (void)i; (void)out; (void)max; return -1; }
#endif


#ifdef VMM_GUEST_WINDOWS
/* ---- who, on Windows (docs/vmi-design.md): the EPROCESS list ----
 * With kernel page-table isolation the CR3 of user mode does not map the kernel, but the monitor sees the kernel's own CR3 at any exit taken in kernel mode (an I/O port, a memory-mapped
 * register): the kernel half of every address space is the same.  Through it the monitor finds ntoskrnl.exe in memory (a PE image whose export directory is named ntoskrnl.exe, below a kernel
 * address the guest was seen executing), reads the export PsInitialSystemProcess, and walks ActiveProcessLinks.  The CR3 of a system call is the process's DirectoryTableBase or its
 * UserDirectoryTableBase.  The offsets are those of Windows 10 builds 19041-19045 (the LTSC 2021 ISO is 19044). */
#define EP_DIRBASE	0x28		/* KPROCESS.DirectoryTableBase */
#define EP_USERDIR	0x388		/* KPROCESS.UserDirectoryTableBase (found by looking for the value next to DirectoryTableBase in a process with KVA shadow) */
#define EP_PID		0x440		/* EPROCESS.UniqueProcessId */
#define EP_LINKS	0x448		/* EPROCESS.ActiveProcessLinks */
#define EP_NAME		0x5A8		/* EPROCESS.ImageFileName[15] */

static struct sot_vm_run krun;		/* the guest as it was at the last exit in kernel mode */
static int have_k;
static struct { int state; unsigned tries; uint64_t ntbase, system_ep; } WN;

static uint32_t k32(uint64_t va);

void
trace_note_exit(const struct sot_vm_run *r)
{
	if (((r->cs_ar >> 5) & 3) == 0 && (r->rip >> 47) == 0x1FFFF && (r->cr0 & 0x80000000u) && (!have_k || r->cr3 != krun.cr3)) {
		struct sot_vm_run save = krun;
		int had = have_k;

		krun = *r;						/* a kernel-mode exit under another CR3: use it if the kernel's image can be read through it (a CR3 of a process that has exited, or the page-table root of the entry trampoline, cannot) */
		have_k = 1;
		if (WN.state == 1 && (k32(WN.ntbase) & 0xFFFF) != 0x5A4D) {
			krun = save;
			have_k = had;
		}
	}
}

static int
kread(uint64_t va, void *out, unsigned n)
{
	uint8_t *o = out;

	for (unsigned i = 0; i < n; i++) {
		uint64_t pa;
		const uint8_t *b;

		if (!have_k || guest_gva_to_gpa(&krun, va + i, &pa) != 0 || (b = gpa_ptr(pa, 1)) == 0)
			return -1;
		o[i] = *b;
	}
	return 0;
}

static uint64_t
k64(uint64_t va)
{
	uint64_t v = 0;

	return kread(va, &v, 8) == 0 ? v : 0;
}

static uint32_t
k32(uint64_t va)
{
	uint32_t v = 0;

	return kread(va, &v, 4) == 0 ? v : 0;
}

/* is there a PE image at this address, and is its export directory called `want`? returns its size, or 0 */
static uint32_t
pe_named(uint64_t base, const char *want)
{
	uint32_t lfa, exp, nrva;
	char nm[16];

	if ((k32(base) & 0xFFFF) != 0x5A4D)
		return 0;
	lfa = k32(base + 0x3C);
	if (lfa < 0x40 || lfa > 0x400 || k32(base + lfa) != 0x4550)
		return 0;
	exp = k32(base + lfa + 24 + 112);
	if (exp == 0)
		return 0;
	nrva = k32(base + exp + 12);
	if (kread(base + nrva, nm, sizeof(nm)) != 0)
		return 0;
	for (unsigned i = 0; want[i]; i++)
		if (nm[i] != want[i])
			return 0;
	return k32(base + lfa + 24 + 56);
}

/* an export of the image at base, by name: its address, or 0 */
static uint64_t
pe_export(uint64_t base, const char *want)
{
	uint32_t lfa = k32(base + 0x3C), exp = k32(base + lfa + 24 + 112), nn = k32(base + exp + 24), fa = k32(base + exp + 28), na = k32(base + exp + 32), oa = k32(base + exp + 36);

	for (uint32_t i = 0; i < nn && i < 20000; i++) {
		char nm[32];
		uint32_t rva = k32(base + na + 4 * i);
		unsigned j = 0;

		if (kread(base + rva, nm, sizeof(nm)) != 0)
			continue;
		for (; want[j] && nm[j] == want[j]; j++)
			;
		if (!want[j] && nm[j] == 0) {
			uint16_t ord = 0;

			kread(base + oa + 2 * i, &ord, 2);
			return base + k32(base + fa + 4 * ord);
		}
	}
	return 0;
}

static int
win_locate(void)
{
	uint64_t top = krun.rip & ~0xFFFULL, a;

	if (!have_k)
		return -1;
	for (a = top; a > top - (96ULL << 20); a -= 0x1000)	/* walk down the pages below a kernel address until the image of ntoskrnl.exe starts */
		if (pe_named(a, "ntoskrnl.exe"))
			break;
	if (a <= top - (96ULL << 20))
		return -1;
	WN.ntbase = a;
	WN.system_ep = k64(pe_export(a, "PsInitialSystemProcess"));
	if (!WN.system_ep)
		return -1;
	sot_puts("vmi: ntoskrnl.exe at "); sot_puthex(WN.ntbase); sot_puts(", the System process at "); sot_puthex(WN.system_ep); sot_puts("\n");
	return 0;
}

static struct { uint64_t cr3, ep; struct task t; } wwho[NWHO];
static unsigned nwwho;

static int
win_find_task(const struct sot_vm_run *r, struct task *out)
{
	uint64_t want = r->cr3 & 0x000FFFFFFFFFF000ULL, ep;

	if (WN.state == 0 && have_k && WN.tries < 4) {
		WN.tries++;
		if (win_locate() == 0)
			WN.state = 1;
	}
	if (WN.state != 1)
		return -1;
	for (unsigned i = 0; i < nwwho && i < NWHO; i++)
		if (wwho[i].cr3 == want && k32(wwho[i].ep + EP_PID) == (uint32_t)wwho[i].t.pid) {
			*out = wwho[i].t;
			return 0;
		}
	ep = WN.system_ep;
	for (unsigned n = 0; n < 2048 && ep; n++) {
		uint64_t d = k64(ep + EP_DIRBASE) & 0x000FFFFFFFFFF000ULL, u = k64(ep + EP_USERDIR) & 0x000FFFFFFFFFF000ULL, next;

		if (d == want || (u && u == want)) {
			struct task k;

			k.pid = (int32_t)k32(ep + EP_PID);
			k.tgid = k.pid;
			kread(ep + EP_NAME, k.comm, 15);
			k.comm[15] = 0;
			{
				unsigned slot = nwwho % NWHO;

				wwho[slot].cr3 = want;
				wwho[slot].ep = ep;
				wwho[slot].t = k;
				if (slot == nwwho % NWHO)
					nwwho++;
			}
			*out = k;
			return 0;
		}
		next = k64(ep + EP_LINKS);
		if (next < 0xFFFF800000000000ULL)
			return -1;
		ep = next - EP_LINKS;
		if (ep == WN.system_ep)
			break;
	}
	return -1;
}
#else
void trace_note_exit(const struct sot_vm_run *r) { (void)r; }
#endif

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
static char line[1024];
static unsigned ll;

void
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


#if defined(VMM_TRACE_JSON) || defined(VMM_NET)
/* ---- the same events as sottrace's OCSF 1.3.0 NDJSON (src/sottrace/trace.c), one object per line, for the system calls of a guest the monitor cannot
 * see into otherwise.  The classes follow sottrace's: File System Activity 1001 (Open 14, Read 2, Update 3, Delete 4, Rename 5), Network Activity 4001
 * (Open 1, Traffic 6), Process Activity 1007 (Launch 1, Terminate 2), and everything else as an `Other` with the system call in `syscall`.  No `time`:
 * the guest has no wall clock the monitor trusts; the TSC goes in `unmapped.tsc` and a `Clock Anchor` event every two seconds lets
 * tools/sottrace_ocsf.py stamp the time on the host, as it does for sottrace itself. ---- */
static uint64_t jseq;

void
ju(uint64_t v)
{
	char t[21];
	int n = 0;

	do {
		t[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v && n < 20);
	while (n && ll < sizeof(line) - 2)
		line[ll++] = t[--n];
}

/* one byte as JSON text inside quotes */
/* the operator's list ("quiet add <name>"): the same, at run time */
static char rq[8][16];
static int __attribute__((unused))
rquiet(const char *c)
{
	for (unsigned i = 0; i < 8; i++)
		if (rq[i][0] && streq(rq[i], c))
			return 1;
	return 0;
}

/* Processes whose events are not written (TRACE_QUIET="udevadm systemd-udevd ..." at build time): a guest that boots under the trace spends most of its time printing, and the noisy ones (udev, multipath) say little.  They are still followed (file descriptors, the tree), only the line is not written; trace_muted counts them. */
static int jmute;
uint64_t trace_muted;
#ifdef VMM_QUIET
static int
quiet_comm(const char *c)
{
	const char *q = VMM_QUIET;

	while (*q) {
		unsigned n = 0;

		while (q[n] && q[n] != ' ')
			n++;
		if (n && c[0]) {
			unsigned i = 0;

			while (i < n && c[i] == q[i])
				i++;
			if (i == n && (c[i] == 0 || n >= 15))
				return 1;
		}
		q += n + (q[n] == ' ');
	}
	return 0;
}
#endif

static void
jchar(uint8_t c)
{
	if (c == '"' || c == '\\') {
		lput(c == '"' ? "\\\"" : "\\\\");
	} else if (c < 0x20 || c >= 0x7F) {
		static const char hx[] = "0123456789abcdef";

		lput("\\u00");
		if (ll < sizeof(line) - 3) {
			line[ll++] = hx[c >> 4];
			line[ll++] = hx[c & 15];
		}
	} else if (ll < sizeof(line) - 2) {
		line[ll++] = (char)c;
	}
}

void
jtext(const char *s)
{
	for (; *s; s++)
		jchar((uint8_t)*s);
}

void
jbegin(uint32_t cls, const char *cname, uint32_t act, const char *aname, uint32_t sev, uint64_t pid, const char *comm)
{
	ll = 0;
	lput("{\"class_uid\":"); ju(cls); lput(",\"class_name\":\""); lput(cname);
	lput("\",\"activity_id\":"); ju(act); lput(",\"activity_name\":\""); lput(aname);
	lput("\",\"category_uid\":"); ju(cls / 1000); lput(",\"type_uid\":"); ju(cls ? (uint64_t)cls * 100 + act : act); lput(",\"severity_id\":"); ju(sev);
	lput(",\"metadata\":{\"uid\":"); ju(++jseq);
	lput(",\"version\":\"1.3.0\",\"product\":{\"name\":\"sotOS\",\"vendor_name\":\"BASE4\",\"feature\":{\"name\":\"sottrace\"}}}");
	lput(",\"actor\":{\"process\":{\"pid\":"); ju(pid);
	if (comm) {
		lput(",\"name\":\"");
		for (unsigned k = 0; k < 16 && comm[k]; k++)
			jchar((uint8_t)comm[k]);
		lput("\"");
	}
	lput("}}");
}

int jhasbytes;
uint64_t jbytes;
const char *jextra;						/* a JSON fragment ("key":value) for `unmapped`, set by the caller before jend */

void
jend(void)
{
	lput(",\"unmapped\":{\"tsc\":"); ju(host_rdtsc()); lput(",\"sot_kind\":0,\"vm\":1");
	if (jhasbytes) {
		lput(",\"bytes\":"); ju(jbytes);
		jhasbytes = 0;
	}
	if (jextra) {
		lput(","); lput(jextra);
		jextra = 0;
	}
	lput("}}\n");
	if (jmute) {
		trace_muted++;
		return;
	}
	for (unsigned o = 0; o < ll; o += 128)			/* the kernel's write takes at most 128 bytes at a time */
		(void)sot_write(line + o, ll - o > 128 ? 128 : ll - o);
}

/* the clock anchor sottrace writes (activity 3, class 0): tools/sottrace_ocsf.py fits the TSC to the host's clock with two of them */
void
janchor(void)
{
	static uint64_t next;

	if (host_rdtsc() < next)
		return;
	next = host_rdtsc() + tsc_hz * 2;
	jbegin(0, "Base Event", 3, "Clock Anchor", 1, 0, 0);
	jend();
}

/* what follows is only for the system-call trace */
#endif
#ifdef VMM_TRACE_JSON
static int
gread(const struct sot_vm_run *r, uint64_t va, uint8_t *out, unsigned n)
{
	uint64_t pa = 0;

	for (unsigned i = 0; i < n; i++) {
		const uint8_t *b;

		if (i == 0 || ((va + i) & 0xFFF) == 0) {
			if (guest_gva_to_gpa(r, va + i, &pa) != 0)
				return i ? (int)i : -1;
		} else {
			pa++;
		}
		b = gpa_ptr(pa, 1);
		if (b == 0)
			return i ? (int)i : -1;
		out[i] = *b;
	}
	return (int)n;
}

/* a NUL-terminated string of the guest, at most max-1 bytes, into out */
static void
gstring(const struct sot_vm_run *r, uint64_t va, char *out, unsigned max)
{
	unsigned i = 0;

	if (va)
		for (; i + 1 < max; i++) {
			uint8_t c;

			if (gread(r, va + i, &c, 1) != 1 || c == 0)
				break;
			out[i] = (char)c;
		}
	out[i] = 0;
}

/* what the monitor knows about a descriptor of a process: a file with its path, or a socket with the peer it was connected to */
struct fdent {
	uint64_t cr3;
	int32_t fd;
	uint8_t kind, fam;			/* kind: 0 free, 1 file, 2 socket; fam: AF_INET 2, AF_UNIX 1, AF_INET6 10, 0 unknown */
	uint16_t port;
	uint8_t addr[16];
	char path[72];				/* the file's path, or an AF_UNIX socket's name */
};
#define NFD	768
static struct fdent fdt[NFD];
static unsigned fdn;

static struct fdent *
fd_find(uint64_t cr3, int64_t fd)
{
	for (unsigned i = 0; i < NFD; i++)
		if (fdt[i].kind && fdt[i].cr3 == cr3 && fdt[i].fd == (int32_t)fd)
			return &fdt[i];
	return 0;
}

static struct fdent *
fd_new(uint64_t cr3, int64_t fd, unsigned kind)
{
	struct fdent *e = fd_find(cr3, fd);

	if (!e)
		e = &fdt[fdn++ % NFD];
	memset(e, 0, sizeof(*e));
	e->cr3 = cr3;
	e->fd = (int32_t)fd;
	e->kind = (uint8_t)kind;
	return e;
}

/* A new address space starts with the descriptors of the one it came from: a forked child, and a program after execve (which also gets a new CR3).  The
 * monitor writes down "the task with this pid will inherit from that CR3" and copies at the first call it sees of a different CR3 for that pid. */
#define NINH	32
static struct { uint32_t pid; uint64_t from; } inh[NINH];
static unsigned inh_n;

static void
fd_inherit_now(uint64_t from, uint64_t to)
{
	for (unsigned i = 0; i < NFD; i++) {
		struct fdent *src = &fdt[i];

		if (src->kind && src->cr3 == from && !fd_find(to, src->fd)) {
			struct fdent c = *src;
			struct fdent *e = fd_new(to, c.fd, c.kind);

			c.cr3 = to;
			*e = c;
		}
	}
}

static void
inherit_note(uint32_t pid, uint64_t from_cr3)
{
	for (unsigned i = 0; i < nwho && i < NWHO; i++)				/* the child may have run first: it is already known */
		if (who[i].cr3 && who[i].t.tgid == (int32_t)pid && who[i].cr3 != from_cr3) {
			fd_inherit_now(from_cr3, who[i].cr3);
			return;
		}
	inh[inh_n++ % NINH].pid = pid;
	inh[(inh_n - 1) % NINH].from = from_cr3;
}

static void
inherit_check(uint32_t tgid, uint64_t cr3)
{
	for (unsigned i = 0; i < NINH; i++)
		if (inh[i].pid == tgid && inh[i].from && inh[i].from != cr3) {
			fd_inherit_now(inh[i].from, cr3);
			inh[i].from = 0;
		}
}

/* a sockaddr of the guest into e: AF_INET, AF_INET6 and AF_UNIX; 0 = it was none of them */
static int
sa_decode(const struct sot_vm_run *r, uint64_t va, uint64_t len, struct fdent *e)
{
	uint8_t sa[110];
	int n;

	if (va == 0 || len < 2 || (n = gread(r, va, sa, len > sizeof(sa) ? (unsigned)sizeof(sa) : (unsigned)len)) < 2)
		return 0;
	if (sa[0] == 2 && sa[1] == 0 && n >= 8) {
		e->fam = 2;
		e->port = (uint16_t)(sa[2] << 8 | sa[3]);
		memcpy(e->addr, sa + 4, 4);
		return 1;
	}
	if (sa[0] == 10 && sa[1] == 0 && n >= 24) {
		e->fam = 10;
		e->port = (uint16_t)(sa[2] << 8 | sa[3]);
		memcpy(e->addr, sa + 8, 16);
		return 1;
	}
	if (sa[0] == 1 && sa[1] == 0 && n > 2) {
		unsigned k = 0;

		e->fam = 1;
		for (; k + 1 < sizeof(e->path) && 2 + k < (unsigned)n; k++) {
			uint8_t c = sa[2 + k];

			if (c == 0 && k > 0)
				break;						/* an abstract name starts with a NUL: shown with an @ */
			e->path[k] = c ? (char)c : '@';
		}
		e->path[k] = 0;
		return 1;
	}
	return 0;
}

/* ,"<key>":{...} for what a descriptor is connected to */
static void
jpeer(const char *key, const struct fdent *e)
{
	static const char hx[] = "0123456789abcdef";

	if (e->fam == 0)
		return;
	lput(",\""); lput(key); lput("\":{");
	if (e->fam == 2) {
		lput("\"ip\":\"");
		for (unsigned k = 0; k < 4; k++) {
			if (k)
				lput(".");
			ju(e->addr[k]);
		}
		lput("\",\"port\":"); ju(e->port);
	} else if (e->fam == 10) {
		lput("\"ip\":\"");
		for (unsigned k = 0; k < 8; k++) {
			unsigned w = (unsigned)e->addr[2 * k] << 8 | e->addr[2 * k + 1], sh = 12;
			int started = 0;

			if (k)
				lput(":");
			for (; ; sh -= 4) {
				unsigned d = (w >> sh) & 15;

				if (d || started || sh == 0) {
					started = 1;
					if (ll < sizeof(line) - 2)
						line[ll++] = hx[d];
				}
				if (sh == 0)
					break;
			}
		}
		lput("\",\"port\":"); ju(e->port);
	} else {
		lput("\"name\":\""); jtext(e->path); lput("\"");
	}
	lput("}");
}

#ifdef VMM_GUEST_WINDOWS
/* ---- a Windows guest: the same events, with Windows' calling convention and names (docs/vmi-design.md).  There is no process identity yet (it would be the
 * EPROCESS list, read through the kernel's page tables): events carry the address space (`unmapped.cr3`).  The files and keys a call names are in an OBJECT_ATTRIBUTES; the
 * handle a successful open returns is kept, so that the reads and writes on it are known by their path. ---- */
static void
win_oa_path(const struct sot_vm_run *r, uint64_t oa, char *out, unsigned max)
{
	uint64_t us = oa ? rd64u(r, oa + 16) : 0, buf;			/* OBJECT_ATTRIBUTES.ObjectName: a UNICODE_STRING */
	uint8_t ub[2];
	unsigned len, i = 0;

	out[0] = 0;
	if (!us || gread(r, us, ub, 2) != 2)
		return;
	len = (unsigned)(ub[0] | ub[1] << 8);
	buf = rd64u(r, us + 8);
	for (; buf && i < len / 2 && i + 1 < max; i++) {
		uint8_t c[2];

		if (gread(r, buf + 2 * i, c, 2) != 2)
			break;
		out[i] = (c[1] == 0 && c[0] >= 0x20 && c[0] < 0x7F) ? (char)c[0] : '?';
	}
	out[i] = 0;
}

static void
print_json_win(const struct sot_vm_run *r, const struct pend *p, int has_ret, uint64_t ret)
{
	const char *nm = sysname(p->nr);
	uint32_t cls = 1007, act = 6;
	const char *cname = "Process Activity", *aname = "Other";
	char path[200], cr3s[40];
	int haspath = 0, isreg = 0, io = 0;
	struct fdent *fe = 0;
	unsigned o = 0;

	janchor();
	path[0] = 0;
	if (nm && (streq(nm, "NtCreateFile") || streq(nm, "NtOpenFile"))) {
		cls = 1001; cname = "File System Activity"; act = 14; aname = "Open";
		win_oa_path(r, p->a[2], path, sizeof(path));
		haspath = 1;
	} else if (nm && (streq(nm, "NtOpenKey") || streq(nm, "NtOpenKeyEx") || streq(nm, "NtCreateKey"))) {
		int create = streq(nm, "NtCreateKey");

		cls = 201001; cname = "Registry Key Activity"; act = create ? 1 : 2; aname = create ? "Create" : "Read";
		win_oa_path(r, p->a[2], path, sizeof(path));
		isreg = 1;
	} else if (nm && (streq(nm, "NtReadFile") || streq(nm, "NtWriteFile"))) {
		io = streq(nm, "NtReadFile") ? 1 : 2;
		fe = fd_find(p->cr3, (int64_t)p->a[0]);
		if (fe && fe->kind == 1) {
			cls = 1001; cname = "File System Activity"; act = io == 1 ? 2 : 3; aname = io == 1 ? "Read" : "Update";
			haspath = 1;
		} else {
			fe = 0;
		}
	} else if (nm && streq(nm, "NtTerminateProcess")) {
		act = 2; aname = "Terminate";
	} else if (nm && streq(nm, "NtCreateUserProcess")) {
		act = 1; aname = "Launch";
	} else if (nm && streq(nm, "NtClose")) {
		struct fdent *c = fd_find(p->cr3, (int64_t)p->a[0]);

		if (c)
			c->kind = 0;
		return;								/* thousands a second, and nothing to say */
	}
	if ((haspath || isreg) && !io && has_ret && (int32_t)ret >= 0) {		/* a handle the call opened: remember what it is */
		uint64_t h = rd64u(r, p->a[0]);

		if (h) {
			struct fdent *e = fd_new(p->cr3, (int64_t)h, isreg ? 3 : 1);

			for (unsigned k = 0; k + 1 < sizeof(e->path) && path[k]; k++)
				e->path[k] = path[k];
		}
	}
	jbegin(cls, cname, act, aname, 1, p->has_task ? (uint64_t)(uint32_t)p->task.pid : 0, p->has_task ? p->task.comm : 0);
	lput(",\"device\":{\"os\":{\"type_id\":100}}");
	if (haspath) {
		lput(",\"file\":{\"type_id\":1,\"path\":\"");
		jtext(fe ? fe->path : path);
		lput("\"}");
	} else if (isreg) {
		lput(",\"reg_key\":{\"path\":\"");
		jtext(path);
		lput("\"}");
	} else if (cls == 1007 && act == 6) {
		lput(",\"syscall\":{\"nr\":"); ju(p->nr); lput(",\"name\":\"");
		lput(nm ? nm : "unknown");
		lput("\",\"args\":[");
		for (unsigned k = 0; k < 6; k++) {
			if (k)
				lput(",");
			ju(p->a[k]);
		}
		lput("]");
		if (has_ret) {
			lput(",\"ret\":"); ju(ret & 0xFFFFFFFFu);
		}
		lput("}");
	}
	if (has_ret && ret != 0) {
		lput(",\"status_id\":");
		lput((int32_t)ret < 0 ? "2" : "1");
		lput(",\"status_code\":\"0x");
		for (int sh = 28; sh >= 0; sh -= 4) {
			static const char hx[] = "0123456789abcdef";

			if (ll < sizeof(line) - 2)
				line[ll++] = hx[(ret >> sh) & 15];
		}
		lput("\"");
	}
	{
		static const char hx[] = "0123456789abcdef";

		o = 0;
		cr3s[o++] = '"'; cr3s[o++] = 'c'; cr3s[o++] = 'r'; cr3s[o++] = '3'; cr3s[o++] = '"'; cr3s[o++] = ':'; cr3s[o++] = '"'; cr3s[o++] = '0'; cr3s[o++] = 'x';
		for (int sh = 36; sh >= 0; sh -= 4)
			cr3s[o++] = hx[(p->cr3 >> sh) & 15];
		cr3s[o++] = '"'; cr3s[o] = 0;
		jextra = cr3s;
	}
	jend();
}
#endif

static void
print_json(const struct sot_vm_run *r, const struct pend *p, int has_ret, uint64_t ret)
{
#ifdef VMM_GUEST_WINDOWS
	print_json_win(r, p, has_ret, ret);
	return;
}

static void __attribute__((unused))
print_json_linux(const struct sot_vm_run *r, const struct pend *p, int has_ret, uint64_t ret)
{
#endif
	uint32_t cls = 1007, act = 6, sev = 1;
	const char *cname = "Process Activity", *aname = "Other";
	uint64_t nr = p->nr, pid = p->has_task ? (uint64_t)(uint32_t)p->task.tgid : 0, bytes = 0;
	int pathcall = 0, ok = has_ret && (int64_t)ret >= 0;
	struct fdent *fe = 0, tmp;
	int io = 0;							/* 1 read, 2 write, 3 send, 4 receive on a descriptor the monitor knows */

	janchor();
	if (p->has_task)
		inherit_check((uint32_t)p->task.tgid, p->cr3);
	if (p->has_task && ok && (nr == 56 || nr == 57 || nr == 58 || nr == 435) && ret > 0)
		inherit_note((uint32_t)ret, p->cr3);			/* fork, vfork, clone, clone3: the child (a thread shares the table: same CR3, nothing to copy) */
	if (p->has_task && (nr == 59 || nr == 322))
		inherit_note((uint32_t)p->task.tgid, p->cr3);		/* execve: the same task, a new address space */
	/* what the call did to the descriptor table, before it is described */
	switch (nr) {
	case 2: case 257: case 85: case 437:				/* open, openat, creat, openat2 */
		if (ok) {
			fe = fd_new(p->cr3, (int64_t)ret, 1);
			gstring(r, p->a[nr == 2 || nr == 85 ? 0 : 1], fe->path, sizeof(fe->path));
		}
		break;
	case 41:							/* socket */
		if (ok) {
			fe = fd_new(p->cr3, (int64_t)ret, 2);
			fe->fam = 0;
		}
		break;
	case 42:							/* connect: kept for the sends that follow, whether it finished or is in progress */
		if (has_ret && ((int64_t)ret >= 0 || (int64_t)ret == -115) && (fe = fd_find(p->cr3, (int64_t)p->a[0])) != 0)
			(void)sa_decode(r, p->a[1], p->a[2], fe);
		fe = 0;
		break;
	case 43: case 288:						/* accept: the new descriptor is a socket with the peer's address */
		if (ok) {
			uint32_t alen = 0;
			uint8_t lb[4];

			fe = fd_new(p->cr3, (int64_t)ret, 2);
			if (p->a[2] && gread(r, p->a[2], lb, 4) == 4)
				alen = (uint32_t)lb[0] | (uint32_t)lb[1] << 8 | (uint32_t)lb[2] << 16 | (uint32_t)lb[3] << 24;
			(void)sa_decode(r, p->a[1], alen, fe);
		}
		break;
	case 3: {							/* close */
		struct fdent *c = fd_find(p->cr3, (int64_t)p->a[0]);

		if (c)
			c->kind = 0;
		break;
	}
	case 32: case 33: case 292: {					/* dup, dup2, dup3 */
		struct fdent *src = fd_find(p->cr3, (int64_t)p->a[0]);

		if (ok && src) {
			struct fdent c = *src;

			fe = fd_new(p->cr3, (int64_t)(nr == 32 ? ret : p->a[1]), c.kind);
			c.fd = fe->fd;
			*fe = c;
		}
		break;
	}
	default:
		break;
	}
	fe = 0;
	switch (nr) {
	case 0: case 17: case 19: io = 1; break;			/* read, pread64, readv */
	case 1: case 18: case 20: io = 2; break;			/* write, pwrite64, writev */
	case 44: case 46: io = 3; break;				/* sendto, sendmsg */
	case 45: case 47: io = 4; break;				/* recvfrom, recvmsg */
	default: break;
	}
	if (io && ok && (fe = fd_find(p->cr3, (int64_t)p->a[0])) != 0) {
		bytes = ret;
		if (fe->kind == 1) {
			cls = 1001; cname = "File System Activity";
			if (io == 1) { act = 2; aname = "Read"; } else { act = 3; aname = "Update"; }
		} else {
			cls = 4001; cname = "Network Activity"; act = 6; aname = "Traffic";
		}
	} else if (io) {
		fe = 0;
		if (!(nr == 44 && has_ret))				/* a send to an address the monitor never saw connect: still traffic */
			io = 0;
	}
	if (cls == 1007) {
		switch (nr) {
		case 2: case 257: case 85: case 437: cls = 1001; cname = "File System Activity"; act = 14; aname = "Open"; pathcall = (nr == 2 || nr == 85) ? 1 : 2; break;
		case 87: case 263: cls = 1001; cname = "File System Activity"; act = 4; aname = "Delete"; pathcall = nr == 87 ? 1 : 2; break;
		case 82: case 264: cls = 1001; cname = "File System Activity"; act = 5; aname = "Rename"; pathcall = nr == 82 ? 1 : 2; break;
		case 42: case 43: case 288: cls = 4001; cname = "Network Activity"; act = 1; aname = "Open"; sev = 2; break;
		case 44: cls = 4001; cname = "Network Activity"; act = 6; aname = "Traffic"; bytes = p->a[2]; break;
		case 56: case 57: case 58: case 435: act = 1; aname = "Launch"; break;
		case 59: case 322: act = 1; aname = "Launch"; pathcall = nr == 59 ? 1 : 2; break;
		case 60: case 231: act = 2; aname = "Terminate"; break;
		default: break;
		}
	}
	if ((nr == 56 || nr == 57 || nr == 58 || nr == 435) && (!has_ret || ret == 0 || (int64_t)ret < 0))
		return;							/* the child's own return, or a failure: nothing launched */
	jbegin(cls, cname, act, aname, sev, pid, p->has_task ? p->task.comm : 0);
	lput(",\"device\":{\"os\":{\"type_id\":200}}");
	if (cls == 1001) {
		lput(",\"file\":{\"type_id\":1,\"path\":\"");
		if (fe) {
			jtext(fe->path);
		} else {
			char path[160];

			gstring(r, p->a[pathcall == 2 ? 1 : 0], path, sizeof(path));
			jtext(path);
		}
		lput("\"}");
	} else if (cls == 1007 && pathcall) {
		char path[160];

		gstring(r, p->a[pathcall == 2 ? 1 : 0], path, sizeof(path));
		lput(",\"process\":{\"file\":{\"path\":\""); jtext(path); lput("\"}}");
	}
	if (cls == 4001) {
		memset(&tmp, 0, sizeof(tmp));
		if (nr == 42 && sa_decode(r, p->a[1], p->a[2], &tmp))
			jpeer("dst_endpoint", &tmp);
		else if (nr == 44 && sa_decode(r, p->a[4], p->a[5], &tmp))
			jpeer("dst_endpoint", &tmp);
		else if ((nr == 43 || nr == 288) && fe == 0 && ok) {
			struct fdent *nf = fd_find(p->cr3, (int64_t)ret);

			if (nf)
				jpeer("src_endpoint", nf);
		} else if (fe) {
			jpeer(io == 4 ? "src_endpoint" : "dst_endpoint", fe);
		}
		lput(nr == 43 || nr == 288 ? ",\"connection_info\":{\"direction_id\":1,\"direction\":\"Inbound\"}" : ",\"connection_info\":{\"direction_id\":2,\"direction\":\"Outbound\"}");
		if (act == 6) {
			lput(",\"traffic\":{\"bytes\":"); ju(bytes); lput("}");
		}
	}
	if (cls == 1001 && fe && (act == 2 || act == 3)) {
		jhasbytes = 1;						/* OCSF's File System Activity has no byte count: it goes in `unmapped` */
		jbytes = bytes;
	}
	if (cls == 1007 && act == 1 && !pathcall && has_ret) {		/* clone, fork, vfork: the child is the return value */
		lput(",\"process\":{\"pid\":"); ju(ret); lput("}");
	}
	if (cls == 1007 && act == 6) {
		lput(",\"syscall\":{\"nr\":"); ju(nr); lput(",\"name\":\"");
		lput(sysname(nr) ? sysname(nr) : "unknown");
		lput("\",\"args\":[");
		for (unsigned k = 0; k < 6; k++) {
			if (k)
				lput(",");
			ju(p->a[k]);
		}
		lput("]");
		if (has_ret) {
			lput(",\"ret\":"); lnum((int64_t)ret);
		}
		lput("}");
	} else if (has_ret && (int64_t)ret < 0 && (int64_t)ret > -4096) {
		lput(",\"status_id\":2,\"status_code\":\""); lnum((int64_t)ret); lput("\"");
	}
	if (trace_blocked)
		lput(",\"disposition_id\":2,\"disposition\":\"Blocked\"");		/* the monitor refused it: OCSF's Blocked */
	jend();
}
#endif

static void
print_call(const struct sot_vm_run *r, const struct pend *p, int has_ret, uint64_t ret)
{
	unsigned pa = path_arg(p->nr), nargs = 3;
	static struct sot_vm_run lost;

	if (r == 0) {							/* a call that never came back: its text is read through the address space it ran in, as it is now (no run is at hand) */
		lost.cr0 = 0x80050033; lost.cr4 = 0x20; lost.efer = 0x500;
		lost.cr3 = p->cr3;
		r = &lost;
	}
#ifndef VMM_TRACE
	if (!trace_blocked)
		return;							/* only the policy is on: the calls it refuses are the only ones written */
#endif
#ifdef VMM_TRACE_JSON
	jmute = p->has_task && (rquiet(p->task.comm)
#ifdef VMM_QUIET
	    || quiet_comm(p->task.comm)
#endif
	    );
	print_json(r, p, has_ret, ret);
	jmute = 0;
	return;
#endif

	ll = 0;
	lput("sys: ");
	if (p->has_task) {						/* who, from the guest kernel's own structures */
		lput(p->task.comm[0] ? p->task.comm : "?");
		lput("[");
		lnum(p->task.tgid);
		if (p->task.pid != p->task.tgid) {
			lput(":");
			lnum(p->task.pid);
		}
		lput("] ");
	} else {
		lput(proc_name(p->cr3));
		lput("[");
		lhex(p->cr3);
		lput("] ");
	}
	if (sysname(p->nr))
		lput(sysname(p->nr));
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
	if (trace_blocked)
		lput(" BLOCKED");
	line[ll++] = '\n';
	for (unsigned o = 0; o < ll; o += 128)			/* the kernel's write takes at most 128 bytes at a time: a longer line was dropped whole */
		(void)sot_write(line + o, ll - o > 128 ? 128 : ll - o);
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
#ifdef VMM_GUEST_WINDOWS
		p->has_task = win_find_task(r, &p->task) == 0;
#else
		p->has_task = find_task(r, &p->task) == 0;
#endif
		p->cr3 = cr3;
		p->ret = r->rip + 2;
#ifdef VMM_GUEST_WINDOWS
		p->nr = r->gpr[0] & 0xFFFF;						/* the service number: the table in bits 12 and 13, the index below */
		p->a[0] = r->gpr[10]; p->a[1] = r->gpr[2]; p->a[2] = r->gpr[8]; p->a[3] = r->gpr[9];	/* r10 (rcx), rdx, r8, r9; the rest are on the stack, after the return address and the shadow space */
		p->a[4] = rd64u(r, r->gpr[4] + 0x28);
		p->a[5] = rd64u(r, r->gpr[4] + 0x30);
		(void)argreg;
#else
		p->nr = r->gpr[0];
		for (unsigned k = 0; k < 6; k++)
			p->a[k] = r->gpr[argreg[k]];
#endif
#ifdef VMM_SYSPOL
		{
			uint64_t ret = 0;
			int a = syspol_eval(r, p, &ret);

			if (a == SA_DENY) {					/* the call does not run: it returns at once, and the guest's kernel never hears of it */
				trace_blocked = 1;
				print_call(r, p, 1, ret);
				trace_blocked = 0;
				p->used = 0;
				trace_ud_ret = ret;
				return SOT_VM_UD_SKIP;
			}
			if (a == SA_PAUSE)
				vm_pause();
		}
#endif
		trace_calls++;
		(void)proc_name(cr3);					/* a new address space is named now, before an execve of its own */
		if (p->nr == 59 || p->nr == 322)			/* execve, execveat: the program a new address space will be */
			note_exec(r, p->nr == 59 ? p->a[0] : p->a[1]);
		if (p->nr == 60 || p->nr == 231
#ifdef VMM_TRACE_JSON
		    || p->nr == 59 || p->nr == 322
#endif
		    ) {					/* exit, exit_group: no return to wait for (a successful execve neither) */
			print_call(r, p, 0, 0);
			p->used = 0;
		}
		return SOT_VM_UD_SYSCALL;
	}
	if (cpl == 0 && c[0] == 0x48 && c[1] == 0x0F && c[2] == 0x07) {	/* SYSRETQ */
		static uint64_t next_try = 0;				/* once the guest has run user code for a while, find its kernel's BTF (a few tries) */

		if (!WINGUEST && W.state == 0 && trace_returns >= next_try) {
			uint64_t pa;

			if (kxlat(r, r->rip, &pa) == 0 && btf_locate(pa) == 0 && tasks_find() == 0) {
				W.state = 1;
			}
			else if (++W.tries >= 3)
				W.state = -1;
			next_try = trace_returns + 3000;
		}
		for (unsigned k = 0; k < sizeof(pend) / sizeof(pend[0]); k++) {
			struct pend *p = &pend[(pend_next - 1 - k) % (sizeof(pend) / sizeof(pend[0]))];

			if (p->used && p->cr3 == cr3 && p->ret == r->gpr[1]) {	/* rcx: where it returns to */
				if (!p->has_task)
					p->has_task = find_task(r, &p->task) == 0;	/* the BTF was found at this very return: name the call now */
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

/* ---- the operator's console ----
 * The parallel of sotShell for a guest that runs under the monitor: 0x1D on the console opens a command line (up to the Enter), the monitor answers in lines that start with "op: ".  It works
 * while the guest is held stopped, and it needs nothing from the guest: what it says about the guest it reads from outside, the way the trace does.  docs/vmi-design.md */
#ifdef VMM_TRACE_JSON
#define OP_MUTED	trace_muted
#define OP_FDN		fdn
#else
#define OP_MUTED	0
#define OP_FDN		0
static char rq[8][16];
#endif
#ifdef VMM_TRACE_START_OFF
int trace_armed = 0;				/* TRACE_START=off: the guest boots untraced; "trace on" (or a network trigger) arms it */
#else
int trace_armed = 1;
#endif

void
trace_arm(int on)
{
	if (trace_armed != on) {
		trace_armed = on;
		sot_puts(on ? "vmm: the trace is armed\n" : "vmm: the trace is off\n");
	}
}

static char ob[120];
static unsigned on_;

static void
ob_s(const char *s)
{
	while (*s && on_ + 1 < sizeof(ob))
		ob[on_++] = *s++;
}

static void
ob_u(uint64_t v)
{
	char d[20];
	unsigned n = 0;

	if (v == 0)
		d[n++] = '0';
	while (v) {
		d[n++] = (char)('0' + v % 10);
		v /= 10;
	}
	while (n && on_ + 1 < sizeof(ob))
		ob[on_++] = d[--n];
}

static void __attribute__((unused))
ob_x(uint64_t v)
{
	ob_s("0x");
	for (int sh = 60; sh >= 0; sh -= 4) {
		unsigned x = (unsigned)(v >> sh) & 15;

		if (on_ + 1 < sizeof(ob) && (x || sh == 0 || on_ > 2))
			ob[on_++] = (char)(x < 10 ? '0' + x : 'a' + x - 10);
	}
}

static void
ob_end(void)
{
	char head[] = "op: ";

	(void)sot_write(head, 4);
	ob[on_++] = '\n';
	(void)sot_write(ob, on_);
	on_ = 0;
}

static void
say(const char *s)
{
	ob_s(s);
	ob_end();
}

static unsigned
words(char *l, char **w, unsigned max)
{
	unsigned n = 0;

	while (*l && n < max) {
		while (*l == ' ' || *l == '\t')
			*l++ = 0;
		if (!*l)
			break;
		w[n++] = l;
		while (*l && *l != ' ' && *l != '\t')
			l++;
	}
	return n;
}

static unsigned
num_of(const char *s)
{
	unsigned v = 0;

	while (*s >= '0' && *s <= '9')
		v = v * 10 + (unsigned)(*s++ - '0');
	return v;
}

static void
op_ps(void)
{
	unsigned n = 0;

#ifdef VMM_GUEST_WINDOWS
	uint64_t ep = WN.system_ep;

	if (WN.state != 1) {
		say("the Windows process list is not found yet (the guest has to run first)");
		return;
	}
	for (unsigned i = 0; i < 400 && ep; i++) {
		char nm[16];
		uint64_t next;

		kread(ep + EP_NAME, nm, 15);
		nm[15] = 0;
		ob_u(k32(ep + EP_PID)); ob_s("  "); ob_s(nm); ob_s("  dir "); ob_x(k64(ep + EP_DIRBASE)); ob_s(" user "); ob_x(k64(ep + EP_USERDIR));
		ob_end();
		n++;
		next = k64(ep + EP_LINKS);
		if (next < 0xFFFF800000000000ULL)
			break;
		ep = next - EP_LINKS;
		if (ep == WN.system_ep || (ep >= WN.ntbase && ep < WN.ntbase + (64ULL << 20)))	/* back at the list's head, which lives in ntoskrnl's data */
			break;
	}
#else
	uint64_t x = W.init_pa;

	if (W.state != 1) {
		say("the guest kernel's task list is not found (no BTF yet, or not a Linux guest)");
		return;
	}
	for (unsigned i = 0; i < 4096; i++) {
		uint64_t next = rd64g(x + W.o_tasks), t;
		char cm[16];

		if (next < W.base || (t = next - W.base - W.o_tasks) + W.o_comm + 16 > guest_ram_bytes)
			break;
		if (t == W.init_pa)
			break;
		x = t;
		for (unsigned k = 0; k < 16; k++)
			cm[k] = (char)*gpa_ptr(x + W.o_comm + k, 1);
		cm[15] = 0;
		if (rd64g(x + W.o_mm) < W.base)
			continue;						/* a kernel thread: not listed */
		ob_u((uint64_t)*(const int32_t *)gpa_ptr(x + W.o_pid, 4)); ob_s(" tgid "); ob_u((uint64_t)*(const int32_t *)gpa_ptr(x + W.o_tgid, 4)); ob_s("  "); ob_s(cm);
		ob_end();
		n++;
	}
#endif
	ob_u(n); ob_s(" processes");
	ob_end();
}

static void
op_fds(unsigned pid)
{
#ifndef VMM_TRACE_JSON
	(void)pid;
	say("the descriptor table is kept by the JSON trace (build with TRACE=json)");
#else
	uint64_t cr3 = 0;
	unsigned n = 0;

	for (unsigned i = 0; i < NWHO && i < nwho; i++)
		if (who[i].cr3 && (who[i].t.pid == (int32_t)pid || who[i].t.tgid == (int32_t)pid))
			cr3 = who[i].cr3;
	if (!cr3) {
		say("that process has not made a system call the monitor saw (or the pid is wrong)");
		return;
	}
	for (unsigned i = 0; i < NFD; i++) {
		const struct fdent *e = &fdt[i];

		if (!e->kind || e->cr3 != cr3)
			continue;
		ob_u((uint64_t)(uint32_t)e->fd); ob_s("  ");
		if (e->kind == 2 && e->fam == 2) {
			ob_s("socket "); ob_u(e->addr[0]); ob_s("."); ob_u(e->addr[1]); ob_s("."); ob_u(e->addr[2]); ob_s("."); ob_u(e->addr[3]); ob_s(":"); ob_u(e->port);
		} else if (e->kind == 2) {
			ob_s("socket "); ob_s(e->path[0] ? e->path : "?");
		} else {
			ob_s(e->kind == 3 ? "key " : "file "); ob_s(e->path);
		}
		ob_end();
		n++;
	}
	ob_u(n); ob_s(" descriptors");
	ob_end();
#endif
}

static void
op_run(char *line)
{
	char *w[8];
	unsigned nw = words(line, w, 8);

	if (nw == 0)
		return;
	if (streq(w[0], "help")) {
		say("status | ps | fds <pid> | pause | resume");
		say("sys list | sys clear | sys <deny|allow|pause> <syscall|*> [errno] [glob]");
		say("net list | net clear | net <sink|serve|refuse|drop|nxdomain|pause> <host> [port|*] [profile]");
		say("quiet list | quiet add <name> | quiet del <name>   (processes whose trace lines are not written)");
		say("trace on | trace off | trace status | trace on-name <host>   (arm the system-call trace now, or when the guest resolves <host>)");
	} else if (streq(w[0], "status")) {
		ob_s(vm_paused() ? "guest: held stopped" : "guest: running");
		ob_s(WINGUEST ? ", windows" : ", linux");
		ob_s(WINGUEST ? "" : (W.state == 1 ? ", kernel structures found" : W.state < 0 ? ", kernel structures not found" : ", looking for the kernel structures"));
		ob_s(trace_armed ? ", trace armed" : ", trace off");
		ob_end();
		ob_s("system calls "); ob_u(trace_calls); ob_s(", returns "); ob_u(trace_returns); ob_s(", never came back "); ob_u(trace_lost);
		ob_s(", lines not written "); ob_u(OP_MUTED);
		ob_end();
		ob_s("address spaces named "); ob_u(nprocs); ob_s(", descriptors "); ob_u(OP_FDN); ob_s(", network rules "); ob_u(net_backend_rules());
		ob_end();
	} else if (streq(w[0], "ps")) {
		op_ps();
	} else if (streq(w[0], "fds") && nw >= 2) {
		op_fds(num_of(w[1]));
	} else if (streq(w[0], "pause")) {
		vm_pause();
		say("held");
	} else if (streq(w[0], "resume")) {
		vm_resume();
		say("resumed");
	} else if (streq(w[0], "sys") && nw >= 2) {
		if (streq(w[1], "list")) {
			char t[100];

			for (unsigned i = 0; syspol_text(i, t, sizeof(t)) == 0; i++) {
				ob_u(i); ob_s("  "); ob_s(t);
				ob_end();
			}
			say("end of rules");
		} else if (streq(w[1], "clear")) {
			syspol_clear();
			say("no rules");
		} else {
			char t[100];
			unsigned o = 0;

			for (unsigned i = 1; i < nw; i++) {
				for (const char *s = w[i]; *s && o + 2 < sizeof(t); s++)
					t[o++] = *s;
				t[o++] = ' ';
			}
			t[o++] = '\n';
			say(syspol_add(t, o) == 0 ? "rule added in front" : "the rule meant nothing (action, call name, errno, glob), or this build has no trace");
		}
	} else if (streq(w[0], "net") && nw >= 2) {
		if (streq(w[1], "list")) {
			char t[100];

			for (unsigned i = 0; netpol_text(i, t, sizeof(t)) == 0; i++) {
				ob_u(i); ob_s("  "); ob_s(t);
				ob_end();
			}
			say("end of rules");
		} else if (streq(w[1], "clear")) {
			netpol_clear();
			say("no rules");
		} else {
			char t[100];
			unsigned o = 0;

			for (unsigned i = 1; i < nw; i++) {
				for (const char *s = w[i]; *s && o + 2 < sizeof(t); s++)
					t[o++] = *s;
				t[o++] = ' ';
			}
			t[o++] = '\n';
			say(netpol_add(t, o) == 0 ? "rule added in front" : "the rule meant nothing (action, host, port, profile), or this build has no synthetic network (NET=)");
		}
	} else if (streq(w[0], "trace") && nw >= 2) {
		if (streq(w[1], "on")) {
			trace_arm(1);
			say("trace armed");
		} else if (streq(w[1], "off")) {
			trace_arm(0);
			say("trace off (the system-call rules do not apply while it is off: they need the interception)");
		} else if (streq(w[1], "status")) {
			ob_s(trace_armed ? "armed" : "off");
			if (net_trigger_get()[0]) {
				ob_s("; arms when the guest resolves "); ob_s(net_trigger_get());
			}
			ob_end();
		} else if (streq(w[1], "on-name") && nw >= 3) {
			net_trigger_set(w[2]);
			say(net_trigger_get()[0] ? "armed on that name (a build with NET= sees the guest's names)" : "no trigger");
		} else {
			say("trace on | trace off | trace status | trace on-name <host>");
		}
	} else if (streq(w[0], "quiet") && nw >= 2) {
		if (streq(w[1], "list")) {
			for (unsigned i = 0; i < 8; i++)
				if (rq[i][0])
					say(rq[i]);
			say("end of list");
		} else if (nw >= 3 && streq(w[1], "add")) {
			unsigned i = 0;

			while (i < 8 && rq[i][0])
				i++;
			if (i == 8) {
				say("the list is full");
			} else {
				for (unsigned k = 0; k < 15 && w[2][k]; k++)
					rq[i][k] = w[2][k];
				say("added");
			}
		} else if (nw >= 3 && streq(w[1], "del")) {
			for (unsigned i = 0; i < 8; i++)
				if (streq(rq[i], w[2]))
					rq[i][0] = 0;
			say("removed");
		} else {
			say("quiet list | quiet add <name> | quiet del <name>");
		}
	} else {
		say("unknown command (help)");
	}
}

/* a byte from the console: 1 if the command line took it.  0x1D opens a line; Enter runs it; 0x03 drops it */
int
op_feed(int c)
{
	static char buf[96];
	static unsigned n;
	static int open;

	if (!open) {
		if (c != 0x1D)
			return 0;
		open = 1;
		n = 0;
		return 1;
	}
	if (c == '\n' || c == '\r') {
		buf[n] = 0;
		open = 0;
		op_run(buf);
		return 1;
	}
	if (c == 0x03) {
		open = 0;
		return 1;
	}
	if (n + 1 < sizeof(buf))
		buf[n++] = (char)c;
	return 1;
}
