/*
 * sched.c -- fixed-priority preemptive scheduler for one CPU (the APs are still idle: per-CPU run queues and
 * the BKL come next).  Thread control blocks live in a static pool for now; placing them in arena memory
 * through retype is part of wiring F3 to the F2 object model.
 */
#include <stddef.h>
#include <stdint.h>

#include "apic.h"
#include "cpu.h"
#include "percpu.h"
#include "portal.h"
#include "sched.h"
#include "smp.h"
#include "sync.h"
#include "../../kassert.h"
#include "../../kprintf.h"
#ifdef SOTK_TRACE_POOL
#include "../../kern.h"
#endif

#define VEC_TIMER_	239
#define MSR_X2APIC_LVT_TIMER	0x832
#define MSR_X2APIC_TIMER_INIT	0x838
#define MSR_X2APIC_TIMER_CUR	0x839
#define MSR_X2APIC_TIMER_DIV	0x83E

static struct tcb pool[MAX_THREADS];
static uint8_t fpu_clean[512] __attribute__((aligned(16)));	/* the state a new thread starts with */
static int fpu_ready;
static struct tref runq[SCHED_PRIOS][MAX_THREADS];	/* round-robin ring per priority: (id, gen), so a stale entry is skipped */
static unsigned n_sleepers;
/* A LOWER BOUND on the earliest wake_tick among the sleepers (meaningful only while n_sleepers != 0).  schedule() used to walk all MAX_THREADS
 * control blocks on EVERY context switch whenever any thread was asleep; measured, that cost ~1 us per switch -- a syscall-heavy guest loop ran
 * ~4.5 % slower just because mgmtd (the management agent) sleeps between UART polls.  A cost that appears when a thread sleeps is a timing signal
 * the guest can measure.  The bound is exact right after a scan and only ever too EARLY afterwards (a sleeper that left is not subtracted), so the
 * worst case is one superfluous scan, never a late wake. */
static uint64_t next_wake;
static unsigned rq_head[SCHED_PRIOS], rq_len[SCHED_PRIOS];
static uint32_t prio_bitmap;
static struct tcb *idle;
static struct tcb *boot_thread;
static unsigned n_user_alive;

volatile uint64_t sched_ticks;
struct tcb *sched_current;
int sched_active;
extern uint64_t tsc_hz;
void tsc_delay_us(uint64_t);

static void
rq_push(struct tcb *t)
{
	KASSERT(rq_len[t->prio] < MAX_THREADS);
	runq[t->prio][(rq_head[t->prio] + rq_len[t->prio]++) % MAX_THREADS] = (struct tref){ t->id, t->gen };
	prio_bitmap |= 1u << t->prio;
}

#ifndef MUT_SETPRIO_STALE
/* Take `t`'s entry out of its priority queue.  1 if it was there.  Keeps the invariant that a runnable thread has at most one entry. */
static int
rq_remove(const struct tcb *t)
{
	unsigned p = t->prio, n = 0, found = 0;
	struct tref keep[MAX_THREADS];

	for (unsigned i = 0; i < rq_len[p]; i++) {
		struct tref r = runq[p][(rq_head[p] + i) % MAX_THREADS];

		if (r.id == t->id && r.gen == t->gen)
			found = 1;
		else
			keep[n++] = r;
	}
	if (!found)
		return 0;
	for (unsigned i = 0; i < n; i++)
		runq[p][i] = keep[i];
	rq_head[p] = 0;
	rq_len[p] = n;
	if (n == 0)
		prio_bitmap &= ~(1u << p);
	return 1;
}
#endif

static struct tcb *
rq_pop_best(void)
{
	for (;;) {
		unsigned p;
		struct tref r;
		struct tcb *t;

		KASSERT(prio_bitmap != 0);			/* the idle thread is always runnable */
		p = 31 - (unsigned)__builtin_clz(prio_bitmap);
		r = runq[p][rq_head[p]];
		rq_head[p] = (rq_head[p] + 1) % MAX_THREADS;
		if (--rq_len[p] == 0)
			prio_bitmap &= ~(1u << p);
		t = &pool[r.id];
		if (t->gen == r.gen && t->state == TS_RUNNABLE)	/* skip entries of threads killed while queued */
			return t;
	}
}

static struct tcb *
alloc_tcb(void)
{
	for (unsigned i = 0; i < MAX_THREADS; i++)
		if (pool[i].state == TS_FREE) {
			uint32_t g = pool[i].gen;

			pool[i].id = i;
			pool[i].gen = g != 0 ? g : 1;		/* 0 is "no thread": a slot never used before starts at 1 */
			pool[i].wait_kind = W_NONE;
			pool[i].wake_tick = 0;
			pool[i].reply_to = (struct tref){ 0, 0 };
			pool[i].reply_from = (struct tref){ 0, 0 };
			pool[i].cs = NULL;
			pool[i].fault_cid = pool[i].fault_badge = 0;
			pool[i].ipcbuf = 0;
			pool[i].ffcid = 0;
			pool[i].fs_base = 0;
			pool[i].gs_base = 0;
			pool[i].suspended = 0;
			if (fpu_ready)
				for (unsigned k = 0; k < 512; k++)
					pool[i].fpu[k] = fpu_clean[k];
			pool[i].send_grant = 0;
			pool[i].intercept = pool[i].faulted = pool[i].fmt = pool[i].compat32 = pool[i].vtsc = 0;
			pool[i].tsc_run = 0;			/* the cycles are the thread's, not the pool position's (same reason as the probe counts below) */
			/* Las cuentas de SONDEO son del hilo, no de la posicion del pool: sin esto el hilo que ocupa una posicion liberada hereda las del anterior y orch
			 * (SOT_OBJ_TCB_PROBES) las publica como un sondeo suyo -- medido: tras correr un PE que sondea, cualquier programa posterior, incluso un
			 * `hello` benigno de otra personalidad, salia como «hypervisor probing: 256 rdtsc, 69 cpuid». */
#ifndef MUT_PROBE_STALE
			pool[i].probe_rdtsc = pool[i].probe_cpuid = 0;
#endif
			return &pool[i];
		}
#ifdef MUT_THREADS_PANIC
	panic("out of threads");
#endif
	return NULL;		/* the table is full: whoever asked is told so */
}

/* A fresh frame at the top of the thread's own stack, laid out exactly as an interrupt would have left it. */
static struct trapframe *
seed_frame(struct tcb *t, uint64_t rip, uint64_t rsp, int user)
{
	struct trapframe *tf;

	t->kstack_top = (uint64_t)&t->stack[TSTACK_SIZE];
	tf = (struct trapframe *)(t->kstack_top - sizeof(*tf));
	for (unsigned i = 0; i < sizeof(*tf) / 8; i++)
		((uint64_t *)tf)[i] = 0;
	tf->rip = rip;
	tf->rsp = rsp;
	tf->rflags = 0x202;
	tf->cs = user ? 0x2B : 0x08;
	tf->ss = user ? 0x23 : 0x10;
	t->saved = tf;
	return tf;
}

static void
idle_loop(void)
{
	for (;;)
		__asm__ volatile("sti; hlt");
}

void
sched_init(void)
{
	__asm__ volatile("fninit; fxsave %0" : "=m"(fpu_clean));
	fpu_ready = 1;
	boot_thread = alloc_tcb();
	boot_thread->state = TS_RUNNING;
	boot_thread->kernel = 1;
	boot_thread->prio = SCHED_PRIOS - 1;		/* the boot thread outranks everything until it sleeps */
	sched_current = boot_thread;

	idle = alloc_tcb();
	idle->state = TS_RUNNABLE;
	idle->kernel = 1;
	idle->prio = 0;
	(void)seed_frame(idle, (uint64_t)idle_loop, idle->kstack_top ? idle->kstack_top : 0, 0);
	idle->saved->rsp = idle->kstack_top - 64;	/* somewhere below the seeded frame */
	rq_push(idle);
}

struct tcb *
thread_create_user(struct uas *as, uint64_t entry, uint64_t stack_top, unsigned prio)
{
	struct tcb *t = alloc_tcb();

	KASSERT(prio > 0 && prio < SCHED_PRIOS - 1);
	if (t == NULL)
		return NULL;
	t->state = TS_RUNNABLE;
	t->kernel = 0;
	t->prio = (uint8_t)prio;
	t->as = as;
#ifdef SOTK_TRACE_SYS
	kprintf("new t%u entry=%lx sp=%lx @%lu\n", t->id, (unsigned long)entry, (unsigned long)stack_top, (unsigned long)sched_ticks);
#endif
	t->wake_tick = 0;
	t->ticks_run = 0;
	(void)seed_frame(t, entry, stack_top, 1);
	rq_push(t);
	n_user_alive++;
	return t;
}

void
sched_block(struct tcb *t, uint64_t wake_tick)
{
	t->state = TS_BLOCKED;
	t->wake_tick = wake_tick;
	if (wake_tick != 0) {
		t->wait_kind = W_SLEEP;
		if (n_sleepers++ == 0 || wake_tick < next_wake)
			next_wake = wake_tick;
	}
}

void
sched_wake(struct tcb *t)
{
	if (t->state == TS_BLOCKED) {
		if (t->wake_tick != 0)
			n_sleepers--;
		t->state = TS_RUNNABLE;
		t->wake_tick = 0;
		t->wait_kind = W_NONE;
		rq_push(t);
	}
}

/*
 * Save `cur` as the frame of the current thread, choose the next thread and hand back ITS frame.  Called
 * from the timer, from `int $0x81` and from the syscall path, always with interrupts masked.
 */
struct trapframe *
sched_switch(struct trapframe *cur)
{
	struct tcb *prev = sched_current, *next;

	prev->saved = cur;
	{	/* CPU time per thread: the cycles since the last switch on this CPU belong to the thread that ran them.  One rdtsc
		 * per switch; the reader (SOT_OBJ_TCB_CPUTIME) converts to ns with tsc_hz. */
		struct percpu *pc = this_cpu();
		uint64_t now = rdtsc();

		if (pc->switch_tsc != 0)
			prev->tsc_run += now - pc->switch_tsc;
		pc->switch_tsc = now;
	}
	if (!prev->kernel) {
		__asm__ volatile("fxsave %0" : "=m"(prev->fpu));
		if (fsgsbase_enabled)
			__asm__ volatile("rdfsbase %0" : "=r"(prev->fs_base));	/* the user may have changed it himself */
		else
			prev->fs_base = rdmsr(0xC0000100);
		prev->gs_base = rdmsr(0xC0000102);			/* IA32_KERNEL_GS_BASE holds the user's GS while in the kernel */
	}
	if (prev->state == TS_RUNNING) {
		prev->state = TS_RUNNABLE;
		rq_push(prev);				/* preempted or yielded: to the back of its priority */
	}
	if (n_sleepers != 0 && sched_ticks >= next_wake) {	/* sleepers whose time has come: scan only when the earliest one is due */
		uint64_t earliest = ~(uint64_t)0;

		for (unsigned i = 0; i < MAX_THREADS; i++) {
			if (pool[i].state != TS_BLOCKED || pool[i].wake_tick == 0)
				continue;
#ifdef MUT_SLEEP_WAKES_LATE			/* a sleeper's hour comes five seconds late: the scheduler test must see that it did not wake during the spin */
			if (pool[i].wake_tick + 5000 <= sched_ticks)
#else
			if (pool[i].wake_tick <= sched_ticks)
#endif
				sched_wake(&pool[i]);
			else if (pool[i].wake_tick < earliest)
				earliest = pool[i].wake_tick;
		}
		next_wake = earliest;
	}
	next = rq_pop_best();
	next->state = TS_RUNNING;
	next->ticks_run++;
	sched_current = next;
	if (!next->kernel) {
		struct percpu *pc = this_cpu();

		__asm__ volatile("fxrstor %0" :: "m"(next->fpu));

		vtsc_switch(next->vtsc);		/* CR4.TSD on for a thread with a virtual clock, off for the rest */
		cpuid_switch(next);			/* ...and CPUID faulting on for a thread with a CPU profile: two axes, not one */
		pc->kstack_top = next->kstack_top;	/* the next trap from ring 3 lands on ITS stack */
		pc->tss.rsp[0] = next->kstack_top;
		if (!prev || prev->as != next->as) {
			if (prev && prev->intercept)
				mitigate_guest_exit();	/* K5: what the guest trained does not reach the next space */
			uas_switch(next->as);
		}
		if (next->compat32) {			/* 32-bit code addresses fs through the GDT: the descriptor carries the thread's base */
			uint64_t b = next->fs_base & 0xFFFFFFFFULL;

			this_cpu()->gdt[8] = 0x00CFF20000000000ULL | 0xFFFF | ((b & 0xFFFFFF) << 16) | ((b >> 24) << 56);
			__asm__ volatile("mov %0, %%ds\n\tmov %0, %%es\n\tmov %1, %%fs" :: "r"((uint16_t)0x4B), "r"((uint16_t)0x43));
		} else if (fsgsbase_enabled) {
			__asm__ volatile("wrfsbase %0" :: "r"(next->fs_base));
		} else {
			wrmsr(0xC0000100, next->fs_base);	/* IA32_FS_BASE */
		}
		wrmsr(0xC0000102, next->gs_base);
	} else if (!prev->kernel) {
		write_cr3(kernel_cr3);			/* back to the kernel's own tables for kernel threads */
	}
	return next->saved;
}

#ifdef SOTK_TRACE_DUMP
extern void ipc_dump(void);

/* a statistical profiler: where was the CPU when the timer fired (thread, rip >> 4) */
struct prof { uint64_t key; uint32_t n; };
static struct prof profs[512];

static void
prof_hit(const struct trapframe *tf)
{
	uint64_t key = ((uint64_t)(sched_current != NULL ? sched_current->id : 99) << 56) ^ (tf->rip >> 4);
	unsigned h = (unsigned)((key * 0x9E3779B97F4A7C15ULL) >> 55) & 511;

	for (unsigned i = 0; i < 512; i++) {
		struct prof *p = &profs[(h + i) & 511];

		if (p->n == 0 || p->key == key) {
			p->key = key;
			p->n++;
			return;
		}
	}
}

static void
prof_dump(void)
{
	for (unsigned k = 0; k < 16; k++) {
		unsigned best = 0;

		for (unsigned i = 1; i < 512; i++)
			if (profs[i].n > profs[best].n)
				best = i;
		if (profs[best].n == 0)
			break;
		kprintf("prof t%u rip=%lx n=%u\n", (unsigned)(profs[best].key >> 56), (unsigned long)((profs[best].key & 0x00FFFFFFFFFFFFFFULL) << 4), profs[best].n);
		profs[best].n = 0;
	}
}

static void
sched_dump(void)
{
	kprintf("--- thread dump @%lu ---\n", (unsigned long)sched_ticks);
	for (unsigned i = 0; i < MAX_THREADS; i++) {
		const struct tcb *t = &pool[i];

		if (t->state == TS_FREE || t->state == TS_DEAD || t->kernel)
			continue;
		kprintf("t%u st=%u pr=%u wk=%u obj=%lx wake=%lu rip=%lx run=%lu susp=%u flt=%u as=%lx\n", t->id, t->state, t->prio,
			t->wait_kind, (unsigned long)t->wait_obj, (unsigned long)t->wake_tick, (unsigned long)t->saved->rip,
			(unsigned long)t->ticks_run, t->suspended, t->faulted, (unsigned long)(uintptr_t)t->as);
	}
	for (unsigned i = 0; i < MAX_THREADS; i++) {
		const struct tcb *t = &pool[i];

		if (t->state != TS_FREE && !t->kernel && t->id >= 16)
			kprintf("t%u badge=%lx fmt=%u lastw rip=%lx rax=%lx rsp=%lx fl=%lx | lasts ip=%lx nr=%lu rsp=%lx rdi=%lx\n", t->id, (unsigned long)t->fault_badge, t->fmt, (unsigned long)t->dbg_w[0], (unsigned long)t->dbg_w[1], (unsigned long)t->dbg_w[2], (unsigned long)t->dbg_w[3], (unsigned long)t->dbg_s[0], (unsigned long)t->dbg_s[1], (unsigned long)t->dbg_s[2], (unsigned long)t->dbg_s[3]);
	}
	for (unsigned i = 0; i < MAX_THREADS; i++) {
		struct tcb *t = &pool[i];
		uint8_t code[16] = { 0 };
		uint64_t stk[8] = { 0 };

		if (t->state == TS_FREE || t->kernel || t->id < 16 || t->as == NULL)
			continue;
		(void)uas_copy(t->as, t->saved->rip, code, 16, 0);
		(void)uas_copy(t->as, t->saved->rsp, stk, 64, 0);
		kprintf("t%u regs rip=%lx rax=%lx rbx=%lx rcx=%lx rdx=%lx rsi=%lx rdi=%lx rbp=%lx rsp=%lx code=%02x%02x%02x%02x%02x%02x%02x%02x stk=%lx %lx %lx %lx\n", t->id,
		    (unsigned long)t->saved->rip, (unsigned long)t->saved->rax, (unsigned long)t->saved->rbx, (unsigned long)t->saved->rcx, (unsigned long)t->saved->rdx,
		    (unsigned long)t->saved->rsi, (unsigned long)t->saved->rdi, (unsigned long)t->saved->rbp, (unsigned long)t->saved->rsp,
		    code[0], code[1], code[2], code[3], code[4], code[5], code[6], code[7], (unsigned long)stk[0], (unsigned long)stk[1], (unsigned long)stk[2], (unsigned long)stk[3]);
	}
	prof_dump();
	ipc_dump();
}
#endif

struct trapframe *
sched_trap(struct trapframe *tf)
{
	if (tf->vec == VEC_TIMER_) {
		sched_ticks++;
		apic_eoi();
#ifdef SOTK_TRACE_POOL
		if (sched_ticks % (SOTK_TRACE_POOL * TICK_HZ) == 0)
			kprintf("pool @%lu: nextfree=%lu pages (%lu MiB) arenas=%lu\n", (unsigned long)sched_ticks, (unsigned long)kst.ks_nextfree, (unsigned long)(kst.ks_nextfree >> 8), (unsigned long)kst.ks_narena);
#endif
#ifdef SOTK_TRACE_DUMP
		prof_hit(tf);
		if (sched_ticks % (SOTK_TRACE_DUMP * TICK_HZ) == 0)
			sched_dump();
#endif
		if (!sched_active)
			return tf;
	}
	return sched_switch(tf);
}

void
sched_start_timer(void)
{
	uint64_t ticks_per_ms;

	KASSERT(x2apic_init() == 0);			/* idempotent: the timer registers are x2APIC MSRs */
	wrmsr(MSR_X2APIC_TIMER_DIV, 0xB);		/* divide by 1 */
	wrmsr(MSR_X2APIC_LVT_TIMER, 1u << 16);		/* masked while calibrating */
	wrmsr(MSR_X2APIC_TIMER_INIT, 0xFFFFFFFFu);
	tsc_delay_us(1000);
	ticks_per_ms = 0xFFFFFFFFu - (uint32_t)rdmsr(MSR_X2APIC_TIMER_CUR);
	KASSERT(ticks_per_ms > 0);
	wrmsr(MSR_X2APIC_LVT_TIMER, (1u << 17) | VEC_TIMER_);	/* periodic */
	wrmsr(MSR_X2APIC_TIMER_INIT, ticks_per_ms * 1000 / TICK_HZ);
	sched_active = 1;
}

/* The boot thread sleeps until every user thread is gone, then carries on. */
void
sched_wait_all_user(void)
{
	while (n_user_alive > 0) {
		sched_block(sched_current, 0);
		__asm__ volatile("int $0x81" ::: "memory");
	}
}

struct tref
tref_of(const struct tcb *t)
{
	return (struct tref){ t->id, t->gen };
}

struct tcb *
tref_get(struct tref r)
{
	struct tcb *t;

	if (r.id >= MAX_THREADS || r.gen == 0)
		return NULL;
	t = &pool[r.id];
	return (t->gen == r.gen && t->state != TS_FREE && t->state != TS_DEAD) ? t : NULL;
}

struct tcb *
sched_tcb(uint32_t id)
{
	return id < MAX_THREADS ? &pool[id] : NULL;
}

/*
 * Release a thread's slot: the generation moves (every queued name of it goes stale), and any caller that was
 * blocked waiting for THIS thread's reply is woken with an error instead of hanging for ever.
 */
static void
thread_release(struct tcb *t)
{
	struct tref me = tref_of(t);

	KASSERT(!t->kernel);
	if (t->state == TS_BLOCKED && t->wake_tick != 0)
		n_sleepers--;
	t->state = TS_FREE;
	t->gen++;
	if (t->gen == 0)
		t->gen = 1;				/* 0 is "no thread" */
	KASSERT(n_user_alive > 0);
	if (--n_user_alive == 0)
		sched_wake(boot_thread);
	for (unsigned i = 0; i < MAX_THREADS; i++) {
		struct tcb *c = &pool[i];

		if (c->state == TS_BLOCKED && c->wait_kind == W_CALL_REPLY && c->reply_from.id == me.id &&
		    c->reply_from.gen == me.gen) {
			c->saved->rax = (uint64_t)-32;	/* -EPIPE: the server is gone */
			c->reply_from = (struct tref){ 0, 0 };
			c->faulted = 0;
			sched_wake(c);
		}
	}
}

void
thread_suspend(struct tcb *t)
{
	KASSERT(t != sched_current && !t->kernel);
	if (t->suspended || t->state == TS_FREE)
		return;
	if (t->state == TS_BLOCKED) {
		if (t->wake_tick != 0) {
			n_sleepers--;
			t->wake_tick = 0;
		}
		/* a system call that was waiting (or a fault waiting for its handler) is cancelled: on resume the thread executes the
		 * same instruction again, which is a "restart": the two bytes of `syscall` go back onto rip */
		if (t->wait_kind == W_RECV || t->wait_kind == W_SEND || t->wait_kind == W_CALL_REPLY || t->wait_kind == W_NOTIFY) {
#ifndef MUT_SUSPEND_NO_RESTART
			if (!t->faulted || (!t->fmt && (t->fw[0] >> 12 & 0xFF) == 1))
				t->saved->rip -= 2;
#endif
		}
		t->faulted = 0;
		t->reply_from = (struct tref){ 0, 0 };
	}
	t->state = TS_BLOCKED;
	t->wait_kind = W_SUSPEND;
	t->suspended = 1;
}

void
thread_resume(struct tcb *t)
{
	if (!t->suspended)
		return;
	t->suspended = 0;
	t->wait_kind = W_NONE;
	t->state = TS_RUNNABLE;
	rq_push(t);
}

void
thread_set_prio(struct tcb *t, unsigned prio)
{
	KASSERT(prio > 0 && prio < SCHED_PRIOS - 1);
#ifdef MUT_SETPRIO_STALE
	t->prio = (uint8_t)prio;
	if (t->state == TS_RUNNABLE)
		rq_push(t);			/* the old defect: the entry in the old queue is NOT stale (rq_pop_best checks generation and state only) */
#else
	if (t->state == TS_RUNNABLE && rq_remove(t))
		t->prio = (uint8_t)prio, rq_push(t);	/* it was queued: move its single entry to the new priority's queue */
	else
		t->prio = (uint8_t)prio;		/* not queued (running, blocked, ...): it is queued, if at all, by whoever makes it runnable, at this priority */
#endif
}

void
thread_exit(void)
{
	thread_release(sched_current);			/* the caller's frame is never resumed */
}

void
thread_kill(struct tcb *t)
{
	KASSERT(t != sched_current);			/* killing oneself is thread_exit() */
	if (tref_get(tref_of(t)) != NULL)
		thread_release(t);
}

int
sched_wait_all_user_until(uint64_t ticks)
{
	uint64_t deadline = sched_deadline(sched_ticks, ticks);

	while (n_user_alive > 0 && sched_ticks < deadline) {
		sched_block(sched_current, deadline);		/* wake on the last exit (sched_wake) or at the deadline */
		__asm__ volatile("int $0x81" ::: "memory");
	}
	return n_user_alive == 0;
}

void
sched_init_once(void)
{
	static int done;

	if (!done) {
		sched_init();
		done = 1;
	}
}

unsigned
sched_user_threads(void)
{
	return n_user_alive;
}
