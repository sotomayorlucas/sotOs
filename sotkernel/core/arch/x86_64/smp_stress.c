/*
 * smp_stress.c -- the F2 deadlock test with real concurrency: one CPU kills and creates arenas in a loop
 * while the others enter and leave the kernel on the BKL, and the BSP watches that everyone keeps
 * making progress.  Roles: CPU 0 = watchdog, CPU 1 = killer, CPUs 2.. = workers (needs -smp >= 3).
 *
 * Checked, at every reap (under the BKL): no CPU is still running the arena being freed.
 * Build variants that MUST fail (see tools/qemu_test.sh):
 *   -DSELFTEST_KILL_WAITS -DSELFTEST_BLIND_SPIN   kill waits for acks under the BKL, spin ignores the mailbox
 *                                                 -> deadlock, the watchdog panics
 *   -DSELFTEST_NO_EPOCH_CHECK                     workers do not validate the arena on entry -> use-after-free
 *   -DMUT_REAP_NO_ACK                             the model's reap ignores the acks           -> use-after-free
 * and one that must PASS: -DSELFTEST_KILL_WAITS alone (the other fix from BklIpi.tla).
 */
#include <stdint.h>

#include "cpu.h"
#include "percpu.h"
#include "smp.h"
#include "sync.h"
#include "../../arena.h"
#include "../../kassert.h"
#include "../../kern.h"
#include "../../kprintf.h"

#ifndef STRESS_ITERS
#define STRESS_ITERS	20000
#endif
#define MAX_DYING	4
#define STALL_SECONDS	3

extern uint64_t tsc_hz;
void	tsc_delay_us(uint64_t);

static volatile uint32_t cur_target;		/* arena the workers are "running", 0 = none */
static volatile uint64_t cur_epoch;
static volatile uint32_t stop;
static volatile uint32_t stress_go;		/* the BSP has initialised the model */
static volatile uint32_t workers_done;
static uint64_t stat_kills, stat_reaps, stat_uaf;

static void
killer(struct percpu *pc)
{
	uint32_t dying[MAX_DYING];
	unsigned nd = 0;

	for (uint64_t it = 0; it < STRESS_ITERS; it++) {
		int64_t a;

		bkl_lock();
		a = k_arena_create(2);
		if (a > 0) {
			/* zero-leak: an arena that lives and dies must give its capability slots back; if reap leaks them
			 * this fails as soon as the table (MAX_CAPS) fills up */
			KASSERT(k_retype((uint32_t)a, T_TCB, 1) > 0);
			cur_epoch = arena_tab[a].a_epoch;
			__atomic_store_n(&cur_target, (uint32_t)a, __ATOMIC_RELEASE);
		}
		bkl_unlock();
		irq_enable();
		if (a > 0) {
			for (unsigned k = 0; k < 10 + (it % 7) * 10; k++)	/* let the workers enter it */
				cpu_relax();
			bkl_lock();
			__atomic_store_n(&cur_target, 0, __ATOMIC_RELEASE);
			k_arena_kill((uint32_t)a);
			shootdown_post();
			stat_kills++;
#ifdef SELFTEST_KILL_WAITS
			/* the design rule I6 forbids: wait for the acks while holding the BKL */
			while (__atomic_load_n(&arena_tab[a].a_acks, __ATOMIC_ACQUIRE) != arena_tab[a].a_cpus) {
#ifndef SELFTEST_BLIND_SPIN
				shootdown_serve(pc);
#endif
				cpu_relax();
			}
#endif
			bkl_unlock();
			irq_enable();
			if (nd < MAX_DYING)
				dying[nd++] = (uint32_t)a;
		}
		/* arena_reap() completes the asynchronous kill: retry the oldest, later if acks are missing */
		bkl_lock();
		for (unsigned i = 0; i < nd; ) {
			uint32_t d = dying[i];

			k_arena_reap(d);
			if (arena_tab[d].a_state == A_FREE) {
				for (unsigned c = 0; c < kst.ks_ncpu; c++)
					if (percpu[c].running == d) {
						stat_uaf++;
						panic("use-after-free: cpu %u still runs arena %u at reap", c, d);
					}
				stat_reaps++;
				dying[i] = dying[--nd];
			} else
				i++;
		}
		bkl_unlock();
		irq_enable();
		pc->iters++;
	}
	/* drain */
	while (nd > 0) {
		bkl_lock();
		for (unsigned i = 0; i < nd; ) {
			k_arena_reap(dying[i]);
			if (arena_tab[dying[i]].a_state == A_FREE) {
				stat_reaps++;
				dying[i] = dying[--nd];
			} else
				i++;
		}
		bkl_unlock();
		irq_enable();
		pc->iters++;
		cpu_relax();
	}
	__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
}

static void
worker(struct percpu *pc)
{
	while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE)) {
		uint32_t aid = __atomic_load_n(&cur_target, __ATOMIC_ACQUIRE);	/* what this thread was running */
		uint64_t ep = cur_epoch;
		(void)ep;				/* unused when SELFTEST_NO_EPOCH_CHECK removes the validation */

		irq_enable();				/* "user mode": IPIs are taken here */
		for (unsigned k = 0; k < 20; k++)
			cpu_relax();
		bkl_lock();				/* a syscall: IF=0, BKL */
		if (aid != 0) {
#ifndef SELFTEST_NO_EPOCH_CHECK
			/* return-to-user validates the epoch: a thread of a dead arena is not resumed */
			if (arena_tab[aid].a_state == A_LIVE && arena_tab[aid].a_epoch == ep)
#endif
			{
				k_enter_kernel(pc->cpu_id, aid);
				pc->running = aid;
			}
		} else
			pc->running = 0;
		bkl_unlock();
		irq_enable();
		pc->iters++;
	}
	__atomic_add_fetch(&workers_done, 1, __ATOMIC_SEQ_CST);
}

void
smp_stress_ap(struct percpu *pc)
{
	while (!__atomic_load_n(&stress_go, __ATOMIC_ACQUIRE))
		cpu_relax();
	if (pc->cpu_id == 1)
		killer(pc);
	else
		worker(pc);
	irq_enable();
	for (;;)
		__asm__ volatile("hlt");
}

/* BSP: initialise the model, wait for the run, and panic if any CPU stops making progress. */
void
smp_stress_bsp(void)
{
	uint64_t last[MAX_CPUS] = { 0 }, stamp[MAX_CPUS], now;
	unsigned n = cpus_expected;

	KASSERT(n >= 3 && n <= MAX_CPUS);
	k_init(n);
	now = rdtsc();
	for (unsigned c = 0; c < n; c++)
		stamp[c] = now;
	__atomic_store_n(&stress_go, 1, __ATOMIC_RELEASE);
	irq_enable();
	while (!(stop && workers_done == n - 2)) {
		tsc_delay_us(1000);
		now = rdtsc();
		for (unsigned c = 1; c < n; c++) {
			if (percpu[c].iters != last[c]) {
				last[c] = percpu[c].iters;
				stamp[c] = now;
			} else if (now - stamp[c] > tsc_hz * STALL_SECONDS && !(stop && c >= 2))
				panic("deadlock: cpu %u made no progress for %u s (iters=%lu)", c, STALL_SECONDS,
				    percpu[c].iters);
		}
	}
	{
		uint64_t sd = 0;

		for (unsigned c = 0; c < n; c++)
			sd += percpu[c].shootdowns;
		kprintf("smp-stress: %lu kills, %lu reaps, %lu shootdowns served, killer iters %lu\n",
		    stat_kills, stat_reaps, sd, percpu[1].iters);
		for (unsigned c = 2; c < n; c++)
			kprintf("smp-stress: worker cpu %u: %lu kernel entries\n", c, percpu[c].iters);
		KASSERT(stat_kills > 0 && stat_reaps == stat_kills && stat_uaf == 0 && sd > 0);
		for (unsigned c = 2; c < n; c++)
			KASSERT(percpu[c].iters > 0);
	}
	kprintf("smp-stress: ok\n");
}
