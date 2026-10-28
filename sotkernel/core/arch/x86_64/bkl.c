/*
 * bkl.c -- the BKL and the shootdown protocol (roadmap rule I6).
 *
 *   * IPI handlers take no lock and allocate nothing: they touch this CPU's own struct and OR one bit into
 *     the arena's ack mask.
 *   * arena_kill() publishes and returns; nothing waits for an ack while holding the BKL.  (The
 *     SELFTEST_KILL_WAITS build reproduces the design the rule forbids, to prove the watchdog can see it.)
 *   * A CPU spinning on the BKL polls its own mailbox on every iteration.  (SELFTEST_BLIND_SPIN removes it.)
 */
#include <stdint.h>

#include "apic.h"
#include "cpu.h"
#include "idt.h"
#include "percpu.h"
#include "sync.h"
#include "../../arena.h"
#include "../../kassert.h"
#include "../../kern.h"

static volatile uint32_t bkl_owner;		/* 0 = free, else cpu_id + 1 */

void
bkl_lock(void)
{
	struct percpu *pc = this_cpu();

	irq_disable();
	for (;;) {
		uint32_t expect = 0;

		if (__atomic_compare_exchange_n(&bkl_owner, &expect, pc->cpu_id + 1, 0, __ATOMIC_ACQUIRE,
		    __ATOMIC_RELAXED))
			return;
#ifndef SELFTEST_BLIND_SPIN
		shootdown_serve(pc);
#endif
		cpu_relax();
	}
}

void
bkl_unlock(void)
{
	KASSERT(bkl_owner == this_cpu()->cpu_id + 1);
	__atomic_store_n(&bkl_owner, 0, __ATOMIC_RELEASE);
}

int
bkl_mine(void)
{
	return __atomic_load_n(&bkl_owner, __ATOMIC_RELAXED) == this_cpu()->cpu_id + 1;
}

void
bkl_drop_mine(void)
{
	if (bkl_mine())
		bkl_unlock();
}

void
shootdown_serve(struct percpu *pc)
{
	uint64_t m = __atomic_exchange_n(&pc->pend, 0, __ATOMIC_ACQ_REL);

	while (m) {
		unsigned aid = (unsigned)__builtin_ctzll(m);

		m &= m - 1;
		if (pc->running == aid)
			pc->running = 0;		/* stop running the dead arena BEFORE acknowledging */
		pc->shootdowns++;			/* stands for INVPCID / INVEPT / VMCLEAR of this CPU */
		arena_ack(&arena_tab[aid], pc->cpu_id);
	}
}

/* Runs in IPI context, IF=0, no BKL. */
void
shootdown_ipi(void)
{
	shootdown_serve(this_cpu());
	apic_eoi();
}

/*
 * Under the BKL, after k_arena_kill(): the model left one entry per frozen CPU in kst.ks_mbox[]; turn each
 * into an atomic bit in that CPU's mailbox and send the IPI.  The BKL-protected lists are never read outside
 * the BKL; only the atomic masks are seen by IPI handlers.
 */
void
shootdown_post(void)
{
	struct percpu *self = this_cpu();

	for (unsigned c = 0; c < kst.ks_ncpu; c++) {
		for (unsigned i = 0; i < kst.ks_nmbox[c]; i++) {
			KASSERT(kst.ks_mbox[c][i] < 64);
			__atomic_or_fetch(&percpu[c].pend, 1ULL << kst.ks_mbox[c][i], __ATOMIC_RELEASE);
		}
		if (kst.ks_nmbox[c] != 0 && &percpu[c] != self)
			apic_ipi(percpu[c].apic_id, VEC_SHOOTDOWN);
		kst.ks_nmbox[c] = 0;
	}
	shootdown_serve(self);				/* the killer may itself be a frozen CPU */
}
