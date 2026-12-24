/*
 * test_sched.c -- boot-time test of the scheduler (test code, not counted in the TCB).
 * Four threads of one process: a spinner that never yields (only the timer can preempt it), a yielder, a
 * high-priority sleeper that must preempt the spinner when it wakes, and a low-priority thread that may run only
 * when everything above it is blocked or done.  The order of their output is the evidence.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "percpu.h"
#include "sched.h"
#include "syscall.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

extern const uint8_t prog_threads_start[], prog_threads_end[], t_busy[], t_yield[], t_sleep[], t_low[];

static const char *
find_from(const char *hay, unsigned n, const char *needle, unsigned m, unsigned from)
{
	for (unsigned i = from; i + m <= n; i++) {
		unsigned k = 0;

		while (k < m && hay[i + k] == needle[k])
			k++;
		if (k == m)
			return hay + i;
	}
	return NULL;
}

static uint64_t
va_of(const uint8_t *sym)
{
	return USER_BASE + (uint64_t)(sym - prog_threads_start);
}

void
sched_selftest(void)
{
	static struct uas as;
	static char out[256];
	uint8_t *code = boot_alloc(4096, 4096);
	struct tcb *a, *b, *c, *d;
	unsigned n;

	for (const uint8_t *p = prog_threads_start; p < prog_threads_end; p++)
		code[p - prog_threads_start] = *p;
	uas_init(&as);
	uas_map(&as, USER_BASE, (uint64_t)code, UP_R | UP_X);
	for (unsigned i = 0; i < 4; i++)
		uas_map(&as, USER_BASE + 0x100000 + i * 0x1000, (uint64_t)boot_alloc(4096, 4096), UP_R | UP_W);

	sched_init_once();
	a = thread_create_user(&as, va_of(t_busy), USER_BASE + 0x101000 - 8, 5);
	b = thread_create_user(&as, va_of(t_yield), USER_BASE + 0x102000 - 8, 5);
	c = thread_create_user(&as, va_of(t_sleep), USER_BASE + 0x103000 - 8, 10);
	d = thread_create_user(&as, va_of(t_low), USER_BASE + 0x104000 - 8, 3);
	KASSERT(sched_user_threads() == 4);

	console_capture_begin(out, sizeof(out));
	sched_start_timer();
	sched_wait_all_user();			/* the boot thread sleeps until all four have exited */
	sched_active = 0;
	wrmsr(0x832, 1u << 16);			/* mask the LAPIC timer again */
	n = console_capture_end();

	kprintf("sched: %u user threads finished; timer ticks %lu; slices given: A(spinner)=%lu B(yielder)=%lu "
	    "C(sleeper)=%lu D(low)=%lu\n", 4u, sched_ticks, a->ticks_run, b->ticks_run, c->ticks_run, d->ticks_run);
	{
		const char *pc = find_from(out, n, "C!\n", 3, 0), *pa = find_from(out, n, "A\n", 2, 0);
		const char *pd = find_from(out, n, "D\n", 2, 0), *pb = find_from(out, n, "B\n", 2, 0);
		unsigned nb = 0;

		for (unsigned i = 0; i + 2 <= n; i++)
			if (out[i] == 'B' && out[i + 1] == '\n')
				nb++;
		KASSERT(pb && pa && pc && pd);
		KASSERT(nb == 5);			/* the yielder finished all five rounds */
		KASSERT(a->ticks_run > 4);		/* the spinner never yielded: it was preempted by the timer, repeatedly */
		KASSERT(pc < pa);			/* the sleeper woke DURING the spin and preempted it (higher priority) */
		KASSERT(pd > pa && pd > pc);		/* the low-priority thread ran last, only when the rest were done */
	}
	KASSERT(sched_deadline(100, 20) == 120);
	KASSERT(sched_deadline(100, ~0ULL) == ~0ULL && sched_deadline(~0ULL - 1, 5) == ~0ULL);	/* a count from ring 3 that would wrap: never a deadline already past */
	KASSERT(sched_deadline(sched_ticks, ~0ULL - sched_ticks + 1) > sched_ticks);
	kprintf("sched: preemption, yield, sleep/wake and strict priority order verified; a sleep count that would wrap saturates\n");
}
