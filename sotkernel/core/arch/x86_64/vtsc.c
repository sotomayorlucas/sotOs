/*
 * vtsc.c -- a virtual time-stamp counter for the threads that ask for one (SOT_TCB_VTSC).
 *
 * Code that wants to know whether it runs inside a VM or a sandbox times a few instructions: two RDTSC in a row are ~30 ticks on a real
 * CPU, RDTSC / CPUID / RDTSC is ~200 on metal and thousands under a hypervisor (CPUID exits).  So that ring 3 cannot tell, CR4.TSD makes
 * RDTSC and RDTSCP at CPL > 0 raise #GP (CPUID faulting does the same for CPUID, cpuid.c), and the handlers answer from a virtual clock that
 * does not advance while the kernel works:
 *
 *   - at the end of an emulated instruction the virtual clock stands at  V + N  (V = what the program was told, N = what the native
 *     instruction would cost) and we note the real TSC of that moment;
 *   - at the next emulated instruction, the real time since then is  gap  = (hardware exit and entry of the two traps) + (the program's own
 *     time in between).  The first part is the same every time for a given pair of instruction kinds, so the smallest gap ever seen for that
 *     pair IS the hardware cost: the virtual clock advances by  gap - (smallest gap).
 *
 * So two RDTSC in a row differ by ~N, and RDTSC / CPUID / RDTSC by ~N(rdtsc) + N(cpuid), whatever the trap and the VM exit cost; time the
 * program spends computing, and time it spends preempted, advance the clock in full.  Nothing needs calibrating: the first sample of each
 * pair costs the program nothing (the clock does not move), later ones are exact up to the program's own instructions in between.
 *
 * The clock is ONE value for the machine (the way a real TSC is one clock).  A loop that does nothing but RDTSC makes the virtual clock
 * run slower than real time while it lasts (it only advances by N per trap): the price of hiding the trap.
 *
 * Only threads with the flag are affected (CR4.TSD is switched per thread on this CPU): the kernel's own benchmarks keep the real TSC.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "idt.h"
#include "percpu.h"
#include "sched.h"
#include "syscall.h"
#include "uspace.h"
#include "../../kprintf.h"

#define MSR_TSC_AUX	0xC0000103
#define N_RDTSC		24		/* native cost of RDTSC, in TSC ticks */
#define N_RDTSCP	40
#define N_CPUID		160		/* a native CPUID is ~100-250 cycles */

enum { K_RDTSC = 0, K_CPUID = 1, K_N = 2 };

static uint64_t exit_v, exit_real;	/* the virtual clock and the real TSC when the last emulation ended (exit_real == 0: none yet) */
int vtsc_enabled = 1;			/* vtsc_raw=1 on the command line turns the virtual clock off for every thread (to see what a program sees without it) */
static unsigned prev_kind = K_N;
static uint64_t gapmin[K_N][K_N] = { { ~0ULL, ~0ULL }, { ~0ULL, ~0ULL } };	/* smallest real gap between two emulations, by (previous kind, this kind) */

int
vtsc_active(void)
{
	return vtsc_enabled && sched_active && sched_current != NULL && sched_current->vtsc;
}

void
vtsc_switch(int on)
{
	struct percpu *pc = this_cpu();

	on = on && vtsc_enabled;
	if (pc->tsd == (uint8_t)on)
		return;
	pc->tsd = (uint8_t)on;
	write_cr4(on ? read_cr4() | CR4_TSD : read_cr4() & ~CR4_TSD);
}

/* The virtual TSC to hand out to an emulated instruction of `kind` whose handler began at real TSC t1. */
uint64_t
vtsc_enter(uint64_t t1, unsigned kind)
{
#ifdef MUT_VTSC_NO_COMPENSATE
	(void)kind;
	(void)gapmin;
	return t1;				/* the old defect: the real clock, trap cost and all */
#else
	uint64_t gap, v;

	if (exit_real == 0 || prev_kind == K_N)
		return t1;			/* the very first: virtual = real */
	gap = t1 - exit_real;
	if (gap < gapmin[prev_kind][kind])
		gapmin[prev_kind][kind] = gap;
	v = exit_v + (gap - gapmin[prev_kind][kind]);
	return v;
#endif
}

/* The instruction was served with virtual value v; a native one would have taken `native` ticks. */
void
vtsc_leave(uint64_t v, uint64_t native, unsigned kind)
{
	exit_v = v + native;
	exit_real = rdtsc();
	prev_kind = kind;
}

/* CPUID emulation (cpuid.c) keeps the clock too: a program times RDTSC / CPUID / RDTSC. */
void
vtsc_cpuid(uint64_t t0)
{
	if (vtsc_active())
		vtsc_leave(vtsc_enter(t0, K_CPUID), N_CPUID, K_CPUID);
}

int
vtsc_emulate(struct trapframe *tf)
{
	uint8_t op[3] = { 0, 0, 0 };
	uint64_t t1, v;
	unsigned len;
	int tscp;

	if (tf->vec != 13 || !(tf->cs & 3) || !vtsc_active())
		return 0;
	t1 = rdtsc();
	if (copy_from_user(op, tf->rip, 3) != 0)
		return 0;
	if (op[0] == 0x0F && op[1] == 0x31) {
		len = 2;
		tscp = 0;
	} else if (op[0] == 0x0F && op[1] == 0x01 && op[2] == 0xF9) {
		len = 3;
		tscp = 1;
	} else {
		return 0;
	}
#ifndef MUT_NO_PROBE_COUNT
	/* Se cuenta la PREGUNTA, ya confirmada como RDTSC/RDTSCP y antes de contestarla · solo llega aca un hilo con
	 * reloj virtual (`vtsc_active`), y por eso el conteo de RDTSC es de las cajas NT nada mas: ver sched.h. */
	if (sched_current != NULL)
		sched_current->probe_rdtsc++;
#endif
	v = vtsc_enter(t1, K_RDTSC);
	tf->rax = (uint32_t)v;
	tf->rdx = v >> 32;
	if (tscp)
		tf->rcx = (uint32_t)rdmsr(MSR_TSC_AUX);
	tf->rip += len;
	vtsc_leave(v, tscp ? N_RDTSCP : N_RDTSC, K_RDTSC);
	return 1;
}
