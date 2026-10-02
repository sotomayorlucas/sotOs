/*
 * cpuid.c -- what ring 3 sees when it executes CPUID.
 *
 * Under QEMU/KVM the real CPUID says "hypervisor present" (leaf 1, ECX bit 31) and leaf 0x40000000 spells "KVMKVMKVM": the first thing
 * sandbox-evasion code looks at.  Intel CPUs have CPUID faulting (MSR_PLATFORM_INFO bit 31 says so, IA32_MISC_FEATURES_ENABLES bit 0
 * turns it on): CPUID executed at CPL > 0 raises #GP instead.  KVM provides it to its guests.  The #GP handler (cpuid_emulate, called from
 * trap_dispatch before the fault reaches any handler) runs the real CPUID, hides the hypervisor, and resumes after the instruction.
 *
 *   leaf 1            ECX bit 31 (hypervisor present) cleared
 *   leaf 0x40000000.. what an Intel CPU without a hypervisor answers for a leaf above its highest basic one: the data of that highest
 *                     basic leaf (so "KVMKVMKVM" is not there)
 *   anything else     as the CPU says (the model, flags and cache data are the host's; a per-cell profile is a later step)
 *
 * Ring 0 is never affected (CPUID faulting is only for CPL > 0), so the kernel keeps seeing the truth.  Without CPUID faulting
 * (an emulator, an old CPU) nothing can be hidden: the kernel says so at boot and ring 3 sees the real CPUID.  `cpuid_raw=1` on the
 * command line turns the hiding off.
 */
#include <stdint.h>

#include "cpu.h"
#include "idt.h"
#include "percpu.h"
#include "sched.h"
#include "uspace.h"
#include "../../kprintf.h"

#define MSR_PLATFORM_INFO	0xCE
#define MSR_MISC_FEATURES	0x140
#define PLATFORM_CPUID_FAULT	(1ULL << 31)

static int cpuid_fault_ok;		/* the CPU can fault CPUID at CPL > 0 */
int cpuid_hide_on;			/* ... and it is switched on */

/* Probe MSR_PLATFORM_INFO without trusting it to exist: a #GP on the read is caught and means "no". Boot CPU only, one CPU running. */
void
cpuid_hide_init(int enable)
{
	uint32_t lo = 0, hi = 0, before = trap_expect_hits();

	trap_expect(13, 2);
	__asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(MSR_PLATFORM_INFO));
	trap_expect(-1, 0);
	(void)hi;
	if (trap_expect_hits() != before || !(lo & (uint32_t)PLATFORM_CPUID_FAULT)) {
		kprintf("cpuid: this CPU/hypervisor has no CPUID faulting: ring 3 sees the real CPUID (hypervisor bit included)\n");
		return;
	}
	cpuid_fault_ok = 1;
	if (!enable) {
		kprintf("cpuid: CPUID faulting available, left OFF by the command line (cpuid_raw=1)\n");
		return;
	}
	cpuid_hide_on = 1;
	cpuid_hide_cpu();
	kprintf("cpuid: ring 3 no longer sees the hypervisor (CPUID faulting on, leaf 1 bit 31 and leaf 0x40000000.. hidden)\n");
}

/* Every CPU, once, after the boot CPU decided: faulting is on until the scheduler starts choosing per thread (the boot-time ring-3 programs
 * see the hidden CPUID). */
void
cpuid_hide_cpu(void)
{
	if (cpuid_hide_on) {
		wrmsr(MSR_MISC_FEATURES, rdmsr(MSR_MISC_FEATURES) | 1);
		this_cpu()->cpuidf = 1;
	}
}

/* The thread about to run (does not) hide the hypervisor: CPUID faulting on this CPU follows.  One MSR write, only when it changes. */
void
cpuid_switch(int hide)
{
	struct percpu *pc = this_cpu();

#ifdef MUT_CPUID_ALWAYS_HIDE
	hide = 1;				/* the old defect: every thread of the machine gets the hidden CPUID, whatever its profile */
#endif
	if (!cpuid_hide_on || pc->cpuidf == (uint8_t)hide)
		return;
	pc->cpuidf = (uint8_t)hide;
	wrmsr(MSR_MISC_FEATURES, hide ? rdmsr(MSR_MISC_FEATURES) | 1 : rdmsr(MSR_MISC_FEATURES) & ~1ULL);
}

/* Called for every #GP from ring 3.  1 = it was a CPUID, done (registers set, rip past it); 0 = not ours, carry on as before. */
int
cpuid_emulate(struct trapframe *tf)
{
	uint8_t op[2];
	uint64_t t0 = rdtsc();
	uint32_t leaf, sub, r[4];
#ifndef MUT_CPUID_NOHIDE
	uint32_t top[4];
#endif

	if (!cpuid_hide_on || tf->vec != 13 || !(tf->cs & 3))
		return 0;
	if (copy_from_user(op, tf->rip, 2) != 0 || op[0] != 0x0F || op[1] != 0xA2)
		return 0;
	leaf = (uint32_t)tf->rax;
	sub = (uint32_t)tf->rcx;
#ifndef MUT_CPUID_ALWAYS_HIDE
	if (sched_active && !vtsc_active()) {	/* a thread that shows the machine as it is (a KVM guest) faulted anyway, e.g. right after a switch: answer truthfully */
		cpuid(leaf, sub, r);
		tf->rax = r[0]; tf->rbx = r[1]; tf->rcx = r[2]; tf->rdx = r[3];
		tf->rip += 2;
		return 1;
	}
#endif
#ifndef MUT_CPUID_NOHIDE
	if (leaf >= 0x40000000u && leaf <= 0x4FFFFFFFu) {
		cpuid(0, 0, top);
		leaf = top[0];				/* above the highest basic leaf: the data of the highest basic leaf */
	}
#endif
	cpuid(leaf, sub, r);
#ifndef MUT_CPUID_NOHIDE
	if (leaf == 1)
		r[2] &= ~(1u << 31);
#endif
	tf->rax = r[0];
	tf->rbx = r[1];
	tf->rcx = r[2];
	tf->rdx = r[3];
	tf->rip += 2;
	vtsc_cpuid(t0);				/* a thread with a virtual clock must not see what this emulation (and, under a hypervisor, the VM exit) cost */
	return 1;
}
