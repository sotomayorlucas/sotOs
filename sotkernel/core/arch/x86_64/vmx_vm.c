/*
 * vmx_vm.c -- the guest machine as an object a user task can drive: one VM, one vCPU, its RAM mapped from frames the caller owns.
 *
 * The kernel serves what is only the CPU: CPUID (with the hypervisor hidden), the MSRs a guest kernel touches, the interrupt window,
 * the instructions a CPU without VMX would not have (#UD).  What is a DEVICE -- port I/O, memory the EPT does not map, an idle CPU
 * (HLT) -- is returned to the caller, whose job is to be the machine around the CPU.  SOT_OBJ_VM_* in include/sotk/abi.h.
 * Interrupts are delivered one at a time, when the guest can take them (the window exit); a host interrupt ends a run so the
 * scheduler keeps its tick.  Not here yet: more than one vCPU, VPID, string I/O, MMIO decoding, the guest's own XSAVE state.
 */
#include <stddef.h>
#include <stdint.h>
#include <sotk/abi.h>

#include "cpu.h"
#include "mem.h"
#include "percpu.h"
#include "uspace.h"
#include "vmx.h"
#include "vmx_priv.h"
#include "vm_cpu.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

extern uint64_t tsc_hz;

#define EPT_PAGES	128
#define NMSR		6
#define MSR_PAT		0x277

struct msr_ent {
	uint32_t index, rsv;
	uint64_t val;
};
static const uint32_t msr_idx[NMSR] = { 0xC0000081, 0xC0000082, 0xC0000083, 0xC0000084, 0xC0000102, MSR_PAT };
#define HOST_KGS	4		/* the entry of the host list that changes with the running thread */

static struct {
	int ready, on, state_set, launched;
	uint32_t *vmxon_region, *vmcs;
	uint8_t *msr_bitmap, *vapic;	/* vapic: the TPR shadow's page (byte 0x80 is the guest's CR8 << 4) */
	struct msr_ent *guest_msr, *host_msr;
	uint64_t *ept_pool, *ept_root;
	unsigned ept_used;
	struct vmx_gregs g;
	uint64_t cr2, offset;
	uint32_t proc_base, entry_base;
	uint32_t tpr;			/* the guest's CR8 */
	uint32_t thr_cur;		/* the TPR threshold in the VMCS */
	int pending;			/* external-interrupt vector waiting for the guest to be able to take it, or -1 */
	uint32_t proc_cur, entry_cur;	/* what the VMCS holds now, so an entry does not rewrite what did not change */
	uint64_t hide_t;		/* the TSC at an exit that went to the monitor and must not show on the guest's clock (a permission exit, a step), or 0 */
	uint64_t smin, pmin;		/* the smallest time seen from an entry to a step exit, and to a permission exit: what the hardware's part costs */
	uint64_t hide_x;		/* with hide_t: the hardware's part of that exit (the entry before it and the exit itself), or ~0 = not known */
	uint64_t anchor, emin;		/* anchor: the guest's clock at the last CPUID exit (see anchor_step); emin: the smallest time seen from a resume to the next such exit */
	int chain;			/* the anchor is live: the next RDTSC exits and is answered from it */
	uint64_t cr3_cur, hmin, wmin;	/* wmin: the smallest time the TSC-offset vmwrite took (under nested VMX it is itself an exit) */
		/* the smallest time seen between a resume and the next CPUID exit: the exit's cost the guest can see */
	int intr_set, pt;		/* pt: the VMX preemption timer is available */
	uint32_t cpu;			/* the CPU that did VMXON: the VMCS, and the TLB entries of this EPT, are there and nowhere else */
	uint32_t pt_shift;
	int window;
	int io_pending;
	uint32_t io_size, io_in, io_len, io_str, io_asz;
	uint8_t guest_fpu[512] __attribute__((aligned(16)));
	uint8_t host_fpu[512] __attribute__((aligned(16)));
} vm;

/* the boot-time half: memory the module needs, before the allocator is frozen */
void
vmx_vm_boot(void)
{
	uint32_t r[4];

	cpuid(1, 0, r);
	if (!(r[2] & (1u << 5)))
		return;
	vm.vmxon_region = boot_alloc(4096, 4096);
	vm.vmcs = boot_alloc(4096, 4096);
	vm.msr_bitmap = boot_alloc(4096, 4096);
	vm.vapic = boot_alloc(4096, 4096);
	vm.guest_msr = boot_alloc(4096, 4096);
	vm.host_msr = vm.guest_msr + 128;			/* both lists in one page: 256 entries of 16 B; the host list is the second half */
	vm.ept_pool = boot_alloc((uint64_t)EPT_PAGES * 4096, 4096);
	vm.ept_root = vm.ept_pool;
	vm.ept_used = 1;
	vm.pending = -1;
	vm.hmin = vm.wmin = vm.smin = vm.pmin = vm.emin = ~0ULL;
	vm.ready = 1;
}

static void
clear_msr_bit(uint32_t msr, int write)
{
	uint32_t off = (msr >= 0xC0000000u ? 1024 : 0) + (write ? 2048 : 0), bit = msr & 0x1FFF;

	vm.msr_bitmap[off + bit / 8] &= (uint8_t)~(1u << (bit % 8));
}

/* The guest touches these MSRs without an exit: the CPU swaps them (VMCS fields, or the entry/exit lists), so they are real. */
static const uint32_t passthrough[] = { 0x174, 0x175, 0x176, 0xC0000080, 0xC0000100, 0xC0000101, 0xC0000102,
	0xC0000081, 0xC0000082, 0xC0000083, 0xC0000084, MSR_PAT };

static int
vm_up(void)
{
	uint64_t basic, fc;

	if (vm.on)					/* nothing here moves the VM to another CPU (svm_vm.c does): a call from one is refused, not left to fault */
#ifdef MUT_VMX_ANY_CPU
		return 0;
#else
		return this_cpu()->cpu_id == vm.cpu ? 0 : -SOT_EBUSY;
#endif
#ifndef MUT_VMX_UP_NO_READY			/* the mutant goes on, on a CPU with no VMX, to memory the boot did not reserve (tools/qemu_test.sh, H-008) */
	if (!vm.ready)
		return -SOT_ENOSYS;
#endif
	fc = rdmsr(0x3A);
	if (!(fc & 1))
		wrmsr(0x3A, fc | 5);
	else if (!(fc & 4))
		return -SOT_ENOSYS;
	basic = rdmsr(0x480);
	vmx_use_true = (basic >> 55) & 1;
	*vm.vmxon_region = *vm.vmcs = (uint32_t)basic & 0x7FFFFFFF;
	__asm__ volatile("mov %0, %%cr0" :: "r"(fixed(read_cr0(), 0x486, 0x487)));
	write_cr4(fixed(read_cr4() | (1ULL << 13), 0x488, 0x489));
	if (vmxon(v2p(vm.vmxon_region)))
		return -SOT_ENOSYS;
	if (vmclear(v2p(vm.vmcs)) || vmptrld(v2p(vm.vmcs)))
		return -SOT_ENOSYS;

	vmx_ctl_bad = 0;
	{
		uint64_t pm = rdmsr(vmx_use_true ? 0x48D : 0x481);

		vm.pt = (int)((pm >> 32) >> 6 & 1);						/* the preemption timer: a deadline the guest cannot run past */
#ifdef SELFTEST_VMX_NO_PT
		vm.pt = 0;									/* as on a processor without it: the host's tick is what ends a run (tools/qemu_test.sh) */
#endif
		vm.pt_shift = (uint32_t)rdmsr(0x485) & 0x1F;
#ifdef MUT_VMX_NMI_TO_GUEST
#define NMI_EXITS	0
#else
#define NMI_EXITS	(1u << 3)	/* an NMI is the machine's, so the host's: without this the processor delivers it through the GUEST's vector 2 */
#endif
		vmwrite(F_PIN, ctl(0x48D, 0x481, (1u << 0) | NMI_EXITS | (vm.pt ? 1u << 6 : 0)));	/* external-interrupt exiting, NMI exiting, the timer */
	}
#ifdef MUT_VMX_NO_MONITOR_EXIT
#define MONITOR_EXITS	0
#else
#define MONITOR_EXITS	((1u << 10) | (1u << 29))	/* MWAIT, MONITOR: CPUID says they are not there, so they must not run (the exits inject #UD) */
#endif
	vm.proc_base = ctl(0x48E, 0x482, (1u << 3) | (1u << 7) | (1u << 21) | (1u << 24) | (1u << 28) | (1u << 31) | MONITOR_EXITS);	/* TSC offset, HLT, TPR shadow (CR8 without exits), all I/O, MSR bitmap, secondary */
	vmwrite(F_PROC, vm.proc_base);
#ifdef MUT_VMX_RDTSCP_RUNS
#define RDTSCP_RUNS	(1u << 3)	/* the defect: the instruction CPUID hides is enabled for the guest */
#else
#define RDTSCP_RUNS	0		/* without "enable RDTSCP" the processor gives the guest #UD by itself */
#endif
	vmwrite(F_PROC2, ctl(0x48B, 0x48B, (1u << 1) | (1u << 7) | RDTSCP_RUNS));		/* EPT, unrestricted guest */
	vmwrite(F_EXIT_CTL, ctl(0x48F, 0x483, (1u << 9) | (1u << 20) | (1u << 21)));	/* 64-bit host, save and load EFER */
	vm.entry_base = ctl(0x490, 0x484, 1u << 15);						/* load EFER; bit 9 (64-bit guest) follows the guest's EFER */
	if (vmx_ctl_bad)
		return -SOT_ENOSYS;

	for (unsigned i = 0; i < 4096; i++)
		vm.msr_bitmap[i] = 0xFF;
	for (unsigned i = 0; i < sizeof(passthrough) / sizeof(passthrough[0]); i++) {
		clear_msr_bit(passthrough[i], 0);
		clear_msr_bit(passthrough[i], 1);
	}
	vmwrite(0x2004, v2p(vm.msr_bitmap));
	vmwrite(0x2012, v2p(vm.vapic));
	vmwrite(0x401C, 0);
	vm.thr_cur = 0;
	for (unsigned i = 0; i < NMSR; i++) {
		vm.guest_msr[i] = (struct msr_ent){ .index = msr_idx[i], .val = msr_idx[i] == MSR_PAT ? 0x0007040600070406ULL : 0 };
		vm.host_msr[i] = (struct msr_ent){ .index = msr_idx[i], .val = rdmsr(msr_idx[i]) };
	}
	vmwrite(0x2006, v2p(vm.guest_msr));							/* exit: store the guest's */
	vmwrite(0x2008, v2p(vm.host_msr));							/* exit: load the host's */
	vmwrite(0x200A, v2p(vm.guest_msr));							/* entry: load the guest's */
	vm.guest_msr[NMSR] = (struct msr_ent){ .index = 0x10, .val = 0 };			/* IA32_TSC, stored at each exit and never loaded: WHEN the exit happened */
	vmwrite(F_EXIT_MSR_STORE, NMSR + 1);
	vmwrite(F_EXIT_MSR_LOAD, NMSR);
	vmwrite(F_ENTRY_MSR_LOAD, NMSR);

	vmwrite(F_EXC_BITMAP, 0);								/* the guest handles its own exceptions (an INT3 only when the run asks: step_int3) */
	vmwrite(F_PF_MASK, 0);
	vmwrite(F_PF_MATCH, 0);
	vmwrite(F_CR3_COUNT, 0);
	vmwrite(F_ENTRY_INTR, 0);
	vmwrite(F_EPTP, v2p(vm.ept_root) | 6 | (3ULL << 3));
	vmwrite(F_TSC_OFFSET, 0);
	vmwrite(F_LINK, ~0ULL);
	vmwrite(F_CR0_MASK, 0);
#ifdef MUT_VMX_CR4_OPEN
	vmwrite(F_CR4_MASK, 1ULL << 13);							/* as it was: only VMXE is the host's */
#else
	vmwrite(F_CR4_MASK, ~vm_cr4_allowed());							/* every bit of a feature CPUID does not offer is the host's: the guest reads it as 0 (VMXE too) and a MOV that sets it exits */
#endif
	vmwrite(F_CR0_SHADOW, 0);
	vmwrite(F_CR4_SHADOW, 0);
	vmx_host_state();
	vm.cpu = this_cpu()->cpu_id;
#ifdef SELFTEST_VM_OTHER_CPU
	vm.cpu++;										/* as if every later call came from another CPU (tools/qemu_test.sh) */
#endif
	vm.guest_fpu[0] = 0x7F;									/* FCW 0x037F, MXCSR 0x1F80: the state of a reset FPU */
	vm.guest_fpu[1] = 0x03;
	*(uint32_t *)(vm.guest_fpu + 24) = 0x1F80;
	vm.on = 1;
	return 0;
}

static uint64_t *
ept_next(uint64_t *tab, unsigned idx)
{
	uint64_t *n;

	if (!(tab[idx] & 7)) {
		if (vm.ept_used >= EPT_PAGES)
			return NULL;
		n = vm.ept_pool + (uint64_t)vm.ept_used++ * 512;
		tab[idx] = v2p(n) | 7;
		return n;
	}
	return p2v(tab[idx] & 0x000FFFFFFFFFF000ULL);
}

static void
ept_flush(void)
{
	if (vm.launched) {
		struct { uint64_t eptp, zero; } desc = { 0, 0 };

		__asm__ volatile("invept %0, %1" :: "m"(desc), "r"(2ULL) : "memory", "cc");	/* all contexts */
	}
}

static int64_t
ept_map(uint64_t gpa, uint64_t phys, uint64_t bytes)
{
	if ((gpa | phys | bytes) & 0xFFF || gpa >= (1ULL << 39) || bytes == 0)
		return -SOT_EINVAL;
	for (uint64_t o = 0; o < bytes;) {
		uint64_t g = gpa + o, p = phys + o, *l3 = ept_next(vm.ept_root, (g >> 39) & 511), *l2, *l1;

		l2 = l3 ? ept_next(l3, (g >> 30) & 511) : NULL;
		if (l2 == NULL)
			return -SOT_ENOMEM;
		if (!((g | p) & 0x1FFFFF) && bytes - o >= 0x200000) {		/* 2 MiB aligned on both sides: one large page */
			l2[(g >> 21) & 511] = p | 7 | (6ULL << 3) | (1ULL << 6) | (1ULL << 7);
			o += 0x200000;
			continue;
		}
		l1 = ept_next(l2, (g >> 21) & 511);
		if (l1 == NULL)
			return -SOT_ENOMEM;
		l1[(g >> 12) & 511] = p | 7 | (6ULL << 3) | (1ULL << 6);	/* rwx, write-back, ignore the guest's PAT: it is RAM */
		o += 4096;
	}
	ept_flush();
	return 0;
}

int64_t
vmx_vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa)
{
	int64_t r = vm_up();

	return r < 0 ? r : ept_map(gpa, phys, bytes);
}

int64_t
vmx_vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms)
{
	int64_t r = vm_up();

	if (r == 0 && (r = vm_tab_prot(vm.ept_root, vm.ept_pool, &vm.ept_used, EPT_PAGES, gpa, bytes, perms, 0)) == 0)
		ept_flush();
	return r;
}

static void
inject_exc(unsigned vector, int has_err)
{
	vm.intr_set = 1;
	vmwrite(F_ENTRY_INTR, 0x80000000u | (3u << 8) | vector | (has_err ? 1u << 11 : 0));
	if (has_err)
		vmwrite(0x4018, 0);
}

/* How much of a CPUID exit to hide beyond the time the handler itself took: the hardware's part (the transition, the MSR lists), which
 * only a measurement tells -- first the selftest's, then the smallest gap seen between a resume and the next CPUID exit, less what
 * the guest itself ran in between. */
#define GUEST_SLACK	100
static uint64_t
cpuid_extra(void)
{
	if (vm.hmin == ~0ULL)
		return vmx_cpuid_extra;
	return vm.hmin > VMX_TARGET_TICKS + GUEST_SLACK ? vm.hmin - VMX_TARGET_TICKS - GUEST_SLACK : 0;
}

/* How much of a step or a permission exit to hide beyond the monitor's own time: the entry that led to it and the exit itself.  From
 * that entry to this exit the guest ran one instruction (a step) or, in the pattern these exits exist for, none (a fetch from a page
 * that was just re-protected), so the gap IS the hardware's part and all of it is hidden.  A gap much longer than the shortest seen
 * means the guest really ran in between: then only the shortest is hidden, never the guest's own time. */
static uint64_t
hide_gap(uint64_t gap, uint64_t *min)
{
	if (gap < *min)
		*min = gap;
	return gap <= 2 * *min ? gap : *min;
}

/* The guest's clock across a CPUID exit, exactly.  Subtracting the exit's SMALLEST cost (cpuid_extra) hides a warm exit and shows a
 * cold one: pafish and al-khaser time `rdtsc; cpuid; rdtsc` after a sleep and take the mean, and saw it.  So: the processor stores
 * the TSC at the instant of each exit (t_x), which gives the guest's clock at that instant, the anchor; the RDTSC that follows is
 * made to exit and is answered anchor + VMX_TARGET_TICKS, whatever the exit and the entry really took; and the entry sets the offset
 * so that the clock goes on from the anchor.  A chain of such exits (cpuid; cpuid; rdtsc) advances the anchor by the target each
 * time, plus the guest's own time when the gap says it ran (the rule of hide_gap). */
/* What a real machine has to tell that a nested one cannot: whether the processor's exit stamps were usable, and how the exit's time
 * splits around them.  Printed once, in the kernel's closing lines (root.c). */
static uint64_t stamp_ok, stamp_bad, stamp_bad_raw, stamp_bad_in, stamp_gap = ~0ULL;

void
vmx_vm_report(void)
{
	if (stamp_ok + stamp_bad == 0)
		return;
	kprintf("vm: exit stamps used %lu refused %lu (last refused %lx at %lx, offset %lx); stamp to handler min %lu\n", stamp_ok, stamp_bad, stamp_bad_raw,
	    stamp_bad_in, vm.offset, stamp_gap == ~0ULL ? 0 : stamp_gap);
	kprintf("vm: CPUID exit round trip min %lu, entry min %lu, resume to next exit min %lu (TSC ticks)\n", vm.hmin == ~0ULL ? 0 : vm.hmin,
	    vm.wmin == ~0ULL ? 0 : vm.wmin, vm.emin == ~0ULL ? 0 : vm.emin);
}

static void
anchor_step(uint64_t t_x, uint64_t t_resume, int timed)
{
	if (vm.chain && timed && t_x > t_resume) {
		uint64_t e = t_x - t_resume;

		if (e < vm.emin)
			vm.emin = e;
		vm.anchor += VMX_TARGET_TICKS + (e <= 2 * vm.emin ? 0 : e - vm.emin);
	} else {
		vm.anchor = t_x + vm.offset;
	}
	vm.chain = 1;
}

static void
advance(void)
{
	vmwrite(F_G_RIP, vmread(F_G_RIP) + vmread(F_INSTR_LEN));
}

static void
state_to_vmcs(const struct sot_vm_state *s)
{
	static const int32_t gmap[16] = { 0, 1, 2, 3, -1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };	/* gpr[] index -> vmx_gregs index (rsp lives in the VMCS) */
	uint64_t *g = (uint64_t *)&vm.g;
	const struct sot_vm_seg *sg = &s->es;

	for (int i = 0; i < 16; i++)
		if (gmap[i] >= 0)
			g[gmap[i]] = s->gpr[i];
	vmwrite(F_G_RSP, s->gpr[4]);
	vmwrite(F_G_RIP, s->rip);
	vmwrite(F_G_RFLAGS, (s->rflags & 0x3F7FD7) | 2);
	vm.cr2 = s->cr2;
	vmwrite(F_G_CR0, (s->cr0 | (rdmsr(0x486) & ~0x80000001ULL)) & rdmsr(0x487));	/* PE and PG are free: the guest is unrestricted */
	vmwrite(F_G_CR3, s->cr3);
	vmwrite(F_G_CR4, fixed(s->cr4, 0x488, 0x489));
	vmwrite(F_G_EFER, s->efer);
	vmwrite(F_G_DR7, 0x400);
	for (int n = 0; n < 8; n++, sg++) {
		vmwrite(G_SEL(n), sg->sel);
		vmwrite(G_BASE(n), sg->base);
		vmwrite(G_LIMIT(n), sg->limit);
		vmwrite(G_AR(n), sg->ar);
	}
	vmwrite(F_G_GDTR_BASE, s->gdtr_base);
	vmwrite(F_G_GDTR_LIMIT, s->gdtr_limit);
	vmwrite(F_G_IDTR_BASE, s->idtr_base);
	vmwrite(F_G_IDTR_LIMIT, s->idtr_limit);
	vmwrite(F_G_INTERRUPTIBILITY, 0);
	vmwrite(F_G_ACTIVITY, 0);
	vmwrite(0x6822, 0);						/* pending debug exceptions */
	vmwrite(0x482A, 0);						/* the guest's SYSENTER MSRs */
	vmwrite(0x6824, 0);
	vmwrite(0x6826, 0);
	vm.state_set = 1;
}

static void
state_from_vmcs(struct sot_vm_state *s)
{
	static const int32_t gmap[16] = { 0, 1, 2, 3, -1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
	const uint64_t *g = (const uint64_t *)&vm.g;
	struct sot_vm_seg *sg = &s->es;

	for (int i = 0; i < 16; i++)
		s->gpr[i] = gmap[i] >= 0 ? g[gmap[i]] : vmread(F_G_RSP);
	s->rip = vmread(F_G_RIP);
	s->rflags = vmread(F_G_RFLAGS);
	s->cr0 = vmread(F_G_CR0);
	s->cr2 = vm.cr2;
	s->cr3 = vmread(F_G_CR3);
	s->cr4 = vmread(F_G_CR4);
	s->efer = vmread(F_G_EFER);
	for (int n = 0; n < 8; n++, sg++) {
		sg->sel = (uint16_t)vmread(G_SEL(n));
		sg->base = vmread(G_BASE(n));
		sg->limit = (uint32_t)vmread(G_LIMIT(n));
		sg->ar = (uint32_t)vmread(G_AR(n));
	}
	s->gdtr_base = vmread(F_G_GDTR_BASE);
	s->gdtr_limit = (uint32_t)vmread(F_G_GDTR_LIMIT);
	s->idtr_base = vmread(F_G_IDTR_BASE);
	s->idtr_limit = (uint32_t)vmread(F_G_IDTR_LIMIT);
}

/* The guest as the monitor needs it to decode what it asked for: control registers, general registers, the instruction's length */
static void
fill_state(struct sot_vm_run *run)
{
	const uint64_t *g = (const uint64_t *)&vm.g;
	static const int32_t gmap[16] = { 0, 1, 2, 3, -1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };

	run->rip = vmread(F_G_RIP);
	run->cr0 = vmread(F_G_CR0);
	run->cr3 = vmread(F_G_CR3);
	run->cr4 = vmread(F_G_CR4);
	run->efer = vmread(F_G_EFER);
	run->instr_len = (uint32_t)vmread(F_INSTR_LEN);
	run->cs_ar = (uint32_t)vmread(G_AR(1));
	for (int i = 0; i < 16; i++)
		run->gpr[i] = gmap[i] >= 0 ? g[gmap[i]] : vmread(F_G_RSP);
}

static int64_t
vm_run(uint64_t uptr)
{
	struct sot_vm_run run;
	uint64_t cpu_exits = 0, t_exit = 0, t_resume = 0;
	uint64_t t_ent = 0, hx = ~0ULL;
	int comp = 0, timed = 0, anch = 0;

	if (!vm.state_set)
		return -SOT_EINVAL;
	if (copy_from_user(&run, uptr, sizeof(run)) != 0)
		return -SOT_EFAULT;
	if (run.step && !((rdmsr(vmx_use_true ? 0x48E : 0x482) >> 32) & (1u << 27)))
		return -SOT_ENOSYS;				/* a CPU without the monitor trap flag */
	vm.chain = 0;
	if (vm.hide_t) {					/* the last run ended in an exit the guest must not be able to time: hide it all */
		comp = 1;
		hx = vm.hide_x;
		t_exit = vm.hide_t;
		vm.hide_t = 0;
	}
	run.gla = 0;
	run.gla_valid = 0;
	vmwrite(F_EXC_BITMAP, run.step_int3 ? 1u << 3 : 0);
	if (run.io_done && vm.io_pending) {
		uint64_t m = vm.io_size == 1 ? 0xFFULL : vm.io_size == 2 ? 0xFFFFULL : 0xFFFFFFFFULL;

		if (vm.io_str & 1) {				/* INS/OUTS: the monitor did io_value elements */
			uint64_t n = run.io_value, step = n * vm.io_size, am = vm.io_asz == 2 ? ~0ULL : vm.io_asz == 1 ? 0xFFFFFFFFULL : 0xFFFFULL;
			uint64_t *reg = vm.io_in ? &vm.g.rdi : &vm.g.rsi;
			uint64_t cur = *reg & am;

			cur = (vm.io_str & 4) ? cur - step : cur + step;
			*reg = vm.io_asz == 2 ? cur : (*reg & ~am) | (cur & am);
			if (vm.io_str & 2) {			/* REP: rcx counts down by what was done */
				uint64_t c = (vm.g.rcx & am) - n;

				vm.g.rcx = vm.io_asz == 2 ? c : (vm.g.rcx & ~am) | (c & am);
				if ((vm.g.rcx & am) == 0)
					vmwrite(F_G_RIP, vmread(F_G_RIP) + vm.io_len);
			} else {
				vmwrite(F_G_RIP, vmread(F_G_RIP) + vm.io_len);
			}
		} else {
			if (vm.io_in)
				vm.g.rax = vm.io_size == 4 ? (run.io_value & m) : ((vm.g.rax & ~m) | (run.io_value & m));
			vmwrite(F_G_RIP, vmread(F_G_RIP) + vm.io_len);
		}
		vm.io_pending = 0;
	}
	if (run.wr_valid && run.wr_reg < 16) {			/* an MMIO access the monitor served: the load's result, and past the instruction */
		static const int32_t gmap[16] = { 0, 1, 2, 3, -1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };

		if (gmap[run.wr_reg] >= 0)
			((uint64_t *)&vm.g)[gmap[run.wr_reg]] = run.wr_val;
		else
			vmwrite(F_G_RSP, run.wr_val);
	}
	if (run.rip_adv)
		vmwrite(F_G_RIP, vmread(F_G_RIP) + run.rip_adv);
	run.wr_valid = run.rip_adv = 0;
	vm.tpr = (uint32_t)run.tpr & 15;
	*(volatile uint32_t *)(vm.vapic + 0x80) = vm.tpr << 4;
	if (run.inject >= 0 && run.inject < 256)
		vm.pending = run.inject;
	run.reason = 0;
	run.injected = 0;
	for (;;) {
		uint64_t reason, qual, t_in, t_x;
		int rc;

		vm.tpr = (*(volatile uint32_t *)(vm.vapic + 0x80) >> 4) & 15;		/* the guest's CR8 moves without an exit */
		{
			int32_t held = vm.pending >= 0 ? (vm.pending >> 4) : 0;

			if (run.irr_cls - 1 > held)
				held = run.irr_cls - 1;
			uint32_t thr = held && (uint32_t)held <= vm.tpr ? (uint32_t)held : 0;	/* exit when the task priority falls below the class held back */

			if (thr != vm.thr_cur) {
				vmwrite(0x401C, thr);
				vm.thr_cur = thr;
			}
		}
		if (vm.pending >= 0) {					/* an external interrupt: now if the guest can take it, else when it can */
			int can = (vmread(F_G_RFLAGS) & 0x200) && !(vmread(F_G_INTERRUPTIBILITY) & 3) && !vm.intr_set;

#ifndef MUT_VM_STEP_INTR_OVER_DB
			/* The guest's own single-step trap may be waiting behind a step exit (pending debug exceptions, BS).  An entry that
			 * injects an event does not deliver it, and the guest would lose a #DB it is owed: the trap goes first. */
			if (vmread(0x6822) & (1u << 14))
				can = 0;
#endif
			int prio = (uint32_t)(vm.pending >> 4) > vm.tpr;		/* a task priority at or above its class holds it back until a CR8 write */

			if (can && prio) {
				vmwrite(F_ENTRY_INTR, 0x80000000u | (uint32_t)vm.pending);
				vm.intr_set = 1;
				vm.pending = -1;
				run.injected = 1;
				vm.window = 0;
			} else {
				vm.window = prio;
			}
		}
		{
			uint32_t proc = vm.proc_base | (vm.window ? 1u << 2 : 0) | (run.step ? 1u << 27 : 0) | (vm.chain ? 1u << 12 : 0);	/* bit 12: RDTSC exits */	/* bit 27: the monitor trap flag, an exit after one instruction */
			uint64_t cr3 = read_cr3() & ~(1ULL << 63);
			uint32_t ent = vm.entry_base | ((vmread(F_G_EFER) & (1ULL << 10)) ? 1u << 9 : 0);

			if (proc != vm.proc_cur) {
				vmwrite(F_PROC, proc);
				vm.proc_cur = proc;
			}
			if (cr3 != vm.cr3_cur) {
				vmwrite(F_H_CR3, cr3);
				vm.cr3_cur = cr3;
			}
			if (ent != vm.entry_cur) {
				vmwrite(F_ENTRY_CTL, ent);
				vm.entry_cur = ent;
			}
			vm.host_msr[HOST_KGS].val = rdmsr(0xC0000102);
		}
		{
			int64_t left = run.deadline ? (int64_t)(run.deadline - rdtsc()) : 1;

#ifdef MUT_VMX_DEADLINE_NEEDS_PT
			if (vm.pt && left <= 0) {
#else
			if (left <= 0) {					/* already due: do not even enter, with the timer or without it */
#endif
				run.reason = SOT_VMEXIT_INTR;
				break;
			}
			if (vm.pt) {
				uint64_t d = run.deadline ? (uint64_t)left >> vm.pt_shift : 0xFFFFFFFFULL;

				vmwrite(0x482E, d > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : d);
			}
		}
		__asm__ volatile("fxsave64 %0" : "=m"(vm.host_fpu));
		__asm__ volatile("fxrstor64 %0" :: "m"(vm.guest_fpu));
		__asm__ volatile("mov %0, %%cr2" :: "r"(vm.cr2));
#ifdef MUT_VMX_NO_TSC
		comp = 0;
#endif
		if (comp) {					/* the CPUID exit's time, hidden at the last moment: everything this entry did counts */
			uint64_t t1 = rdtsc();

			/* ...including the write that carries it: under nested VMX that vmwrite is an exit too, and it happens after the
			 * subtraction was computed, so its (smallest observed) cost is subtracted in advance */
			/* ...and the hardware's part of the exit itself, which only a measurement tells: CPUID's, or what the step or the
			 * permission exit being hidden measured for itself (hide_gap) */
			if (anch && hx == ~0ULL && vm.emin != ~0ULL && vm.wmin != ~0ULL)	/* from the anchor: the entry's cost a little under its smallest, so the clock never steps back */
				vm.offset = vm.anchor - (t1 + (vm.wmin > GUEST_SLACK ? vm.wmin - GUEST_SLACK : 0) + (vm.emin > GUEST_SLACK ? vm.emin - GUEST_SLACK : 0));
			else
				vm.offset -= (t1 - t_exit) + (vm.wmin == ~0ULL ? 0 : vm.wmin) + (hx != ~0ULL ? hx : cpuid_extra());
			hx = ~0ULL;
			anch = 0;
			vmwrite(F_TSC_OFFSET, vm.offset);
			t_resume = rdtsc();
			if (t_resume - t1 < vm.wmin)
				vm.wmin = t_resume - t1;
			comp = 0;
			timed = 1;
		} else {
			timed = 0;
		}
		t_ent = rdtsc();
		rc = vm.launched ? vmx_resume(&vm.g) : vmx_launch(&vm.g);
		__asm__ volatile("mov %%cr2, %0" : "=r"(vm.cr2));
		__asm__ volatile("fxsave64 %0" : "=m"(vm.guest_fpu));
		__asm__ volatile("fxrstor64 %0" :: "m"(vm.host_fpu));
		if (rc) {
			run.reason = SOT_VMEXIT_ERROR;
			run.qual = (1ULL << 32) | vmread(F_INSTR_ERR);
			break;
		}
		vm.launched = 1;
		t_in = rdtsc();
		reason = vmread(F_REASON);
		qual = vmread(F_QUALIFICATION);
		if (reason & (1u << 31)) {				/* the entry failed on the guest state */
			run.reason = SOT_VMEXIT_ERROR;
			run.qual = reason | 1ULL << 40;
			break;
		}
		if (vm.intr_set) {
			vmwrite(F_ENTRY_INTR, 0);
			vm.intr_set = 0;
		}
#ifndef MUT_VMX_NO_REINJECT
		{	/* H-035 · An event the processor was delivering when this exit came (its push to the guest's stack or its read of the
			 * IDT hit a page the monitor watches, or one nothing maps) was NOT delivered.  The processor says which event in the
			 * IDT-vectoring information; it goes in again at the next entry exactly as it was, whoever serves this exit in
			 * between.  svm_vm.c does the same with EXITINTINFO.  To the monitor the interrupt it injected has been taken. */
			uint32_t iv = (uint32_t)vmread(0x4408), type = (iv >> 8) & 7;

			if (iv & 0x80000000u) {
				vmwrite(F_ENTRY_INTR, iv & 0x80000FFFu);		/* valid, error code, type, vector: the bits above 11 mean nothing on the way in */
				if (iv & (1u << 11))
					vmwrite(0x4018, vmread(0x440A));		/* its error code */
				if (type >= 4 && type <= 6)
					vmwrite(0x401A, vmread(F_INSTR_LEN));		/* INT n, INT1, INT3, INTO: the entry wants the instruction's length */
				if (type == 2)						/* an NMI: an entry that injects one must not find NMIs blocked */
					vmwrite(F_G_INTERRUPTIBILITY, vmread(F_G_INTERRUPTIBILITY) & ~8ULL);
				vm.intr_set = 1;
			}
		}
#endif
		t_x = vm.guest_msr[NMSR].val;				/* when the exit happened; a value that cannot be that (a hypervisor under us that does not store it) is not used */
		if (t_x == 0 || t_x > t_in || t_in - t_x > (1ULL << 26)) {
			stamp_bad++;
			stamp_bad_raw = t_x;
			stamp_bad_in = t_in;
			t_x = t_in;
		} else {
			stamp_ok++;
			if (t_in - t_x < stamp_gap)
				stamp_gap = t_in - t_x;
		}
		if (((uint32_t)reason & 0xFFFF) != 10 && ((uint32_t)reason & 0xFFFF) != 16)
			vm.chain = 0;					/* any other exit ends the chain: the RDTSC trap comes off at the next entry */
		switch ((uint32_t)reason & 0xFFFF) {
		case 0:							/* an exception the bitmap asks for (#BP only: stepped over), or an NMI */
			if (((vmread(F_INTR_INFO) >> 8) & 7) == 2) {	/* type 2: an NMI.  The exit consumed it: the host's own handler is called as
									 * the processor would have (its IRET also lets the next NMI in).  The guest
									 * is where it was: rip is not touched */
				run.reason = SOT_VMEXIT_INTR;
				kprintf("vm: an NMI arrived while the guest ran: the host takes it\n");
#ifndef MUT_VMX_NMI_DROPPED
				__asm__ volatile("int $2");
#endif
				break;
			}
			advance();
			cpu_exits++;
			if (run.step)
				goto stepped;
			continue;
		case 1: case 52:					/* a host interrupt; the preemption timer: the monitor's deadline */
			run.reason = SOT_VMEXIT_INTR;
			break;
		case 7:							/* interrupt window: the loop injects */
			vm.window = 0;
			cpu_exits++;
			continue;
		case 10:
			if (timed && t_in - t_resume < vm.hmin)
				vm.hmin = t_in - t_resume;
			vm_cpuid(&vm.g);
			advance();
#if !defined(MUT_VMX_NO_TSC) && !defined(MUT_VM_NO_TSC_ANCHOR)
			anchor_step(t_x, t_resume, timed);
			anch = 1;
#endif
			comp = 1;
			t_exit = t_in;
			cpu_exits++;
			if (run.step)
				goto stepped;
			continue;
		case 16:						/* the RDTSC after a CPUID exit: answered from the anchor, and the trap comes off */
			anchor_step(t_x, t_resume, timed);
			vm.g.rax = (uint32_t)vm.anchor;
			vm.g.rdx = vm.anchor >> 32;
			vm.chain = 0;
			advance();
			anch = 1;
			comp = 1;
			t_exit = t_in;
			cpu_exits++;
			if (run.step)
				goto stepped;
			continue;
		case 31: {
			uint64_t v;

			if (vm_rdmsr((uint32_t)vm.g.rcx, &v, vm.offset)) {
				vm.g.rax = (uint32_t)v;
				vm.g.rdx = v >> 32;
				advance();
				if (run.step)
					goto stepped;
			} else {
				vm_note_msr("RDMSR", (uint32_t)vm.g.rcx);
				inject_exc(13, 1);
			}
			cpu_exits++;
			continue;
		}
		case 32: {
			int w = vm_wrmsr((uint32_t)vm.g.rcx, (vm.g.rdx << 32) | (uint32_t)vm.g.rax, &vm.offset);

			if (w == 2)
				vmwrite(F_TSC_OFFSET, vm.offset);
			if (w) {
				advance();
				if (run.step)
					goto stepped;
			} else {
				vm_note_msr("WRMSR", (uint32_t)vm.g.rcx);
				inject_exc(13, 1);
			}
			cpu_exits++;
			continue;
		}
		case 43:						/* the task priority fell below the class the monitor holds: it can be taken now */
			run.reason = SOT_VMEXIT_INTR;
			break;
		case 12:
			advance();
			run.reason = SOT_VMEXIT_HLT;
			break;
		case 13:						/* INVD: it would throw away what the caches hold, so a WBINVD in its place.  A WBINVD of the
									 * guest's own does not exit here (the exit is not asked for): it just runs */
			__asm__ volatile("wbinvd" ::: "memory");
			advance();
			cpu_exits++;
			if (run.step)
				goto stepped;
			continue;
		case 18: case 19: case 20: case 21: case 22: case 23: case 24: case 25: case 26: case 27:
		case 36: case 39: case 55:				/* VMCALL, VMX instructions, MWAIT, MONITOR, XSETBV: not on this CPU */
#ifndef MUT_VMX_INVEPT_ENDS
		case 50: case 53:					/* INVEPT, INVVPID: VMX instructions too, with numbers of their own */
#endif
			inject_exc(6, 0);
			cpu_exits++;
			continue;
#ifndef MUT_VMX_CR4_ENDS
		case 28:						/* a control-register access: only a MOV to CR4 that sets a bit the guest may not have exits (F_CR4_MASK) */
			if ((qual & 0x3F) != 4)				/* bits 3:0 the register, 5:4 the kind of access (0: MOV to CR) */
				goto unknown;
			inject_exc(13, 1);				/* a reserved bit on the processor CPUID describes: #GP, and CR4 is not written */
			cpu_exits++;
			continue;
#endif
		case 9:							/* a hardware task switch: the processor never does one for a guest, and this module does not emulate it */
			kprintf("vm: the guest asked for a hardware task switch, which this module does not emulate\n");
			goto unknown;
		case 30:
			vm.io_size = (uint32_t)(qual & 7) + 1;
			vm.io_in = (qual >> 3) & 1;
			vm.io_len = (uint32_t)vmread(F_INSTR_LEN);
			vm.io_str = 0;
			vm.io_pending = 1;
			run.reason = SOT_VMEXIT_IO;
			run.io_port = (uint32_t)(qual >> 16) & 0xFFFF;
			run.io_size = vm.io_size;
			run.io_in = vm.io_in;
			run.io_value = vm.g.rax & (vm.io_size == 1 ? 0xFFULL : vm.io_size == 2 ? 0xFFFFULL : 0xFFFFFFFFULL);
			if (qual & 0x10) {				/* INS / OUTS */
				uint64_t am;

				vm.io_asz = (uint32_t)(vmread(0x440E) >> 7) & 7;	/* instruction information: address size, 0 = 16 bits, 1 = 32, 2 = 64 */
				am = vm.io_asz == 2 ? ~0ULL : vm.io_asz == 1 ? 0xFFFFFFFFULL : 0xFFFFULL;
				vm.io_str = 1 | ((qual & 0x20) ? 2u : 0) | ((vmread(F_G_RFLAGS) & 0x400) ? 4u : 0);
				run.io_str = vm.io_str;
				run.io_addr = vmread(0x640A);			/* the guest-linear address of the memory operand */
				run.io_count = (qual & 0x20) ? (vm.g.rcx & am) : 1;
			}
			fill_state(&run);
			break;
		case 48:
			run.reason = SOT_VMEXIT_EPT;				/* qualification bits 5:3: what the entry allows; none = nothing maps it */
			run.qual = qual;
			if ((qual >> 3) & 7) {
				run.reason = SOT_VMEXIT_EPT_PERM;
				run.qual = qual & 7;
				run.gla_valid = (uint32_t)(qual >> 7) & 1;
				run.gla = run.gla_valid ? vmread(0x640A) : 0;
				vm.hide_t = t_in;
				vm.hide_x = hide_gap(t_in - t_ent, &vm.pmin);
			}
			run.gpa = vmread(0x2400);
			fill_state(&run);
			break;
		case 37:						/* the monitor trap flag: one instruction ran (or one event was delivered) */
			vm.hide_x = hide_gap(t_in - t_ent, &vm.smin);
			if (0) {
		stepped:
				vm.hide_x = ~0ULL;			/* an instruction the kernel emulated: its exit is hidden as CPUID's is */
			}						/* ...or the kernel emulated one itself: the same thing to the monitor */
#ifdef MUT_VM_STEP_EATS_DB
			vmwrite(0x6822, 0);				/* the guest's own single-step trap, pending behind this exit: dropped */
#endif
			run.reason = SOT_VMEXIT_STEP;
			vm.hide_t = t_in;
			fill_state(&run);
			break;
		case 2:
			run.reason = SOT_VMEXIT_SHUTDOWN;
			break;
		default:
		unknown:
			run.reason = SOT_VMEXIT_ERROR;
			run.qual = reason;
		}
		break;
	}
	run.exits_cpu = cpu_exits;
	run.tpr = (int32_t)((*(volatile uint32_t *)(vm.vapic + 0x80) >> 4) & 15);
	return copy_to_user(uptr, &run, sizeof(run)) == 0 ? 0 : -SOT_EFAULT;
}

int64_t
vmx_vm_op(uint64_t op, uint64_t uptr)
{
	struct sot_vm_state st;
	int64_t r = vm_up();

	if (r < 0)
		return r;
	switch (op) {
	case SOT_OBJ_VM_SET:
		if (copy_from_user(&st, uptr, sizeof(st)) != 0)
			return -SOT_EFAULT;
		state_to_vmcs(&st);
		return 0;
	case SOT_OBJ_VM_GET:
		state_from_vmcs(&st);
		return copy_to_user(uptr, &st, sizeof(st)) == 0 ? 0 : -SOT_EFAULT;
	case SOT_OBJ_VM_RUN:
		return vm_run(uptr);
	}
	return -SOT_EINVAL;
}
