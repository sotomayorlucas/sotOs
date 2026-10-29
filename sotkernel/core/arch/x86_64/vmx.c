/*
 * vmx.c -- the VMX root module: turn VMX on, run one 64-bit guest under EPT, serve its exits, hide them.
 *
 * Optional (SOTK_VMX=1) and counted apart from the base TCB (docs/tcb-budget.md, amendment 2026-10-29).  This is the spike that
 * puts a measured number on it: a guest that is NOT a process of ours but a whole machine state (paged long mode, its own
 * CR3, its own CPUID/RDTSC), which asks CPUID and the clock and must not be able to tell it is inside a VM.  CPUID faulting
 * (cpuid.c) hides the hypervisor from ring 3 only; a guest kernel runs CPUID in ring 0, so the exit is the only place to do it.
 * What it does not do yet: no devices, no interrupts into the guest, one vCPU, one guest, no MSR traffic, no VPID.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "mem.h"
#include "vmx.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define MSR_FEATURE_CONTROL	0x3A
#define MSR_VMX_BASIC		0x480
#define MSR_CR0_FIXED0		0x486
#define MSR_CR0_FIXED1		0x487
#define MSR_CR4_FIXED0		0x488
#define MSR_CR4_FIXED1		0x489
#define CR4_VMXE		(1ULL << 13)

/* VMCS fields (SDM vol. 3, appendix B) */
#define G_SEL(n)		(0x800 + 2 * (n))		/* ES CS SS DS FS GS LDTR TR */
#define H_SEL(n)		(0xC00 + 2 * (n))		/* ES CS SS DS FS GS TR */
#define G_LIMIT(n)		(0x4800 + 2 * (n))
#define G_AR(n)			(0x4814 + 2 * (n))
#define G_BASE(n)		(0x6806 + 2 * (n))
#define F_EPTP			0x201A
#define F_TSC_OFFSET		0x2010
#define F_LINK			0x2800
#define F_G_EFER		0x2806
#define F_H_EFER		0x2C02
#define F_PIN			0x4000
#define F_PROC			0x4002
#define F_EXC_BITMAP		0x4004
#define F_PF_MASK		0x4006
#define F_PF_MATCH		0x4008
#define F_CR3_COUNT		0x400A
#define F_EXIT_CTL		0x400C
#define F_EXIT_MSR_STORE	0x400E
#define F_EXIT_MSR_LOAD		0x4010
#define F_ENTRY_CTL		0x4012
#define F_ENTRY_MSR_LOAD	0x4014
#define F_ENTRY_INTR		0x4016
#define F_PROC2			0x401E
#define F_INSTR_ERR		0x4400
#define F_REASON		0x4402
#define F_INTR_INFO		0x4404
#define F_INSTR_LEN		0x440C
#define F_G_GDTR_LIMIT		0x4810
#define F_G_IDTR_LIMIT		0x4812
#define F_G_INTERRUPTIBILITY	0x4824
#define F_G_ACTIVITY		0x4826
#define F_H_SYSENTER_CS		0x4C00
#define F_CR0_MASK		0x6000
#define F_CR4_MASK		0x6002
#define F_CR0_SHADOW		0x6004
#define F_CR4_SHADOW		0x6006
#define F_QUALIFICATION		0x6400
#define F_G_CR0			0x6800
#define F_G_CR3			0x6802
#define F_G_CR4			0x6804
#define F_G_GDTR_BASE		0x6816
#define F_G_IDTR_BASE		0x6818
#define F_G_DR7			0x681A
#define F_G_RSP			0x681C
#define F_G_RIP			0x681E
#define F_G_RFLAGS		0x6820
#define F_H_CR0			0x6C00
#define F_H_CR3			0x6C02
#define F_H_CR4			0x6C04
#define F_H_FS_BASE		0x6C06
#define F_H_GS_BASE		0x6C08
#define F_H_TR_BASE		0x6C0A
#define F_H_GDTR_BASE		0x6C0C
#define F_H_IDTR_BASE		0x6C0E
#define F_H_SYSENTER_ESP	0x6C10
#define F_H_SYSENTER_EIP	0x6C12
#define F_H_RIP			0x6C16

#define EXIT_EXC		0
#define EXIT_TRIPLE		2
#define EXIT_CPUID		10
#define EXIT_VMCALL		18
#define EXIT_EPT_VIOLATION	48

/* where the guest wants its cost hidden down to: a CPUID that takes this many ticks, whatever the exit cost (a parameter) */
#ifndef VMX_TARGET_TICKS
#define VMX_TARGET_TICKS	100
#endif

static inline uint64_t
vmread(uint64_t f)
{
	uint64_t v;

	__asm__ volatile("vmread %1, %0" : "=r"(v) : "r"(f) : "cc");
	return v;
}

static inline void
vmwrite(uint64_t f, uint64_t v)
{
	__asm__ volatile("vmwrite %1, %0" :: "r"(f), "r"(v) : "cc");
}

#define VMX_INSN(name, insn) static inline int name(uint64_t pa) { uint8_t e; \
	__asm__ volatile(insn " %1; setna %0" : "=q"(e) : "m"(pa) : "cc", "memory"); return e; }
VMX_INSN(vmxon, "vmxon")
VMX_INSN(vmclear, "vmclear")
VMX_INSN(vmptrld, "vmptrld")

static int use_true;			/* IA32_VMX_BASIC bit 55: the TRUE_*_CTLS MSRs exist */
static int ctl_bad;			/* a control we wanted the CPU does not allow */

/* The control word: what we want, plus the bits the CPU forces on, and nothing it forces off. */
static uint32_t
ctl(uint32_t msr_true, uint32_t msr_old, uint32_t want)
{
	uint64_t m = rdmsr(use_true ? msr_true : msr_old);
	uint32_t must1 = (uint32_t)m, may1 = (uint32_t)(m >> 32);

	if (want & ~may1)
		ctl_bad = 1;
	return (want | must1) & may1;
}

static uint64_t
fixed(uint64_t v, uint32_t msr0, uint32_t msr1)
{
	return (v | rdmsr(msr0)) & rdmsr(msr1);
}

static uint32_t
seg_read(int n)
{
	uint16_t s = 0;

	switch (n) {
	case 0: __asm__ volatile("mov %%es, %0" : "=r"(s)); break;
	case 1: __asm__ volatile("mov %%cs, %0" : "=r"(s)); break;
	case 2: __asm__ volatile("mov %%ss, %0" : "=r"(s)); break;
	case 3: __asm__ volatile("mov %%ds, %0" : "=r"(s)); break;
	case 4: __asm__ volatile("mov %%fs, %0" : "=r"(s)); break;
	default: __asm__ volatile("mov %%gs, %0" : "=r"(s)); break;
	}
	return s & ~7u;			/* the host selectors must have RPL 0 and TI 0 */
}

/* EPT leaf: read, write, execute, write-back */
#define EPT_RWX		0x7ULL
#define EPT_WB		(6ULL << 3)

/* The guest's physical memory: pages 1..6 only.  1 = code, 2 = stack, 3..6 = its page tables (PML4, PDPT, PD, PT). */
#define GPAGES		7
static uint8_t *gpage[GPAGES];

static void
guest_memory(uint64_t *eptp)
{
	uint64_t *e4 = boot_alloc(4096, 4096), *e3 = boot_alloc(4096, 4096), *e2 = boot_alloc(4096, 4096), *e1 = boot_alloc(4096, 4096);

	for (unsigned i = 1; i < GPAGES; i++)
		gpage[i] = boot_alloc(4096, 4096);
	e4[0] = v2p(e3) | EPT_RWX;
	e3[0] = v2p(e2) | EPT_RWX;
	e2[0] = v2p(e1) | EPT_RWX;
	for (unsigned i = 1; i < GPAGES; i++)
		e1[i] = v2p(gpage[i]) | EPT_RWX | EPT_WB;
	*eptp = v2p(e4) | 6 | (3ULL << 3);		/* bits 2:0 memory type (6 = write-back), bits 5:3 walk length - 1 */
	for (const uint8_t *p = vmx_guest_start; p < vmx_guest_end; p++)
		gpage[1][p - vmx_guest_start] = *p;
	((uint64_t *)gpage[3])[0] = 0x4000 | 3;		/* the guest's own tables: va 0x1000 -> 0x1000, va 0x2000 -> 0x2000 */
	((uint64_t *)gpage[4])[0] = 0x5000 | 3;
	((uint64_t *)gpage[5])[0] = 0x6000 | 3;
	((uint64_t *)gpage[6])[1] = 0x1000 | 3;
	((uint64_t *)gpage[6])[2] = 0x2000 | 3;
}

static void
vmcs_setup(uint64_t eptp)
{
	struct { uint16_t lim; uint64_t base; } __attribute__((packed)) gdtr, idtr;
	uint16_t tr;
	const uint8_t *td;
	uint64_t trbase;

	__asm__ volatile("sgdt %0" : "=m"(gdtr));
	__asm__ volatile("sidt %0" : "=m"(idtr));
	__asm__ volatile("str %0" : "=r"(tr));
	td = (const uint8_t *)(gdtr.base + (tr & ~7u));
	trbase = td[2] | (uint64_t)td[3] << 8 | (uint64_t)td[4] << 16 | (uint64_t)td[7] << 24 |
	    (uint64_t)*(const uint32_t *)(td + 8) << 32;

	vmwrite(F_PIN, ctl(0x48D, 0x481, 0));
	vmwrite(F_PROC, ctl(0x48E, 0x482, (1u << 3) | (1u << 31)));		/* TSC offsetting, secondary controls */
	vmwrite(F_PROC2, ctl(0x48B, 0x48B, 1u << 1));				/* EPT */
	vmwrite(F_EXIT_CTL, ctl(0x48F, 0x483, (1u << 9) | (1u << 21)));	/* host in 64-bit mode, load EFER */
	vmwrite(F_ENTRY_CTL, ctl(0x490, 0x484, (1u << 9) | (1u << 15)));	/* 64-bit guest, load EFER */
	vmwrite(F_EXC_BITMAP, 0xFFFFFFFFu);					/* every guest exception is an exit: nothing is delivered blind */
	vmwrite(F_PF_MASK, 0);
	vmwrite(F_PF_MATCH, 0);
	vmwrite(F_CR3_COUNT, 0);
	vmwrite(F_EXIT_MSR_STORE, 0);
	vmwrite(F_EXIT_MSR_LOAD, 0);
	vmwrite(F_ENTRY_MSR_LOAD, 0);
	vmwrite(F_ENTRY_INTR, 0);
	vmwrite(F_EPTP, eptp);
	vmwrite(F_TSC_OFFSET, 0);
	vmwrite(F_LINK, ~0ULL);
	vmwrite(F_CR0_MASK, 0);
	vmwrite(F_CR4_MASK, CR4_VMXE);						/* the guest reads CR4.VMXE as 0 */
	vmwrite(F_CR0_SHADOW, 0);
	vmwrite(F_CR4_SHADOW, 0);

	vmwrite(F_H_CR0, read_cr0());
	vmwrite(F_H_CR3, read_cr3() & ~(1ULL << 63));
	vmwrite(F_H_CR4, read_cr4());
	for (int n = 0; n < 6; n++)
		vmwrite(H_SEL(n), seg_read(n));
	vmwrite(H_SEL(6), tr);
	vmwrite(F_H_FS_BASE, rdmsr(0xC0000100));
	vmwrite(F_H_GS_BASE, rdmsr(MSR_GS_BASE));
	vmwrite(F_H_TR_BASE, trbase);
	vmwrite(F_H_GDTR_BASE, gdtr.base);
	vmwrite(F_H_IDTR_BASE, idtr.base);
	vmwrite(F_H_EFER, rdmsr(MSR_EFER));
	vmwrite(F_H_SYSENTER_CS, rdmsr(0x174));
	vmwrite(F_H_SYSENTER_ESP, rdmsr(0x175));
	vmwrite(F_H_SYSENTER_EIP, rdmsr(0x176));
	vmwrite(F_H_RIP, (uint64_t)vmx_exit_entry);

	vmwrite(F_G_CR0, fixed(0x80000021ULL, MSR_CR0_FIXED0, MSR_CR0_FIXED1));	/* PG | NE | PE */
	vmwrite(F_G_CR3, 0x3000);
	vmwrite(F_G_CR4, fixed(0x20ULL, MSR_CR4_FIXED0, MSR_CR4_FIXED1));		/* PAE (+ VMXE, which the CPU forces) */
	vmwrite(F_G_DR7, 0x400);
	vmwrite(F_G_EFER, 0x500);							/* LME | LMA */
	vmwrite(F_G_RIP, 0x1000);
	vmwrite(F_G_RSP, 0x2ff8);
	vmwrite(F_G_RFLAGS, 2);
	for (int n = 0; n < 6; n++) {
		vmwrite(G_SEL(n), n == 1 ? 0x08 : 0x10);
		vmwrite(G_BASE(n), 0);
		vmwrite(G_LIMIT(n), 0xFFFFFFFFu);
		vmwrite(G_AR(n), n == 1 ? 0xA09B : 0xC093);				/* code: L=1, G, present, execute/read */
	}
	vmwrite(G_SEL(6), 0);								/* no LDT */
	vmwrite(G_BASE(6), 0);
	vmwrite(G_LIMIT(6), 0);
	vmwrite(G_AR(6), 0x10000);
	vmwrite(G_SEL(7), 0x18);							/* TR: a busy 64-bit TSS, nothing behind it */
	vmwrite(G_BASE(7), 0);
	vmwrite(G_LIMIT(7), 0x67);
	vmwrite(G_AR(7), 0x8B);
	vmwrite(F_G_GDTR_BASE, 0);
	vmwrite(F_G_GDTR_LIMIT, 0);
	vmwrite(F_G_IDTR_BASE, 0);
	vmwrite(F_G_IDTR_LIMIT, 0);
	vmwrite(F_G_INTERRUPTIBILITY, 0);
	vmwrite(F_G_ACTIVITY, 0);
}

#ifdef MUT_VMX_NO_HIDE
#define MUT_VMX_NO_HIDE_0 1
#else
#define MUT_VMX_NO_HIDE_0 0
#endif

/* What the guest is told about the CPU: not that it is in a VM, and not that it could make one. */
static void
cpuid_hidden(struct vmx_gregs *g)
{
	uint32_t leaf = (uint32_t)g->rax, r[4];

	cpuid(leaf, (uint32_t)g->rcx, r);
#ifdef MUT_VMX_NO_HIDE
	if (0)
#else
	if (leaf == 1)
#endif
		r[2] &= ~((1u << 31) | (1u << 5));		/* hypervisor present, VMX */
	else if (leaf >= 0x40000000u && leaf <= 0x400000FFu && !MUT_VMX_NO_HIDE_0)
		r[0] = r[1] = r[2] = r[3] = 0;			/* the hypervisor's own leaves */
	g->rax = r[0];
	g->rbx = r[1];
	g->rcx = r[2];
	g->rdx = r[3];
}

struct vmx_result {
	uint32_t leaf1_ecx, leaf40_eax;
	uint64_t ticks[3], avg[3], max[3];	/* smallest, mean and largest rdtsc;cpuid;rdtsc the guest saw, per phase */
	unsigned exits_cpuid, exits_vmcall;
	int ok;
};

static void
vmx_run(struct vmx_result *res)
{
	struct vmx_gregs g = { 0 };
	uint64_t offset = 0, hidden_extra = 0;
	unsigned phase = 0;
	int launched = 0;

	for (unsigned n = 0; n < 100000; n++) {
		int rc = launched ? vmx_resume(&g) : vmx_launch(&g);
		uint64_t t_in, reason;

		if (rc) {
			kprintf("vmx: the VM entry failed, instruction error %lu\n", vmread(F_INSTR_ERR));
			return;
		}
		launched = 1;
		t_in = rdtsc();
		reason = vmread(F_REASON);
		if (reason == EXIT_CPUID) {
			res->exits_cpuid++;
			cpuid_hidden(&g);
			vmwrite(F_G_RIP, vmread(F_G_RIP) + vmread(F_INSTR_LEN));
			if (phase >= 1)				/* hide the time this handler took... */
				offset -= rdtsc() - t_in;
			if (phase >= 2)				/* ...and the rest of the exit, down to the target */
				offset -= hidden_extra;
#ifndef MUT_VMX_NO_TSC
			vmwrite(F_TSC_OFFSET, offset);
#else
			(void)offset;
#endif
		} else if (reason == EXIT_VMCALL) {
			uint32_t op = (uint32_t)g.rax;

			res->exits_vmcall++;
			vmwrite(F_G_RIP, vmread(F_G_RIP) + vmread(F_INSTR_LEN));
			if (op == 1)
				res->leaf1_ecx = (uint32_t)g.rbx;
			else if (op == 2)
				res->leaf40_eax = (uint32_t)g.rbx;
			else if (op == 3 && phase < 3) {
				res->ticks[phase] = g.rbx;
				res->avg[phase] = g.r8 / VMX_SAMPLES;
				res->max[phase] = g.r9;
				if (phase == 1 && g.rbx > VMX_TARGET_TICKS)
					hidden_extra = g.rbx - VMX_TARGET_TICKS;	/* what the handler time left over */
				phase++;
			} else if (op == 4) {
				res->ok = 1;
				return;
			}
		} else {
			kprintf("vmx: unexpected exit %lu (qualification %lx, interruption %lx, guest rip %lx)\n", reason,
			    vmread(F_QUALIFICATION), vmread(F_INTR_INFO), vmread(F_G_RIP));
			return;
		}
	}
	kprintf("vmx: the guest never finished\n");
}

void
vmx_selftest(void)
{
	uint32_t r[4];
	uint64_t basic, fc, eptp;
	uint32_t *vmxon_region, *vmcs;
	struct vmx_result res = { 0 };

	cpuid(1, 0, r);
	if (!(r[2] & (1u << 5))) {
		kprintf("vmx: this CPU (or its hypervisor) does not offer VMX: module skipped\n");
		return;
	}
	fc = rdmsr(MSR_FEATURE_CONTROL);
	if (!(fc & 1))
		wrmsr(MSR_FEATURE_CONTROL, fc | 5);			/* lock, VMXON outside SMX */
	else if (!(fc & 4)) {
		kprintf("vmx: IA32_FEATURE_CONTROL is locked with VMX off: module skipped\n");
		return;
	}
	basic = rdmsr(MSR_VMX_BASIC);
	use_true = (basic >> 55) & 1;
	vmxon_region = boot_alloc(4096, 4096);
	vmcs = boot_alloc(4096, 4096);
	*vmxon_region = *vmcs = (uint32_t)basic & 0x7FFFFFFF;
	guest_memory(&eptp);

	__asm__ volatile("mov %0, %%cr0" :: "r"(fixed(read_cr0(), MSR_CR0_FIXED0, MSR_CR0_FIXED1)));
	write_cr4(fixed(read_cr4() | CR4_VMXE, MSR_CR4_FIXED0, MSR_CR4_FIXED1));
	if (vmxon(v2p(vmxon_region))) {
		kprintf("vmx: VMXON failed\n");
		write_cr4(read_cr4() & ~CR4_VMXE);
		return;
	}
	KASSERT(vmclear(v2p(vmcs)) == 0 && vmptrld(v2p(vmcs)) == 0);
	vmcs_setup(eptp);
	if (ctl_bad)
		kprintf("vmx: this CPU does not allow a control the module needs\n");
	else
		vmx_run(&res);
	vmclear(v2p(vmcs));
	__asm__ volatile("vmxoff" ::: "cc");
	write_cr4(read_cr4() & ~CR4_VMXE);

	cpuid(1, 0, r);
	kprintf("vmx: the machine as it is: CPUID.1:ECX hypervisor=%u vmx=%u\n", (r[2] >> 31) & 1, (r[2] >> 5) & 1);
	kprintf("vmx: a guest kernel sees: CPUID.1:ECX hypervisor=%u vmx=%u, leaf 0x40000000 eax=%x\n",
	    (res.leaf1_ecx >> 31) & 1, (res.leaf1_ecx >> 5) & 1, res.leaf40_eax);
	kprintf("vmx: rdtsc;cpuid;rdtsc as the guest sees it, ticks min/mean/max over %u samples (target %u):\n", VMX_SAMPLES, VMX_TARGET_TICKS);
	kprintf("vmx:   as it is %lu/%lu/%lu · handler time hidden %lu/%lu/%lu · exit hidden %lu/%lu/%lu\n", res.ticks[0], res.avg[0],
	    res.max[0], res.ticks[1], res.avg[1], res.max[1], res.ticks[2], res.avg[2], res.max[2]);
	kprintf("vmx: %u CPUID exits, %u VMCALL exits; %s\n", res.exits_cpuid, res.exits_vmcall,
	    res.ok ? "guest ran to its end" : "guest did NOT finish");
}
