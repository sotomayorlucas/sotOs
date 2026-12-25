/*
 * vm_cpu.c -- the CPU a guest kernel is shown: CPUID and the MSRs the kernel answers itself.  Shared by the VMX module (Intel) and the
 * SVM module (AMD): the guest sees the host's processor, minus the hypervisor, the virtualisation extension and whatever the module
 * does not virtualise.  A mask per register, so that a feature nobody thought of is hidden by default.
 */
#include <stdint.h>
#include <sotk/abi.h>

#include "cpu.h"
#include "vmx.h"
#include "vm_cpu.h"
#include "../../kprintf.h"

extern uint64_t tsc_hz;

void
vm_cpuid(struct vmx_gregs *g)
{
	uint32_t leaf = (uint32_t)g->rax, sub = (uint32_t)g->rcx, r[4], hmax[4];

	cpuid(0, 0, hmax);
#ifdef MUT_VMX_SHOW_HV
	/* The NARROW defect, for the negative control of a detection test inside a guest that will not boot with the wide one
	 * (MUT_VMX_NO_HIDE also leaves the VMX bit, and Windows then stops in its boot): the hypervisor bit of leaf 1 stays, and the
	 * hypervisor leaves name a vendor every detector knows.  Nothing else changes. */
	if (leaf == 0x40000000u) {
		r[0] = 0x40000000u; r[1] = 0x4B4D564Bu; r[2] = 0x564B4D56u; r[3] = 0x4Du;	/* "KVMKVMKVM" */
		g->rax = r[0]; g->rbx = r[1]; g->rcx = r[2]; g->rdx = r[3];
		return;
	}
#endif
	if (leaf >= 0x40000000u && leaf <= 0x400000FFu) {
		r[0] = r[1] = r[2] = r[3] = 0;
	} else if (leaf == 0x15) {					/* TSC frequency: a 25 MHz crystal and the ratio to the TSC; the local APIC timer counts at the crystal rate */
		r[0] = 1000; r[1] = (uint32_t)((tsc_hz + SOT_VM_CRYSTAL_HZ / 2000) / (SOT_VM_CRYSTAL_HZ / 1000)); r[2] = SOT_VM_CRYSTAL_HZ; r[3] = 0;
	} else if (leaf == 0x16) {
		r[0] = (uint32_t)(tsc_hz / 1000000); r[1] = r[0]; r[2] = 100; r[3] = 0;
	} else {
		cpuid(leaf, sub, r);
		switch (leaf) {
		case 0:
			if (r[0] > 0x16)
				r[0] = 0x16;
			break;
		case 1: {
			uint32_t seen = r[2] & ((1u << 31) | (1u << 5));

			(void)seen;
			r[1] = (r[1] & 0xFFFF) | (1u << 16);			/* APIC id 0, one logical processor */
			r[2] &= (1u << 0) | (1u << 1) | (1u << 9) | (1u << 13) | (1u << 19) | (1u << 20) | (1u << 22) | (1u << 23) | (1u << 25) | (1u << 30);
			r[3] &= (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 11) | (1u << 12) | (1u << 14) |
			    (1u << 13) | (1u << 15) | (1u << 16) | (1u << 17) | (1u << 19) | (1u << 23) | (1u << 24) | (1u << 25) | (1u << 26) |
			    (1u << 9);						/* the local APIC: the monitor emulates it */
#ifdef MUT_VMX_NO_HIDE
			r[2] |= seen;						/* the defect: the hypervisor and VMX bits stay */
#endif
#ifdef MUT_VMX_SHOW_HV
			r[2] |= 1u << 31;
#endif
			break;
		}
		case 4:
			r[0] &= 0x00003FFFu;					/* no core or thread sharing */
			break;
		case 7:
			if (sub == 0) {
				r[0] = 0;
				r[1] &= (1u << 0) | (1u << 3) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 18) | (1u << 19) | (1u << 20) | (1u << 23);
				r[2] = r[3] = 0;
			} else {
				r[0] = r[1] = r[2] = r[3] = 0;
			}
			break;
		case 0x80000000u:
			if (r[0] > 0x80000008u)
				r[0] = 0x80000008u;
			break;
		case 0x80000001u: {
			uint32_t svm = r[2] & (1u << 2);

			(void)svm;
			r[2] &= (1u << 0) | (1u << 5) | (1u << 8);		/* LAHF, LZCNT, PREFETCHW: not SVM (bit 2), whose leaf 0x8000000A is past the cap */
			r[3] &= (1u << 11) | (1u << 20) | (1u << 26) | (1u << 29);
#ifdef MUT_VMX_NO_HIDE
			r[2] |= svm;						/* the defect, on AMD: the SVM bit stays */
#endif
			break;
		}
		case 0x80000007u:
			r[0] = r[1] = r[2] = 0;
			r[3] &= 1u << 8;					/* invariant TSC */
			break;
		case 0x80000008u:
			r[1] = r[2] = r[3] = 0;					/* no IBPB/IBRS/STIBP/SSBD bits: nothing to program, no SPEC_CTRL to read */
			break;
		case 2: case 0x80000002u: case 0x80000003u: case 0x80000004u:
			break;
		default:
			r[0] = r[1] = r[2] = r[3] = 0;				/* thermal, perfmon, topology, XSAVE, ...: not offered */
		}
		if (leaf > hmax[0] && leaf < 0x80000000u)
			r[0] = r[1] = r[2] = r[3] = 0;
	}
	g->rax = r[0];
	g->rbx = r[1];
	g->rcx = r[2];
	g->rdx = r[3];
}

/* The CR4 bits a processor with that CPUID takes.  One that lacks a feature refuses its bit with #GP, so every bit left out of this is
 * one the guest must not be able to set.  Worked out from vm_cpuid()'s own answers, so the two cannot drift apart.  VMXE and SMXE are
 * never in it, whatever CPUID says: the module virtualises neither.  LASS and LAM (bits 27 and 28) are told by sub-leaf 1 of leaf 7,
 * which the guest is not shown at all. */
uint64_t
vm_cr4_allowed(void)
{
	static const struct { uint32_t cr4; uint8_t leaf7, reg, bit; } t[] = {	/* reg: 1 EBX, 2 ECX, 3 EDX */
		{ 3u << 0, 0, 3, 1 },		/* VME, PVI */
		{ 1u << 2, 0, 3, 4 },		/* TSD: a time-stamp counter to restrict */
		{ 1u << 3, 0, 3, 2 },		/* DE */
		{ 1u << 4, 0, 3, 3 },		/* PSE */
		{ 1u << 5, 0, 3, 6 },		/* PAE */
		{ 1u << 6, 0, 3, 7 },		/* MCE */
		{ 1u << 7, 0, 3, 13 },		/* PGE */
		{ 1u << 9, 0, 3, 24 },		/* OSFXSR */
		{ 1u << 10, 0, 3, 25 },		/* OSXMMEXCPT: SSE */
		{ 1u << 11, 1, 2, 2 },		/* UMIP */
		{ 1u << 12, 1, 2, 16 },		/* LA57 */
		{ 1u << 16, 1, 1, 0 },		/* FSGSBASE */
		{ 1u << 17, 0, 2, 17 },		/* PCIDE */
		{ 1u << 18, 0, 2, 26 },		/* OSXSAVE */
		{ 1u << 19, 1, 2, 23 },		/* KL: Key Locker */
		{ 1u << 20, 1, 1, 7 },		/* SMEP */
		{ 1u << 21, 1, 1, 20 },		/* SMAP */
		{ 1u << 22, 1, 2, 3 },		/* PKE */
		{ 1u << 23, 1, 2, 7 },		/* CET: shadow stacks... */
		{ 1u << 23, 1, 3, 20 },		/* ...or indirect-branch tracking */
		{ 1u << 24, 1, 2, 31 },		/* PKS */
		{ 1u << 25, 1, 3, 5 },		/* UINTR */
	};
	uint64_t ok = 1u << 8;			/* PCE: no feature bit, every processor that gets here has it */
	uint32_t r[2][4];
	struct vmx_gregs g;

	for (unsigned l = 0; l < 2; l++) {
		g.rax = l ? 7 : 1;
		g.rcx = 0;
		vm_cpuid(&g);
		r[l][0] = (uint32_t)g.rax; r[l][1] = (uint32_t)g.rbx; r[l][2] = (uint32_t)g.rcx; r[l][3] = (uint32_t)g.rdx;
	}
	for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++)
		if (r[t[i].leaf7][t[i].reg] >> t[i].bit & 1)
			ok |= t[i].cr4;
	return ok & ~((1ULL << 13) | (1ULL << 14));
}

/* the memory-type registers a firmware and an OS program but the VM does not act on (the second-level tables are write-back all the
 * way; the type of a device window means nothing to a model device): kept as plain storage so a read gives back what was written */
static uint64_t mtrr_val[0x30];
static uint64_t amd_nb_cfg;		/* plain storage, as the MTRRs: nothing behind it */

static int
mtrr_slot(uint32_t msr)
{
	if (msr >= 0x200 && msr <= 0x20F)
		return (int)(msr - 0x200);
	if (msr >= 0x268 && msr <= 0x26F)
		return 0x10 + (int)(msr - 0x268);
	switch (msr) {
	case 0x250: return 0x18;
	case 0x258: return 0x19;
	case 0x259: return 0x1A;
	case 0x2FF: return 0x1B;
	}
	return -1;
}

void
vm_note_msr(const char *op, uint32_t msr)
{
	static unsigned n;

	if (n++ < 24)
		kprintf("vm: guest %s %lx is not provided: #GP\n", op, (unsigned long)msr);
}

int
vm_rdmsr(uint32_t msr, uint64_t *v, uint64_t tsc_offset)
{
	int sl = mtrr_slot(msr);

	if (sl >= 0) { *v = mtrr_val[sl]; return 1; }
	switch (msr) {
	case 0xFE: *v = 0x508; return 1;				/* MTRRCAP: 8 variable ranges, fixed ranges, write-combining */
	case 0x179: case 0x17A: *v = 0; return 1;			/* MCG_CAP: no banks; MCG_STATUS */
	case 0x3A: *v = 1; return 1;					/* IA32_FEATURE_CONTROL: locked, VMX not enabled */
	case 0x34: *v = 0; return 1;					/* SMI count */
	case 0x10: *v = rdtsc() + tsc_offset; return 1;
	case 0x1B: *v = 0xFEE00000ULL | (1 << 11) | (1 << 8); return 1;	/* APIC base: enabled, the boot processor, at the architectural address */
	case 0x8B: case 0x17: *v = 0; return 1;			/* microcode revision (AMD: patch level); platform id */
	case 0x396: *v = 0; return 1;				/* Meteor Lake's uncore PMU: the model the guest sees is the host's, so its driver binds; nothing behind it */
	case 0x1A0: *v = 0x1801; return 1;			/* fast strings; no BTS, no PEBS */
	case 0xC0010010: *v = 0; return 1;			/* AMD SYSCFG: no memory encryption, no fixed-MTRR DRAM bits (Linux reads it unchecked) */
	case 0xC001001F: *v = amd_nb_cfg; return 1;		/* AMD NB_CFG: Linux reads and sets it unchecked (bit 46, extended config space through CF8) */
	}
	return 0;
}

int
vm_wrmsr(uint32_t msr, uint64_t v, uint64_t *tsc_offset)
{
	int sl = mtrr_slot(msr);

	if (sl >= 0) { mtrr_val[sl] = v; return 1; }
	switch (msr) {
	case 0x3A: case 0x17A: return 1;
	case 0x10: *tsc_offset = v - rdtsc(); return 2;
	case 0x8B: case 0x1A0: case 0x1B: return 1;
	case 0xC001001F: amd_nb_cfg = v; return 1;
	}
	return 0;
}
