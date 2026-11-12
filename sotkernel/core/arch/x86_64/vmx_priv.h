/* vmx_priv.h -- what vmx.c (the boot-time spike) and vmx_vm.c (the vCPU API) share: VMCS fields, the VMX instructions, control words. */
#ifndef SOTK_VMX_PRIV_H
#define SOTK_VMX_PRIV_H

#include <stdint.h>

#include "cpu.h"
#include "mem.h"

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

extern int vmx_use_true;		/* IA32_VMX_BASIC bit 55: the TRUE_*_CTLS MSRs exist */
extern int vmx_ctl_bad;			/* a control we wanted the CPU does not allow */
extern uint64_t vmx_cpuid_extra;
void vmx_host_state(void);		/* vmx.c: the VMCS host area */

/* The control word: what we want, plus the bits the CPU forces on, and nothing it forces off. */
static inline uint32_t
ctl(uint32_t msr_true, uint32_t msr_old, uint32_t want)
{
	uint64_t m = rdmsr(vmx_use_true ? msr_true : msr_old);
	uint32_t must1 = (uint32_t)m, may1 = (uint32_t)(m >> 32);

	if (want & ~may1)
		vmx_ctl_bad = 1;
	return (want | must1) & may1;
}

static inline uint64_t
fixed(uint64_t v, uint32_t msr0, uint32_t msr1)
{
	return (v | rdmsr(msr0)) & rdmsr(msr1);
}

static inline uint32_t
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


#endif /* SOTK_VMX_PRIV_H */
