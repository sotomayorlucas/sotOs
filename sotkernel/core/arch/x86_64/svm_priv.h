/* svm_priv.h -- what svm.c (the boot-time spike) and svm_vm.c (the vCPU API) share: the VMCB layout, the SVM instructions, the bits.
 * AMD64 APM vol. 2, chapter 15 and appendix B.  The VMCB is one 4 KiB page: the control area at 0x000, the guest's save area at 0x400. */
#ifndef SOTK_SVM_PRIV_H
#define SOTK_SVM_PRIV_H

#include <stdint.h>

#include "cpu.h"
#include "vmx.h"

#define MSR_VM_CR		0xC0010114
#define VM_CR_SVMDIS		(1ULL << 4)
#define MSR_VM_HSAVE_PA		0xC0010117
#define EFER_SVME		(1ULL << 12)

/* CPUID 0x8000000A EDX */
#define SVMF_NPT		(1u << 0)
#define SVMF_NRIPS		(1u << 3)
#define SVMF_DECODE		(1u << 7)

/* ---- control area ---- */
#define C_ICPT_CR		0x000		/* bits 15:0 reads of CRn, 31:16 writes */
#define C_ICPT_EXC		0x008
#define C_ICPT_MISC1		0x00C
#define C_ICPT_MISC2		0x010
#define C_IOPM			0x040
#define C_MSRPM			0x048
#define C_TSC_OFFSET		0x050
#define C_ASID			0x058
#define C_TLB_CTL		0x05C		/* 1 byte: 0 nothing, 1 flush every ASID */
#define C_INT_CTL		0x060		/* V_TPR 3:0, V_IRQ 8, V_INTR_PRIO 19:16, V_IGN_TPR 20, V_INTR_MASKING 24 */
#define C_INT_VECTOR		0x064
#define C_INT_STATE		0x068		/* bit 0: the guest is in an interrupt shadow (after STI / MOV SS) */
#define C_EXITCODE		0x070
#define C_EXITINFO1		0x078
#define C_EXITINFO2		0x080
#define C_EXITINTINFO		0x088		/* an event that was being delivered when the exit came: same format as EVENTINJ */
#define C_NP_ENABLE		0x090
#define C_EVENTINJ		0x0A8		/* vector 7:0, type 10:8 (0 interrupt, 3 exception), EV 11, valid 31; error code in 63:32 */
#define C_NCR3			0x0B0
#define C_CLEAN			0x0C0		/* 0: the CPU caches nothing of the VMCB between runs (the VM may run on any CPU) */
#define C_NRIP			0x0C8		/* the next instruction's address, on an instruction intercept (NRIPS) */

#define INT_VIRQ		(1u << 8)
#define INT_IGN_TPR		(1u << 20)
#define INT_MASKING		(1u << 24)

/* intercept words: MISC1 */
#define I1_INTR			(1u << 0)
#define I1_NMI			(1u << 1)
#define I1_VINTR		(1u << 4)
#define I1_CPUID		(1u << 18)
#define I1_INVD			(1u << 22)
#define I1_HLT			(1u << 24)
#define I1_IOIO			(1u << 27)
#define I1_MSR			(1u << 28)
#define I1_SHUTDOWN		(1u << 31)
/* MISC2 */
#define I2_VMRUN		(1u << 0)	/* the CPU refuses a VMRUN without it */
#define I2_VMMCALL		(1u << 1)
#define I2_VMLOAD		(1u << 2)
#define I2_VMSAVE		(1u << 3)
#define I2_STGI			(1u << 4)
#define I2_CLGI			(1u << 5)
#define I2_SKINIT		(1u << 6)
#define I2_WBINVD		(1u << 9)
#define I2_MONITOR		(1u << 10)
#define I2_MWAIT		(1u << 11)
#define I2_XSETBV		(1u << 13)

/* exit codes */
#define SVM_EXIT_EXC(v)		(0x040 + (v))
#define SVM_EXIT_INTR		0x060
#define SVM_EXIT_NMI		0x061
#define SVM_EXIT_VINTR		0x064
#define SVM_EXIT_CPUID		0x072
#define SVM_EXIT_INVD		0x076
#define SVM_EXIT_HLT		0x078
#define SVM_EXIT_IOIO		0x07B
#define SVM_EXIT_MSR		0x07C
#define SVM_EXIT_SHUTDOWN	0x07F
#define SVM_EXIT_VMRUN		0x080
#define SVM_EXIT_VMMCALL	0x081
#define SVM_EXIT_SKINIT		0x086
#define SVM_EXIT_WBINVD		0x089
#define SVM_EXIT_MONITOR	0x08A
#define SVM_EXIT_MWAIT		0x08B
#define SVM_EXIT_XSETBV		0x08D
#define SVM_EXIT_NPF		0x400
#define SVM_EXIT_INVALID	0xFFFFFFFFFFFFFFFFULL	/* the guest state failed VMRUN's checks */

/* ---- save area (the guest's state) ---- */
#define S_SEG(n)		(0x400 + 16 * (n))	/* ES CS SS DS FS GS GDTR LDTR IDTR TR: selector u16, attrib u16, limit u32, base u64 */
#define SEG_ES			0
#define SEG_CS			1
#define SEG_SS			2
#define SEG_DS			3
#define SEG_FS			4
#define SEG_GS			5
#define SEG_GDTR		6
#define SEG_LDTR		7
#define SEG_IDTR		8
#define SEG_TR			9
#define S_CPL			0x4CB
#define S_EFER			0x4D0
#define S_CR4			0x548
#define S_CR3			0x550
#define S_CR0			0x558
#define S_DR7			0x560
#define S_DR6			0x568
#define S_RFLAGS		0x570
#define S_RIP			0x578
#define S_RSP			0x5D8
#define S_RAX			0x5F8
#define S_STAR			0x600		/* the SYSCALL MSRs: VMSAVE leaves the guest's here (svm.S) */
#define S_LSTAR			0x608
#define S_SFMASK		0x618
#define S_SYSENTER_CS		0x628
#define S_SYSENTER_ESP		0x630
#define S_SYSENTER_EIP		0x638
#define S_CR2			0x640
#define S_GPAT			0x668

#define V8(vmcb, off)		(*(volatile uint8_t *)((uint8_t *)(vmcb) + (off)))
#define V16(vmcb, off)		(*(volatile uint16_t *)((uint8_t *)(vmcb) + (off)))
#define V32(vmcb, off)		(*(volatile uint32_t *)((uint8_t *)(vmcb) + (off)))
#define V64(vmcb, off)		(*(volatile uint64_t *)((uint8_t *)(vmcb) + (off)))

/* struct sot_vm_seg's access rights are the VMCS format (type/S/DPL/P in 7:0, AVL/L/D/G in 15:12, bit 16 unusable); the VMCB packs the
 * same bits into 11:0 and has no "unusable": a segment that is not usable is one that is not present. */
static inline uint16_t
ar_to_attrib(uint32_t ar)
{
	return (ar & 0x10000) ? 0 : (uint16_t)((ar & 0xFF) | ((ar >> 4) & 0xF00));
}

static inline uint32_t
attrib_to_ar(uint16_t at)
{
	return (at & 0xFF) | ((uint32_t)(at & 0xF00) << 4) | ((at & 0x80) ? 0 : 0x10000);
}

/* svm.S: VMSAVE the host's hidden state into host_pa, VMLOAD the guest's, VMRUN, VMSAVE it back, VMLOAD the host's.  The guest's rax
 * and rsp live in the VMCB; the other general registers in *g.  Called with GIF clear. */
void	svm_run(struct vmx_gregs *g, uint64_t vmcb_pa, uint64_t host_pa);
extern const uint8_t svm_guest_start[], svm_guest_end[];	/* svm_guest.S: vmx_guest.S's program with VMMCALL */

static inline void clgi(void) { __asm__ volatile("clgi" ::: "memory"); }
static inline void stgi(void) { __asm__ volatile("stgi" ::: "memory"); }

int	svm_cpu_ok(void);		/* svm.c: an AMD CPU with SVM, NPT and next-RIP, not disabled by the firmware */
void	svm_cpu_on(uint64_t hsave_pa);	/* svm.c: EFER.SVME and the host save area, on the CPU this runs on */
extern uint64_t svm_cpuid_extra;

#endif /* SOTK_SVM_PRIV_H */
