/*
 * svm.c -- the SVM root module, AMD's half of SOTK_VMX=1: turn SVM on, run one 64-bit guest under nested paging, serve its exits,
 * hide them.  The spike vmx.c is, on the other extension: the same guest program (svm_guest.S), the same three timing phases, the
 * same claim -- a guest kernel asks CPUID and the clock and cannot tell it is in a VM.  CPUID is the shared policy (vm_cpu.c).
 * Optional and counted with the VMX module (docs/tcb-budget.md).
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "mem.h"
#include "vmx.h"
#include "svm_priv.h"
#include "vm_cpu.h"
#include "../../bootalloc.h"
#include "../../kprintf.h"

#ifndef VMX_TARGET_TICKS
#define VMX_TARGET_TICKS	100		/* where the guest wants its cost hidden down to (vmx_priv.h has the same parameter) */
#endif

uint64_t svm_cpuid_extra;		/* the exit cost beyond the handler's time, as the selftest measured it (0 if it did not run) */

int
svm_cpu_ok(void)
{
	uint32_t r[4];

	cpuid(0x80000000u, 0, r);
	if (r[0] < 0x8000000Au)
		return 0;
	cpuid(0x80000001u, 0, r);
	if (!(r[2] & (1u << 2)))
		return 0;
	if (rdmsr(MSR_VM_CR) & VM_CR_SVMDIS)		/* the firmware turned it off and locked it */
		return 0;
	cpuid(0x8000000Au, 0, r);
	return (r[3] & (SVMF_NPT | SVMF_NRIPS)) == (SVMF_NPT | SVMF_NRIPS);
}

void
svm_cpu_on(uint64_t hsave_pa)
{
	uint64_t efer = rdmsr(MSR_EFER);

	if (!(efer & EFER_SVME))
		wrmsr(MSR_EFER, efer | EFER_SVME);
	if (rdmsr(MSR_VM_HSAVE_PA) != hsave_pa)
		wrmsr(MSR_VM_HSAVE_PA, hsave_pa);
}

/* The guest's physical memory: pages 1..6 only.  1 = code, 2 = stack, 3..6 = its page tables.  Nested page tables are ordinary
 * long-mode tables: present, writable, user (every guest access is a user access to them), PAT index 0 (write-back). */
#define GPAGES		7
#define NPT_RWU		7ULL

static uint64_t
guest_memory(void)
{
	uint64_t *n4 = boot_alloc(4096, 4096), *n3 = boot_alloc(4096, 4096), *n2 = boot_alloc(4096, 4096), *n1 = boot_alloc(4096, 4096);
	uint8_t *gpage[GPAGES];

	for (unsigned i = 1; i < GPAGES; i++)
		gpage[i] = boot_alloc(4096, 4096);
	n4[0] = v2p(n3) | NPT_RWU;
	n3[0] = v2p(n2) | NPT_RWU;
	n2[0] = v2p(n1) | NPT_RWU;
	for (unsigned i = 1; i < GPAGES; i++)
		n1[i] = v2p(gpage[i]) | NPT_RWU;
	for (const uint8_t *p = svm_guest_start; p < svm_guest_end; p++)
		gpage[1][p - svm_guest_start] = *p;
	((uint64_t *)gpage[3])[0] = 0x4000 | 3;		/* the guest's own tables: va 0x1000 -> 0x1000, va 0x2000 -> 0x2000 */
	((uint64_t *)gpage[4])[0] = 0x5000 | 3;
	((uint64_t *)gpage[5])[0] = 0x6000 | 3;
	((uint64_t *)gpage[6])[1] = 0x1000 | 3;
	((uint64_t *)gpage[6])[2] = 0x2000 | 3;
	return v2p(n4);
}

static void
seg(void *vmcb, int n, uint16_t sel, uint16_t attrib, uint32_t limit, uint64_t base)
{
	V16(vmcb, S_SEG(n)) = sel;
	V16(vmcb, S_SEG(n) + 2) = attrib;
	V32(vmcb, S_SEG(n) + 4) = limit;
	V64(vmcb, S_SEG(n) + 8) = base;
}

static void
vmcb_setup(void *vmcb, uint64_t ncr3, uint64_t iopm, uint64_t msrpm)
{
	V32(vmcb, C_ICPT_EXC) = 0xFFFFFFFFu;				/* every guest exception is an exit: nothing is delivered blind */
	V32(vmcb, C_ICPT_MISC1) = I1_INTR | I1_NMI | I1_CPUID | I1_IOIO | I1_MSR | I1_SHUTDOWN;
	V32(vmcb, C_ICPT_MISC2) = I2_VMRUN | I2_VMMCALL;
	V64(vmcb, C_IOPM) = iopm;
	V64(vmcb, C_MSRPM) = msrpm;
	V32(vmcb, C_ASID) = 1;
	V8(vmcb, C_TLB_CTL) = 1;
	V32(vmcb, C_INT_CTL) = INT_MASKING;				/* the guest's IF masks only virtual interrupts; the host's masks the rest */
	V64(vmcb, C_NP_ENABLE) = 1;
	V64(vmcb, C_NCR3) = ncr3;
	V32(vmcb, C_CLEAN) = 0;

	V64(vmcb, S_CR0) = 0x80000031ULL;				/* PG | NE | ET | PE */
	V64(vmcb, S_CR3) = 0x3000;
	V64(vmcb, S_CR4) = 0x20;					/* PAE */
	V64(vmcb, S_EFER) = 0x500 | EFER_SVME;				/* LME | LMA; VMRUN wants SVME in the guest's EFER too */
	V64(vmcb, S_DR6) = 0xFFFF0FF0ULL;
	V64(vmcb, S_DR7) = 0x400;
	V64(vmcb, S_RIP) = 0x1000;
	V64(vmcb, S_RSP) = 0x2ff8;
	V64(vmcb, S_RFLAGS) = 2;
	V64(vmcb, S_GPAT) = 0x0007040600070406ULL;
	V8(vmcb, S_CPL) = 0;
	for (int n = SEG_ES; n <= SEG_GS; n++)
		seg(vmcb, n, n == SEG_CS ? 0x08 : 0x10, n == SEG_CS ? 0xA9B : 0xC93, 0xFFFFFFFFu, 0);	/* code: L=1, G, present, execute/read */
	seg(vmcb, SEG_LDTR, 0, 0, 0, 0);
	seg(vmcb, SEG_TR, 0x18, 0x8B, 0x67, 0);				/* a busy 64-bit TSS, nothing behind it */
	seg(vmcb, SEG_GDTR, 0, 0, 0, 0);
	seg(vmcb, SEG_IDTR, 0, 0, 0, 0);
}

struct svm_result {
	uint32_t leaf1_ecx, leaf40_eax, ext1_ecx;
	uint64_t ticks[VMX_PHASES], avg[VMX_PHASES], max[VMX_PHASES];
	uint64_t again;				/* the calibration again: the smallest of the samples between the hidden ones (H-034, vmx.h) */
	uint64_t apart;				/* how far apart the calibration's own two halves (even samples, odd samples) came out */
	unsigned exits_cpuid, exits_vmmcall;
	int ok;
};

static void
svm_spin(void *vmcb, uint64_t vmcb_pa, uint64_t host_pa, struct svm_result *res)
{
	struct vmx_gregs g = { 0 };
	uint64_t offset = 0, hidden_extra = 0;
	unsigned phase = 0, smp = 0;		/* smp: the guest's sample number within the phase (CPUID exits since its last report) */

	for (unsigned n = 0; n < 100000; n++) {
		uint64_t t_in, code;

		clgi();
		svm_run(&g, vmcb_pa, host_pa);
		stgi();
		t_in = rdtsc();
		V8(vmcb, C_TLB_CTL) = 0;
		code = V64(vmcb, C_EXITCODE);
		if (code == SVM_EXIT_CPUID) {
			res->exits_cpuid++;
			g.rax = V64(vmcb, S_RAX);
			vm_cpuid(&g);
			V64(vmcb, S_RAX) = g.rax;
			V64(vmcb, S_RIP) = V64(vmcb, C_NRIP);
			if (phase >= 1)				/* hide the time this handler took... */
				offset -= rdtsc() - t_in;
			if (phase == 2 && !(smp & 1))		/* ...and the rest of the exit, down to the target, on every other sample: the ones between are the calibration again */
				offset -= hidden_extra;
			smp++;
#ifndef MUT_VMX_NO_TSC
			V64(vmcb, C_TSC_OFFSET) = offset;
#else
			(void)offset;
#endif
		} else if (code == SVM_EXIT_VMMCALL) {
			uint32_t op = (uint32_t)V64(vmcb, S_RAX);

			res->exits_vmmcall++;
			smp = 0;
			V64(vmcb, S_RIP) = V64(vmcb, S_RIP) + 3;	/* VMMCALL is 0F 01 D9: no next-RIP for it on every CPU */
			if (op == 1)
				res->leaf1_ecx = (uint32_t)g.rbx;
			else if (op == 2)
				res->leaf40_eax = (uint32_t)g.rbx;
			else if (op == 5)
				res->ext1_ecx = (uint32_t)g.rbx;
			else if (op == 3 && phase < VMX_PHASES) {
				if (phase < 2) {		/* the guest's two sets of figures (even samples, odd samples) are one */
					res->ticks[phase] = g.rbx < g.r10 ? g.rbx : g.r10;
					res->avg[phase] = (g.r8 + g.r11) / VMX_SAMPLES;
					res->max[phase] = g.r9 > g.rsi ? g.r9 : g.rsi;
					if (phase == 1)
						res->apart = g.rbx > g.r10 ? g.rbx - g.r10 : g.r10 - g.rbx;
				} else {			/* the even ones had the exit hidden; the odd ones are the calibration again */
					res->ticks[2] = g.rbx;
					res->avg[2] = g.r8 / (VMX_SAMPLES / 2);
					res->max[2] = g.r9;
					res->again = g.r10;
				}
				if (phase == 1 && res->ticks[1] > VMX_TARGET_TICKS)
					svm_cpuid_extra = hidden_extra = res->ticks[1] - VMX_TARGET_TICKS;
				phase++;
			} else if (op == 4) {
				res->ok = 1;
				return;
			}
		} else {
			kprintf("svm: unexpected exit %lx (info1 %lx, info2 %lx, guest rip %lx)\n", code, V64(vmcb, C_EXITINFO1),
			    V64(vmcb, C_EXITINFO2), V64(vmcb, S_RIP));
			return;
		}
	}
	kprintf("svm: the guest never finished\n");
}

void
svm_selftest(void)
{
	struct svm_result res = { 0 };
	uint8_t *iopm, *msrpm;
	void *vmcb, *hsave, *host;
	uint32_t r[4];

	cpuid(0x80000001u, 0, r);
	if (!(r[2] & (1u << 2)))
		return;					/* not an AMD CPU with SVM: vmx_selftest speaks for this machine */
	if (!svm_cpu_ok()) {
		kprintf("svm: SVM is off in the firmware, or this CPU has no nested paging / next-RIP: module skipped\n");
		return;
	}
	vmcb = boot_alloc(4096, 4096);
	hsave = boot_alloc(4096, 4096);
	host = boot_alloc(4096, 4096);
	iopm = boot_alloc(3 * 4096, 4096);
	msrpm = boot_alloc(2 * 4096, 4096);
	for (unsigned i = 0; i < 3 * 4096; i++)
		iopm[i] = 0xFF;				/* every port is an exit */
	for (unsigned i = 0; i < 2 * 4096; i++)
		msrpm[i] = 0xFF;			/* every MSR is an exit */
	vmcb_setup(vmcb, guest_memory(), v2p(iopm), v2p(msrpm));
	svm_cpu_on(v2p(hsave));
	svm_spin(vmcb, v2p(vmcb), v2p(host), &res);
	wrmsr(MSR_EFER, rdmsr(MSR_EFER) & ~EFER_SVME);

	cpuid(1, 0, r);
	kprintf("svm: the machine as it is: CPUID.1:ECX hypervisor=%u", (r[2] >> 31) & 1);
	cpuid(0x80000001u, 0, r);
	kprintf(" svm=%u\n", (r[2] >> 2) & 1);
	kprintf("svm: a guest kernel sees: CPUID.1:ECX hypervisor=%u svm=%u, leaf 0x40000000 eax=%x\n",
	    (res.leaf1_ecx >> 31) & 1, (res.ext1_ecx >> 2) & 1, res.leaf40_eax);
	kprintf("svm: rdtsc;cpuid;rdtsc as the guest sees it, ticks min/mean/max over %u samples (target %u):\n", VMX_SAMPLES, VMX_TARGET_TICKS);
	kprintf("svm:   as it is %lu/%lu/%lu · handler time hidden %lu/%lu/%lu · exit hidden %lu/%lu/%lu\n", res.ticks[0], res.avg[0],
	    res.max[0], res.ticks[1], res.avg[1], res.max[1], res.ticks[2], res.avg[2], res.max[2]);
	kprintf("svm:   calibration %lu (its two halves %lu apart) before the hidden phase and %lu among its samples: %s\n", res.ticks[1], res.apart, res.again,
	    vm_calib_verdict(res.ticks[1], res.apart, res.again));
	kprintf("svm: %u CPUID exits, %u VMMCALL exits; %s\n", res.exits_cpuid, res.exits_vmmcall,
	    res.ok ? "guest ran to its end" : "guest did NOT finish");
}
