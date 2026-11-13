/*
 * svm_vm.c -- the guest machine as an object a user task can drive, on AMD: one VM, one vCPU, its RAM mapped from frames the caller
 * owns.  The same SOT_OBJ_VM_* contract vmx_vm.c serves (include/sotk/abi.h), so the monitor (root/vmm_*.c) does not know which
 * extension runs its guest; the one difference it sees is that an SOT_VMEXIT_EPT carries no instruction length (instr_len = 0):
 * SVM does not report one for a nested page fault, and the monitor decodes the instruction anyway.
 *
 * The kernel serves what is only the CPU (CPUID and the MSRs through vm_cpu.c, the interrupt window, the instructions a CPU without
 * SVM would not have); port I/O, unmapped memory and HLT go back to the caller.  Where SVM differs from VMX:
 *   - EFER: VMRUN wants SVME set in the guest's EFER, and a guest that read it would see a bit no bare-metal kernel has; so EFER
 *     reads and writes exit and the bit is hidden (VMX keeps the guest's EFER in the VMCS and lets it through).
 *   - interrupts: one virtual interrupt (V_IRQ, its priority = the class held back) stands for both VMX's interrupt window and its TPR
 *     threshold: the CPU exits (VINTR) exactly when the guest could take it, by IF and by its task priority.  CR8 is V_TPR.
 *   - the deadline: no preemption timer, but the host's tick (1 kHz) ends a run with an INTR exit, and every entry checks the deadline.
 *   - the host's hidden state (FS/GS/TR, KernelGSBase, the SYSCALL MSRs) is VMSAVE/VMLOAD's, not a list of MSRs to swap (svm.S).
 *   - the VMCB is cached nowhere (clean bits 0) and the nested TLB is flushed when the VM changes CPU, so the VM may run on any CPU.
 * System-call tracing (trace_sys, docs/vmi-design.md): the guest's real EFER.SCE is cleared, so SYSCALL and SYSRET fault with #UD,
 * which exits to the monitor; it reads the instruction and asks the kernel to run it (ud_action).  The guest reads the SCE it wrote.
 */
#include <stddef.h>
#include <stdint.h>
#include <sotk/abi.h>

#include "cpu.h"
#include "mem.h"
#include "percpu.h"
#include "uspace.h"
#include "vmx.h"
#include "svm_priv.h"
#include "vm_cpu.h"
#include "../../bootalloc.h"
#include "../../kprintf.h"

#define NPT_PAGES	128
#define NPT_RWU		7ULL			/* present, writable, user: every guest access is a user access to the nested tables */
#define NPT_PS		(1ULL << 7)
#define RFLAGS_IF	(1ULL << 9)
#define EFER_LMA	(1ULL << 10)
#define EFER_SCE	(1ULL << 0)
#define EFER_GUEST	((1ULL << 0) | (1ULL << 8) | (1ULL << 11))	/* SCE, LME, NXE: what a guest may write (LMA is the CPU's) */
#ifndef VMX_TARGET_TICKS
#define VMX_TARGET_TICKS	100
#endif
#define GUEST_SLACK	100

static struct {
	int ready, on, state_set, flush, decode;
	uint8_t *vmcb, *hsave, *host, *iopm, *msrpm;
	uint64_t *npt_pool, *npt_root;
	unsigned npt_used;
	uint32_t last_cpu;
	struct vmx_gregs g;
	uint64_t offset, hmin;
	int pending;			/* external-interrupt vector waiting for the guest to be able to take it, or -1 */
	int io_pending;
	uint32_t io_size, io_in, io_len, io_str, io_asz;
	int trace, ud_pending;		/* trace: system calls exit (#UD); ud_pending: the monitor owes an ud_action */
	uint64_t guest_sce;		/* EFER.SCE as the guest set it; the real one is clear while tracing */
	uint8_t guest_fpu[512] __attribute__((aligned(16)));
	uint8_t host_fpu[512] __attribute__((aligned(16)));
} vm;

/* the boot-time half: memory the module needs, before the allocator is frozen */
void
svm_vm_boot(void)
{
	if (!svm_cpu_ok())
		return;
	vm.vmcb = boot_alloc(4096, 4096);
	vm.hsave = boot_alloc(4096, 4096);
	vm.host = boot_alloc(4096, 4096);
	vm.iopm = boot_alloc(3 * 4096, 4096);
	vm.msrpm = boot_alloc(2 * 4096, 4096);
	vm.npt_pool = boot_alloc((uint64_t)NPT_PAGES * 4096, 4096);
	vm.npt_root = vm.npt_pool;
	vm.npt_used = 1;
	vm.pending = -1;
	vm.hmin = ~0ULL;
	vm.last_cpu = ~0u;
	vm.ready = 1;
}

int
svm_vm_ready(void)
{
	return vm.ready;
}

/* MSRPM: two bits per MSR (read, then write) in three ranges of 8192 MSRs; any MSR outside them always exits */
static void
msrpm_clear(uint32_t msr, int write)
{
	uint32_t base, idx;

	if (msr <= 0x1FFFu)
		base = 0;
	else if (msr - 0xC0000000u <= 0x1FFFu)
		base = 0x800, msr -= 0xC0000000u;
	else if (msr - 0xC0010000u <= 0x1FFFu)
		base = 0x1000, msr -= 0xC0010000u;
	else
		return;
	idx = msr * 2 + (write ? 1 : 0);
	vm.msrpm[base + idx / 8] &= (uint8_t)~(1u << (idx % 8));
}

/* The guest touches these without an exit: they live in the VMCB (VMLOAD/VMSAVE, the guest PAT), so they are its own.  Not EFER. */
static const uint32_t passthrough[] = { 0x174, 0x175, 0x176, 0xC0000081, 0xC0000082, 0xC0000083, 0xC0000084, 0xC0000100,
	0xC0000101, 0xC0000102, 0x277 };

static int
vm_up(void)
{
	uint32_t r[4];
	uint8_t *c;

	if (vm.on)
		return 0;
	if (!vm.ready)
		return -SOT_ENOSYS;
	cpuid(0x8000000Au, 0, r);
	vm.decode = (r[3] & SVMF_DECODE) != 0;
	for (unsigned i = 0; i < 3 * 4096; i++)
		vm.iopm[i] = 0xFF;					/* every port is the monitor's */
	for (unsigned i = 0; i < 2 * 4096; i++)
		vm.msrpm[i] = 0xFF;
	for (unsigned i = 0; i < sizeof(passthrough) / sizeof(passthrough[0]); i++) {
		msrpm_clear(passthrough[i], 0);
		msrpm_clear(passthrough[i], 1);
	}
	c = vm.vmcb;
	V32(c, C_ICPT_EXC) = 0;							/* the guest handles its own exceptions (INT3 only when a run asks) */
	V32(c, C_ICPT_MISC1) = I1_INTR | I1_NMI | I1_CPUID | I1_INVD | I1_HLT | I1_IOIO | I1_MSR | I1_SHUTDOWN;
	V32(c, C_ICPT_MISC2) = I2_VMRUN | I2_VMMCALL | I2_VMLOAD | I2_VMSAVE | I2_STGI | I2_CLGI | I2_SKINIT | I2_WBINVD |
	    I2_MONITOR | I2_MWAIT | I2_XSETBV;					/* not on this CPU, as far as the guest knows: #UD */
	V64(c, C_IOPM) = v2p(vm.iopm);
	V64(c, C_MSRPM) = v2p(vm.msrpm);
	V64(c, C_TSC_OFFSET) = 0;
	V32(c, C_ASID) = 1;
	V8(c, C_TLB_CTL) = 1;
	V32(c, C_INT_CTL) = INT_MASKING;
	V64(c, C_NP_ENABLE) = 1;
	V64(c, C_NCR3) = v2p(vm.npt_root);
	V32(c, C_CLEAN) = 0;
	V64(c, S_GPAT) = 0x0007040600070406ULL;
	vm.guest_fpu[0] = 0x7F;							/* FCW 0x037F, MXCSR 0x1F80: the state of a reset FPU */
	vm.guest_fpu[1] = 0x03;
	*(uint32_t *)(vm.guest_fpu + 24) = 0x1F80;
	vm.on = 1;
	return 0;
}

static uint64_t *
npt_next(uint64_t *tab, unsigned idx)
{
	uint64_t *n;

	if (!(tab[idx] & 1)) {
		if (vm.npt_used >= NPT_PAGES)
			return NULL;
		n = vm.npt_pool + (uint64_t)vm.npt_used++ * 512;
		tab[idx] = v2p(n) | NPT_RWU;
		return n;
	}
	return p2v(tab[idx] & 0x000FFFFFFFFFF000ULL);
}

static int64_t
npt_map(uint64_t gpa, uint64_t phys, uint64_t bytes)
{
	if ((gpa | phys | bytes) & 0xFFF || gpa >= (1ULL << 39) || bytes == 0)
		return -SOT_EINVAL;
	for (uint64_t o = 0; o < bytes;) {
		uint64_t g = gpa + o, p = phys + o, *l3 = npt_next(vm.npt_root, (g >> 39) & 511), *l2, *l1;

		l2 = l3 ? npt_next(l3, (g >> 30) & 511) : NULL;
		if (l2 == NULL)
			return -SOT_ENOMEM;
		if (!((g | p) & 0x1FFFFF) && bytes - o >= 0x200000) {		/* 2 MiB aligned on both sides: one large page */
			l2[(g >> 21) & 511] = p | NPT_RWU | NPT_PS;
			o += 0x200000;
			continue;
		}
		l1 = npt_next(l2, (g >> 21) & 511);
		if (l1 == NULL)
			return -SOT_ENOMEM;
		l1[(g >> 12) & 511] = p | NPT_RWU;				/* PAT index 0: write-back, combined with the guest's own type */
		o += 4096;
	}
	vm.flush = 1;							/* the next entry flushes the guest's TLB */
	return 0;
}

int64_t
svm_vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa)
{
	int64_t r = vm_up();

	return r < 0 ? r : npt_map(gpa, phys, bytes);
}

static void
inject_exc(unsigned vector, int has_err)
{
	V64(vm.vmcb, C_EVENTINJ) = (1u << 31) | (3u << 8) | vector | (has_err ? 1u << 11 : 0);	/* error code 0, in 63:32 */
}

/* The guest moves past an instruction the kernel or the monitor ran for it: and out of any interrupt shadow, as the CPU would be.  An
 * STI; HLT left INT_STATE set at the HLT exit; kept past the HLT it blocked every injection, and the VINTR asked for instead came
 * back before a single instruction ran -- a guest spinning at the RET after its idle HLT for ever (Windows, 2026-11-12). */
static void
set_rip(uint64_t rip)
{
	V64(vm.vmcb, S_RIP) = rip;
	V64(vm.vmcb, C_INT_STATE) &= ~1ULL;
}

static void
advance(void)
{
	set_rip(V64(vm.vmcb, C_NRIP));
}

static uint64_t
cpuid_extra(void)
{
	if (vm.hmin == ~0ULL)
		return svm_cpuid_extra;
	return vm.hmin > VMX_TARGET_TICKS + GUEST_SLACK ? vm.hmin - VMX_TARGET_TICKS - GUEST_SLACK : 0;
}

/* sot_vm_state's segments, in its order (es cs ss ds fs gs ldtr tr), as VMCB indices */
static const int segidx[8] = { SEG_ES, SEG_CS, SEG_SS, SEG_DS, SEG_FS, SEG_GS, SEG_LDTR, SEG_TR };
static const int32_t gmap[16] = { 0, 1, 2, 3, -1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };	/* gpr[] index -> vmx_gregs index (rsp is the VMCB's) */

static uint64_t
gpr_get(int i)
{
	return gmap[i] >= 0 ? ((const uint64_t *)&vm.g)[gmap[i]] : V64(vm.vmcb, S_RSP);
}

static void
state_to_vmcb(const struct sot_vm_state *s)
{
	uint8_t *c = vm.vmcb;
	const struct sot_vm_seg *sg = &s->es;

	for (int i = 0; i < 16; i++) {
		if (gmap[i] >= 0)
			((uint64_t *)&vm.g)[gmap[i]] = s->gpr[i];
	}
	V64(c, S_RSP) = s->gpr[4];
	V64(c, S_RIP) = s->rip;
	V64(c, S_RFLAGS) = (s->rflags & 0x3F7FD7) | 2;
	V64(c, S_CR2) = s->cr2;
	V64(c, S_CR0) = s->cr0 | 0x10;					/* ET is wired to 1 */
	V64(c, S_CR3) = s->cr3;
	V64(c, S_CR4) = s->cr4;
	vm.guest_sce = s->efer & EFER_SCE;
	V64(c, S_EFER) = (s->efer & ~EFER_SCE) | EFER_SVME | (vm.trace ? 0 : vm.guest_sce);
	V64(c, S_DR6) = 0xFFFF0FF0ULL;
	V64(c, S_DR7) = 0x400;
	for (int n = 0; n < 8; n++, sg++) {
		int k = segidx[n];

		V16(c, S_SEG(k)) = sg->sel;
		V16(c, S_SEG(k) + 2) = ar_to_attrib(sg->ar);
		V32(c, S_SEG(k) + 4) = sg->limit;
		V64(c, S_SEG(k) + 8) = sg->base;
	}
	V32(c, S_SEG(SEG_GDTR) + 4) = s->gdtr_limit;
	V64(c, S_SEG(SEG_GDTR) + 8) = s->gdtr_base;
	V32(c, S_SEG(SEG_IDTR) + 4) = s->idtr_limit;
	V64(c, S_SEG(SEG_IDTR) + 8) = s->idtr_base;
	V8(c, S_CPL) = (s->cr0 & 1) ? (uint8_t)((ar_to_attrib(s->ss.ar) >> 5) & 3) : 0;	/* the CPL is SS.DPL; 0 in real mode */
	V64(c, S_SYSENTER_CS) = V64(c, S_SYSENTER_ESP) = V64(c, S_SYSENTER_EIP) = 0;
	V64(c, C_INT_STATE) = 0;
	V64(c, C_EVENTINJ) = 0;
	vm.state_set = 1;
}

static void
state_from_vmcb(struct sot_vm_state *s)
{
	const uint8_t *c = vm.vmcb;
	struct sot_vm_seg *sg = &s->es;

	for (int i = 0; i < 16; i++)
		s->gpr[i] = gpr_get(i);
	s->rip = V64(c, S_RIP);
	s->rflags = V64(c, S_RFLAGS);
	s->cr0 = V64(c, S_CR0);
	s->cr2 = V64(c, S_CR2);
	s->cr3 = V64(c, S_CR3);
	s->cr4 = V64(c, S_CR4);
	s->efer = (V64(c, S_EFER) & ~(EFER_SVME | EFER_SCE)) | vm.guest_sce;
	for (int n = 0; n < 8; n++, sg++) {
		int k = segidx[n];

		sg->sel = V16(c, S_SEG(k));
		sg->ar = attrib_to_ar(V16(c, S_SEG(k) + 2));
		sg->limit = V32(c, S_SEG(k) + 4);
		sg->base = V64(c, S_SEG(k) + 8);
	}
	s->gdtr_limit = V32(c, S_SEG(SEG_GDTR) + 4);
	s->gdtr_base = V64(c, S_SEG(SEG_GDTR) + 8);
	s->idtr_limit = V32(c, S_SEG(SEG_IDTR) + 4);
	s->idtr_base = V64(c, S_SEG(SEG_IDTR) + 8);
}

/* The guest as the monitor needs it to decode what it asked for */
static void
fill_state(struct sot_vm_run *run, uint32_t instr_len)
{
	const uint8_t *c = vm.vmcb;

	run->rip = V64(c, S_RIP);
	run->cr0 = V64(c, S_CR0);
	run->cr3 = V64(c, S_CR3);
	run->cr4 = V64(c, S_CR4);
	run->efer = (V64(c, S_EFER) & ~(EFER_SVME | EFER_SCE)) | vm.guest_sce;
	run->instr_len = instr_len;
	run->cs_ar = attrib_to_ar(V16(c, S_SEG(SEG_CS) + 2));
	for (int i = 0; i < 16; i++)
		run->gpr[i] = gpr_get(i);
}

static uint64_t
save_flags(void)
{
	uint64_t f;

	__asm__ volatile("pushfq; pop %0" : "=r"(f));
	return f;
}

/* the guest's EFER, as it may see and set it */
static int
efer_access(int write, uint64_t *v)
{
	uint64_t cur = V64(vm.vmcb, S_EFER);

	if (!write) {
		*v = (cur & ~(EFER_SVME | EFER_SCE)) | vm.guest_sce;
		return 1;
	}
	if (*v & ~(EFER_GUEST | EFER_LMA))
		return 0;						/* a reserved bit, or a feature CPUID does not offer: #GP */
	vm.guest_sce = *v & EFER_SCE;
	V64(vm.vmcb, S_EFER) = (*v & EFER_GUEST & ~EFER_SCE) | (cur & EFER_LMA) | EFER_SVME | (vm.trace ? 0 : vm.guest_sce);
	return 1;
}

/* SYSCALL in 64-bit mode, as the CPU does it (AMD64 APM vol. 3): the return address and the flags to RCX and R11, CS and SS from
 * STAR[47:32], RIP from LSTAR, the flags masked by SFMASK, CPL 0. */
static void
emul_syscall(void)
{
	uint8_t *c = vm.vmcb;
	uint64_t star = V64(c, S_STAR), fl = V64(c, S_RFLAGS);
	uint16_t sel = (uint16_t)((star >> 32) & 0xFFFC);

	vm.g.rcx = V64(c, S_RIP) + 2;					/* 0F 05 */
	vm.g.r11 = fl & ~(1ULL << 16);
	V16(c, S_SEG(SEG_CS)) = sel;
	V16(c, S_SEG(SEG_CS) + 2) = 0xA9B;				/* 64-bit code, DPL 0 */
	V32(c, S_SEG(SEG_CS) + 4) = 0xFFFFFFFFu;
	V64(c, S_SEG(SEG_CS) + 8) = 0;
	V16(c, S_SEG(SEG_SS)) = (uint16_t)(sel + 8);
	V16(c, S_SEG(SEG_SS) + 2) = 0xC93;				/* data, DPL 0 */
	V32(c, S_SEG(SEG_SS) + 4) = 0xFFFFFFFFu;
	V64(c, S_SEG(SEG_SS) + 8) = 0;
	V8(c, S_CPL) = 0;
	set_rip(V64(c, S_LSTAR));
	V64(c, S_RFLAGS) = (fl & ~V64(c, S_SFMASK) & ~(1ULL << 16)) | 2;
}

/* SYSRETQ: back to 64-bit ring 3 at RCX with the flags in R11; CS = STAR[63:48] + 16, SS = STAR[63:48] + 8, both RPL 3 */
static void
emul_sysret(void)
{
	uint8_t *c = vm.vmcb;
	uint16_t base = (uint16_t)(V64(c, S_STAR) >> 48);

	V16(c, S_SEG(SEG_CS)) = (uint16_t)((base + 16) | 3);
	V16(c, S_SEG(SEG_CS) + 2) = 0xAFB;				/* 64-bit code, DPL 3 */
	V32(c, S_SEG(SEG_CS) + 4) = 0xFFFFFFFFu;
	V64(c, S_SEG(SEG_CS) + 8) = 0;
	V16(c, S_SEG(SEG_SS)) = (uint16_t)((base + 8) | 3);
	V16(c, S_SEG(SEG_SS) + 2) = 0xCF3;				/* data, DPL 3 */
	V32(c, S_SEG(SEG_SS) + 4) = 0xFFFFFFFFu;
	V64(c, S_SEG(SEG_SS) + 8) = 0;
	V8(c, S_CPL) = 3;
	set_rip(vm.g.rcx);
	V64(c, S_RFLAGS) = (vm.g.r11 & 0x3C7FD7) | 2;
}

/* a SYSCALL the monitor refused: the guest sees it return `ret` at once, without the kernel it is running ever hearing of it */
static void
emul_skip(uint64_t ret)
{
	uint8_t *c = vm.vmcb;

	vm.g.rcx = V64(c, S_RIP) + 2;
	vm.g.r11 = V64(c, S_RFLAGS) & ~(1ULL << 16);
	vm.g.rax = ret;
	set_rip(vm.g.rcx);
}

static int64_t
vm_run(uint64_t uptr)
{
	struct sot_vm_run run;
	uint8_t *c = vm.vmcb;
	uint64_t cpu_exits = 0, t_exit = 0, t_resume = 0;
	int comp = 0, timed = 0;

	if (!vm.state_set)
		return -SOT_EINVAL;
	if (copy_from_user(&run, uptr, sizeof(run)) != 0)
		return -SOT_EFAULT;
	if (run.tsc_hold) {
		vm.offset -= run.tsc_hold;
		V64(c, C_TSC_OFFSET) = vm.offset;
	}
	if ((run.trace_sys != 0) != vm.trace) {			/* tracing on or off: the real SCE follows */
		vm.trace = run.trace_sys != 0;
		V64(c, S_EFER) = (V64(c, S_EFER) & ~EFER_SCE) | (vm.trace ? 0 : vm.guest_sce);
	}
	V32(c, C_ICPT_EXC) = (run.step_int3 ? 1u << 3 : 0) | (vm.trace ? 1u << 6 : 0);
	if (vm.ud_pending) {					/* the #UD the last run returned, as the monitor read it */
		if (run.ud_action == SOT_VM_UD_SYSCALL)
			emul_syscall();
		else if (run.ud_action == SOT_VM_UD_SYSRET)
			emul_sysret();
		else if (run.ud_action == SOT_VM_UD_SKIP)
			emul_skip(run.ud_ret);
		else
			inject_exc(6, 0);
		vm.ud_pending = 0;
	}
	if (run.io_done && vm.io_pending) {
		uint64_t m = vm.io_size == 1 ? 0xFFULL : vm.io_size == 2 ? 0xFFFFULL : 0xFFFFFFFFULL;

		if (vm.io_str & 1) {				/* INS/OUTS: the monitor did io_value elements */
			uint64_t n = run.io_value, step = n * vm.io_size, am = vm.io_asz == 2 ? ~0ULL : vm.io_asz == 1 ? 0xFFFFFFFFULL : 0xFFFFULL;
			uint64_t *reg = vm.io_in ? &vm.g.rdi : &vm.g.rsi;
			uint64_t cur = *reg & am;

			cur = (vm.io_str & 4) ? cur - step : cur + step;
			*reg = vm.io_asz == 2 ? cur : (*reg & ~am) | (cur & am);
			if (vm.io_str & 2) {			/* REP: rcx counts down by what was done */
				uint64_t k = (vm.g.rcx & am) - n;

				vm.g.rcx = vm.io_asz == 2 ? k : (vm.g.rcx & ~am) | (k & am);
				if ((vm.g.rcx & am) == 0)
					set_rip(V64(c, S_RIP) + vm.io_len);
			} else {
				set_rip(V64(c, S_RIP) + vm.io_len);
			}
		} else {
			if (vm.io_in)
				vm.g.rax = vm.io_size == 4 ? (run.io_value & m) : ((vm.g.rax & ~m) | (run.io_value & m));
			set_rip(V64(c, S_RIP) + vm.io_len);
		}
		vm.io_pending = 0;
	}
	if (run.wr_valid && run.wr_reg < 16) {			/* an MMIO access the monitor served: the load's result, and past the instruction */
		if (gmap[run.wr_reg] >= 0)
			((uint64_t *)&vm.g)[gmap[run.wr_reg]] = run.wr_val;
		else
			V64(c, S_RSP) = run.wr_val;
	}
	if (run.rip_adv)
		set_rip(V64(c, S_RIP) + run.rip_adv);
	run.wr_valid = run.rip_adv = 0;
	V32(c, C_INT_CTL) = (V32(c, C_INT_CTL) & ~0xFu) | ((uint32_t)run.tpr & 15);
	if (run.inject >= 0 && run.inject < 256)
		vm.pending = run.inject;
	run.reason = 0;
	run.injected = 0;
	for (;;) {
		uint64_t code, info1, info2, t_in, fl;
		uint32_t tpr = V32(c, C_INT_CTL) & 15, prio = 0, cpu = this_cpu()->cpu_id;

		if (cpu != vm.last_cpu) {				/* another CPU: its SVME and host save area, and no TLB entries of ours from before */
			svm_cpu_on(v2p(vm.hsave));
			vm.last_cpu = cpu;
			vm.flush = 1;
		}
		if (vm.pending >= 0 && !(V64(c, C_EVENTINJ) & (1u << 31))) {	/* an external interrupt: now if the guest can take it */
			int can = (V64(c, S_RFLAGS) & RFLAGS_IF) && !(V64(c, C_INT_STATE) & 1);

			if (can && (uint32_t)(vm.pending >> 4) > tpr) {
				V64(c, C_EVENTINJ) = (1u << 31) | (uint32_t)vm.pending;
				vm.pending = -1;
				run.injected = 1;
			}
		}
		if (vm.pending >= 0)					/* ...else a virtual interrupt of its class: VINTR comes when it can */
			prio = (uint32_t)vm.pending >> 4;
		if (run.irr_cls > 0 && (uint32_t)(run.irr_cls - 1) <= tpr && (uint32_t)(run.irr_cls - 1) > prio)
			prio = (uint32_t)(run.irr_cls - 1);		/* the monitor holds one back by priority: exit when the guest lowers it */
		if (prio) {
			V32(c, C_INT_CTL) = (V32(c, C_INT_CTL) & ~(INT_IGN_TPR | (0xFu << 16))) | INT_VIRQ | (prio << 16);
			V32(c, C_ICPT_MISC1) |= I1_VINTR;
		} else {
			V32(c, C_INT_CTL) &= ~INT_VIRQ;
			V32(c, C_ICPT_MISC1) &= ~I1_VINTR;
		}
		if (run.deadline && (int64_t)(run.deadline - rdtsc()) <= 0) {
			run.reason = SOT_VMEXIT_INTR;			/* already due: do not even enter */
			break;
		}
		__asm__ volatile("fxsave64 %0" : "=m"(vm.host_fpu));
		__asm__ volatile("fxrstor64 %0" :: "m"(vm.guest_fpu));
#ifdef MUT_VMX_NO_TSC
		comp = 0;
#endif
		if (comp) {						/* the CPUID exit's time, hidden at the last moment */
			vm.offset -= (rdtsc() - t_exit) + cpuid_extra();
			V64(c, C_TSC_OFFSET) = vm.offset;
			comp = 0;
			timed = 1;
		} else {
			timed = 0;
		}
		V64(c, S_RAX) = vm.g.rax;
		V8(c, C_TLB_CTL) = vm.flush ? 1 : 0;
		vm.flush = 0;
		fl = save_flags();
		clgi();
		__asm__ volatile("sti");			/* GIF is clear: nothing is taken here; a host interrupt during the guest is an INTR exit */
		t_resume = rdtsc();
		svm_run(&vm.g, v2p(vm.vmcb), v2p(vm.host));
		__asm__ volatile("cli");
		stgi();
		if (fl & RFLAGS_IF)
			__asm__ volatile("sti");
		t_in = rdtsc();
		vm.g.rax = V64(c, S_RAX);
		__asm__ volatile("fxsave64 %0" : "=m"(vm.guest_fpu));
		__asm__ volatile("fxrstor64 %0" :: "m"(vm.host_fpu));
		code = V64(c, C_EXITCODE);
		info1 = V64(c, C_EXITINFO1);
		info2 = V64(c, C_EXITINFO2);
		{
			uint64_t ii = V64(c, C_EXITINTINFO);

			V64(c, C_EVENTINJ) = (ii & (1u << 31)) ? ii : 0;	/* an event cut off mid-delivery is delivered again */
		}
		switch (code) {
		case SVM_EXIT_EXC(3):					/* #BP, only when the run asks: stepped over */
			set_rip(V64(c, S_RIP) + 1);
			cpu_exits++;
			continue;
		case SVM_EXIT_EXC(6):					/* #UD while tracing: a SYSCALL or SYSRET, or a real one; the monitor reads which */
			if (!vm.trace) {
				inject_exc(6, 0);
				cpu_exits++;
				continue;
			}
			run.reason = SOT_VMEXIT_UD;
			vm.ud_pending = 1;
			fill_state(&run, 0);
			break;
		case SVM_EXIT_INTR:
		case SVM_EXIT_NMI:
			run.reason = SOT_VMEXIT_INTR;
			break;
		case SVM_EXIT_VINTR:
			V32(c, C_INT_CTL) &= ~INT_VIRQ;
			cpu_exits++;
			if (vm.pending >= 0)				/* the window: the loop injects */
				continue;
			run.reason = SOT_VMEXIT_INTR;			/* the priority fell below the class the monitor holds */
			break;
		case SVM_EXIT_CPUID:
			if (timed && t_in - t_resume < vm.hmin)
				vm.hmin = t_in - t_resume;
			vm_cpuid(&vm.g);
			advance();
			comp = 1;
			t_exit = t_in;
			cpu_exits++;
			continue;
		case SVM_EXIT_MSR: {
			uint32_t msr = (uint32_t)vm.g.rcx;
			uint64_t v = (vm.g.rdx << 32) | (uint32_t)vm.g.rax;
			int ok;

			if (info1 == 0) {
				ok = msr == MSR_EFER ? efer_access(0, &v) : vm_rdmsr(msr, &v, vm.offset);
				if (ok) {
					vm.g.rax = (uint32_t)v;
					vm.g.rdx = v >> 32;
				}
			} else {
				ok = msr == MSR_EFER ? efer_access(1, &v) : vm_wrmsr(msr, v, &vm.offset);
				if (ok == 2)
					V64(c, C_TSC_OFFSET) = vm.offset;
			}
			if (ok)
				advance();
			else {
				vm_note_msr(info1 ? "WRMSR" : "RDMSR", msr);
				inject_exc(13, 1);
			}
			cpu_exits++;
			continue;
		}
		case SVM_EXIT_HLT:
			advance();
			run.reason = SOT_VMEXIT_HLT;
			break;
		case SVM_EXIT_INVD:
		case SVM_EXIT_WBINVD:
			__asm__ volatile("wbinvd" ::: "memory");
			advance();
			cpu_exits++;
			continue;
		case SVM_EXIT_VMRUN: case SVM_EXIT_VMMCALL: case SVM_EXIT_VMMCALL + 1: case SVM_EXIT_VMMCALL + 2: case SVM_EXIT_VMMCALL + 3:
		case SVM_EXIT_VMMCALL + 4: case SVM_EXIT_SKINIT: case SVM_EXIT_MONITOR: case SVM_EXIT_MWAIT: case SVM_EXIT_XSETBV:
			inject_exc(6, 0);				/* VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT, MONITOR, MWAIT, XSETBV */
			cpu_exits++;
			continue;
		case SVM_EXIT_IOIO: {
			uint32_t len = (uint32_t)(info2 - V64(c, S_RIP));	/* EXITINFO2: the next instruction's address */

			vm.io_size = (info1 & 0x10) ? 1 : (info1 & 0x20) ? 2 : 4;
			vm.io_in = info1 & 1;
			vm.io_len = len;
			vm.io_str = 0;
			vm.io_pending = 1;
			run.reason = SOT_VMEXIT_IO;
			run.io_port = (uint32_t)(info1 >> 16) & 0xFFFF;
			run.io_size = vm.io_size;
			run.io_in = vm.io_in;
			run.io_value = vm.g.rax & (vm.io_size == 1 ? 0xFFULL : vm.io_size == 2 ? 0xFFFFULL : 0xFFFFFFFFULL);
			if (info1 & 4) {				/* INS / OUTS: the buffer is es:rdi (INS) or seg:rsi (OUTS) */
				uint64_t am;
				int sg = vm.io_in ? SEG_ES : vm.decode ? (int)((info1 >> 10) & 7) : SEG_DS;

				vm.io_asz = (info1 & 0x200) ? 2 : (info1 & 0x100) ? 1 : 0;
				am = vm.io_asz == 2 ? ~0ULL : vm.io_asz == 1 ? 0xFFFFFFFFULL : 0xFFFFULL;
				vm.io_str = 1 | ((info1 & 8) ? 2u : 0) | ((V64(c, S_RFLAGS) & 0x400) ? 4u : 0);
				run.io_str = vm.io_str;
				run.io_addr = V64(c, S_SEG(sg) + 8) + ((vm.io_in ? vm.g.rdi : vm.g.rsi) & am);
				run.io_count = (info1 & 8) ? (vm.g.rcx & am) : 1;
			}
			fill_state(&run, len);
			break;
		}
		case SVM_EXIT_NPF:
			run.reason = SOT_VMEXIT_EPT;
			run.qual = ((info1 & 2) ? 2 : 1) | ((info1 & 0x10) ? 4 : 0);	/* EPT's bits: 0 read, 1 write, 2 fetch */
			run.gpa = info2;
			fill_state(&run, 0);					/* no instruction length on SVM: the monitor decodes it */
			break;
		case SVM_EXIT_SHUTDOWN:
			run.reason = SOT_VMEXIT_SHUTDOWN;
			break;
		default:							/* SVM_EXIT_INVALID: VMRUN refused the guest state */
			run.reason = SOT_VMEXIT_ERROR;
			run.qual = code;
		}
		break;
	}
	V32(c, C_INT_CTL) &= ~INT_VIRQ;
	V32(c, C_ICPT_MISC1) &= ~I1_VINTR;
	run.exits_cpu = cpu_exits;
	run.tpr = (int32_t)(V32(c, C_INT_CTL) & 15);
	return copy_to_user(uptr, &run, sizeof(run)) == 0 ? 0 : -SOT_EFAULT;
}

int64_t
svm_vm_op(uint64_t op, uint64_t uptr)
{
	struct sot_vm_state st;
	int64_t r = vm_up();

	if (r < 0)
		return r;
	switch (op) {
	case SOT_OBJ_VM_SET:
		if (copy_from_user(&st, uptr, sizeof(st)) != 0)
			return -SOT_EFAULT;
		state_to_vmcb(&st);
		return 0;
	case SOT_OBJ_VM_GET:
		state_from_vmcb(&st);
		return copy_to_user(uptr, &st, sizeof(st)) == 0 ? 0 : -SOT_EFAULT;
	case SOT_OBJ_VM_RUN:
		return vm_run(uptr);
	}
	return -SOT_EINVAL;
}
