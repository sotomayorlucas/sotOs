/* vmx.h -- the VMX root module and its AMD twin, SVM (optional, SOTK_VMX=1; its own budget line in docs/tcb-budget.md, not part of the base TCB). */
#ifndef SOTK_VMX_H
#define SOTK_VMX_H

#define VMX_SAMPLES	256			/* rdtsc;cpuid;rdtsc samples per phase (vmx_guest.S, vmx.c) */
#define VMX_PHASES	3			/* as it is; the handler's time hidden (the calibration); the exit hidden on every other sample */
#define VM_CALIB_SLACK	100			/* ticks two takes of the calibration may differ by: the target itself */
#ifndef __ASSEMBLER__
/* H-034 · The self-test hides the exit's cost by subtracting what it measured one phase earlier, in ticks of the TSC.  The TSC ticks
 * at one rate whatever the core does; the exit takes a number of the core's own cycles.  So the same exit costs another number of
 * ticks when the core's clock changes step, and it does, for a millisecond or a few, even on a quiet machine (measured outside any VM
 * on a 4.8 GHz core: 94..97% of the time at 4.8, the rest at 4.7 and 4.6, and 4.8/4.6 is 530 ticks of a 12 200-tick nested exit).  A
 * hidden phase that falls whole in such a stretch reads 620 where it reads 100 otherwise, with the mechanism doing all it does.
 *
 * So the self-test says whether its own measurement can be judged, from two things it measures:
 *  - the last phase is two measurements, sample by sample: the even samples with the exit hidden, the odd ones the calibration again
 *    (only the handler's time hidden).  Four microseconds apart, both see the same clock.  If that calibration differs from the one
 *    the subtraction came from by more than the target, the cost moved under the test;
 *  - the calibration itself is two halves (its even samples, its odd samples), each with its own smallest.  If the two differ by more
 *    than the target, the smallest of 128 samples is not one figure on this core just now (a busy neighbour on the other thread of
 *    the core, a slow core where the exit costs 50 000 ticks and 1% of it is 500), and a difference of 100 cannot be told.
 * In either case that boot's hidden figure says nothing about the mechanism. */
static inline const char *
vm_calib_verdict(unsigned long long before, unsigned long long apart, unsigned long long during)
{
#ifndef MUT_VMX_CALIB_UNCHECKED
	if ((before > during ? before - during : during - before) > VM_CALIB_SLACK)
		return "it MOVED under the test, so this boot's hidden figure is not one to judge";
	if (apart > VM_CALIB_SLACK)
		return "it is NOT ONE figure on this core just now, so this boot's hidden figure is not one to judge";
#else
	(void)before; (void)apart; (void)during;
#endif
	return "it held";
}
#endif

#ifndef __ASSEMBLER__
#include <stdint.h>

/* The guest's general registers as the exit stub saves them; the order is vmx.S's. */
struct vmx_gregs {
	uint64_t rax, rcx, rdx, rbx, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15;
};

int	vmx_launch(struct vmx_gregs *g);		/* 0 = a VM exit happened (guest state saved in *g); 1 = the entry itself failed */
int	vmx_resume(struct vmx_gregs *g);
extern char vmx_exit_entry[];				/* the host RIP of every VM exit */
extern const uint8_t vmx_guest_start[], vmx_guest_end[];	/* vmx_guest.S: the 64-bit guest program */

void	vmx_selftest(void);				/* boot: bring up VMX, run the guest, check what it saw */
void	vmx_vm_boot(void);				/* boot, before the allocator freezes: the memory SOT_OBJ_VM_* needs */
int64_t	vmx_vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa);
int64_t	vmx_vm_op(uint64_t op, uint64_t uptr);	/* SOT_OBJ_VM_SET / GET / RUN */
int64_t	vmx_vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms);

/* the same module on AMD (svm.c, svm_vm.c) */
void	svm_selftest(void);
void	svm_vm_boot(void);
int	svm_vm_ready(void);
int64_t	svm_vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa);
int64_t	svm_vm_op(uint64_t op, uint64_t uptr);
int64_t	svm_vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms);

/* vm.c: what objs.c calls -- the module that fits the CPU */
int64_t	vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa);
int64_t	vm_op(uint64_t op, uint64_t uptr);
int64_t	vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms);	/* SOT_OBJ_VM_PROT */
int64_t	vm_tab_prot(uint64_t *root, uint64_t *pool, unsigned *used, unsigned max, uint64_t gpa, uint64_t bytes, uint64_t perms, int npt);

#endif /* __ASSEMBLER__ */
#endif /* SOTK_VMX_H */
