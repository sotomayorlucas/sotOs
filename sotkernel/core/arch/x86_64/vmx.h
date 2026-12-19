/* vmx.h -- the VMX root module and its AMD twin, SVM (optional, SOTK_VMX=1; its own budget line in docs/tcb-budget.md, not part of the base TCB). */
#ifndef SOTK_VMX_H
#define SOTK_VMX_H

#define VMX_SAMPLES	256			/* rdtsc;cpuid;rdtsc samples per phase (vmx_guest.S, vmx.c) */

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
