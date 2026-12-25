/* vm_cpu.h -- the CPU a guest kernel is shown, whichever extension runs it (vmx_vm.c on Intel, svm_vm.c on AMD): one policy, so the
 * two modules cannot drift apart into two fingerprints. */
#ifndef SOTK_VM_CPU_H
#define SOTK_VM_CPU_H

#include <stdint.h>

struct vmx_gregs;

void	vm_cpuid(struct vmx_gregs *g);				/* rax/rcx in, rax..rdx out: the host CPU minus what the module does not virtualise */
uint64_t vm_cr4_allowed(void);					/* the CR4 bits a processor with that CPUID takes; any other is #GP */
int	vm_rdmsr(uint32_t msr, uint64_t *v, uint64_t tsc_offset);	/* 1 = *v is the answer; 0 = #GP */
int	vm_wrmsr(uint32_t msr, uint64_t v, uint64_t *tsc_offset);	/* 1 = done; 2 = done and *tsc_offset changed; 0 = #GP */
void	vm_note_msr(const char *op, uint32_t msr);		/* a guest asked for an MSR that is not there (said a few times) */

#endif /* SOTK_VM_CPU_H */
