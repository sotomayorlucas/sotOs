/* vm.c -- SOT_OBJ_VM_* go to the module that fits the CPU: SVM where it came up (an AMD CPU with nested paging), VMX otherwise (which
 * answers -SOT_ENOSYS on a CPU with neither).  The contract is one (include/sotk/abi.h); the monitor does not know which runs it. */
#include <stdint.h>

#include "vmx.h"

int64_t
vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa)
{
	return svm_vm_ready() ? svm_vm_map(phys, bytes, gpa) : vmx_vm_map(phys, bytes, gpa);
}

int64_t
vm_op(uint64_t op, uint64_t uptr)
{
	return svm_vm_ready() ? svm_vm_op(op, uptr) : vmx_vm_op(op, uptr);
}
