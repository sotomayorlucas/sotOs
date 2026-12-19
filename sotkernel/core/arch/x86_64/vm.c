/* vm.c -- SOT_OBJ_VM_* go to the module that fits the CPU: SVM where it came up (an AMD CPU with nested paging), VMX otherwise (which
 * answers -SOT_ENOSYS on a CPU with neither).  The contract is one (include/sotk/abi.h); the monitor does not know which runs it. */
#include <stddef.h>
#include <stdint.h>
#include <sotk/abi.h>

#include "mem.h"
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

int64_t
vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms)
{
	return svm_vm_ready() ? svm_vm_prot(gpa, bytes, perms) : vmx_vm_prot(gpa, bytes, perms);
}

/* The 4 KiB entry that maps gpa in a second-level table (EPT or nested paging: the walk is the same), or NULL: nothing maps it, or it
 * sits in a 2 MiB page and there is no table page left to split it with (*nomem).  Splitting changes nothing the guest can see. */
static uint64_t *
tab_leaf(uint64_t *root, uint64_t *pool, unsigned *used, unsigned max, uint64_t gpa, int *nomem)
{
	uint64_t *t = root, e;

	for (int shift = 39; shift > 12; shift -= 9) {
		uint64_t *slot = &t[(gpa >> shift) & 511];

		e = *slot;
		if (!(e & 1))
			return NULL;
		if (shift == 21 && (e & 0x80)) {
			uint64_t *n, flags = e & (0xFFFULL | 1ULL << 63) & ~0x80ULL, phys = e & 0x000FFFFFFFE00000ULL;

			if (*used >= max) {
				*nomem = 1;
				return NULL;
			}
			n = pool + (uint64_t)(*used)++ * 512;
			for (unsigned i = 0; i < 512; i++)
				n[i] = (phys + (uint64_t)i * 4096) | flags;
			*slot = e = v2p(n) | 7;
		} else if (e & 0x80) {
			return NULL;					/* a 1 GiB page: the module never makes one */
		}
		t = p2v(e & 0x000FFFFFFFFFF000ULL);
	}
	return (t[(gpa >> 12) & 511] & 1) ? &t[(gpa >> 12) & 511] : NULL;
}

/* SOT_OBJ_VM_PROT on either table.  Two passes, so a range with a hole in it changes nothing: first every page must have its 4 KiB
 * entry, then the permissions go in.  EPT has a bit for each of read, write and execute; nested paging has write and no-execute. */
int64_t
vm_tab_prot(uint64_t *root, uint64_t *pool, unsigned *used, unsigned max, uint64_t gpa, uint64_t bytes, uint64_t perms, int npt)
{
	int nomem = 0;

	if ((gpa | bytes) & 0xFFF || bytes == 0 || gpa >= (1ULL << 39) || bytes > (1ULL << 39) - gpa || !(perms & SOT_R) ||
	    (perms & ~(uint64_t)(SOT_R | SOT_W | SOT_X)))
		return -SOT_EINVAL;
#ifndef MUT_VM_PROT_NO_HOLE_CHECK
	for (uint64_t o = 0; o < bytes; o += 4096)
		if (tab_leaf(root, pool, used, max, gpa + o, &nomem) == NULL)
			return nomem ? -SOT_ENOMEM : -SOT_EINVAL;
#endif
#ifndef MUT_VM_PROT_IGNORED
	for (uint64_t o = 0; o < bytes; o += 4096) {
		uint64_t *e = tab_leaf(root, pool, used, max, gpa + o, &nomem);

		if (e == NULL)
			return nomem ? -SOT_ENOMEM : -SOT_EINVAL;	/* not reached: the first pass saw every page */
		if (npt)
			*e = (*e & ~(2ULL | 1ULL << 63)) | ((perms & SOT_W) ? 2 : 0) | ((perms & SOT_X) ? 0 : 1ULL << 63);
		else
			*e = (*e & ~6ULL) | ((perms & SOT_W) ? 2 : 0) | ((perms & SOT_X) ? 4 : 0);
	}
#else
	(void)npt;
#endif
	return 0;
}
