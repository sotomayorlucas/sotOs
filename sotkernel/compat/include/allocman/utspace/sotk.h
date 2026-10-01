/*
 * sotk.h -- allocman's untyped-memory allocator for sotKernel.
 *
 * The legacy utspace_split splits an untyped down to the exact size of the object (16 bytes for an endpoint) and expects the kernel to
 * carve objects out of untypeds at that grain.  sotKernel's objects are whole pages placed by a bump allocator inside an ARENA
 * (an untyped with a watermark, freed as a unit), so this allocator keeps a list of arenas: a request is retyped from the first
 * arena that has room, and a new arena is made from the budget when none does.  An "untyped" handed to allocman is either a
 * budget (SOT_ROOT_UNTYPED_SLOT's kind: it can make arenas) or an arena (it can only retype); device memory is asked for by
 * physical address and answered through the DevMem capability.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <sotapi/sotapi.h>
#include <allocman/properties.h>
#include <allocman/utspace/utspace.h>

#define SOTK_UT_MAX 64

typedef struct utspace_sotk {
    sot_cap_t budget[SOTK_UT_MAX];		/* budgets: can make arenas */
    unsigned nbudget;
    sot_cap_t arena[SOTK_UT_MAX];		/* arenas: retype from the first with room */
    unsigned narena;
    sot_cap_t devmem;				/* the right to name device memory, 0 = none */
} utspace_sotk_t;

void utspace_sotk_create(utspace_sotk_t *ut);
int _utspace_sotk_add_uts(struct allocman *alloc, void *utspace, size_t num, const cspacepath_t *uts, size_t *size_bits,
                          uintptr_t *paddr, int utType);
sot_word_t _utspace_sotk_alloc(struct allocman *alloc, void *utspace, size_t size_bits, sot_word_t type,
                              const cspacepath_t *slot, uintptr_t paddr, bool canBeDev, int *error);
void _utspace_sotk_free(struct allocman *alloc, void *utspace, sot_word_t cookie, size_t size_bits);
uintptr_t _utspace_sotk_paddr(void *utspace, sot_word_t cookie, size_t size_bits);

static inline struct utspace_interface utspace_sotk_make_interface(utspace_sotk_t *ut)
{
    return (struct utspace_interface) {
        .alloc = _utspace_sotk_alloc,
        .free = _utspace_sotk_free,
        .add_uts = _utspace_sotk_add_uts,
        .paddr = _utspace_sotk_paddr,
        .properties = ALLOCMAN_DEFAULT_PROPERTIES,
        .utspace = ut
    };
}
