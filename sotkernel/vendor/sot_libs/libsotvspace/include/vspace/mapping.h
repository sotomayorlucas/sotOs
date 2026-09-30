/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <errno.h>
#include <sotapi/sotapi.h>
#include <sotapi/sot_arch/mapping.h>
#include <utils/util.h>
#include <vspace/arch/page.h>

typedef sot_err_t(*vspace_map_fn_t)(sot_cap_t cap, sot_cap_t vspace_root, sot_word_t vaddr,
                                     sot_word_t attr);
typedef sot_err_t(*vspace_map_page_fn_t)(sot_cap_t cap, sot_cap_t vspace_root, sot_word_t vaddr,
                                          sot_CapRights_t rights, sot_word_t attr);

static inline sot_err_t vspace_iospace_map_page(sot_cap_t cap, sot_cap_t root, sot_word_t vaddr,
                                                 sot_CapRights_t rights, UNUSED sot_word_t attr)
{
#if defined(CONFIG_IOMMU) || defined(CONFIG_TK1_SMMU)
    return sot_ARCH_Page_MapIO(cap, root, rights, vaddr);
#else
    return -1;
#endif
}

/* Map object: defines a size, type and function for mapping an architecture specific
 * page table */
typedef struct {
    /* type to pass to untype retype to create this object */
    sot_word_t type;
    /* size_bits of this object */
    sot_word_t size_bits;
    /* function that can be used to map this object */
    vspace_map_fn_t map_fn;
} vspace_map_obj_t;

typedef int (*vspace_get_map_obj_fn)(sot_word_t failed_bits, vspace_map_obj_t *obj);

/*
 * Populate a map object for a specific number of failed bits.
 *
 * @param failed_bits: the failed_bits returned by sot_MappingFailedLookupLevel() after a failed
 *                     frame mapping operation.
 * @param obj:         object to populate with details.
 * @return 0 on success, EINVAL if failed_bits is invalid.
 */
int vspace_get_map_obj(sot_word_t failed_bits, vspace_map_obj_t *obj);
/* As per vspace_get_map_obj but returns operations and sizes for an iospace (IOMMU). */
int vspace_get_iospace_map_obj(UNUSED sot_word_t failed_bits, vspace_map_obj_t *obj);
/* As per vspace_get_map_obj but returns operations and sizes for virtual page tables */
int vspace_get_ept_map_obj(sot_word_t failed_bits, vspace_map_obj_t *obj);

static inline sot_err_t vspace_map_obj(vspace_map_obj_t *obj, sot_cap_t cap,
                                        sot_cap_t vspace, sot_word_t vaddr, sot_word_t attr)
{
    ZF_LOGF_IF(obj == NULL, "obj must not be NULL");
    ZF_LOGF_IF(obj->map_fn == NULL, "obj must be populated");
    return obj->map_fn(cap, vspace, vaddr, attr);
}
