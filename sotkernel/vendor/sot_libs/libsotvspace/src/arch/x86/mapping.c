/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>
#include <vspace/mapping.h>
#include <sotapi/arch/mapping.h>

#ifdef CONFIG_IOMMU
static sot_err_t vspace_map_io(sot_cap_t cap, sot_cap_t iospace_root,
                                sot_word_t vaddr, UNUSED sot_word_t attr)
{
    return sot_X86_IOPageTable_Map(cap, iospace_root, vaddr);
}
#endif /* CONFIG_TK1_SMMU */

int vspace_get_iospace_map_obj(UNUSED sot_word_t failed_bits, vspace_map_obj_t *obj)
{
    if (unlikely(obj == NULL) || !config_set(CONFIG_IOMMU)) {
        return EINVAL;
    }
#ifdef CONFIG_IOMMU
    obj->size_bits = sot_IOPageTableBits;
    obj->type = sot_X86_IOPageTableObject;
    obj->map_fn = vspace_map_io;
    return 0;
#endif
}

int vspace_get_ept_map_obj(sot_word_t failed_bits, vspace_map_obj_t *obj)
{
    switch (failed_bits) {
#ifdef CONFIG_VTX
    case SOT_MAPPING_LOOKUP_NO_EPTPT:
        obj->size_bits = sot_X86_EPTPTBits;
        obj->type = sot_X86_EPTPTObject;
        obj->map_fn = sot_X86_EPTPT_Map;
        return 0;
    case SOT_MAPPING_LOOKUP_NO_EPTPD:
        obj->size_bits = sot_X86_EPTPDBits;
        obj->type = sot_X86_EPTPDObject;
        obj->map_fn = sot_X86_EPTPD_Map;
        return 0;
    case SOT_MAPPING_LOOKUP_NO_EPTPDPT:
        obj->size_bits = sot_X86_EPTPDPTBits;
        obj->type = sot_X86_EPTPDPTObject;
        obj->map_fn = sot_X86_EPTPDPT_Map;
        return 0;
#endif
    default:
        return EINVAL;
    }
}
