/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>
#include <vspace/mapping.h>

#ifdef CONFIG_TK1_SMMU
static sot_err_t vspace_map_io(sot_cap_t cap, sot_cap_t iospace_root,
                                sot_word_t vaddr, UNUSED sot_word_t attr)
{
    return sot_ARM_IOPageTable_Map(cap, iospace_root, vaddr);
}
#endif /* CONFIG_TK1_SMMU */

int vspace_get_iospace_map_obj(UNUSED sot_word_t failed_bits, vspace_map_obj_t *obj)
{
    if (unlikely(obj == NULL) || !config_set(CONFIG_TK1_SMMU)) {
        return EINVAL;
    }
#ifdef CONFIG_TK1_SMMU
    obj->size_bits = sot_IOPageTableBits;
    obj->type = sot_ARM_IOPageTableObject;
    obj->map_fn = vspace_map_io;
#endif
    return 0;
}
