/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <vspace/mapping.h>

int vspace_get_map_obj(sot_word_t failed_bits, vspace_map_obj_t *obj) {
    if (unlikely(obj == NULL)) {
        return EINVAL;
    }

    switch (failed_bits) {
    case SOT_MAPPING_LOOKUP_NO_PT:
        obj->size_bits = sot_PageTableBits;
        obj->type = sot_X86_PageTableObject;
        obj->map_fn = sot_X86_PageTable_Map;
        return 0;
    case SOT_MAPPING_LOOKUP_NO_PD:
        obj->size_bits = sot_PageDirBits;
        obj->type = sot_X86_PageDirectoryObject;
        obj->map_fn = sot_X86_PageDirectory_Map;
        return 0;
    case SOT_MAPPING_LOOKUP_NO_PDPT:
        obj->size_bits = sot_PDPTBits,
        obj->type = sot_X86_PDPTObject;
        obj->map_fn = sot_X86_PDPT_Map;
        return 0;
    default:
        return EINVAL;
    }
}
