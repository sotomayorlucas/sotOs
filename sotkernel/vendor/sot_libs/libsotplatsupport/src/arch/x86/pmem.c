/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <stdint.h>
#include <sotapi/sotapi.h>
#include <sotapi/arch/bootinfo_types.h>
#include <sotplatsupport/pmem.h>
#include <utils/util.h>

int sotplatsupport_get_num_pmem_regions(simple_t *simple) {
    sot_X86_BootInfo_mmap_t data;
    int error = simple_get_extended_bootinfo(simple, SOT_BOOTINFO_HEADER_X86_MBMMAP, &data, sizeof(sot_X86_BootInfo_mmap_t));
    if (error == -1) {
        ZF_LOGW("Could not find info");
        return 0;
    }

    return data.mmap_length/sizeof(data.mmap[0]);
}

int sotplatsupport_get_pmem_region_list(simple_t *simple, size_t max_length, pmem_region_t *region_list) {
    sot_X86_BootInfo_mmap_t data;
    int error = simple_get_extended_bootinfo(simple, SOT_BOOTINFO_HEADER_X86_MBMMAP, &data, sizeof(sot_X86_BootInfo_mmap_t));
    if (error == -1) {
        ZF_LOGW("Could not find info");
        return -1;
    }
    sot_X86_mb_mmap_t *mmap = (sot_X86_mb_mmap_t *)((unsigned long)data.mmap);
    size_t i = 0;
    for (i = 0; i < max_length && i < (data.mmap_length/sizeof(mmap[0])); i++) {
        region_list[i].type = mmap[i].type == SOT_MULTIBOOT_RAM_REGION_TYPE ? PMEM_TYPE_RAM : PMEM_TYPE_UNKNOWN;
        region_list[i].base_addr = mmap[i].base_addr;
        region_list[i].length  = mmap[i].length;
    }
    return i;
}
