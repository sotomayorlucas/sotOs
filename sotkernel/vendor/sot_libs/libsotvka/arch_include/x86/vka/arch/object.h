/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <vka/vka.h>
#include <vka/kobject_t.h>
#include <utils/util.h>
#include <vka/sot_arch/object.h>

/*resource allocation interfaces for virtual machine extensions on x86*/
#ifdef CONFIG_VTX
static inline int vka_alloc_vcpu (vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_VCPUObject, sot_X86_VCPUBits, result);
}

static inline int vka_alloc_ept_page_directory_pointer_table (vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_EPTPDPTObject, sot_X86_EPTPDPTBits, result);
}

static inline int vka_alloc_ept_page_directory (vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_EPTPDObject, sot_X86_EPTPDBits, result);
}

static inline int vka_alloc_ept_page_table (vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_EPTPTObject, sot_X86_EPTPTBits, result);
}
static inline int vka_alloc_ept_pdpt(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_EPTPDPTObject, sot_X86_EPTPDPTBits, result);
}
static inline int vka_alloc_ept_pml4(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_EPTPML4Object, sot_X86_EPTPML4Bits, result);
}
#endif /* CONFIG_VTX */

static inline int vka_alloc_io_page_table(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, sot_X86_IOPageTableObject, sot_IOPageTableBits, result);
}

LEAKY(io_page_table)

#ifdef CONFIG_VTX
LEAKY(vcpu)
LEAKY(ept_page_directory_pointer_table)
LEAKY(ept_page_directory)
LEAKY(ept_page_table)
LEAKY(ept_pdpt)
LEAKY(ept_pml4)
#endif /* CONFIG_VTX */

static inline unsigned long
vka_arch_get_object_size(sot_word_t objectType)
{
    switch (objectType) {
    case sot_X86_4K:
        return sot_PageBits;
    case sot_X86_LargePageObject:
        return sot_LargePageBits;
    case sot_X86_PageTableObject:
        return sot_PageTableBits;
    case sot_X86_PageDirectoryObject:
        return sot_PageDirBits;

#ifdef CONFIG_VTX
    case sot_X86_VCPUObject:
        return sot_X86_VCPUBits;
    case sot_X86_EPTPDPTObject:
        return sot_X86_EPTPDPTBits;
    case sot_X86_EPTPDObject:
        return sot_X86_EPTPDBits;
    case sot_X86_EPTPTObject:
        return sot_X86_EPTPTBits;
    case sot_X86_EPTPML4Object:
        return sot_X86_EPTPML4Bits;
#endif

    case sot_X86_IOPageTableObject:
        return sot_IOPageTableBits;

    default:
        return vka_x86_mode_get_object_size(objectType);
    }
}

