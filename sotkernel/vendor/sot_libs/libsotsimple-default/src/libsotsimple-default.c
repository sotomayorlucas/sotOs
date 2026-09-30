/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <inttypes.h>
#include <string.h>

#include <sotapi/sotapi.h>
#include <sotdebug/debug.h>
#include <simple-default/simple-default.h>

#include <vspace/page.h>
#include <vka/kobject_t.h>

void *simple_default_get_frame_info(void *data, void *paddr, int size_bits, sot_cap_t *frame_cap, sot_word_t *offset)
{
    unsigned int i;
    sot_BootInfo *bi = (sot_BootInfo *) data;
    assert(bi && paddr && offset && frame_cap);

    for (i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        if (bi->untypedList[i].paddr <= (sot_word_t)paddr &&
            bi->untypedList[i].paddr + BIT(bi->untypedList[i].sizeBits) >= (sot_word_t)paddr + BIT(size_bits)) {
            *frame_cap = bi->untyped.start + i;
            *offset = (sot_word_t)paddr - bi->untypedList[i].paddr;
            break;
        }
    }
    return NULL;
}
sot_err_t simple_default_get_frame_cap(void *data, void *paddr, int size_bits, cspacepath_t *path)
{
    unsigned int i;
    sot_BootInfo *bi = (sot_BootInfo *) data;
    assert(bi && paddr);

    for (i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        if (bi->untypedList[i].paddr == (sot_word_t)paddr &&
            bi->untypedList[i].sizeBits >= size_bits) {
            return sot_Untyped_Retype(bi->untyped.start + i, kobject_get_type(KOBJECT_FRAME, size_bits),
                                       size_bits, path->root, path->dest, path->destDepth, path->offset, 1);
        }
    }
    return sot_FailedLookup;
}

void *simple_default_get_frame_mapping(void *data, void *paddr, int size_bits)
{
    return NULL;
}

sot_err_t simple_default_set_ASID(void *data, sot_cap_t vspace)
{
    return sot_ARCH_ASIDPool_Assign(sot_CapInitThreadASIDPool, vspace);
}

int simple_default_cap_count(void *data)
{
    assert(data);

    sot_BootInfo *bi = data;

    return (bi->sharedFrames.end - bi->sharedFrames.start)
           + (bi->userImageFrames.end - bi->userImageFrames.start)
           + (bi->userImagePaging.end - bi->userImagePaging.start)
           + (bi->untyped.end - bi->untyped.start)
           + SIMPLE_NUM_INIT_CAPS; //Include all the init caps
}

sot_cap_t simple_default_nth_cap(void *data, int n)
{
    assert(data);

    sot_BootInfo *bi = data;
    size_t shared_frame_range = bi->sharedFrames.end - bi->sharedFrames.start + SIMPLE_NUM_INIT_CAPS;
    size_t user_img_frame_range = bi->userImageFrames.end - bi->userImageFrames.start + shared_frame_range;
    size_t user_img_paging_range = bi->userImagePaging.end - bi->userImagePaging.start + user_img_frame_range;
    size_t untyped_range = bi->untyped.end - bi->untyped.start + user_img_paging_range;

    sot_cap_t true_return = sot_CapNull;

    if (n < SIMPLE_NUM_INIT_CAPS) {
        /* skip sot_CapNull */
        true_return = (sot_cap_t) n + 1;
#if !(defined(CONFIG_ARCH_IA32) || defined(CONFIG_ARCH_X86_64))
        /* skip sot_CapIOPortControl on non-x86 */
        if (true_return >= sot_CapIOPortControl) {
            true_return++;
        }
#endif
#ifndef CONFIG_IOMMU
        /* skip sot_CapIOSpace if IOMMU isn't supported on x86 */
        if (true_return >= sot_CapIOSpace) {
            true_return++;
        }
#endif
#ifndef CONFIG_ARM_SMMU
        /* skip sot_CapSMMUSIDControl and sot_CapSMMUCBControl if
         * SMMU is not supported on this platform */
        if (true_return >= sot_CapSMMUSIDControl) {
            true_return += 2;
        }
#endif
#ifndef CONFIG_KERNEL_MCS
        /* skip sot_CapInitThreadSC if MCS is not enabled */
        if (true_return >= sot_CapInitThreadSC) {
            true_return++;
        }
#endif
#ifndef CONFIG_ALLOW_SMC_CALLS
        /* skip sot_CapSMC if SMC Calls are not enabled */
        if (true_return >= sot_CapSMC) {
            true_return++;
        }
#endif
    } else if (n < shared_frame_range) {
        return bi->sharedFrames.start + (n - SIMPLE_NUM_INIT_CAPS);
    } else if (n < user_img_frame_range) {
        return bi->userImageFrames.start + (n - shared_frame_range);
    } else if (n < user_img_paging_range) {
        return bi->userImagePaging.start + (n - user_img_frame_range);
    } else if (n < untyped_range) {
        return bi->untyped.start + (n - user_img_paging_range);
    }

    return true_return;
}

sot_cap_t simple_default_init_cap(void *data, sot_cap_t cap_pos)
{
    return cap_pos;
}

uint8_t simple_default_cnode_size(void *data)
{
    assert(data);

    return ((sot_BootInfo *)data)->initThreadCNodeSizeBits;
}

int simple_default_untyped_count(void *data)
{
    assert(data);

    return ((sot_BootInfo *)data)->untyped.end - ((sot_BootInfo *)data)->untyped.start;
}

sot_cap_t simple_default_nth_untyped(void *data, int n, size_t *size_bits, uintptr_t *paddr, bool *device)
{
    assert(data);

    sot_BootInfo *bi = data;

    if (n < (bi->untyped.end - bi->untyped.start)) {
        if (paddr != NULL) {
            *paddr = bi->untypedList[n].paddr;
        }
        if (size_bits != NULL) {
            *size_bits = bi->untypedList[n].sizeBits;
        }
        if (device != NULL) {
            *device = (bool)bi->untypedList[n].isDevice;
        }
        return bi->untyped.start + (n);
    }

    return sot_CapNull;
}

int simple_default_userimage_count(void *data)
{
    assert(data);

    return ((sot_BootInfo *)data)->userImageFrames.end - ((sot_BootInfo *)data)->userImageFrames.start;
}

sot_cap_t simple_default_nth_userimage(void *data, int n)
{
    assert(data);

    sot_BootInfo *bi = data;

    if (n < (bi->userImageFrames.end - bi->userImageFrames.start)) {
        return bi->userImageFrames.start + (n);
    }

    return sot_CapNull;
}

int simple_default_core_count(void *data)
{
    assert(data);

    return ((sot_BootInfo *)data)->numNodes;
}

void simple_default_print(void *data)
{
    if (data == NULL) {
        ZF_LOGE("Data is null!");
    }

    debug_print_bootinfo(data);
}

sot_cap_t simple_default_sched_control(void *data, int core)
{
    assert(core < simple_default_core_count(data));
#if CONFIG_KERNEL_MCS
    return ((sot_BootInfo *) data)->schedcontrol.start + core;
#else
    ZF_LOGW("not implemented");
    return sot_CapNull;
#endif
}

ssize_t simple_default_get_extended_bootinfo_size(void *data, sot_word_t type)
{
    if (data == NULL) {
        ZF_LOGE("Data is null!");
        return -1;
    }
    sot_BootInfo *bi = data;

    /* start of the extended bootinfo is defined to be 4K from the start of regular bootinfo */
    uintptr_t cur = (uintptr_t)bi + sot_BootInfoFrameSize;
    uintptr_t end = cur + bi->extraLen;
    while (cur < end) {
        sot_BootInfoHeader *header = (sot_BootInfoHeader *)cur;
        if (header->id == type) {
            return header->len;
        }
        cur += header->len;
    }
    return -1;
}

ssize_t simple_default_get_extended_bootinfo(void *data, sot_word_t type, void *dest, ssize_t max_len)
{
    assert(data);
    sot_BootInfo *bi = data;

    if (max_len < 0) {
        ZF_LOGE("Unexpected negative size");
        return -1;
    }
    /* start of the extended bootinfo is defined to be 4K from the start of regular bootinfo */
    uintptr_t cur = (uintptr_t)bi + sot_BootInfoFrameSize;
    uintptr_t end = cur + bi->extraLen;
    while (cur < end) {
        sot_BootInfoHeader *header = (sot_BootInfoHeader *)cur;
        if (header->id == type) {
            ssize_t copy_len = MIN(header->len, max_len);
            memcpy(dest, (void *)cur, copy_len);
            return copy_len;
        }
        cur += header->len;
    }
    return -1;
}

void simple_default_init_bootinfo(simple_t *simple, sot_BootInfo *bi)
{
    assert(simple);
    assert(bi);

    simple->data = bi;
    simple->frame_info = &simple_default_get_frame_info;
    simple->frame_cap = &simple_default_get_frame_cap;
    simple->frame_mapping = &simple_default_get_frame_mapping;
    simple->ASID_assign = &simple_default_set_ASID;
    simple->cap_count = &simple_default_cap_count;
    simple->nth_cap = &simple_default_nth_cap;
    simple->init_cap = &simple_default_init_cap;
    simple->cnode_size = &simple_default_cnode_size;
    simple->untyped_count = &simple_default_untyped_count;
    simple->nth_untyped = &simple_default_nth_untyped;
    simple->userimage_count = &simple_default_userimage_count;
    simple->core_count = &simple_default_core_count;
    simple->nth_userimage = &simple_default_nth_userimage;
    simple->print = &simple_default_print;
    simple->sched_ctrl = &simple_default_sched_control;
    simple->extended_bootinfo_len = &simple_default_get_extended_bootinfo_size;
    simple->extended_bootinfo = &simple_default_get_extended_bootinfo;
    simple_default_init_arch_simple(&simple->arch_simple, NULL);
}
