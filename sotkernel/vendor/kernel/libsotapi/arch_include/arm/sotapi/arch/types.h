/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/macros.h>
#include <sotapi/simple_types.h>
#include <sotapi/sot_arch/types.h>

typedef sot_cap_t sot_ARM_Page;
typedef sot_cap_t sot_ARM_PageTable;
typedef sot_cap_t sot_ARM_PageDirectory;
typedef sot_cap_t sot_ARM_ASIDControl;
typedef sot_cap_t sot_ARM_ASIDPool;
typedef sot_cap_t sot_ARM_VCPU;
typedef sot_cap_t sot_ARM_IOSpace;
typedef sot_cap_t sot_ARM_IOPageTable;
typedef sot_cap_t sot_ARM_SIDControl;
typedef sot_cap_t sot_ARM_SID;
typedef sot_cap_t sot_ARM_CBControl;
typedef sot_cap_t sot_ARM_CB;
typedef sot_cap_t sot_ARM_SMC;
typedef sot_cap_t sot_ARM_SGI_Signal;

typedef enum {
    sot_ARM_PageCacheable = 0x01,
    sot_ARM_ParityEnabled = 0x02,
    sot_ARM_Default_VMAttributes = 0x03,
    sot_ARM_ExecuteNever  = 0x04,
    /* sot_ARM_PageCacheable | sot_ARM_ParityEnabled */
    SOT_FORCE_LONG_ENUM(sot_ARM_VMAttributes),
} sot_ARM_VMAttributes;

typedef enum {
    sot_ARM_CacheI   = 1,
    sot_ARM_CacheD   = 2,
    sot_ARM_CacheID  = 3,
    SOT_FORCE_LONG_ENUM(sot_ARM_CacheType),
} sot_ARM_CacheType;

