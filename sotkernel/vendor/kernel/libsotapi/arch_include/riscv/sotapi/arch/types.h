/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>
#include <sotapi/simple_types.h>
#include <sotapi/sot_arch/types.h>

typedef sot_CPtr sot_RISCV_Page;
typedef sot_CPtr sot_RISCV_PageTable;
typedef sot_CPtr sot_RISCV_ASIDControl;
typedef sot_CPtr sot_RISCV_ASIDPool;


#define sot_EndpointBits     4
/* User context as used by sot_TCB_ReadRegisters / sot_TCB_WriteRegisters */

typedef struct sot_UserContext_ {
    sot_Word pc;
    sot_Word ra;
    sot_Word sp;
    sot_Word gp;

    sot_Word s0;
    sot_Word s1;
    sot_Word s2;
    sot_Word s3;
    sot_Word s4;
    sot_Word s5;
    sot_Word s6;
    sot_Word s7;
    sot_Word s8;
    sot_Word s9;
    sot_Word s10;
    sot_Word s11;

    sot_Word a0;
    sot_Word a1;
    sot_Word a2;
    sot_Word a3;
    sot_Word a4;
    sot_Word a5;
    sot_Word a6;
    sot_Word a7;

    sot_Word t0;
    sot_Word t1;
    sot_Word t2;
    sot_Word t3;
    sot_Word t4;
    sot_Word t5;
    sot_Word t6;

    sot_Word tp;
} sot_UserContext;

typedef enum {
    sot_RISCV_ExecuteNever = 0x1,
    sot_RISCV_Default_VMAttributes = 0,
    SOT_FORCE_LONG_ENUM(sot_RISCV_VMAttributes)
} sot_RISCV_VMAttributes;
