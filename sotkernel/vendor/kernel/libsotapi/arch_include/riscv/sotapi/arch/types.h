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

typedef sot_cap_t sot_RISCV_Page;
typedef sot_cap_t sot_RISCV_PageTable;
typedef sot_cap_t sot_RISCV_ASIDControl;
typedef sot_cap_t sot_RISCV_ASIDPool;


#define sot_EndpointBits     4
/* User context as used by sot_TCB_ReadRegisters / sot_TCB_WriteRegisters */

typedef struct sot_UserContext_ {
    sot_word_t pc;
    sot_word_t ra;
    sot_word_t sp;
    sot_word_t gp;

    sot_word_t s0;
    sot_word_t s1;
    sot_word_t s2;
    sot_word_t s3;
    sot_word_t s4;
    sot_word_t s5;
    sot_word_t s6;
    sot_word_t s7;
    sot_word_t s8;
    sot_word_t s9;
    sot_word_t s10;
    sot_word_t s11;

    sot_word_t a0;
    sot_word_t a1;
    sot_word_t a2;
    sot_word_t a3;
    sot_word_t a4;
    sot_word_t a5;
    sot_word_t a6;
    sot_word_t a7;

    sot_word_t t0;
    sot_word_t t1;
    sot_word_t t2;
    sot_word_t t3;
    sot_word_t t4;
    sot_word_t t5;
    sot_word_t t6;

    sot_word_t tp;
} sot_UserContext;

typedef enum {
    sot_RISCV_ExecuteNever = 0x1,
    sot_RISCV_Default_VMAttributes = 0,
    SOT_FORCE_LONG_ENUM(sot_RISCV_VMAttributes)
} sot_RISCV_VMAttributes;
