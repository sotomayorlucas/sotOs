/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/sotapi.h>
#include <stddef.h>
#include <utils/util.h>

static UNUSED const char *register_names[] = {
    "pc",
    "sp",
    "cpsr",
    "r0",
    "r1",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r2",
    "r3",
    "r4",
    "r5",
    "r6",
    "r7",
    "r14",
    "tpidrurw",
    "tpidruro"
};

/* assert that register_names correspond to sot_UserContext */
compile_time_assert(pc_correct_position, offsetof(sot_UserContext, pc)     == 0);
compile_time_assert(sp_correct_position, offsetof(sot_UserContext, sp)     == 1 *  sizeof(sot_word_t));
compile_time_assert(cpsr_correct_position, offsetof(sot_UserContext, cpsr) == 2 *  sizeof(sot_word_t));
compile_time_assert(r0_correct_position, offsetof(sot_UserContext, r0)     == 3 *  sizeof(sot_word_t));
compile_time_assert(r1_correct_position, offsetof(sot_UserContext, r1)     == 4 *  sizeof(sot_word_t));
compile_time_assert(r8_correct_position, offsetof(sot_UserContext, r8)     == 5 *  sizeof(sot_word_t));
compile_time_assert(r9_correct_position, offsetof(sot_UserContext, r9)     == 6 *  sizeof(sot_word_t));
compile_time_assert(r10_correct_position, offsetof(sot_UserContext, r10)   == 7 * sizeof(sot_word_t));
compile_time_assert(r11_correct_position, offsetof(sot_UserContext, r11)   == 8 * sizeof(sot_word_t));
compile_time_assert(r12_correct_position, offsetof(sot_UserContext, r12)   == 9 * sizeof(sot_word_t));
compile_time_assert(r2_correct_position, offsetof(sot_UserContext, r2)     == 10 * sizeof(sot_word_t));
compile_time_assert(r3_correct_position, offsetof(sot_UserContext, r3)     == 11 * sizeof(sot_word_t));
compile_time_assert(r4_correct_position, offsetof(sot_UserContext, r4)     == 12 * sizeof(sot_word_t));
compile_time_assert(r5_correct_position, offsetof(sot_UserContext, r5)     == 13 * sizeof(sot_word_t));
compile_time_assert(r6_correct_position, offsetof(sot_UserContext, r6)     == 14 * sizeof(sot_word_t));
compile_time_assert(r7_correct_position, offsetof(sot_UserContext, r7)     == 15 * sizeof(sot_word_t));
compile_time_assert(r14_correct_position, offsetof(sot_UserContext, r14)   == 16 * sizeof(sot_word_t));
compile_time_assert(tpidrurw_correct_position, offsetof(sot_UserContext, tpidrurw) == 17 * sizeof(sot_word_t));
compile_time_assert(tpidruro_correct_position, offsetof(sot_UserContext, tpidruro) == 18 * sizeof(sot_word_t));

