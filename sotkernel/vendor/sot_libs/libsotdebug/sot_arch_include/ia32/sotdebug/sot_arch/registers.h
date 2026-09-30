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
    "eip",
    "esp",
    "eflags",
    "eax",
    "ebx",
    "ecx",
    "edx",
    "esi",
    "edi",
    "ebp",
    "fs_base",
    "gs_base",
};
compile_time_assert(register_names_correct_size, sizeof(register_names) == sizeof(sot_UserContext));

/* assert that register_names correspond to sot_UserContext */
compile_time_assert(eip_correct_position, offsetof(sot_UserContext, eip)           == 0);
compile_time_assert(esp_correct_position, offsetof(sot_UserContext, esp)           == 1 *  sizeof(sot_word_t));
compile_time_assert(eflags_correct_position, offsetof(sot_UserContext, eflags)     == 2 *  sizeof(sot_word_t));
compile_time_assert(eax_correct_position, offsetof(sot_UserContext, eax)           == 3 *  sizeof(sot_word_t));
compile_time_assert(ebx_correct_position, offsetof(sot_UserContext, ebx)           == 4 *  sizeof(sot_word_t));
compile_time_assert(ecx_correct_position, offsetof(sot_UserContext, ecx)           == 5 *  sizeof(sot_word_t));
compile_time_assert(edx_correct_position, offsetof(sot_UserContext, edx)           == 6 *  sizeof(sot_word_t));
compile_time_assert(esi_correct_position, offsetof(sot_UserContext, esi)           == 7 * sizeof(sot_word_t));
compile_time_assert(edi_correct_position, offsetof(sot_UserContext, edi)           == 8 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, ebp)           == 9 * sizeof(sot_word_t));
compile_time_assert(fs_base_correct_position, offsetof(sot_UserContext, fs_base)        == 10 * sizeof(sot_word_t));
compile_time_assert(gs_base_correct_position, offsetof(sot_UserContext, gs_base)        == 11 * sizeof(sot_word_t));

