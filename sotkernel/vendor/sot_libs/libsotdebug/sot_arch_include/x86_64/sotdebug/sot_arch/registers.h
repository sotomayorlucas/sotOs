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
    "rip",
    "rsp",
    "rflags",
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rsi",
    "rdi",
    "rbp",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
    "fs_base",
    "gs_base",
};
compile_time_assert(register_names_correct_size, sizeof(register_names) == sizeof(sot_UserContext));

/* assert that register_names correspond to sot_UserContext */
compile_time_assert(eip_correct_position, offsetof(sot_UserContext, rip)           == 0);
compile_time_assert(esp_correct_position, offsetof(sot_UserContext, rsp)           == 1 *  sizeof(sot_word_t));
compile_time_assert(eflags_correct_position, offsetof(sot_UserContext, rflags)     == 2 *  sizeof(sot_word_t));
compile_time_assert(eax_correct_position, offsetof(sot_UserContext, rax)           == 3 *  sizeof(sot_word_t));
compile_time_assert(ebx_correct_position, offsetof(sot_UserContext, rbx)           == 4 *  sizeof(sot_word_t));
compile_time_assert(ecx_correct_position, offsetof(sot_UserContext, rcx)           == 5 *  sizeof(sot_word_t));
compile_time_assert(edx_correct_position, offsetof(sot_UserContext, rdx)           == 6 *  sizeof(sot_word_t));
compile_time_assert(esi_correct_position, offsetof(sot_UserContext, rsi)           == 7 * sizeof(sot_word_t));
compile_time_assert(edi_correct_position, offsetof(sot_UserContext, rdi)           == 8 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, rbp)           == 9 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r8)            == 10 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r9)            == 11 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r10)           == 12 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r11)           == 13 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r12)           == 14 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r13)           == 15 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r14)           == 16 * sizeof(sot_word_t));
compile_time_assert(ebp_correct_position, offsetof(sot_UserContext, r15)           == 17 * sizeof(sot_word_t));
compile_time_assert(fs_base_correct_position, offsetof(sot_UserContext, fs_base)   == 18 * sizeof(sot_word_t));
compile_time_assert(gs_base_correct_position, offsetof(sot_UserContext, gs_base)   == 19 * sizeof(sot_word_t));
