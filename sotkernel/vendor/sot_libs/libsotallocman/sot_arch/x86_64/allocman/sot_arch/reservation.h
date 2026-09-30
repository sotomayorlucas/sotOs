/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <allocman/allocman.h>

static inline void allocman_sot_arch_configure_reservations(allocman_t *alloc) {
    allocman_configure_utspace_reserve(alloc, (struct allocman_utspace_chunk) {vka_get_object_size(sot_X86_PageDirectoryObject, 0), sot_X86_PageDirectoryObject, 1});
    allocman_configure_utspace_reserve(alloc, (struct allocman_utspace_chunk) {vka_get_object_size(sot_X86_PDPTObject, 0), sot_X86_PDPTObject, 1});
}

