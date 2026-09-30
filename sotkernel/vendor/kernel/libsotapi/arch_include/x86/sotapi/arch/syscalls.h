/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/functions.h>
#include <sotapi/sot_arch/syscalls.h>
#include <sotapi/types.h>

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Poll(sot_cap_t src, sot_word_t *sender)
{
    return sot_NBWait(src, sender);
}
#else /* CONFIG_KERNEL_MCS */
LIBSOT_INLINE_FUNC void sot_Wait(sot_cap_t src, sot_word_t *sender)
{
    sot_Recv(src, sender);
}
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Poll(sot_cap_t src, sot_word_t *sender)
{
    return sot_NBRecv(src, sender);
}
#endif /* !CONFIG_KERNEL_MCS */
