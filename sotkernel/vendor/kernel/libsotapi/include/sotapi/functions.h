/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/types.h>
#include <sotapi/syscalls.h>

extern LIBSOT_THREAD_LOCAL sot_IPCBuffer *__sot_ipc_buffer;

#ifdef CONFIG_KERNEL_INVOCATION_REPORT_ERROR_IPC
extern LIBSOT_THREAD_LOCAL char __sot_print_error;

LIBSOT_INLINE_FUNC char *sot_GetDebugError(void)
{
    return (char *)(__sot_ipc_buffer->msg + DEBUG_MESSAGE_START);
}

LIBSOT_INLINE_FUNC void sot_SetPrintError(char print_error)
{
    __sot_print_error = print_error;
    return;
}

LIBSOT_INLINE_FUNC char sot_CanPrintError(void)
{
    return __sot_print_error;
}
#endif

LIBSOT_INLINE_FUNC void sot_SetIPCBuffer(sot_IPCBuffer *ipc_buffer)
{
    __sot_ipc_buffer = ipc_buffer;
    return;
}

LIBSOT_INLINE_FUNC sot_IPCBuffer *sot_GetIPCBuffer(void)
{
    return __sot_ipc_buffer;
}

LIBSOT_INLINE_FUNC sot_word_t sot_GetMR(int i)
{
    return sot_GetIPCBuffer()->msg[i];
}

LIBSOT_INLINE_FUNC void sot_SetMR(int i, sot_word_t mr)
{
    sot_GetIPCBuffer()->msg[i] = mr;
}

LIBSOT_INLINE_FUNC sot_word_t sot_GetUserData(void)
{
    return sot_GetIPCBuffer()->userData;
}

LIBSOT_INLINE_FUNC void sot_SetUserData(sot_word_t data)
{
    sot_GetIPCBuffer()->userData = data;
}

LIBSOT_INLINE_FUNC sot_word_t sot_GetBadge(int i)
{
    return sot_GetIPCBuffer()->caps_or_badges[i];
}

LIBSOT_INLINE_FUNC sot_cap_t sot_GetCap(int i)
{
    return (sot_cap_t)sot_GetIPCBuffer()->caps_or_badges[i];
}

LIBSOT_INLINE_FUNC void sot_SetCap(int i, sot_cap_t cptr)
{
    sot_GetIPCBuffer()->caps_or_badges[i] = (sot_word_t)cptr;
}

LIBSOT_INLINE_FUNC void sot_GetCapReceivePath(sot_cap_t *receiveCNode, sot_cap_t *receiveIndex,
                                                sot_word_t *receiveDepth)
{
    sot_IPCBuffer *ipcbuffer = sot_GetIPCBuffer();
    if (receiveCNode != (void *)0) {
        *receiveCNode = ipcbuffer->receiveCNode;
    }

    if (receiveIndex != (void *)0) {
        *receiveIndex = ipcbuffer->receiveIndex;
    }

    if (receiveDepth != (void *)0) {
        *receiveDepth = ipcbuffer->receiveDepth;
    }
}

LIBSOT_INLINE_FUNC void sot_SetCapReceivePath(sot_cap_t receiveCNode, sot_cap_t receiveIndex, sot_word_t receiveDepth)
{
    sot_IPCBuffer *ipcbuffer = sot_GetIPCBuffer();
    ipcbuffer->receiveCNode = receiveCNode;
    ipcbuffer->receiveIndex = receiveIndex;
    ipcbuffer->receiveDepth = receiveDepth;
}

