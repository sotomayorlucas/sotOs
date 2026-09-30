/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotapi/sotapi.h>

#ifdef CONFIG_KERNEL_INVOCATION_REPORT_ERROR_IPC
LIBSOT_THREAD_LOCAL char __sot_print_error = CONFIG_LIB_SOT_PRINT_INVOCATION_ERRORS;
#endif

/** Userland per-thread IPC buffer address **/
LIBSOT_THREAD_LOCAL sot_IPCBuffer *__sot_ipc_buffer;

/** Consider moving bootinfo into libsot_startup */
sot_BootInfo *bootinfo;

/** Consider moving sot_InitBootInfo into libsot_startup */
void sot_InitBootInfo(sot_BootInfo *bi)
{
    bootinfo = bi;
}

sot_BootInfo *sot_GetBootInfo()
{
    return bootinfo;
}
