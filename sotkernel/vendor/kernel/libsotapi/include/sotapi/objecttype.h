/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once
typedef enum api_object {
    sot_UntypedObject,
    sot_TCBObject,
    sot_EndpointObject,
    sot_NotificationObject,
    sot_CapTableObject,
#ifdef CONFIG_KERNEL_MCS
    sot_SchedContextObject,
    sot_ReplyObject,
#endif
    sot_NonArchObjectTypeCount,
} sot_ObjectType;

__attribute__((deprecated("use sot_NotificationObject"))) static const sot_ObjectType sot_AsyncEndpointObject =
    sot_NotificationObject;

typedef sot_word_t api_object_t;

