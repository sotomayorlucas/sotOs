/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/simple_types.h>
#include <sotapi/macros.h>
#include <sotapi/arch/types.h>
#include <sotapi/sot_arch/types.h>
#include <sotapi/sot_arch/types_gen.h>
#include <sotapi/syscall.h>
#include <sotapi/objecttype.h>
#include <sotapi/sot_arch/objecttype.h>
#include <sotapi/arch/objecttype.h>
#include <sotapi/errors.h>
#include <sotapi/constants.h>
#include <sotapi/shared_types_gen.h>
#include <sotapi/shared_types.h>
#include <sotapi/mode/types.h>

#ifdef CONFIG_RETYPE_FAN_OUT_LIMIT
#  define sot_UntypedRetypeMaxObjects CONFIG_RETYPE_FAN_OUT_LIMIT
#else
#  define sot_UntypedRetypeMaxObjects 256
#endif

typedef sot_Word sot_NodeId;
typedef sot_Word sot_PAddr;
typedef sot_Word sot_Domain;

typedef sot_CPtr sot_CNode;
typedef sot_CPtr sot_IRQHandler;
typedef sot_CPtr sot_IRQControl;
typedef sot_CPtr sot_TCB;
typedef sot_CPtr sot_Untyped;
typedef sot_CPtr sot_DomainSet;
typedef sot_CPtr sot_SchedContext;
typedef sot_CPtr sot_SchedControl;

typedef sot_Uint64 sot_Time;

#define sot_NilData 0

#include <sotapi/arch/constants.h>
