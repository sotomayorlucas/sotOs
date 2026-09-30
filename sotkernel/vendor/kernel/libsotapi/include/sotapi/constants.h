/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#ifndef __ASSEMBLER__

#ifdef CONFIG_HARDWARE_DEBUG_API
/* API arg values for breakpoint API, "type" arguments. */
typedef enum {
    sot_DataBreakpoint = 0,
    sot_InstructionBreakpoint,
    sot_SingleStep,
    sot_SoftwareBreakRequest,
    SOT_FORCE_LONG_ENUM(sot_BreakpointType)
} sot_BreakpointType;

/* API arg values for breakpoint API, "access" arguments. */
typedef enum {
    sot_BreakOnRead = 0,
    sot_BreakOnWrite,
    sot_BreakOnReadWrite,
    sot_MaxBreakpointAccess,
    SOT_FORCE_LONG_ENUM(sot_BreakpointAccess)
} sot_BreakpointAccess;

/* Format of a debug-exception message. */
typedef enum {
    sot_DebugException_FaultIP,
    sot_DebugException_ExceptionReason,
    sot_DebugException_TriggerAddress,
    sot_DebugException_BreakpointNumber,
    sot_DebugException_Length,
    SOT_FORCE_LONG_ENUM(sot_DebugException_Msg)
} sot_DebugException_Msg;
#endif

enum priorityConstants {
    sot_InvalidPrio = -1,
    sot_MinPrio = 0,
    sot_MaxPrio = CONFIG_NUM_PRIORITIES - 1
};

/* sot_MessageInfo_t defined in api/shared_types.bf */

enum sot_MsgLimits {
    sot_MsgLengthBits = 7,
    sot_MsgExtraCapBits = 2,
    sot_MsgMaxLength = 120
};

#define sot_MsgMaxExtraCaps (LIBSOT_BIT(sot_MsgExtraCapBits)-1)

/* sot_CapRights_t defined in shared_types_*.bf */
#define sot_CapRightsBits 4

typedef enum {
    sot_NoFailure = 0,
    sot_InvalidRoot,
    sot_MissingCapability,
    sot_DepthMismatch,
    sot_GuardMismatch,
    SOT_FORCE_LONG_ENUM(sot_LookupFailureType),
} sot_LookupFailureType;

/* Flags to be used with sot_TCB_Set_Flags */
typedef enum {
    sot_TCBFlag_NoFlag = 0x0,
    sot_TCBFlag_fpuDisabled = 0x1,
    sot_TCBFlag_linuxABI = 0x2,   /* sotOs ADR-006: route ALL of this thread's syscalls to
                                    * UnknownSyscall (Linux-ABI sandbox; avoids the rdx==seL4-
                                    * selector collision, e.g. poll(timeout=-1) → rdx=-1). */
    sot_TCBFlag_compat32 = 0x4,   /* sotOs daVE Hito 7 (WoW64): run this thread in x86-64
                                    * COMPATIBILITY mode (CS = SEL_CS_3_32, L=0/D=1) instead
                                    * of 64-bit mode.  The kernel also forces the iretq return
                                    * path for it: sysretq hardwires the 64-bit CS from
                                    * IA32_STAR and would silently put the thread back into
                                    * 64-bit mode on its next return. */

    SOT_FORCE_LONG_ENUM(sot_TCBFlag),
    sot_TCBFlag_MASK = sot_TCBFlag_NoFlag
#ifdef CONFIG_HAVE_FPU
                        | sot_TCBFlag_fpuDisabled
#endif
                        | sot_TCBFlag_linuxABI
                        | sot_TCBFlag_compat32
} sot_TCBFlag;

#endif /* !__ASSEMBLER__ */

#ifdef CONFIG_KERNEL_MCS
/* Minimum size of a scheduling context (2^{n} bytes) */
#define sot_MinSchedContextBits 7
#ifndef __ASSEMBLER__
/* The size of a scheduling context, including the minimum 2 refills, excluding
   any extra refills (= 10 words, 2 tick_t, 2 refills (= 2 tick_t each)) */
#define sot_CoreSchedContextBytes (10 * sizeof(sot_word_t) + (6 * 8))
/* the size of a single extra refill */
#define sot_RefillSizeBytes (2 * 8)
SOT_COMPILE_ASSERT(MinSchedContextBits_min_1, sot_MinSchedContextBits > 1)
SOT_COMPILE_ASSERT(MinSchedContextBits_sufficient,
                    sot_CoreSchedContextBytes <= LIBSOT_BIT(sot_MinSchedContextBits))
SOT_COMPILE_ASSERT(MinSchedContextBits_necessary,
                    sot_CoreSchedContextBytes > LIBSOT_BIT(sot_MinSchedContextBits - 1))

/*
 * @brief Calculate the max extra refills a scheduling context can contain for a specific size.
 *
 * @param  size of the schedulding context. Must be >= sot_MinSchedContextBits
 * @return the max number of extra refills that can be passed to sot_SchedControl_Configure for
 *         this scheduling context
 */
static inline sot_word_t sot_MaxExtraRefills(sot_word_t size)
{
    return (LIBSOT_BIT(size) -  sot_CoreSchedContextBytes) / sot_RefillSizeBytes;
}

/* Flags to be used with sot_SchedControl_ConfigureFlags */
typedef enum {
    sot_SchedContext_NoFlag = 0x0,
    sot_SchedContext_Sporadic = 0x1,
    SOT_FORCE_LONG_ENUM(sot_SchedContextFlag),
} sot_SchedContextFlag;

#endif /* !__ASSEMBLER__ */
#endif /* CONFIG_KERNEL_MCS */

#ifdef CONFIG_KERNEL_INVOCATION_REPORT_ERROR_IPC
#define DEBUG_MESSAGE_START 6
#define DEBUG_MESSAGE_MAXLEN 50
#endif
