/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#ifdef CONFIG_VTX
typedef enum kernel_fault_context {
    /*
     * When performing a sot_SysVMEnter seL4 expects certain guest state to be
     * placed in the message registers. These defines indicates which MRs hold
     * which values. Whenever a VMEnter returns seL4 will also fill these registers
     * with the corresponding guest state
     */
    SOT_VMENTER_CALL_EIP_MR,
    SOT_VMENTER_CALL_CONTROL_PPC_MR,
    SOT_VMENTER_CALL_INTERRUPT_INFO_MR,

    /*
     * In addition to the above message registers, if a VMEnter results in
     * a fault the following constants describe the contents of the message
     * registers that contain fault specific information
     */
    SOT_VMENTER_FAULT_REASON_MR,
    SOT_VMENTER_FAULT_QUALIFICATION_MR,
    SOT_VMENTER_FAULT_INSTRUCTION_LEN_MR,
    SOT_VMENTER_FAULT_GUEST_PHYSICAL_MR,
    SOT_VMENTER_FAULT_RFLAGS_MR,
    SOT_VMENTER_FAULT_GUEST_INT_MR,
    SOT_VMENTER_FAULT_CR3_MR,
    SOT_VMENTER_FAULT_EAX,
    SOT_VMENTER_FAULT_EBX,
    SOT_VMENTER_FAULT_ECX,
    SOT_VMENTER_FAULT_EDX,
    SOT_VMENTER_FAULT_ESI,
    SOT_VMENTER_FAULT_EDI,
    SOT_VMENTER_FAULT_EBP,
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
    SOT_VMENTER_FAULT_R8,
    SOT_VMENTER_FAULT_R9,
    SOT_VMENTER_FAULT_R10,
    SOT_VMENTER_FAULT_R11,
    SOT_VMENTER_FAULT_R12,
    SOT_VMENTER_FAULT_R13,
    SOT_VMENTER_FAULT_R14,
    SOT_VMENTER_FAULT_R15,
#endif
    SOT_VMENTER_NUM_FAULT_MSGS,
} kernel_fault_context_t;
#endif
/*
 * After performing a sot_SysVMEnter the msgInfo register is set to indicate
 * whether a return back to this thread happened due to a fault in the associated
 * VCPU, or a notification was received on the bound notification object.
 * If using the sot_VMEnter wrapper function, then this is the return value
 *
 * In the case of a notification the badge register is the received notification
 * and the message registers are set in the same format as we passed them to
 * sot_SysVMEnter
 *
 * If a fault is returned then the badge register is empty and the message
 * format is a combination of the format we passed to sot_SysVMEnter with
 * additional registers described with the SOT_VMENTER_FAULT_ constants
 */
#define SOT_VMENTER_RESULT_FAULT 1
#define SOT_VMENTER_RESULT_NOTIF 0

/*
 * Constants describing the number of message registers returned by the
 * kernel for each of the return cases of VMEnter
 */
#define SOT_VMENTER_RESULT_FAULT_LEN SOT_VMENTER_NUM_FAULT_MSGS
#define SOT_VMENTER_RESULT_NOTIF_LEN 3

