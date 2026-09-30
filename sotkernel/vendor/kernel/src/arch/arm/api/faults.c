/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <config.h>
#include <types.h>
#include <object.h>
#include <kernel/vspace.h>
#include <api/faults.h>
#include <api/syscall.h>

bool_t Arch_handleFaultReply(tcb_t *receiver, tcb_t *sender, word_t faultType)
{
    switch (faultType) {
    case sot_Fault_VMFault:
        return true;

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
    case sot_Fault_VGICMaintenance:
        return true;
    case sot_Fault_VCPUFault:
        return true;
    case sot_Fault_VPPIEvent:
        return true;
#endif
    default:
        fail("Invalid fault");
    }
}

word_t Arch_setMRs_fault(tcb_t *sender, tcb_t *receiver, word_t *receiveIPCBuffer, word_t faultType)
{
    switch (faultType) {
    case sot_Fault_VMFault: {
        setMR(receiver, receiveIPCBuffer, sot_VMFault_IP, getRestartPC(sender));
        setMR(receiver, receiveIPCBuffer, sot_VMFault_Addr,
              sot_Fault_VMFault_get_address(sender->tcbFault));
        setMR(receiver, receiveIPCBuffer, sot_VMFault_PrefetchFault,
              sot_Fault_VMFault_get_instructionFault(sender->tcbFault));
        return setMR(receiver, receiveIPCBuffer, sot_VMFault_FSR,
                     sot_Fault_VMFault_get_FSR(sender->tcbFault));
    }

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
    case sot_Fault_VGICMaintenance:
        if (sot_Fault_VGICMaintenance_get_idxValid(sender->tcbFault)) {
            return setMR(receiver, receiveIPCBuffer, sot_VGICMaintenance_IDX,
                         sot_Fault_VGICMaintenance_get_idx(sender->tcbFault));
        } else {
            return setMR(receiver, receiveIPCBuffer, sot_VGICMaintenance_IDX, -1);
        }
    case sot_Fault_VCPUFault:
        return setMR(receiver, receiveIPCBuffer, sot_VCPUFault_HSR, sot_Fault_VCPUFault_get_hsr(sender->tcbFault));
    case sot_Fault_VPPIEvent:
        return setMR(receiver, receiveIPCBuffer, sot_VPPIEvent_IRQ, sot_Fault_VPPIEvent_get_irq_w(sender->tcbFault));
#endif

    default:
        fail("Invalid fault");
    }
}
