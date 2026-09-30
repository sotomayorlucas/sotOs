/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>
#include <sotutils/gen_config.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sotapi/sotapi.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vspace/vspace.h>
#include <sotruntime.h>
#include <sotutils/api.h>
#include <sotutils/mapping.h>
#include <sotutils/thread.h>
#include <sotutils/util.h>
#include <sotutils/arch/util.h>
#include <sotutils/helpers.h>
#include <utils/stack.h>


int sotutils_configure_thread(vka_t *vka, vspace_t *parent, vspace_t *alloc, sot_cap_t fault_endpoint,
                               sot_CNode cspace, sot_word_t cspace_root_data, sotutils_thread_t *res)
{

    sotutils_thread_config_t config = {0};
    config = thread_config_fault_endpoint(config, fault_endpoint);
    config = thread_config_cspace(config, cspace, cspace_root_data);
    config = thread_config_create_reply(config);
    return sotutils_configure_thread_config(vka, parent, alloc, config, res);
}

int sotutils_configure_thread_config(vka_t *vka, vspace_t *parent, vspace_t *alloc,
                                      sotutils_thread_config_t config, sotutils_thread_t *res)
{
    memset(res, 0, sizeof(sotutils_thread_t));

    int error = vka_alloc_tcb(vka, &res->tcb);
    if (error == -1) {
        ZF_LOGE("vka_alloc tcb failed");
        sotutils_clean_up_thread(vka, alloc, res);
        return -1;
    }

    if (!config.no_ipc_buffer) {
        res->ipc_buffer_addr = (sot_word_t) vspace_new_ipc_buffer(alloc, &res->ipc_buffer);

        if (res->ipc_buffer_addr == 0) {
            ZF_LOGE("ipc buffer allocation failed");
            return -1;
        }
    }

    if (config_set(CONFIG_KERNEL_MCS) && config.create_reply) {
        if (vka_alloc_reply(vka, &res->reply)) {
            ZF_LOGE("Failed to allocate reply");
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }
        res->own_reply = true;
    } else {
        res->reply.cptr = config.reply;
    }

    if (config.sched_params.create_sc) {
        if (!config_set(CONFIG_KERNEL_MCS)) {
            ZF_LOGE("Cannot create a scheduling context on a non-RT kernel");
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }

        /* allocate a scheduling context */
        if (vka_alloc_sched_context(vka, &res->sched_context)) {
            ZF_LOGE("Failed to allocate sched context");
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }

        /* configure the scheduling context */
        if (config_set(CONFIG_KERNEL_MCS)) {
            error = api_sched_ctrl_configure(config.sched_params.sched_ctrl, res->sched_context.cptr,
                                             config.sched_params.budget, config.sched_params.period,
                                             config.sched_params.extra_refills, config.sched_params.badge);
        }
        if (error != sot_NoError) {
            ZF_LOGE("Failed to configure sched context");
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }
        res->own_sc = true;
    } else {
        res->sched_context.cptr = config.sched_params.sched_context;
    }
    sot_word_t null_cap_data = sot_NilData;
    error = api_tcb_configure(res->tcb.cptr, config.fault_endpoint,
                              sot_CapNull,
                              res->sched_context.cptr,
                              config.cspace,
                              config.cspace_root_data, vspace_get_root(alloc),
                              null_cap_data, res->ipc_buffer_addr, res->ipc_buffer);

    if (error != sot_NoError) {
        ZF_LOGE("TCB configure failed with seL4 error code %d", error);
        sotutils_clean_up_thread(vka, alloc, res);
        return -1;
    }

    /* only set the prio fields if the value is > 0. As we just allocated the
     * TCB above, the prio and mcp are already 0. */
    if (config.sched_params.mcp) {
        error = sot_TCB_SetMCPriority(res->tcb.cptr, config.sched_params.auth,
                                       config.sched_params.mcp);
        if (error) {
            ZF_LOGE("Failed to set mcpriority, %d", error);
            return -1;
        }
    }

    if (config.sched_params.priority) {
        error = sot_TCB_SetPriority(res->tcb.cptr, config.sched_params.auth,
                                     config.sched_params.priority);
        if (error) {
            ZF_LOGE("Failed to set priority, %d", error);
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }
    }

    if (config.custom_stack_size) {
        res->stack_size = config.stack_size;
    } else {
        res->stack_size = BYTES_TO_4K_PAGES(CONFIG_SOTUTILS_STACK_SIZE);
    }

    if (res->stack_size > 0) {
        res->stack_top = vspace_new_sized_stack(alloc, res->stack_size);

        if (res->stack_top == NULL) {
            ZF_LOGE("Stack allocation failed!");
            sotutils_clean_up_thread(vka, alloc, res);
            return -1;
        }

        res->initial_stack_pointer = res->stack_top;
    }

    return 0;
}

int sotutils_start_thread(sotutils_thread_t *thread, sotutils_thread_entry_fn entry_point,
                           void *arg0, void *arg1, int resume)
{
    sot_UserContext context = {0};
    size_t context_size = sizeof(sot_UserContext) / sizeof(sot_word_t);

    size_t tls_size = sotruntime_get_tls_size();
    /* make sure we're not going to use too much of the stack */
    if (tls_size > thread->stack_size * PAGE_SIZE_4K / 8) {
        ZF_LOGE("TLS would use more than 1/8th of the application stack %zu/%zu", tls_size, thread->stack_size);
        return -1;
    }
    uintptr_t tls_base = (uintptr_t)thread->initial_stack_pointer - tls_size;
    uintptr_t tp = (uintptr_t)sotruntime_write_tls_image((void *)tls_base);
    sot_IPCBuffer *ipc_buffer_addr = (void *)thread->ipc_buffer_addr;
    sotruntime_set_tls_variable(tp, __sot_ipc_buffer, ipc_buffer_addr);

    uintptr_t aligned_stack_pointer = ALIGN_DOWN(tls_base, STACK_CALL_ALIGNMENT);

    int error = sotutils_arch_init_local_context(entry_point, arg0, arg1,
                                                  (void *) thread->ipc_buffer_addr,
                                                  (void *) aligned_stack_pointer,
                                                  &context);
    if (error) {
        return error;
    }

    error = sot_TCB_WriteRegisters(thread->tcb.cptr, false, 0, context_size, &context);
    if (error) {
        return error;
    }

    error = sot_TCB_SetTLSBase(thread->tcb.cptr, tp);
    if (error) {
        return error;
    }

    if (resume) {
        return sot_TCB_Resume(thread->tcb.cptr);
    }
    return 0;
}

void sotutils_clean_up_thread(vka_t *vka, vspace_t *alloc, sotutils_thread_t *thread)
{
    if (thread->tcb.cptr != 0) {
        vka_free_object(vka, &thread->tcb);
    }

    if (thread->ipc_buffer_addr != 0) {
        vspace_free_ipc_buffer(alloc, (sot_word_t *) thread->ipc_buffer_addr);
    }

    if (thread->stack_top != 0) {
        vspace_free_sized_stack(alloc, thread->stack_top, thread->stack_size);
    }

    if (thread->own_sc && thread->sched_context.cptr != 0) {
        vka_free_object(vka, &thread->sched_context);
    }

    if (thread->own_reply && thread->reply.cptr != 0) {
        vka_free_object(vka, &thread->reply);
    }

    memset(thread, 0, sizeof(sotutils_thread_t));
}

void sotutils_print_fault_message(sot_MessageInfo_t tag, const char *thread_name)
{
    sot_Fault_t fault = sot_getFault(tag);

    switch (sot_Fault_get_sot_FaultType(fault)) {
    case sot_Fault_VMFault:
        assert(sot_MessageInfo_get_length(tag) == sot_VMFault_Length);
        printf("%sPagefault from [%s]: %s %s at PC: %p vaddr: %p, FSR %p%s\n",
               COLOR_ERROR,
               thread_name,
               sotutils_is_read_fault() ? "read" : "write",
               sot_Fault_VMFault_get_PrefetchFault(fault) ? "prefetch fault" : "fault",
               (void *)sot_Fault_VMFault_get_IP(fault),
               (void *)sot_Fault_VMFault_get_Addr(fault),
               (void *)sot_Fault_VMFault_get_FSR(fault),
               COLOR_NORMAL);
        break;

    case sot_Fault_UnknownSyscall:
        assert(sot_MessageInfo_get_length(tag) == sot_UnknownSyscall_Length);
        printf("%sBad syscall from [%s]: scno %"PRIuPTR" at PC: %p%s\n",
               COLOR_ERROR,
               thread_name,
               sot_Fault_UnknownSyscall_get_Syscall(fault),
               (void *) sot_Fault_UnknownSyscall_get_FaultIP(fault),
               COLOR_NORMAL
              );

        break;

    case sot_Fault_UserException:
        assert(sot_MessageInfo_get_length(tag) == sot_UserException_Length);
        printf("%sInvalid instruction from [%s] at PC: %p%s\n",
               COLOR_ERROR,
               thread_name,
               (void *)sot_Fault_UserException_get_FaultIP(fault),
               COLOR_NORMAL);
        break;

    case sot_Fault_CapFault:
        printf("%sCap fault from [%s] in phase %s\nPC = %p\nCPtr = %p%s\n",
               COLOR_ERROR, thread_name,
               sot_Fault_CapFault_get_InRecvPhase(fault) ? "receive" : "send",
               (void *) sot_Fault_CapFault_get_IP(fault),
               (void *) sot_Fault_CapFault_get_Addr(fault),
               COLOR_NORMAL);
        break;
#ifdef CONFIG_KERNEL_MCS
    case sot_Fault_Timeout:
        printf("Timeout fault from %s\n", thread_name);
        break;
#endif

    default:
        /* What? Why are we here? What just happened? */
        printf("Unknown fault from [%s]: %"PRIuPTR" (length = %"PRIuPTR")\n", thread_name, sot_MessageInfo_get_label(tag), sot_MessageInfo_get_length(tag));
        break;
    }
}

static int
fault_handler(char *name, sot_cap_t endpoint)
{
    sot_MessageInfo_t info;
    while (1) {
        /* sleep so other things can run */
        info = api_wait(endpoint, NULL);
        sotutils_print_fault_message(info, name);
    }
    return 0;
}

int
sotutils_start_fault_handler(sot_cap_t fault_endpoint, vka_t *vka, vspace_t *vspace,
                              sot_cap_t cspace, sot_word_t cap_data, char *name,
                              sotutils_thread_t *res)
{
    int error = sotutils_configure_thread(vka, vspace, vspace, 0, cspace,
                                           cap_data, res);

    if (error) {
        ZF_LOGE("Failed to configure fault handling thread\n");
        return -1;
    }

    return sotutils_start_thread(res, (sotutils_thread_entry_fn)fault_handler, name,
                                  (void *) fault_endpoint, 1);
}

int
sotutils_checkpoint_thread(sotutils_thread_t *thread, sotutils_checkpoint_t *checkpoint, bool suspend)
{
    assert(checkpoint != NULL);

    int error = sot_TCB_ReadRegisters(thread->tcb.cptr, suspend, 0, sizeof(sot_UserContext) / sizeof(sot_word_t),
            &checkpoint->regs);
    if (error) {
        ZF_LOGE("Failed to read registers of tcb while checkpointing\n");
        return error;
    }

    checkpoint->sp = sotutils_get_sp(checkpoint->regs);
#ifdef CONFIG_ARCH_X86_64
    if (config_set(CONFIG_SYSENTER)) {
        /* on x64, using sysenter, the kernel ABI expects rcx to be set to rsp,
         * and rdx to be set to the fault instruction. Simulate this behaviour here
         * before resuming. Note that this will only work for threads checkpointed
         * at sysenter, e.g. while in a system call (eg sot_Recv). */
        checkpoint->regs.rcx = checkpoint->regs.rsp;
        checkpoint->regs.rdx = checkpoint->regs.rip;
    } else if (config_set(CONFIG_SYSCALL)) {
        /* on x64, using syscall, when a thread is in the kernel,
         * sp is stored in rbx. So use rbx for stack calculations */
         checkpoint->sp = checkpoint->regs.rbx;
    }
#endif /* CONFIG_ARCH_X86_64 */

    size_t stack_size = (uintptr_t) thread->stack_top - checkpoint->sp;
    checkpoint->stack = malloc(stack_size);
    if (checkpoint->stack == NULL) {
        ZF_LOGE("Failed to malloc stack of size %zu\n", stack_size);
        return -1;
    }

    memcpy(checkpoint->stack, (void *) checkpoint->sp, stack_size);
    checkpoint->thread = thread;

    return error;
}

int
sotutils_checkpoint_restore(sotutils_checkpoint_t *checkpoint, bool free_memory, bool resume)
{
    assert(checkpoint != NULL);

    size_t stack_size = (uintptr_t) checkpoint->thread->stack_top - checkpoint->sp;
    memcpy((void *) checkpoint->sp, checkpoint->stack, stack_size);

    int error = sot_TCB_WriteRegisters(checkpoint->thread->tcb.cptr, resume, 0,
            sizeof(sot_UserContext) / sizeof (sot_word_t),
            &checkpoint->regs);
    if (error) {
        ZF_LOGE("Failed to restore registers of tcb while restoring checkpoint\n");
        return error;
    }

    if (free_memory) {
       sotutils_free_checkpoint(checkpoint);
    }

    return error;
}

void
sotutils_free_checkpoint(sotutils_checkpoint_t *checkpoint)
{
    free(checkpoint->stack);
}

int sotutils_set_sched_affinity(sotutils_thread_t *thread, sched_params_t params) {
#if CONFIG_MAX_NUM_NODES > 1
#ifdef CONFIG_KERNEL_MCS
    return api_sched_ctrl_configure(params.sched_ctrl, thread->sched_context.cptr, params.budget, params.period,
                                    params.extra_refills, params.badge);

#else
    return sot_TCB_SetAffinity(thread->tcb.cptr, params.core);
#endif
#else
    return -ENOSYS;
#endif
}
