/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* This file provides backwards compatible API wrappers for seemlessly switching between the MCS kernel
   and non-MCS kernel without too many #ifdefs and without confusing cscope and other analysis tools.

   Of course, if any of the new functionality of the MCS kernel is leveraged, the switch won't be
   seemless.
*/

#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <sotapi/sotapi.h>
#include <sotutils/sot_zf_logif.h>

#ifdef CONFIG_KERNEL_MCS
#define CONFIG_TIMER_TICK_MS CONFIG_BOOT_THREAD_TIME_SLICE
#else
#define CONFIG_BOOT_THREAD_TIME_SLICE CONFIG_TIMER_TICK_MS
#endif

static inline sot_MessageInfo_t api_wait(sot_CPtr ep, sot_Word *badge)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_Wait(ep, badge);
#else
    return sot_Recv(ep, badge);
#endif
}

static inline sot_MessageInfo_t api_recv(sot_CPtr ep, sot_Word *badge, UNUSED sot_CPtr reply)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_Recv(ep, badge, reply);
#else
    return sot_Recv(ep, badge);
#endif
}

static inline sot_MessageInfo_t api_nbrecv(sot_CPtr ep, sot_Word *badge, UNUSED sot_CPtr reply)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_NBRecv(ep, badge, reply);
#else
    return sot_NBRecv(ep, badge);
#endif
}

static inline void api_reply(UNUSED sot_CPtr reply, sot_MessageInfo_t msg)
{
#ifdef CONFIG_KERNEL_MCS
    sot_Send(reply, msg);
#else
    sot_Reply(msg);
#endif
}

static inline sot_MessageInfo_t api_reply_recv(sot_CPtr ep, sot_MessageInfo_t msg, sot_Word *badge,
                                                UNUSED sot_CPtr reply)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_ReplyRecv(ep, msg, badge, reply);
#else
    return sot_ReplyRecv(ep, msg, badge);
#endif
}

static inline sot_MessageInfo_t api_nbsend_recv(UNUSED sot_CPtr send, UNUSED sot_MessageInfo_t info,
                                                 UNUSED sot_CPtr recv, UNUSED sot_Word *badge,
                                                 UNUSED sot_CPtr reply)
{
    ZF_LOGF_IF(!config_set(CONFIG_KERNEL_MCS), "Not available on non MCS kernel");
#ifdef CONFIG_KERNEL_MCS
    return sot_NBSendRecv(send, info, recv, badge, reply);
#else
    return sot_MessageInfo_new(0, 0, 0, 0);
#endif
}

static inline sot_MessageInfo_t api_nbsend_wait(UNUSED sot_CPtr send, UNUSED sot_MessageInfo_t info,
                                                 UNUSED sot_CPtr recv, UNUSED sot_Word *badge)
{
    ZF_LOGF_IF(!config_set(CONFIG_KERNEL_MCS), "Not available on non MCS kernel");
#ifdef CONFIG_KERNEL_MCS
    return sot_NBSendWait(send, info, recv, badge);
#else
    return sot_MessageInfo_new(0, 0, 0, 0);
#endif
}

static inline sot_Error api_tcb_configure(sot_CPtr tcb, sot_CPtr ep, UNUSED sot_CPtr timeout_ep,
                                           UNUSED sot_CPtr sc, sot_CPtr cspace,
                                           sot_Word cdata, sot_CPtr vspace, sot_Word vdata,
                                           sot_Word ipc_buffer_addr, sot_CPtr ipc_buffer_cap)
{
#ifdef CONFIG_KERNEL_MCS
    sot_Error error = sot_TCB_SetSpace(tcb, ep, cspace, cdata, vspace, vdata);
    if (!error) {
        error = sot_TCB_SetIPCBuffer(tcb, ipc_buffer_addr, ipc_buffer_cap);
    }
    if (!error) {
        error = sot_TCB_SetTimeoutEndpoint(tcb, timeout_ep);
    }
    if (!error && sc != sot_CapNull) {
        error = sot_SchedContext_Bind(sc, tcb);
    }
    return error;
#else
    return sot_TCB_Configure(tcb, ep, cspace, cdata, vspace, vdata,
                              ipc_buffer_addr, ipc_buffer_cap);
#endif
}

static inline sot_Error api_tcb_set_sched_params(sot_CPtr tcb, sot_CPtr auth, sot_Word prio,
                                                  sot_Word mcp, UNUSED sot_CPtr sc, UNUSED sot_CPtr ep)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_TCB_SetSchedParams(tcb, auth, mcp, prio, sc, ep);
#else
    return sot_TCB_SetSchedParams(tcb, auth, mcp, prio);
#endif

}

static inline sot_Error api_tcb_set_space(sot_CPtr tcb, sot_CPtr ep,
                                           sot_CPtr cspace,
                                           sot_Word cdata, sot_CPtr vspace, sot_Word vdata)
{
    return sot_TCB_SetSpace(tcb, ep, cspace, cdata, vspace, vdata);
}

static inline sot_Error api_sc_bind(UNUSED sot_CPtr sc, UNUSED sot_CPtr tcb)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        return (sot_Error) - ENOSYS;
    }
#ifdef CONFIG_KERNEL_MCS
    return sot_SchedContext_Bind(sc, tcb);
#endif
}

static inline sot_Error api_sc_unbind_object(UNUSED sot_CPtr sc, UNUSED sot_CPtr tcb)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        return (sot_Error) - ENOSYS;
    }
#ifdef CONFIG_KERNEL_MCS
    return sot_SchedContext_UnbindObject(sc, tcb);
#endif
}

static inline sot_Error api_sc_unbind(UNUSED sot_CPtr sc)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        return (sot_Error) - ENOSYS;
    }
#ifdef CONFIG_KERNEL_MCS
    return sot_SchedContext_Unbind(sc);
#endif
}

static inline sot_SchedContext_Consumed_t api_sc_consumed(UNUSED sot_CPtr sc)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        return (sot_SchedContext_Consumed_t) {
            .error = (sot_Error) - ENOSYS
        };
    }
#ifdef CONFIG_KERNEL_MCS
    return sot_SchedContext_Consumed(sc);
#endif
}

static inline sot_Error api_sched_ctrl_configure(UNUSED sot_CPtr sched_ctrl, UNUSED sot_CPtr sc,
                                                  UNUSED sot_Time budget, UNUSED sot_Time period,
                                                  UNUSED sot_Word refills, UNUSED sot_Word badge)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        return (sot_Error) - ENOSYS;
    }
#ifdef CONFIG_KERNEL_MCS
    return sot_SchedControl_Configure(sched_ctrl, sc, budget, period, refills, badge);
#endif
}
