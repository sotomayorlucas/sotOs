/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once
/**
 *
 * Builder functions for thread configs
 *
 */

#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <sotapi/types.h>
#include <simple/simple.h>
#include <sotutils/api.h>

/* Threads and processes use this struct as both need scheduling config parameters */
typedef struct sched_params {
    /* seL4 priority for the thread to be scheduled with. */
    uint8_t priority;
    /* seL4 maximum controlled priority for the thread. */
    uint8_t mcp;
    /* TCB to derive MCP from when setting priority/mcp (in future API) */
    sot_cap_t auth;
    /* true if sotutils should create an sc */
    bool create_sc;
    /* sotapi sched control cap for creating sc */
    sot_cap_t sched_ctrl;
    /* scheduling parameters */
    sot_Time period;
    sot_Time budget;
    sot_word_t extra_refills;
    sot_word_t badge;
    /* otherwise use this provided sc */
    sot_cap_t sched_context;
    /* affinity for this tcb. Must set sched_ctrl if CONFIG_RT */
    sot_word_t core;
} sched_params_t;

typedef struct sotutils_thread_config {
    /* fault_endpoint endpoint to set as the threads fault endpoint. Can be sot_CapNull. */
    sot_cap_t fault_endpoint;
    /* root of the cspace to start the thread in */
    sot_CNode cspace;
    /* data for cspace access */
    sot_word_t cspace_root_data;
    /* use a custom stack size? */
    bool custom_stack_size;
    /* custom stack size in 4k pages for this thread */
    sot_word_t stack_size;
    /* true if this thread should have no ipc buffer */
    bool no_ipc_buffer;
    /* scheduling parameters */
    sched_params_t sched_params;
    /* true if sotutils should create a reply */
    bool create_reply;
    /* otherwise provide one */
    sot_cap_t reply;
} sotutils_thread_config_t;

static inline sched_params_t sched_params_periodic(sched_params_t params, simple_t *simple, sot_word_t core,
                                                   sot_Time period_us,
                                                   sot_Time budget_us, sot_word_t extra_refills, sot_word_t badge)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        ZF_LOGW("Setting sched params on non-RT kernel will have no effect");
    }
    params.sched_ctrl = simple_get_sched_ctrl(simple, core);
    params.period = period_us;
    params.budget = budget_us;
    params.extra_refills = extra_refills;
    params.badge = badge;
    params.create_sc = true;
    return params;
}

static inline sched_params_t sched_params_round_robin(sched_params_t params, simple_t *simple, sot_word_t core,
                                                      sot_Time timeslice_us)
{
    return sched_params_periodic(params, simple, core, timeslice_us, timeslice_us, 0, 0);
}

static inline sched_params_t sched_params_core(sched_params_t params, sot_word_t core)
{
    if (!config_set(CONFIG_KERNEL_MCS)) {
        ZF_LOGW("Setting core on RT kernel will have no effect - sched ctrl required");
    }
    params.core = core;
    return params;
}

static inline sotutils_thread_config_t thread_config_create_reply(sotutils_thread_config_t config)
{
    config.create_reply = true;
    return config;
}

static inline sotutils_thread_config_t thread_config_reply(sotutils_thread_config_t config, sot_cap_t reply)
{
    config.create_reply = false;
    config.reply = reply;
    return config;
}

static inline sotutils_thread_config_t thread_config_sched_context(sotutils_thread_config_t config,
                                                                    sot_cap_t sched_context)
{
    config.sched_params.create_sc = false;
    config.sched_params.sched_context = sched_context;
    return config;
}

static inline sotutils_thread_config_t thread_config_cspace(sotutils_thread_config_t config, sot_cap_t cspace_root,
                                                             sot_word_t cspace_root_data)
{
    config.cspace = cspace_root;
    config.cspace_root_data = cspace_root_data;
    return config;
}

static inline sotutils_thread_config_t thread_config_auth(sotutils_thread_config_t config, sot_cap_t tcb)
{
    config.sched_params.auth = tcb;
    return config;
}

static inline sotutils_thread_config_t thread_config_new(simple_t *simple)
{
    sotutils_thread_config_t config = {0};
    sot_word_t data = api_make_guard_skip_word(sot_WordBits - simple_get_cnode_size_bits(simple));
    config = thread_config_auth(config, simple_get_tcb(simple));
    return thread_config_cspace(config, simple_get_cnode(simple), data);
}

static inline sotutils_thread_config_t thread_config_priority(sotutils_thread_config_t config, uint8_t priority)
{
    config.sched_params.priority = priority;
    return config;
}

static inline sotutils_thread_config_t thread_config_mcp(sotutils_thread_config_t config, uint8_t mcp)
{
    config.sched_params.mcp = mcp;
    return config;
}

static inline sotutils_thread_config_t thread_config_stack_size(sotutils_thread_config_t config, sot_word_t size)
{
    config.stack_size = size;
    config.custom_stack_size = true;
    return config;
}

static inline sotutils_thread_config_t thread_config_no_ipc_buffer(sotutils_thread_config_t config)
{
    config.no_ipc_buffer = true;
    return config;
}

static inline sotutils_thread_config_t thread_config_fault_endpoint(sotutils_thread_config_t config,
                                                                     sot_cap_t fault_ep)
{
    config.fault_endpoint = fault_ep;
    return config;
}

static inline sotutils_thread_config_t thread_config_default(simple_t *simple, sot_cap_t cnode, sot_word_t data,
                                                              sot_cap_t fault_ep, uint8_t prio)
{
    sotutils_thread_config_t config = thread_config_new(simple);
    config = thread_config_cspace(config, cnode, data);
    config = thread_config_fault_endpoint(config, fault_ep);
    config = thread_config_priority(config, prio);
    if (config_set(CONFIG_KERNEL_MCS)) {
        /* sot_Time measures time in us, the config parameter uses ms. */
        sot_Time timeslice_us = CONFIG_BOOT_THREAD_TIME_SLICE * US_IN_MS;
        config.sched_params = sched_params_round_robin(config.sched_params, simple, 0, timeslice_us);
    }
    config = thread_config_create_reply(config);
    return config;
}
