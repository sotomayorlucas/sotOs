/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotapi/sotapi.h>
#include <platsupport/timer.h>
#include <platsupport/ltimer.h>
#include <sotutils/util.h>
#include <sotutils/time_server/client.h>
#include <utils/util.h>

typedef struct {
    sot_cap_t ep;
    sot_word_t label;
} client_ltimer_t;

static int client_get_time(void *data, uint64_t *time)
{
    client_ltimer_t *ltimer = data;
    sot_MessageInfo_t info = sot_MessageInfo_new(ltimer->label, 0, 0, 1);
    sot_SetMR(0, GET_TIME);
    sot_Call(ltimer->ep, info);
    *time = sotutils_64_get_mr(1);
    return sot_GetMR(0);
}

static int client_set_timeout(void *data, uint64_t ns, timeout_type_t type)
{
    client_ltimer_t *ltimer = data;
    sot_MessageInfo_t info = sot_MessageInfo_new(ltimer->label, 0, 0, 2 + SOTUTILS_64_WORDS);
    sot_SetMR(0, SET_TIMEOUT);
    sot_SetMR(1, type);
    sotutils_64_set_mr(2, ns);
    info = sot_Call(ltimer->ep, info);
    return sot_GetMR(0);
}

int sotutils_rpc_ltimer_init(ltimer_t *ltimer, ps_io_ops_t ops, sot_cap_t ep, sot_word_t label)
{
    ltimer->get_time = client_get_time;
    ltimer->set_timeout = client_set_timeout;

    int error = ps_calloc(&ops.malloc_ops, 1, sizeof(client_ltimer_t), &ltimer->data);
    if (error) {
        return error;
    }
    assert(ltimer->data != NULL);
    client_ltimer_t *client_ltimer = ltimer->data;
    client_ltimer->ep = ep;
    client_ltimer->label = label;

    /* success! */
    return 0;
}
