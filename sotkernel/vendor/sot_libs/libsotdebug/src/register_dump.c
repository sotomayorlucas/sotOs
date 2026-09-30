/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotapi/sotapi.h>
#include <sotdebug/register_dump.h>

#include <stdbool.h>
#include <stdio.h>
#include <utils/zf_log.h>

void sotdebug_dump_registers(sot_cap_t tcb)
{
    sotdebug_dump_registers_prefix(tcb, "");
}

void sotdebug_dump_registers_prefix(sot_cap_t tcb, char *prefix)
{
    sot_UserContext context; /* basically an array of sot_word_t */
    const int num_regs = sizeof(context) / sizeof(sot_word_t);
    int error = sot_TCB_ReadRegisters(tcb, false, 0, num_regs, &context);
    if (error) {
        ZF_LOGE("Failed to read registers for tcb 0x%"SOT_PRIx_word", error %d",
                tcb, error);
        return;
    }

    printf("%sRegister dump:\n", prefix);
    for (unsigned int i = 0; i < num_regs; i++) {
        printf("%s%s:\t0x%"SOT_PRIx_word"\n",
               prefix, register_names[i], ((sot_word_t *)&context)[i]);
    }
}
