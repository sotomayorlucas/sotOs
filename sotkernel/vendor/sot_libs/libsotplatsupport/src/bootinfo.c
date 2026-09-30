/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotapi/sotapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <utils/util.h>
#include <sotruntime.h>

sot_BootInfo *platsupport_get_bootinfo(void)
{
    /* bootinfo was set as an environment variable in _sot_start */
    sot_BootInfo *bootinfo = sotruntime_bootinfo();
    if (!bootinfo) {
        ZF_LOGE("Attempted %s in an environment without bootinfo.", __FUNCTION__);
        return NULL;
    }
    return bootinfo;
}

sot_cap_t sotps_get_sot_CapInitThreadTCB(void)
{
    return sot_CapInitThreadTCB;
}
