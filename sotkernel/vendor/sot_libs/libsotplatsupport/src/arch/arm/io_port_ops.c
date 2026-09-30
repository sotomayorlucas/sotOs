/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotapi/sotapi.h>
#include <platsupport/io.h>
#include <sotplatsupport/io.h>
#include <sotplatsupport/arch/io.h>
#include <utils/util.h>

int sotplatsupport_new_arch_ops(UNUSED ps_io_ops_t *ops, UNUSED simple_t *simple, UNUSED vka_t *vka)
{
    return 0;
}

