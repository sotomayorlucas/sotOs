/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotapi/sotapi.h>
#include <sotruntime.h>
#include <sotruntime/start.h>

void __sotruntime_start_main(
    int (*main)(),
    unsigned long argc,
    char const *const *argv,
    char const *const *envp,
    auxv_t const auxv[]
)
{
    __sotruntime_load_env(argc, argv, envp, auxv);

    sotruntime_exit(main(argc, argv, envp));
}
