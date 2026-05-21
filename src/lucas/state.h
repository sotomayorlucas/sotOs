/*
 * sotOs · LUCAS companion state.
 *
 * One instance per Linux client. Holds caps to the client (TCB / vspace /
 * fault EP) and Linux process state mirrored from the client's perspective.
 *
 * No malloc · all bounded (LUCAS_MAX_FDS, etc).
 */

#ifndef SOTOS_LUCAS_STATE_H
#define SOTOS_LUCAS_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vspace/vspace.h>
#include <simple/simple.h>
#include <allocman/allocman.h>
#include <sel4utils/vspace.h>

#define LUCAS_MAX_FDS         16
#define LUCAS_PATH_MAX        256
#define LUCAS_INITIAL_STACK   (64 * 1024)
#define LUCAS_DEFAULT_BRK     (16 * 1024)   /* initial heap allowance */
#define LUCAS_MMAP_BASE       0x40000000UL  /* where MAP_ANONYMOUS lives */

typedef struct lucas_state {
    /* Companion's own seL4 environment */
    simple_t              simple;
    vka_t                 vka;
    allocman_t           *allocman;
    seL4_BootInfo        *boot_info;
    vspace_t              own_vspace;
    sel4utils_alloc_data_t own_vspace_data;

    /* Client's caps and address space */
    seL4_CPtr   client_tcb;
    seL4_CPtr   client_vspace;
    seL4_CPtr   client_cnode;
    seL4_CPtr   fault_ep;
    seL4_CPtr   client_ipc_buffer_frame;
    vspace_t    client_vspace_abs;
    sel4utils_alloc_data_t client_vspace_data;

    /* Linux process state */
    uintptr_t   entry_point;        /* RIP at start */
    uintptr_t   stack_top;          /* RSP at start */
    uintptr_t   brk_base;
    uintptr_t   brk_top;
    uintptr_t   mmap_high_water;
    int         fd_table[LUCAS_MAX_FDS];   /* 0=closed; <0=fake_fs entry; 1=stdout, 2=stderr (sentinel) */

    int         fake_pid;
    int         exited;
    int         exit_code;
} lucas_state_t;

#endif /* SOTOS_LUCAS_STATE_H */
