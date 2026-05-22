/*
 * sotOs · LUCAS L1 state.
 *
 * One instance per Linux client. Holds caps to the client (TCB / vspace /
 * fault EP) and Linux process state. For L1, the seL4 environment (vka,
 * vspace, simple) is borrowed from the root task; the L3 refactor that
 * extracts LUCAS into its own process will let it own its environment.
 *
 * No malloc · all bounded (LUCAS_MAX_FDS, etc).
 */

#ifndef SOTOS_LUCAS_STATE_H
#define SOTOS_LUCAS_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vspace/vspace.h>
#include <simple/simple.h>
#include <sel4utils/vspace.h>
#include <lucas/vfs.h>

/* L3b-T2: sotBox state machine. */
typedef enum {
    SOTBOX_STATE_RUNNING           = 0,
    SOTBOX_STATE_WAITING_FOR_CHILD = 1,
    SOTBOX_STATE_EXITED            = 2,
} sotbox_state_t;

#define LUCAS_MAX_FDS         16
#define LUCAS_PATH_MAX        256
#define LUCAS_INITIAL_STACK   (64 * 1024)
#define LUCAS_MMAP_BASE       0x40000000UL  /* where MAP_ANONYMOUS lives */

/* Per-open-fd entry for the companion's fd table. */
typedef struct lucas_fd {
    const vfs_mount_t *mount;
    void              *handle;
    int64_t            cursor;
    int                flags;
    bool               is_std;   /* true for fd 0/1/2 · short-circuit stdio */
} lucas_fd_t;

typedef struct lucas_state {
    /* Borrowed from root's environment · NOT freed by lucas. */
    simple_t   *simple;
    vka_t      *vka;
    vspace_t   *parent_vspace;   /* root's vspace · used for copy ops */

    /* Client-specific caps and address space (owned by lucas). */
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
    lucas_fd_t  fds[LUCAS_MAX_FDS];

    int         fake_pid;
    int         exited;
    int         exit_code;

    /* L3a-T7: which slot we occupy in the orchestrator's sotbox_table.
     * Stored so the fault loop can recover state from the badge. */
    int         slot_index;

    /* L3a-T12: set by sotbox_fork() BEFORE the nested child fault loop
     * so the outer fault loop uses seL4_Send(saved_reply_cap) instead
     * of seL4_Reply() (the nested Recvs clobber the reply slot). */
    int         reply_already_sent;
    seL4_CPtr   saved_reply_cap;    /* slot to seL4_Send the reply to */

    /* L3b-T2: blocking wait4 state machine. */
    volatile sotbox_state_t state;          /* RUNNING by default */
    seL4_CPtr               waiting_reply_cap;    /* 0 when not waiting */
    int                     waiting_for_pid;      /* -1 = any; >0 = specific */
    uint64_t                waiting_status_vaddr; /* client vaddr for wstatus, or 0 */

    /* VFS · L2 mount table (populated by vfs_install_defaults). */
#define LUCAS_MAX_MOUNTS 8
    vfs_mount_t mount_table[LUCAS_MAX_MOUNTS];
} lucas_state_t;

#endif /* SOTOS_LUCAS_STATE_H */
