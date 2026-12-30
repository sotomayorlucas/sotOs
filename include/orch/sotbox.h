/*
 * sotOs · orchestrator-side type aliases for the future sotBox model.
 *
 * For L3a we keep using the existing lucas_state_t struct verbatim
 * (so the L1+L2 syscall handlers compile unchanged) and just rename
 * it via typedef as sotbox_t.  T7 introduces the multi-slot
 * sotbox_table_t.
 */

#ifndef SOTOS_ORCH_SOTBOX_H
#define SOTOS_ORCH_SOTBOX_H

#include <stdbool.h>
#include <stdint.h>
#include <sot/types.h>
#include "../../src/lucas/state.h"   /* gets lucas_state_t */
#include <orch/proto.h>              /* gets orch_status_entry_t for L4 */

typedef lucas_state_t sotbox_t;

/* Que archivo dice ser una caja que lanzo orch y no un execve del invitado.  Sin esto `exe_path` queda vacio, y
 * /proc/self/exe y /proc/self/maps contestan /bin/busybox: `python3` se leia a si mismo y era busybox (S-039).
 * Va despues de sotbox_spawn_into, que pone el estado en cero. */
static inline void sotbox_set_exe(lucas_state_t *bx, const char *dir, const char *argv0)
{
    const char *base = argv0 ? argv0 : "";
    for (const char *p = base; *p; ++p) if (*p == '/') base = p + 1;
    size_t n = 0;
    for (; dir[n] && n < sizeof bx->exe_path - 1; ++n) bx->exe_path[n] = dir[n];
    for (; *base && n < sizeof bx->exe_path - 1; ++base) bx->exe_path[n++] = *base;
    bx->exe_path[n] = '\0';
}

typedef struct sotbox_table {
    sotbox_t slots[SOTBOX_MAX_SLOTS];
    bool     used [SOTBOX_MAX_SLOTS];
} sotbox_table_t;

/* L3a-T7: slot allocator + lookup-by-badge (implemented in sotbox_table.c). */
int             sotbox_alloc_slot(lucas_state_t *st);
void            sotbox_free_slot(int slot);
lucas_state_t  *sotbox_lookup_by_badge(sot_word_t badge);

/* P2a · zero-leak teardown.  Manually reclaim all of a reaped sotbox's owned
 * seL4 objects (vspace + TCB + CNode + IPC frame + badged fault-EP cslot) so
 * the allocman pool returns to baseline.  No-op unless st->sot_objects_owned.
 * Called from orch_fault_loop immediately before sotbox_free_slot at reap. */
void            sotbox_destroy(int slot);
void            sotbox_drop_waiting_reply_cap(lucas_state_t *st);

/* L3a-T9: zombie-wait table (implemented in sotbox_table.c). */
void            sotbox_record_exit(int pid, int exit_code);
/* La señal con la que murio el proximo pid a registrar · 0 = salio normal.
 * Se setea ANTES de record_exit y viaja con el a la tabla de zombies. */
void            sotbox_set_exit_signal(int sig);
/* Señal del ultimo pid reapeado · se consulta justo despues del reap. */
int             sotbox_last_reap_signal(void);
int             sotbox_reap(int pid_want, int *out_exit);
/* Arc B: total oldest-evictions from the zombie table (honest accounting). */
uint64_t        sotbox_zombies_evicted(void);
/* Arc B: deterministic over-capacity self-test (run once at bootstrap). */
void            sotbox_reaper_selftest(void);

/* L3b-T1: shared fault EP singleton (implemented in sotbox_table.c). */
void            orch_set_fault_ep(sot_cap_t ep);
sot_cap_t       orch_get_fault_ep(void);

/* L3b-T1: count of live sotBoxes (for orch_fault_loop termination). */
int             sotbox_alive_count(void);

/* L3b-T1: orchestrator's shared-EP fault loop (implemented in orch/fault_loop.c).
 * Blocks until all sotBoxes have exited. */
void            orch_fault_loop(sot_cap_t shared_ep);
void            orch_operator_app_loop(void);   /* the same, for a program that does not end by itself: F12 or `kill` closes it */

/* SESSION OWNER · arm the NEXT orch_fault_loop to end when `pid` exits, reaping
 * whatever the session left resident, instead of waiting for alive_count==0.
 * For handlers whose client intentionally leaves a daemon behind (Wine's
 * wineserver), where alive_count==0 never happens and the console never comes
 * back.  Armed for one loop; cleared on exit.  pid=0 disables. */
void            orch_fault_loop_set_owner_pid(int pid);

/* L3b-T2: called by lucas_sys_exit_group to unblock a waiting parent.
 * Returns 1 if a waiter was found and woken, 0 otherwise. */
int             sotbox_try_wakeup_waiter(int exited_pid, int exit_code);

/* L3b-T4: per-slot accessor used by pipe.c to iterate live sotBoxes. */
lucas_state_t  *sotbox_get_slot(int i);

/* Bug #8 · true iff some OTHER live sotbox is a forked TEXT sharer holding RO
 * cap-copies of owner_slot's owned TEXT frames.  An execve full-reload uses
 * this to decide whether reclaiming the old vspace would dangle a live sharer
 * (the v1.0.0 freeze UAF class).  Returns 0 for an out-of-range slot. */
int             sotbox_has_live_text_sharer(int owner_slot);

/* P2b · release the child_storage[] slot a forked child occupies, at its reap. */
void            sotbox_fork_release_storage(lucas_state_t *st);

/* S-PID · translate synthetic_pid (anomaly-ring index = slot+1) to the random
 * display_pid the sotbox sees through getpid() (OBSD-).  Returns 0 if the
 * slot is empty or synthetic_pid is out of range.  Display-layer helper used
 * by anomaly-log reply build · DOES NOT change synthetic_pid semantics. */
uint32_t        sotbox_synthetic_to_display_pid(uint32_t synthetic_pid);

/* PIDUNI · the guest-visible pid space.
 *
 * synthetic_pid stays exactly what it has always been: an INDEX (slot+1) that
 * addresses the slot table, the anomaly ring, the zombie table and the fault-EP
 * badge. It is not a pid and must never reach the guest, because 1..8 collides
 * head-on with the synthetic /proc persona (1 init, 2 kthreadd, 3 rcu_gp, ...):
 * `sleep 300 & cat /proc/$!/comm` used to answer `rcu_gp`.
 *
 * display_pid is what the guest sees. It USED to be a pure function of the slot
 * index, which is what let these translate rather than look up -- and also
 * what made two processes through the same slot the same pid (known-gaps 9w).
 * Now it derives from st->proc_id (sotbox_pid_display_for): the live table
 * answers for live processes and the zombie table keeps the display of a dead
 * child so wait4 can still hand it back.
 *
 * The rule: translate at the boundary and nowhere else. Operator output on the
 * serial console keeps speaking synthetic_pid. */
uint32_t        sotbox_pid_display_of(uint32_t synthetic_pid);
uint32_t        sotbox_display_to_synthetic_pid(uint32_t display_pid);
int64_t         sotbox_pid_arg_to_synthetic(int64_t pid);
/* 9w · identidad de proceso (ver sotbox_table.c). */
uint32_t        sotbox_pid_display_for(lucas_state_t *st);
uint32_t        sotbox_pid_display_probe(uint32_t proc_id);
int64_t         sotbox_pid_arg_to_key(int64_t pid);
int             sotbox_key_has_real_tcb(int key);
void            sotbox_record_exit_x(lucas_state_t *ex, int parent_pid);
int             sotbox_reap_x(int64_t want, int caller_pid, int *out_exit, int *out_display);
int             sotbox_try_wakeup_waiter_x(int exited_pid, int exited_key, uint32_t exited_display,
                                           int exit_code, int parent_pid);

/* L3b-T6: returns true if the process at caller_slot has any living children
 * or uncollected zombies.  Used by wait4 to return -ECHILD instead of parking
 * when there are no children left. */
bool            sotbox_has_children(int caller_slot, int64_t want);
bool            sotbox_pid_exists(int pid);

/* L4-T1: dump zombie table into entries[] at start_idx; returns count added. */
typedef struct sotbox_resource_counts {
    uint16_t open_fds;
    uint16_t vfs_fds;
    uint16_t socket_fds;
    uint16_t pipe_fds;
    uint16_t lazy_regions;
    uint16_t reply_caps;
    uint16_t threads;
    uint16_t arena_attached;
} sotbox_resource_counts_t;

void            sotbox_resource_snapshot(lucas_state_t *st,
                                          sotbox_resource_counts_t *out);
uint16_t        sotbox_resource_critical_residuals(const sotbox_resource_counts_t *resources);
void            sotbox_set_state(lucas_state_t *st, sotbox_state_t next_state);
void            sotbox_status_snapshot(uint32_t from, orch_status_reply_t *reply);

#endif /* SOTOS_ORCH_SOTBOX_H */
