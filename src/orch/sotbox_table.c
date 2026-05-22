/*
 * sotOs · orchestrator · multi-sotBox slot table.
 *
 * Each running sotBox occupies one slot.  The slot index + 1 is the
 * badge on the fault EP, so the fault loop can identify which
 * lucas_state_t to dispatch the syscall against.
 *
 * For L3a-T7 the table holds POINTERS to lucas_state_t instances
 * (the structs themselves live on the caller's stack inside
 * lucas_run_l1).  T9+ will move the instances into the table when
 * we add fork() · child sotBoxes need a longer-lived home.
 *
 * L3b-T1: also holds the shared fault EP singleton.
 */

#include <orch/sotbox.h>
#include <stdio.h>

static lucas_state_t *g_slots[SOTBOX_MAX_SLOTS];

/* L3b-T1: shared fault EP for all sotBoxes. */
static seL4_CPtr g_orch_fault_ep = 0;

void orch_set_fault_ep(seL4_CPtr ep) { g_orch_fault_ep = ep; }
seL4_CPtr orch_get_fault_ep(void) { return g_orch_fault_ep; }

int sotbox_alive_count(void) {
    int n = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i)
        if (g_slots[i] != NULL) ++n;
    return n;
}

int sotbox_alloc_slot(lucas_state_t *st) {
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        if (g_slots[i] == NULL) {
            g_slots[i] = st;
            return i;
        }
    }
    return -1;
}

void sotbox_free_slot(int slot) {
    if (slot >= 0 && slot < SOTBOX_MAX_SLOTS) {
        g_slots[slot] = NULL;
    }
}

lucas_state_t *sotbox_lookup_by_badge(seL4_Word badge) {
    /* badge = slot_index + 1; badge==0 means unbadged · ignore. */
    if (badge == 0 || badge > SOTBOX_MAX_SLOTS) return NULL;
    int slot = (int)(badge - 1);
    return g_slots[slot];
}

/* Reaped-but-not-yet-waited-for table.  wait4(pid) pops from here.
 * L3a-T9 single-parent assumption: at most one outstanding zombie. */
#define MAX_ZOMBIES 8
static struct { int pid; int exit_code; bool waiting; } g_zombies[MAX_ZOMBIES];

void sotbox_record_exit(int pid, int exit_code) {
    for (int i = 0; i < MAX_ZOMBIES; ++i) {
        if (!g_zombies[i].waiting) {
            g_zombies[i].pid = pid;
            g_zombies[i].exit_code = exit_code;
            g_zombies[i].waiting = true;
            return;
        }
    }
    printf("[sotbox] record_exit: zombie table full, pid=%d lost\n", pid);
}

int sotbox_reap(int pid_want, int *out_exit) {
    for (int i = 0; i < MAX_ZOMBIES; ++i) {
        if (g_zombies[i].waiting &&
            (pid_want == -1 || g_zombies[i].pid == pid_want)) {
            *out_exit = g_zombies[i].exit_code;
            int got = g_zombies[i].pid;
            g_zombies[i].waiting = false;
            return got;
        }
    }
    return -1;
}
