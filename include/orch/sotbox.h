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
#include <sel4/sel4.h>
#include "../../src/lucas/state.h"   /* gets lucas_state_t */

typedef lucas_state_t sotbox_t;

#define SOTBOX_MAX_SLOTS 8

typedef struct sotbox_table {
    sotbox_t slots[SOTBOX_MAX_SLOTS];
    bool     used [SOTBOX_MAX_SLOTS];
} sotbox_table_t;

/* L3a-T7: slot allocator + lookup-by-badge (implemented in sotbox_table.c). */
int             sotbox_alloc_slot(lucas_state_t *st);
void            sotbox_free_slot(int slot);
lucas_state_t  *sotbox_lookup_by_badge(seL4_Word badge);

/* L3a-T9: zombie-wait table (implemented in sotbox_table.c). */
void            sotbox_record_exit(int pid, int exit_code);
int             sotbox_reap(int pid_want, int *out_exit);

#endif /* SOTOS_ORCH_SOTBOX_H */
