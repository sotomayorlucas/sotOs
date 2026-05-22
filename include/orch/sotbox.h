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
#include "../../src/lucas/state.h"   /* gets lucas_state_t */

typedef lucas_state_t sotbox_t;

#define SOTBOX_MAX_SLOTS 8

typedef struct sotbox_table {
    sotbox_t slots[SOTBOX_MAX_SLOTS];
    bool     used [SOTBOX_MAX_SLOTS];
} sotbox_table_t;

#endif /* SOTOS_ORCH_SOTBOX_H */
