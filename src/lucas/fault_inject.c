/* sotOs · declarative syscall fault injection · see include/lucas/fault_inject.h */
#include "lucas/fault_inject.h"
#include "state.h"
#include <stdio.h>

static const lucas_fault_rule_t g_rules[] = { SOTOS_FAULT_RULES };
#define NRULES ((int)(sizeof g_rules / sizeof g_rules[0]))

int lucas_fault_matrix_active(void)
{
    return NRULES > 0;
}

int lucas_fault_inject(struct lucas_state *st, unsigned int sysno, int64_t *out)
{
    if (NRULES == 0 || !st) return 0;

    for (int i = 0; i < NRULES && i < LUCAS_FAULT_RULES_MAX; ++i) {
        const lucas_fault_rule_t *r = &g_rules[i];
        if (r->sysno != (uint16_t)sysno) continue;

        /* Count the call BEFORE deciding: "the third read" counts every read,
         * including the ones that were let through. */
        uint16_t n = ++st->fault_seen[i];

        if (r->limit && st->fault_fired[i] >= r->limit) continue;

        int fire = 0;
        if (r->nth)        fire = (n == r->nth);
        else if (r->every) fire = (r->every && (n % r->every) == 0);
        else if (r->after) fire = (n > r->after);
        else               fire = 1;      /* no selector · every call */

        if (!fire) continue;

        st->fault_fired[i]++;
        /* Printed on every injection.  A fault the guest cannot tell from a
         * real one is the whole point, so the operator's record must say it
         * was ours -- otherwise the next person debugs a bug we manufactured. */
        printf("[fault-inject] pid=%d sysno=%u call#%u -> -%d · %s\n",
               (int)st->synthetic_pid, sysno, (unsigned)n,
               (int)r->errnum, r->label ? r->label : "(unlabelled)");
        *out = -(int64_t)r->errnum;
        return 1;
    }
    return 0;
}
