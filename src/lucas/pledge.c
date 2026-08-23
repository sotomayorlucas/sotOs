/*
 * sotOs · LUCAS · pledge · operation-class capability gate.
 *
 * Phase 0 shipped the per-sotBox `pledge` bitmask field and the dispatcher
 * gate (src/lucas/dispatch.c).  OBSD-δ-1 adds the user-facing surface:
 *
 *   - pledge_parse(): OpenBSD-style promise-string → bitmask
 *   - pledge_class_name(): bit → canonical name (for diagnostics)
 *   - lucas_sys_pledge(): the LUCAS-private syscall that narrows the
 *     caller's mask, with monotonic-narrowing semantics matching OpenBSD
 *     (new mask MUST be a subset of the current mask)
 *
 * The dispatcher gate itself is unchanged; it already emits
 * ANOMALY_EV_PLEDGE_VIOLATION when a categorised syscall falls outside
 * the current mask.  In δ-1 the default mask is PLEDGE_ALL (set at spawn)
 * so no violations fire until a sotBox calls pledge() to narrow.
 */
#include <lucas/pledge.h>
#include <lucas/syscalls.h>
#include <lucas/linux_abi.h>   /* LX_TCGETS / LX_TIOCGWINSZ · tty ioctl request codes */
#include "state.h"
#include "handlers.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

/* Linux EPERM · used by lucas_sys_pledge on monotonicity violation.
 * Defined locally so we don't widen the linux_abi.h surface in this
 * commit (out of file scope). */
#define LX_EPERM_LOCAL  1

/* Forward declaration · defined in handlers_fs.c. */
extern int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                        char *buf, size_t buf_size);

/* ────────────────────────────────────────────────────────────────────
 * lucas_sys_pledge(promise_vaddr, _unused...)
 *
 * Reads the NUL-terminated promise string from the client's vspace,
 * parses it into a bitmask, and ANDs it into st->pledge with monotonic
 * narrowing semantics:
 *
 *   - First call (current mask == PLEDGE_ALL): set the new mask
 *     directly (subject to being non-empty after parse).
 *   - Subsequent calls: new mask must be a SUBSET of the current mask.
 *     If it tries to add a bit that is not currently set, return -EPERM
 *     and leave the mask unchanged.
 *
 * Return: 0 on success, negated Linux errno on failure (-EFAULT if the
 * user pointer is unreadable, -EINVAL on empty parse, -EPERM on
 * non-monotonic narrowing).
 * ──────────────────────────────────────────────────────────────────── */
int64_t lucas_sys_pledge(lucas_state_t *st,
                          uint64_t promise_vaddr,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* NULL pointer means "no change" · matches OpenBSD's pledge(NULL, ...). */
    if (promise_vaddr == 0) {
        return 0;
    }

    char promise_buf[64];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)promise_vaddr,
                                     promise_buf, sizeof(promise_buf)) < 0) {
        return -(int64_t)14;  /* LX_EFAULT */
    }

    pledge_mask_t requested = pledge_parse(promise_buf);
    if (requested == 0) {
        /* Empty / unrecognised promise string · refuse rather than
         * accidentally relaxing to "no restriction". */
        return -(int64_t)22;  /* LX_EINVAL */
    }

    pledge_mask_t current = (pledge_mask_t)st->pledge;
    /* First-call detection: spawn always initialises st->pledge to
     * PLEDGE_ALL, so PLEDGE_ALL is the sole valid first-call anomaly.
     * The prior `current == 0` arm was a latent widening trap (no code
     * path produces a zero mask) and has been removed (maintainer M1
     * required follow-up #3). */
    int is_first_call = (current == PLEDGE_ALL);

    if (!is_first_call) {
        /* Monotonic: every requested bit must already be set. */
        if ((requested & ~current) != 0) {
            printf("[pledge] pid=%d · refused widening · req=0x%llx not subset of 0x%llx\n",
                   st->synthetic_pid,
                   (unsigned long long)requested,
                   (unsigned long long)current);
            return -(int64_t)LX_EPERM_LOCAL;
        }
    }

    /* AND-in: even on a first call we narrow to exactly `requested`. */
    st->pledge = is_first_call ? (uint64_t)requested
                               : (uint64_t)(current & requested);

    printf("[pledge] pid=%d · mask=0x%llx (\"%s\")\n",
           st->synthetic_pid,
           (unsigned long long)st->pledge,
           promise_buf);

    return 0;
}
