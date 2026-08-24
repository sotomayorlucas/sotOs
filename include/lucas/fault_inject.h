/* sotOs · declarative syscall fault injection.
 *
 * WHAT THIS IS FOR.  The dispatcher already sees every syscall a guest makes
 * and already decides what to answer -- that is how the honeypot refuses a
 * mount and how pledge denies a category.  Pointing that same mechanism at a
 * program you want to STRESS rather than deceive turns the box into something
 * a normal harness cannot be: a place where `read` returns EINTR on exactly the
 * third call, every time, reproducibly, without patching the program or its
 * libc.
 *
 * Reproducibly is the load-bearing word.  Under a fixed seed and the logical
 * clock (SOTOS_DETERMINISM_SEED), control flow is bit-identical across runs --
 * tools/determinism-gate.sh measures precisely that -- so "the third fcntl" is
 * the same call on every run.  Without the seed these rules still fire, but the
 * Nth call is not necessarily the same Nth call twice, and the run you find a
 * bug in is not the run you can hand to someone else.
 *
 * WHY A TABLE AND NOT CODE.  This started as a one-off edit to the fcntl
 * handler while hunting a musl fallback path.  It found a real bug -- musl
 * treats EINVAL from F_DUPFD_CLOEXEC as "old kernel" and silently retries with
 * arg 0 -- and the edit was thrown away afterwards.  A matrix is that same
 * capability without the throwing away.
 *
 * The matrix is generated: scripts/gen-fault-matrix.sh reads a text file and
 * writes external/sotos_faults.h.  Nothing is injected unless that header
 * exists, and a build that has one announces itself at boot.
 */
#ifndef SOTOS_LUCAS_FAULT_INJECT_H
#define SOTOS_LUCAS_FAULT_INJECT_H

#include <stdint.h>

/* Bounded so the per-process hit counters stay a fixed cost in lucas_state_t. */
#define LUCAS_FAULT_RULES_MAX 16

/* One rule.  Exactly one of nth/every/after selects WHEN it fires; the others
 * are zero.  Counting is per PROCESS, not global: "the third open" means the
 * third open that process made, which is what a person writing a rule means. */
typedef struct lucas_fault_rule {
    uint16_t    sysno;   /* Linux x86-64 syscall number to intercept          */
    uint16_t    nth;     /* fire on the Nth matching call (1-based), else 0   */
    uint16_t    every;   /* fire every Nth matching call, else 0              */
    uint16_t    after;   /* fire on every call past the Nth, else 0           */
    uint16_t    limit;   /* stop after this many injections · 0 = no limit    */
    int16_t     errnum;  /* POSITIVE errno · returned to the guest as -errnum */
    const char *label;   /* why this rule exists · printed on every injection */
} lucas_fault_rule_t;

#ifdef SOTOS_FAULT_MATRIX_GENERATED
#  include <sotos_faults.h>   /* external/ · generated, gitignored */
#else
#  define SOTOS_FAULT_RULES /* empty · no injection in a stock build */
#endif

struct lucas_state;

/* Does a rule fire for this call?
 *
 * Returns 1 and writes the value the guest should receive into *out, or 0 to
 * let the real handler run.  Every injection is printed -- a fault the guest
 * cannot distinguish from a real one is exactly the point, so the operator's
 * record has to say it was ours. */
int lucas_fault_inject(struct lucas_state *st, unsigned int sysno, int64_t *out);

/* Non-zero when this build carries a matrix.  Used at boot to announce it. */
int lucas_fault_matrix_active(void);

#endif /* SOTOS_LUCAS_FAULT_INJECT_H */
