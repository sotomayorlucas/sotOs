#ifndef LUCAS_LINUXABI_FLAG_H
#define LUCAS_LINUXABI_FLAG_H

/*
 * sotOs · the one place that installs sot_TCBFlag_linuxABI, and the one place
 * that decides what happens when it fails.
 *
 * WHY THIS IS CENTRAL AND NOT THREE COPIES. The flag is the whole containment of
 * a sotbox: with it set, the kernel routes every syscall of that thread to
 * handleUnknownSyscall (external/kernel/src/arch/x86/c_traps.c) BEFORE any cap
 * invocation can happen, so the thread cannot invoke the fault endpoint it holds
 * no matter what rights that cap carries. Without it, it can.
 *
 * There were three call sites -- lucas/client_setup.c, lucas/threading.c,
 * orch/fork.c -- and all three printed a warning and continued to the Resume.
 * A property that has to hold at three separate places, stated nowhere, is a
 * property that will hold at two of them after the next refactor. §5 of
 * docs/known-gaps.md lists "all three SetFlags sites terminate setup on error"
 * as something to turn into a gate; with one function it is a fact about one
 * line instead of a grep over three files.
 *
 * The CALLER still owns the cleanup, because what has to be undone differs at
 * each site (a whole sotbox, a clone's TCB + IPC frame, a vfork child sharing
 * the parent's PML4). This function's contract is only: returns 0 iff the thread
 * is contained, and never lies about it.
 */

#include <sotapi/sotapi.h>
#include <lucas/gt.h>
#include <stdio.h>

/* TEST INSTRUMENT · force the Nth call to report failure.
 *
 * The fail-closed branches are unreachable on a healthy kernel -- SetFlags does
 * not fail -- so without this they are code nobody has ever run. Same reason the
 * tree carries SotOsWalTearNth and SotOsTcpDropAckNth: a path that cannot be
 * reached cannot be trusted. Compiled out entirely unless the flag is set.
 * Built with: cmake -DSotOsSetFlagsFailNth=N .. */
static inline int lucas_set_linuxabi(sot_cap_t tcb, const char *who)
{
#ifdef SOTOS_SETFLAGS_FAIL_NTH
    {
        static unsigned s_calls = 0;
        if (++s_calls == (unsigned)(SOTOS_SETFLAGS_FAIL_NTH)) {
            printf("[linuxabi] TEST INJECT · failing SetFlags call #%u for %s\n",
                   s_calls, who ? who : "?");
            return -1;
        }
    }
#endif
    int err = gt_set_flags(tcb, sot_TCBFlag_linuxABI);
    if (err) {
        /* One message, one shape, one grep. The caller decides how to unwind;
         * it does NOT decide whether to continue. */
        printf("[linuxabi] SetFlags FAILED err=%d for %s · thread is NOT contained\n",
               err, who ? who : "?");
    }
    return err;
}

#endif /* LUCAS_LINUXABI_FLAG_H */
