#ifndef LUCAS_PARK_H
#define LUCAS_PARK_H
/*
 * sotOs · LUCAS · resuming a parked thread.
 *
 * A blocking syscall parks its caller: the reply capability is saved with
 * sot_CNode_SaveCaller, the handler returns LUCAS_WAIT4_DEFERRED, and the
 * fault loop declines to reply.  Later, something wakes it.
 *
 * The waking half is four lines of x86-64 sysret ABI that must be exactly
 * right, and it was written out sixteen times.  The register fixup is the same
 * every time -- inject the return value, step rip past the two-byte `syscall`,
 * copy rip into rcx and rflags into r11 because sysret restores from those --
 * and getting any of it wrong resumes a thread onto a corrupted context, which
 * surfaces far away from the mistake.  The tree already carries scars from
 * exactly that: a woken thread returning with rsp=0 and faulting on its next
 * call, a worker's return value written into the main thread.
 *
 * So the ABI lives here, once.  What each waking path still owns is what only
 * it knows: WHICH thread, WHICH saved capability, and which of its own fields
 * to clear afterwards.
 */
#include <stdint.h>
#include <sotapi/sotapi.h>

/* Inject `retval` into `tcb`, step it past the syscall instruction, and reply
 * on `reply_cap` so the thread runs again.
 *
 * `tcb` must be the thread that PARKED, which in a multi-threaded sotbox is not
 * necessarily `client_tcb` -- see the parked-TCB fields in state.h.  A zero tcb
 * or reply_cap is a no-op rather than an invocation on cptr 0, which faults. */
void lucas_park_resume(sot_cap_t tcb, sot_cap_t reply_cap, int64_t retval);

#endif /* LUCAS_PARK_H */
