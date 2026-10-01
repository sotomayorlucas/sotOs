/* lucas/gt.h · guest threads: how orch controls the threads of a sotbox (M4/M5).
 *
 * The register file is `gt_regs_t`; word counts follow the register order of the original context structure: a count of 18 covers rip, rsp, rflags and
 * the 15 general registers and leaves fs_base/gs_base ALONE (Linux TLS lives there and is governed by arch_prctl, so a partial
 * write must not zero it); a count of 20 or more writes everything.  Step 1: these are thin wrappers on the existing calls.  Step 2
 * puts the kernel's own REGS_READ/WRITE, TCB_FLAGS, TCB_RESUME and SUSPEND behind the same names. */
#ifndef LUCAS_GT_H
#define LUCAS_GT_H

#include <stddef.h>
#include <stdbool.h>
#include <sotapi/sotapi.h>

typedef sot_UserContext gt_regs_t;

static inline int gt_read_regs(sot_cap_t tcb, size_t nwords, gt_regs_t *r)
{
    return sot_TCB_ReadRegisters(tcb, false, 0, nwords, r);
}

static inline int gt_write_regs(sot_cap_t tcb, size_t nwords, gt_regs_t *r)
{
    return sot_TCB_WriteRegisters(tcb, false, 0, nwords, r);
}

static inline int gt_suspend(sot_cap_t tcb)  { return sot_TCB_Suspend(tcb); }
static inline int gt_resume(sot_cap_t tcb)   { return sot_TCB_Resume(tcb); }
static inline int gt_set_tls(sot_cap_t tcb, sot_word_t base) { return sot_TCB_SetTLSBase(tcb, base); }

/* Set (never clear) thread flags: sot_TCBFlag_linuxABI routes every syscall to the fault handler. 0 or an error. */
static inline int gt_set_flags(sot_cap_t tcb, sot_word_t set)
{
    return sot_TCB_SetFlags(tcb, 0, set).error;
}

#endif
