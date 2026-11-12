/* lucas/gt.h · guest threads: how orch controls the threads of a sotbox, natively (M4/M5).
 *
 * The register file is `gt_regs_t`.  Word counts follow the register order orch grew up with: a count of 18 covers rip, rsp, rflags and the
 * 15 general registers and leaves fs_base/gs_base ALONE (Linux TLS lives there and is governed by arch_prctl, so a partial write must not
 * zero it); a count of 20 or more writes everything.  The kernel's own REGS_READ / REGS_WRITE / TCB_FLAGS / TCB_RESUME / TCB_SUSPEND are
 * behind these names. */
#ifndef LUCAS_GT_H
#define LUCAS_GT_H

#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <sot/types.h>
#include <sotk/abi.h>
#include <lucas/cpu_profile.h>
#include <sot/mem.h>

#ifndef SOT_OBJ_FN
#define SOT_OBJ_FN sot_obj
#endif

typedef sot_UserContext gt_regs_t;

static inline void gt__from_kernel(gt_regs_t *c, const struct sot_regs *k)
{
    c->rip = k->rip; c->rsp = k->rsp; c->rflags = k->rflags;
    c->rax = k->rax; c->rbx = k->rbx; c->rcx = k->rcx; c->rdx = k->rdx; c->rsi = k->rsi; c->rdi = k->rdi; c->rbp = k->rbp;
    c->r8 = k->r8; c->r9 = k->r9; c->r10 = k->r10; c->r11 = k->r11; c->r12 = k->r12; c->r13 = k->r13; c->r14 = k->r14; c->r15 = k->r15;
    c->fs_base = k->fs_base; c->gs_base = k->gs_base;
}

static inline void gt__to_kernel(struct sot_regs *k, const gt_regs_t *c)
{
    k->rip = c->rip; k->rsp = c->rsp; k->rflags = c->rflags;
    k->rax = c->rax; k->rbx = c->rbx; k->rcx = c->rcx; k->rdx = c->rdx; k->rsi = c->rsi; k->rdi = c->rdi; k->rbp = c->rbp;
    k->r8 = c->r8; k->r9 = c->r9; k->r10 = c->r10; k->r11 = c->r11; k->r12 = c->r12; k->r13 = c->r13; k->r14 = c->r14; k->r15 = c->r15;
    k->fs_base = c->fs_base; k->gs_base = c->gs_base;
}

/* The registers of a thread that is waiting for its fault handler.  Fills the whole context whatever `nwords` is (callers read the fields
 * they need).  0 or an error. */
static inline int gt_read_regs(sot_cap_t tcb, size_t nwords, gt_regs_t *r)
{
    struct sot_regs k;
    int64_t rc = SOT_OBJ_FN(SOT_OBJ_REGS_READ, tcb, (uint64_t)&k, 0, 0);

    (void)nwords;
    if (rc < 0)
        return (int)rc;
    gt__from_kernel(r, &k);
    return 0;
}

static inline int gt_write_regs(sot_cap_t tcb, size_t nwords, gt_regs_t *r)
{
    struct sot_regs k;

    gt__to_kernel(&k, r);
    if (nwords < 20) {                    /* a partial write keeps the bases the thread has now */
        struct sot_regs cur;

        if (SOT_OBJ_FN(SOT_OBJ_REGS_READ, tcb, (uint64_t)&cur, 0, 0) < 0)
            return -1;
        k.fs_base = cur.fs_base;
        k.gs_base = cur.gs_base;
    }
    return SOT_OBJ_FN(SOT_OBJ_REGS_WRITE, tcb, (uint64_t)&k, 0, 0) < 0 ? -1 : 0;
}

static inline int gt_suspend(sot_cap_t tcb) { return SOT_OBJ_FN(SOT_OBJ_TCB_SUSPEND, tcb, 0, 0, 0) < 0 ? -1 : 0; }
static inline int gt_resume(sot_cap_t tcb)  { return SOT_OBJ_FN(SOT_OBJ_TCB_RESUME, tcb, 0, 0, 0) < 0 ? -1 : 0; }

/* The x87/SSE state (FXSAVE area, 512 bytes) of a thread that is not running, or of one not yet started.  fork copies the
 * parent's into the child (gcc keeps constants in xmm registers across a `syscall`: the child must see them), execve writes
 * the clean one, and a signal frame carries the interrupted code's so the handler cannot clobber it.  0 or -1. */
#define GT_FPU_BYTES 512
static inline int gt_read_fpu(sot_cap_t tcb, uint8_t *area)        { return SOT_OBJ_FN(SOT_OBJ_FPU_READ,  tcb, (uint64_t)(uintptr_t)area, 0, 0) < 0 ? -1 : 0; }
static inline int gt_write_fpu(sot_cap_t tcb, const uint8_t *area) { return SOT_OBJ_FN(SOT_OBJ_FPU_WRITE, tcb, (uint64_t)(uintptr_t)area, 0, 0) < 0 ? -1 : 0; }
/* Nanoseconds of CPU the thread has executed, counted by the kernel scheduler at every switch (SOT_OBJ_TCB_CPUTIME).  This is the
 * user time of a Linux process: what the box ran between faults, per thread, with nothing of orch in it.  -1 when the TCB has no
 * live thread (a thread that exited takes its count with it: read it BEFORE retiring the TCB). */
static inline int64_t gt_cpu_ns(sot_cap_t tcb) { int64_t r = (int64_t)SOT_OBJ_FN(SOT_OBJ_TCB_CPUTIME, tcb, 0, 0, 0); return r < 0 ? -1 : r; }
/* The state a fresh process starts with: x87 after fninit (FCW 0x037F) and MXCSR 0x1F80, everything else zero. */
static inline void gt_fpu_clean(uint8_t *area)
{
    memset(area, 0, GT_FPU_BYTES);
    area[0] = 0x7F; area[1] = 0x03;      /* FCW */
    area[24] = 0x80; area[25] = 0x1F;    /* MXCSR */
}

static inline int gt_set_tls(sot_cap_t tcb, sot_word_t base)
{
    struct sot_tcb_cfg cfg;

    memset(&cfg, 0, sizeof cfg);
    cfg.mask = SOT_CFG_TLS;
    cfg.tls = base;
    return SOT_OBJ_FN(SOT_OBJ_TCB_CONFIGURE, tcb, (uint64_t)&cfg, 0, 0) < 0 ? -1 : 0;
}

/* Bind the thread to a CNode and VSpace (slots in OUR CNode), with its fault endpoint at slot `fault` of that CNode; its faults reach the
 * handler in the fault-frame layout; `hide_vm` gives it the virtual TSC and hidden CPUID. Also for a thread that was already started (its controller re-sets the spaces: exec). 0 or -1. */
static inline int gt_set_space(sot_cap_t tcb, sot_cap_t cnode, sot_cap_t vspace, sot_word_t fault, int hide_vm)
{
    struct sot_tcb_cfg cfg;

    memset(&cfg, 0, sizeof cfg);
    cfg.mask = SOT_CFG_SPACE | SOT_CFG_CPUPROF;
    cfg.cnode = cnode;
    cfg.vspace = vspace;
    cfg.fault = fault;
    cfg.flags = SOT_TCB_SOTFAULT | (hide_vm ? SOT_TCB_VTSC : 0);     /* hide_vm: the box shows no hypervisor (virtual TSC), see lucas_state_t.hide_vm */
    cfg.cpu_profile = (uint64_t)(uintptr_t)lucas_cpu_profile(hide_vm);   /* ...and either way, the processor its persona declares (lucas/cpu_profile.h) */
    return SOT_OBJ_FN(SOT_OBJ_TCB_CONFIGURE, tcb, (uint64_t)&cfg, 0, 0) < 0 ? -1 : 0;
}

/* Set (never clear) thread flags: sot_TCBFlag_linuxABI routes every syscall to the fault handler.  Bit 8 is the kernel's own
 * fault-layout flag, not the client's to set.  0 or an error. */
static inline int gt_set_flags(sot_cap_t tcb, sot_word_t set)
{
    return SOT_OBJ_FN(SOT_OBJ_TCB_FLAGS, tcb, 0, set & ~8UL, 0) < 0 ? -1 : 0;
}

#endif
