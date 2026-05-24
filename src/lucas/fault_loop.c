#include "fault_loop.h"
#include "state.h"
#include "dispatch.h"
#include <lucas/syscalls.h>

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/vka.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>

/* L1-rax-readback: opt-in diagnostic.  Define LUCAS_TRACE_RAX_READBACK at
 * build time (e.g. via -DLUCAS_TRACE_RAX_READBACK=1) to enable a post-write
 * ReadRegisters trace that verifies whether LUCAS's WriteRegisters actually
 * landed rax in the client TCB.  Findings (RAX_LANDED_OK): see
 * docs/l1-rax-readback.md. */

/* Peek 8 bytes at client_vaddr · uses dup_and_map of the backing frame.
 * Returns 0 and *out=value on success, -1 on EFAULT.  Same pattern as
 * the handlers' lucas_copy_*. */
static int peek_client_qword(lucas_state_t *st, uintptr_t client_vaddr,
                              uint64_t *out) {
    uintptr_t page_base = client_vaddr & ~0xFFFUL;
    size_t off = (size_t)(client_vaddr - page_base);
    seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
    if (!frame) return -1;
    void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                         frame, seL4_PageBits);
    if (!local) return -1;
    *out = *(uint64_t *)((uint8_t *)local + off);
    sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    return 0;
}

/* Track last syscall number for ENOSYS diagnostics. */
unsigned int lucas_last_enosys_sysno = 0;

/* PY2 · manual `ret` simulation for arch_prctl (sysno 158).
 * Declared extern so we don't need to pull handlers.h here. */
extern int lucas_copy_from_client(struct lucas_state *st, uintptr_t client_vaddr,
                                   void *out_buf, size_t len);

/* seL4 fault label values (per sel4/fault.h on x86_64). */
#define LUCAS_FAULT_NULL              0
#define LUCAS_FAULT_CAP               1
#define LUCAS_FAULT_UNKNOWN_SYSCALL   2
#define LUCAS_FAULT_USER_EXCEPTION    3
#define LUCAS_FAULT_TIMEOUT           4
#define LUCAS_FAULT_VM                5

/* For VMFault on x86_64 the IPC MRs are:
 *   MR(0) = faulting program counter (FaultIP)
 *   MR(1) = fault address
 *   MR(2) = instruction-fetch flag (1 if instr fetch, 0 if data)
 *   MR(3) = fault status register (page-fault error code)
 *   (rest are register dump on some configurations) */

static const char *fault_name(seL4_Word label) {
    switch (label) {
        case LUCAS_FAULT_NULL:            return "NullFault";
        case LUCAS_FAULT_CAP:             return "CapFault";
        case LUCAS_FAULT_UNKNOWN_SYSCALL: return "UnknownSyscall";
        case LUCAS_FAULT_USER_EXCEPTION:  return "UserException";
        case LUCAS_FAULT_TIMEOUT:         return "Timeout";
        case LUCAS_FAULT_VM:              return "VMFault";
        default:                          return "?";
    }
}

/* Track per-sotBox non-syscall fault count (keyed by slot_index).
 * Avoids adding a field to lucas_state_t for now.
 *
 * v0.10-fix: the cap MUST be reset per spawn — across multi-binary demos
 * (Python + busybox + udp_send + ...) the cumulative non-syscall faults from
 * earlier sotBoxes would otherwise drain the counter and the next spawn
 * would die on its first harmless UserException at entry+2. */
#define MAX_VM_FAULT_SLOTS 8
#define VM_FAULT_CAP_INITIAL 64
static int g_vm_fault_cap[MAX_VM_FAULT_SLOTS];
static int g_vm_fault_cap_inited = 0;

static void ensure_vm_fault_inited(void) {
    if (!g_vm_fault_cap_inited) {
        for (int i = 0; i < MAX_VM_FAULT_SLOTS; ++i)
            g_vm_fault_cap[i] = VM_FAULT_CAP_INITIAL;
        g_vm_fault_cap_inited = 1;
    }
}

void lucas_fault_loop_reset_slot(int slot) {
    if (slot >= 0 && slot < MAX_VM_FAULT_SLOTS) {
        g_vm_fault_cap[slot] = VM_FAULT_CAP_INITIAL;
    }
}

/*
 * L3b-T1: lucas_handle_one_fault — process ONE fault IPC.
 *
 * Called by orch_fault_loop AFTER seL4_Recv (badge already consumed to
 * look up st).  Reads syscall args, dispatches to the appropriate handler,
 * writes back registers, and calls seL4_Reply.
 *
 * Returns 1 if the client has exited (st->exited set), 0 otherwise.
 *
 * NOTE: does NOT call seL4_Recv — that is the caller's responsibility.
 */
int lucas_handle_one_fault(lucas_state_t *st, seL4_MessageInfo_t info) {
    ensure_vm_fault_inited();
    seL4_Word label = seL4_MessageInfo_get_label(info);
    int slot = (st->slot_index >= 0 && st->slot_index < MAX_VM_FAULT_SLOTS)
               ? st->slot_index : 0;

    if (label == LUCAS_FAULT_UNKNOWN_SYSCALL) {
        /* L3-fix · stale-re-delivery guard.
         * After LUCAS replies to an UnknownSyscall fault the kernel may
         * (under conditions documented in docs/l2-spurious-rax-source.md)
         * re-deliver the SAME fault back to us, but with FaultIP == 0 in
         * the IPC MRs (no valid user RIP).  If we proceed normally we
         * read the stale TCB.RAX (= whatever WE last wrote, e.g. 0 from
         * an arch_prctl success), misdispatch to sys_read which returns
         * -EBADF, then on the next re-delivery laundering -EBADF→-ENOSYS
         * lands -38 in user's RAX.  Skip dispatch entirely on these
         * zero-FaultIP re-deliveries — just Reply to unblock the kernel. */
        seL4_Word mr_faultip = seL4_GetMR(seL4_UnknownSyscall_FaultIP);
        if (mr_faultip == 0) {
            printf("[l:l3-fix] skipping stale re-delivery (faultIP=0)\n");
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            return 0;
        }

#ifdef CONFIG_LUCAS_KERNEL_TRACE
        /* K6-mr-layout: capture IPC buffer state BEFORE we issue any other
         * syscall.  TCB_ReadRegisters (called immediately below) reuses the
         * IPC buffer for its reply payload, clobbering the UnknownSyscall
         * fault MRs (root cause of the original L4-args-from-mr blockage —
         * see docs/k6-mr-layout-investigation.md). */
        {
            seL4_Word _pre_rax = seL4_GetMR(seL4_UnknownSyscall_RAX);
            if (_pre_rax == 0x9e) {
                printf("[l:k6-pre] PRE-ReadReg MR[0..17]=");
                for (int _i = 0; _i < 18; ++_i) {
                    printf(" %d:%lx", _i, (unsigned long)seL4_GetMR(_i));
                }
                printf("\n");
            }
        }
#endif

        /* Linux syscall · the path we already know works. */
        seL4_UserContext regs;
        int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                          sizeof(regs)/sizeof(seL4_Word), &regs);
        if (err) {
            printf("[lucas] ReadRegisters failed (err=%d)\n", err);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            /* Treat as fatal: stop servicing this client. */
            st->exited    = 1;
            st->exit_code = 1;
            return 1;
        }
        /* L3-fix · use IPC MR snapshot for sysno, not TCB readback.
         *
         * TCB.RAX is whatever LUCAS last WROTE (e.g. 0 after a successful
         * arch_prctl reply).  On a stale kernel re-delivery, reading sysno
         * from regs.rax misdispatches to sys_read (sysno=0) → -EBADF, then
         * the stale chain pumps -EBADF→-ENOSYS into user's RAX.  See
         * docs/l2-spurious-rax-source.md for the full forensics.
         *
         * The IPC MR seL4_UnknownSyscall_RAX captures rax AT FAULT TIME
         * (= the user-passed Linux syscall number), so it's stable across
         * re-deliveries and immune to our own register writebacks. */
        unsigned int sysno = (unsigned int)seL4_GetMR(seL4_UnknownSyscall_RAX);
        lucas_last_enosys_sysno = sysno;
#ifdef CONFIG_LUCAS_KERNEL_TRACE
        /* K6-mr-layout: post-ReadReg the IPC buffer has been clobbered by
         * the ReadRegisters reply payload; the MRs no longer carry the
         * UnknownSyscall fault values.  Print so we see the difference
         * relative to [l:k6-pre] above. */
        if (sysno == 0x9e) {
            printf("[l:k6-post] POST-ReadReg MR[0..17]=");
            for (int _i = 0; _i < 18; ++_i) {
                printf(" %d:%lx", _i, (unsigned long)seL4_GetMR(_i));
            }
            printf("\n[l:k6-post] TCB rdi=0x%lx rsi=0x%lx rdx=0x%lx r10=0x%lx r8=0x%lx r9=0x%lx rax=0x%lx rip=0x%lx\n",
                   (unsigned long)regs.rdi, (unsigned long)regs.rsi,
                   (unsigned long)regs.rdx, (unsigned long)regs.r10,
                   (unsigned long)regs.r8,  (unsigned long)regs.r9,
                   (unsigned long)regs.rax, (unsigned long)regs.rip);
        }
#endif
        /* obsd-δ: use dispatch_call which applies pledge gate before handler. */
        int64_t ret = lucas_dispatch_call(st,
                                           sysno,
                                           regs.rdi, regs.rsi, regs.rdx,
                                           regs.r10, regs.r8,  regs.r9);

        /* L3b-T2: wait4 SaveCaller deferred path.
         * The handler saved the reply cap and parked the sotBox.
         * Do NOT call seL4_Reply (the wakeup path will Send to the
         * saved reply cap when the child exits).  Return -2 to signal
         * orch_fault_loop that we deferred — NOT exited. */
        if (ret == LUCAS_WAIT4_DEFERRED) {
            return -2;
        }

        /* L3b-T3: execve path.
         * The handler already called TCB_WriteRegisters with the new
         * image's entry point and stack.  Just Reply to unblock the
         * client (it will start at the fresh RIP); do NOT overwrite
         * rax/rip with the return value.  Return -3 to signal
         * orch_fault_loop: reply was sent, not exited. */
        if (ret == LUCAS_EXEC_REPLY_RAW) {
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            return -3;
        }

        regs.rax = (uint64_t)ret;
        /* PY6 · generalize PY2 manual-ret simulation.
         * Some CPU/seL4 combos botch the post-syscall `ret`: instead of
         * popping RSP into RIP, the thread resumes with RIP just +2 above
         * the syscall (rax also corrupted).  PY2 worked around this for
         * sysno 158 (arch_prctl).  Investigation in
         * docs/python-entry2-mystery.md shows the same +2 magic pattern
         * appears downstream in Python at 0x120f018 · so the bug is not
         * arch_prctl-specific, it's tied to the `syscall;ret` byte
         * sequence itself.
         *
         * Heuristic: peek the instruction byte at rip_post (= regs.rip+2
         * in the standard model · that's where the `ret` would live).  If
         * it's `c3`, do the manual pop here and skip the user-mode `ret`.
         * If it's anything else (mov/lea/jmp/...), fall back to the
         * standard +2 advance · the next instruction is benign and runs
         * normally.
         *
         * This generalization keeps busybox happy (its libc wrappers also
         * use `syscall;ret`, but they apparently weren't hitting the +2
         * bug for unrelated reasons · TBD; if smoke regresses, this
         * heuristic is too coarse and we narrow further). */
        uint8_t post_byte = 0;
        uintptr_t rip_post = regs.rip + 2;
        int read_rc = lucas_copy_from_client(st, rip_post, &post_byte, 1);
        int took_c3_path = 0;

        if (read_rc == 0 && post_byte == 0xc3) {
            /* syscall;ret pattern · pop the return addr from user stack
             * and jump there directly, bypassing the broken user `ret`. */
            uint64_t popped_rip = 0;
            if (lucas_copy_from_client(st, (uintptr_t)regs.rsp,
                                        &popped_rip, sizeof(popped_rip)) == 0) {
                regs.rip  = popped_rip;
                regs.rsp += 8;
                took_c3_path = 1;
            } else {
                /* Couldn't read the return slot · fall back to +2 so the
                 * fault loop stays healthy. */
                regs.rip += 2;
            }
        } else if (sysno == 56 /* SYS_clone */) {
            /* M2-bug-3: PY8 originally applied the manual-pop bypass here,
             * mirroring PY6's `c3` workaround.  Investigation in
             * docs/M2-bug-3-parent-rax-investigation.md showed that PY8 is
             * unsafe for fall-through clone callers: the pthread_test
             * fixture issues `syscall` at top-level without a preceding
             * `call`, so `[rsp]` holds `argc` (= 1), not a return address.
             * The bypass therefore set rip to 0x1 and the parent walked
             * into unmapped memory.
             *
             * Use the standard +2 advance · the next instruction
             * (`test %rax,%rax`) runs in user mode like any other
             * post-syscall fall-through.  For libc-wrapped clone where the
             * post-syscall byte IS 0xc3, the generic `c3` branch above
             * already handles the case.  Sysno=56 needs no special bypass. */
            regs.rip += 2;
        } else {
            /* Standard syscall advance · post-syscall instruction will
             * execute in user mode. */
            regs.rip += 2;
        }

        /* K2 · kernel +2 magic compensation for Python's high-text-range
         * syscalls.  PY-trace v2 (PR #49) confirmed the seL4 iretq path
         * adds +2 to LUCAS-written rip when the user TCB is in Python's
         * text range.  Pre-subtract 2 here so the kernel's +2 lands the
         * user at the intended post-syscall RIP.
         *
         * Gated on rip >= 0x01000000 to spare busybox + PY4 fixture (text
         * at 0x00400000) and other low-text-range binaries that don't
         * trigger the bug.  Skipped when the c3-path already ran · that
         * path sets regs.rip = popped_rip directly (no +2 applied), so the
         * kernel's +2 would still take effect there · investigation in
         * docs/python-entry2-mystery.md tracks the c3-path interaction. */
        if (!took_c3_path && regs.rip >= 0x01000000UL) {
            regs.rip -= 2;
        }
        /* U1 · signals · check pending queue after each successful syscall
         * return.  If a deliverable signal is queued, the helper rewrites
         * regs in-place to enter the user-installed handler.  Forward-
         * declared inline to keep this file's includes unchanged. */
        if (st->n_pending > 0) {
            extern int lucas_signals_try_deliver(lucas_state_t *st,
                                                  seL4_UserContext *regs);
            (void)lucas_signals_try_deliver(st, &regs);
        }
        /* On x86_64 the `syscall` instruction sets RCX = next RIP and
         * R11 = RFLAGS (for sysret-based return).  If seL4 resumes the
         * thread via sysret rather than iretq, RIP comes from RCX, so
         * we must mirror our updated RIP into RCX (and refresh R11 with
         * the current RFLAGS so sysret doesn't clobber flags weirdly). */
        regs.rcx = regs.rip;
        regs.r11 = regs.rflags;
        /* Write back ONLY the general regs (count=18: rip..r15).  We
         * must NOT touch fs_base/gs_base · the arch_prctl handler
         * (or any future TLS-altering syscall) sets those directly
         * via seL4_TCB_SetTLSBase, and our stale local copy would
         * overwrite the kernel-side change. */
#ifdef LUCAS_TRACE_L2_WR
        /* L2-spurious-rax · gated diagnostic.  Logs every fault-loop
         * WriteRegisters where rax is 0/-9/-38 so the cascade described in
         * docs/l2-spurious-rax-source.md is visible at boot. */
        if (regs.rax == 0 || regs.rax == (uint64_t)-9LL ||
            regs.rax == (uint64_t)-38LL) {
            printf("[l:wr-fault_loop:256] tcb=%lu rax=0x%lx rip=0x%lx sysno=%u\n",
                   (unsigned long)st->client_tcb,
                   (unsigned long)regs.rax,
                   (unsigned long)regs.rip,
                   sysno);
        }
#endif
        err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                       18, &regs);
        if (err) printf("[lucas] WriteRegisters failed (err=%d)\n", err);

#ifdef LUCAS_TRACE_RAX_READBACK
        /* L1-rax-readback: after WriteRegisters, immediately Read back to
         * verify rax landed.  Gated on rip range to limit noise. */
        if (regs.rip >= 0x00400000UL && regs.rip <= 0x01300000UL) {
            seL4_UserContext rb;
            int rerr = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                               sizeof(rb)/sizeof(seL4_Word), &rb);
            printf("[l:rax-rb] sysno=%u rip_wrote=0x%lx rip_rb=0x%lx rax_wrote=0x%lx rax_rb=0x%lx (rerr=%d)\n",
                   sysno, (unsigned long)regs.rip, (unsigned long)rb.rip,
                   (unsigned long)regs.rax, (unsigned long)rb.rax, rerr);
        }
#endif

        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));

        if (st->exited) return 1;
        return 0;
    }

    /* Non-syscall fault · log details from the IPC message AND a register
     * snapshot.  Do NOT auto-advance RIP · that loops forever. */
    seL4_Word mr0 = seL4_GetMR(0);
    seL4_Word mr1 = seL4_GetMR(1);
    seL4_Word mr2 = seL4_GetMR(2);
    seL4_Word mr3 = seL4_GetMR(3);

    seL4_UserContext regs;
    int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                      sizeof(regs)/sizeof(seL4_Word), &regs);
    printf("[lucas] FAULT %s (slot=%d) · faultIP=0x%lx addr=0x%lx ifetch=%lu fsr=0x%lx\n",
           fault_name(label), st->slot_index,
           (unsigned long)mr0, (unsigned long)mr1,
           (unsigned long)mr2, (unsigned long)mr3);
    if (err == 0) {
        printf("[lucas]   regs: rip=0x%lx rsp=0x%lx rbp=0x%lx rax=0x%lx\n",
               (unsigned long)regs.rip, (unsigned long)regs.rsp,
               (unsigned long)regs.rbp, (unsigned long)regs.rax);
        printf("[lucas]         rdi=0x%lx rsi=0x%lx rdx=0x%lx rcx=0x%lx\n",
               (unsigned long)regs.rdi, (unsigned long)regs.rsi,
               (unsigned long)regs.rdx, (unsigned long)regs.rcx);
    }

    if (--g_vm_fault_cap[slot] <= 0) {
        printf("[lucas] non-syscall fault cap reached (slot=%d) · suspending client\n",
               st->slot_index);
        seL4_TCB_Suspend(st->client_tcb);
        st->exited    = 1;
        st->exit_code = 139;   /* SIGSEGV-ish */
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
        return 1;
    }
    /* Reply without changes · keep state coherent for next iteration. */
    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    return 0;
}

/*
 * lucas_fault_loop — legacy wrapper (kept for compatibility).
 * Calls lucas_handle_one_fault in a loop until the client exits.
 * L3b no longer uses this directly; orch_fault_loop is the main loop.
 */
void lucas_fault_loop(lucas_state_t *st) {
    printf("[lucas] fault loop entering (legacy path, slot=%d)\n", st->slot_index);
    while (!st->exited) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(st->fault_ep, &badge);
        (void)badge;
        if (lucas_handle_one_fault(st, info)) break;
    }
    printf("[lucas] fault loop exited · client_exit_code=%d\n", st->exit_code);
}
