#include "fault_loop.h"
#include "state.h"
#include "dispatch.h"

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <stdio.h>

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

void lucas_fault_loop(lucas_state_t *st) {
    printf("[lucas] fault loop entering\n");
    int vm_fault_cap = 8;   /* limit the spam from runaway non-syscall faults */
    while (!st->exited) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(st->fault_ep, &badge);
        seL4_Word label = seL4_MessageInfo_get_label(info);

        if (label == LUCAS_FAULT_UNKNOWN_SYSCALL) {
            /* Linux syscall · the path we already know works. */
            seL4_UserContext regs;
            int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                              sizeof(regs)/sizeof(seL4_Word), &regs);
            if (err) {
                printf("[lucas] ReadRegisters failed (err=%d)\n", err);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                return;
            }
            unsigned int sysno = (unsigned int)regs.rax;
            uint64_t stack_top_val = 0xDEADBEEFCAFEBABEULL;
            peek_client_qword(st, regs.rsp, &stack_top_val);
            printf("[lucas] >>> syscall sysno=%u rip=0x%lx rsp=0x%lx [rsp]=0x%lx\n",
                   sysno, (unsigned long)regs.rip, (unsigned long)regs.rsp,
                   (unsigned long)stack_top_val);
            printf("[lucas]     rdi=0x%lx rsi=0x%lx rdx=0x%lx rcx=0x%lx r10=0x%lx r8=0x%lx r9=0x%lx\n",
                   (unsigned long)regs.rdi, (unsigned long)regs.rsi,
                   (unsigned long)regs.rdx, (unsigned long)regs.rcx,
                   (unsigned long)regs.r10, (unsigned long)regs.r8, (unsigned long)regs.r9);
            printf("[lucas]     rbp=0x%lx rbx=0x%lx r11=0x%lx r12=0x%lx r13=0x%lx r14=0x%lx r15=0x%lx\n",
                   (unsigned long)regs.rbp, (unsigned long)regs.rbx,
                   (unsigned long)regs.r11, (unsigned long)regs.r12,
                   (unsigned long)regs.r13, (unsigned long)regs.r14, (unsigned long)regs.r15);
            printf("[lucas]     fs_base=0x%lx gs_base=0x%lx rflags=0x%lx\n",
                   (unsigned long)regs.fs_base, (unsigned long)regs.gs_base,
                   (unsigned long)regs.rflags);
            lucas_handler_fn handler = lucas_dispatch(sysno);
            int64_t ret = handler(st,
                                   regs.rdi, regs.rsi, regs.rdx,
                                   regs.r10, regs.r8,  regs.r9);
            regs.rax = (uint64_t)ret;
            regs.rip += 2;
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
            err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                           18, &regs);
            if (err) printf("[lucas] WriteRegisters failed (err=%d)\n", err);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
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
        printf("[lucas] FAULT %s · faultIP=0x%lx addr=0x%lx ifetch=%lu fsr=0x%lx\n",
               fault_name(label),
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

        if (--vm_fault_cap <= 0) {
            printf("[lucas] non-syscall fault cap reached · suspending client\n");
            seL4_TCB_Suspend(st->client_tcb);
            st->exited    = 1;
            st->exit_code = 139;   /* SIGSEGV-ish */
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            break;
        }
        /* Reply without changes · keep state coherent for next iteration. */
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
    printf("[lucas] fault loop exited · client_exit_code=%d\n", st->exit_code);
}
