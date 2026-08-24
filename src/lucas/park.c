/*
 * sotOs · LUCAS · the one implementation of "resume a parked thread".
 *
 * See include/lucas/park.h for why this exists rather than being inlined at
 * each of the sixteen waking paths.
 */
#include <lucas/park.h>
#include <stdio.h>
#include <stdbool.h>

void lucas_park_resume(seL4_CPtr tcb, seL4_CPtr reply_cap, int64_t retval)
{
    /* Invoking cptr 0 is a fault, not an error return, so a caller that lost
     * track of its thread or its cap must not reach the kernel.  This is a
     * quiet no-op on the cap and a loud one on the TCB: a missing reply cap
     * usually means the waiter was already woken (a benign race between two
     * wake sources), while a missing TCB means the park recorded nothing and
     * the thread is about to be stranded. */
    if (tcb == 0) {
        printf("[park] resume with no TCB · reply_cap=%lu retval=%ld · thread stranded\n",
               (unsigned long)reply_cap, (long)retval);
        return;
    }
    if (reply_cap == 0) return;

    seL4_UserContext regs;
    if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
        /* The x86-64 sysret contract, in full.  rax carries the syscall's
         * return value; rip advances past the two-byte `syscall`; sysret
         * restores rip from rcx and rflags from r11, so both must be reloaded
         * or the thread resumes at whatever those happened to hold. */
        regs.rax  = (seL4_Word)retval;
        regs.rip += 2;
        regs.rcx  = regs.rip;
        regs.r11  = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
        printf("[l:wr-park] tcb=%lu rax=0x%lx rip=0x%lx\n",
               (unsigned long)tcb, (unsigned long)regs.rax,
               (unsigned long)regs.rip);
#endif
        seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
    }
    seL4_Send(reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
}
