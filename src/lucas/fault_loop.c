#include "fault_loop.h"
#include "state.h"

#include <sel4/sel4.h>
#include <stdio.h>

void lucas_fault_loop(lucas_state_t *st) {
    printf("[lucas] fault loop entering\n");
    while (!st->exited) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(st->fault_ep, &badge);
        seL4_Word label = seL4_MessageInfo_get_label(info);

        seL4_UserContext regs;
        int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                          sizeof(regs)/sizeof(seL4_Word), &regs);
        if (err) {
            printf("[lucas] ReadRegisters failed (err=%d)\n", err);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            return;
        }

        printf("[lucas] fault label=%lu rip=0x%lx rax=%lu (rdi=0x%lx rsi=0x%lx rdx=0x%lx)\n",
               (unsigned long)label,
               (unsigned long)regs.rip,
               (unsigned long)regs.rax,
               (unsigned long)regs.rdi,
               (unsigned long)regs.rsi,
               (unsigned long)regs.rdx);

        /* TODO Task 13+: dispatch on rax to a syscall handler.
         * For now, return -ENOSYS and advance RIP past the syscall instr (2 bytes). */
        regs.rax = (uint64_t)(-38);   /* -ENOSYS */
        regs.rip += 2;
        err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                       sizeof(regs)/sizeof(seL4_Word), &regs);
        if (err) {
            printf("[lucas] WriteRegisters failed (err=%d)\n", err);
        }

        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
    printf("[lucas] fault loop exited · client_exit_code=%d\n", st->exit_code);
}
