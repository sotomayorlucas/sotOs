/*
 * sotOs · lucas-orchestrator process.
 *
 * Per spec Section 7, every Linux process running on sotOs lives inside
 * a sotBox.  The orchestrator owns the sotBox table, the fault EP for
 * client syscall traps, and the lifecycle (spawn / fork / execve / wait4).
 *
 * T1 placeholder: prints 'orch alive' and suspends.  T2 wires the IPC
 * loop.
 */

#include <stdio.h>
#include <sel4/sel4.h>

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    printf("[orch] alive · placeholder process · L3a-T1\n");
    seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    return 0;
}
