/*
 * sotOs · sto_hello smoke test
 *
 * Send a BEGIN to the STO server, expect a reply.
 *
 * Por ahora es un stub: el wiring de caps entre tasks se materializa en
 * deepen-1. Este archivo deja el shape de un client correcto para que la
 * estructura compile y sirva de template.
 */

#include <sto/protocol.h>
#include <sel4/sel4.h>
#include <stdio.h>

int main(void)
{
    printf("[hello] sto_hello starting\n");

    /* TODO(lucas): el cap del server endpoint vendrá del root task vía un
     * slot bien conocido. Placeholder mientras tanto. */
    seL4_CPtr server_ep = 2;

    seL4_MessageInfo_t info = seL4_MessageInfo_new(STO_OP_BEGIN, 0, 0, 0);
    info = seL4_Call(server_ep, info);

    seL4_Word tx_id = seL4_GetMR(0);
    printf("[hello] received tx_id=%lu\n", (unsigned long)tx_id);
    printf("[hello] sto_test · OK\n");

    while (1) seL4_Yield();
    return 0;
}
