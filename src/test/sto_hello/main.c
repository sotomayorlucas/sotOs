/*
 * sotOs · sto_hello smoke test
 *
 * Sends a BEGIN to the STO server and expects a reply. Receives its
 * session endpoint cap from the root task via argv[1].
 */

#include <sto/protocol.h>
#include <sotapi/sotapi.h>
#include <sot/ipc.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
    printf("[hello] sto_hello starting\n");

    sot_cap_t server_ep = 0;
    if (argc >= 2) {
        server_ep = (sot_cap_t)strtoul(argv[1], NULL, 10);
    }
    if (server_ep == 0) {
        printf("[hello] no session cap in argv[1] · halting\n");
        while (1) sot_Yield();
        return -1;
    }
    sot_msg_init(&_m, 0);
    _m.label = STO_OP_BEGIN;
    _m.len = 0;
    sot_msg_call(server_ep, &_m);
    _lbl_info = _m.label; _len_info = _m.len;

    sot_word_t tx_id = sot_msg_get(&_m, 0);
    printf("[hello] received tx_id=%lu\n", (unsigned long)tx_id);
    printf("[hello] sto_test · OK\n");

    while (1) sot_Yield();
    return 0;
}
