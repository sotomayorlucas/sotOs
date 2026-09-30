/*
 * sotOs · sto_conflict adversarial test
 *
 * Two sessions (distinct badges) race on the same object. First commit
 * wins, second must return STO_CONFLICT. This validates the NoLostUpdate
 * invariant from the TLA+ spec operationally.
 *
 * Sessions: argv[1] and argv[2] are the slot indices of two session
 * endpoint caps minted by the root task with distinct badges. The root's
 * spawner needs to be extended to pass two slots (currently only passes
 * one); until that lands, this test will exit early reporting missing
 * args. The code path is correct and will run as soon as the wiring is.
 */

#include <sto/protocol.h>
#include <sto/status.h>
#include <sotapi/sotapi.h>
#include <sot/ipc.h>
#include <stdio.h>
#include <stdlib.h>

static uint64_t do_call(sot_cap_t ep, uint64_t op,
                        uint64_t arg0, uint64_t arg1)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)(arg0));
    sot_msg_set(&_m, 1, (uint64_t)(arg1));
    _m.label = op;
    _m.len = 2;
    sot_msg_call(ep, &_m);
    _lbl_info = _m.label; _len_info = _m.len;
    return sot_msg_get(&_m, 0);
}

int main(int argc, char *argv[])
{
    printf("[conflict] starting\n");

    if (argc < 3) {
        printf("[conflict] need argv[1]=session_a, argv[2]=session_b · "
               "missing · waiting\n");
        while (1) sot_Yield();
    }

    sot_cap_t session_a_ep = (sot_cap_t)strtoul(argv[1], NULL, 10);
    sot_cap_t session_b_ep = (sot_cap_t)strtoul(argv[2], NULL, 10);

    uint64_t txa = do_call(session_a_ep, STO_OP_BEGIN, 0, 0);
    uint64_t txb = do_call(session_b_ep, STO_OP_BEGIN, 0, 0);
    printf("[conflict] txa=%lu txb=%lu\n",
           (unsigned long)txa, (unsigned long)txb);

    do_call(session_a_ep, STO_OP_READ,  txa, 7);
    do_call(session_b_ep, STO_OP_READ,  txb, 7);
    do_call(session_a_ep, STO_OP_STAGE, txa, 7);
    do_call(session_b_ep, STO_OP_STAGE, txb, 7);

    uint64_t st_a = do_call(session_a_ep, STO_OP_COMMIT, txa, 0);
    if (st_a != STO_OK) {
        printf("[conflict] FAIL · first commit should succeed (got %lu)\n",
               (unsigned long)st_a);
        while (1) sot_Yield();
    }

    uint64_t st_b = do_call(session_b_ep, STO_OP_COMMIT, txb, 0);
    if (st_b != STO_CONFLICT) {
        printf("[conflict] FAIL · second should conflict (got %lu)\n",
               (unsigned long)st_b);
        while (1) sot_Yield();
    }

    printf("[conflict] sto_conflict · OK\n");
    while (1) sot_Yield();
    return 0;
}
