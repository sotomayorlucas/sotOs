/*
 * sotOs · sto_isolation_test adversarial test
 *
 * Two sessions. Attacker (B) tries to operate on victim's (A) tx_id.
 *
 *  Defensa 1 (kernel): the badge on session_b_ep is distinct from
 *  session_a_ep; the server sees a different caller and rejects by
 *  owner_badge mismatch.
 *  Defensa 2 (server): sto_registry_find filters by owner_badge, so even
 *  if the kernel's badging were broken, the server still protects.
 *
 * Sessions: argv[1] = victim, argv[2] = attacker (distinct badges).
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
    printf("[sto-isolation] starting\n");

    if (argc < 3) {
        printf("[sto-isolation] need argv[1]=victim, argv[2]=attacker · "
               "missing · waiting\n");
        while (1) sot_Yield();
    }

    sot_cap_t session_a_ep   = (sot_cap_t)strtoul(argv[1], NULL, 10);
    sot_cap_t session_b_ep = (sot_cap_t)strtoul(argv[2], NULL, 10);

    uint64_t tx = do_call(session_a_ep, STO_OP_BEGIN, 0, 0);
    printf("[sto-isolation] victim has tx_id=%lu\n", (unsigned long)tx);

    /* Attacker tries to read on the victim's tx. Must be rejected. */
    uint64_t st = do_call(session_b_ep, STO_OP_READ, tx, 1);
    if (st != STO_INVALID_TX) {
        printf("[sto-isolation] FAIL · attacker should be rejected (got %lu)\n",
               (unsigned long)st);
        while (1) sot_Yield();
    }

    st = do_call(session_b_ep, STO_OP_COMMIT, tx, 0);
    if (st != STO_INVALID_TX) {
        printf("[sto-isolation] FAIL · attacker commit should be rejected\n");
        while (1) sot_Yield();
    }

    /* Victim still works. */
    if (do_call(session_a_ep, STO_OP_COMMIT, tx, 0) != STO_OK) {
        printf("[sto-isolation] FAIL · victim's own commit should succeed\n");
        while (1) sot_Yield();
    }

    printf("[sto-isolation] sto_isolation_test · OK · attacker rebuffed\n");
    while (1) sot_Yield();
    return 0;
}
