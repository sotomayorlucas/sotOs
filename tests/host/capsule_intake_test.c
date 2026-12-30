/* SPDX-License-Identifier: MIT
 * Prueba de host de execution/lucas/capsule_intake.c.
 *
 * Reproduce el defecto de secuencia que se encontró primero en el VMM de
 * sotHyper: una cápsula para una conexión que el slot ya liberó no puede dejar
 * al slot desfasado respecto del gate. El escenario es el real: el gate sella
 * tres cápsulas seguidas por el mismo enlace; la del medio es para una conexión
 * que ya no existe.
 */
#include <stdio.h>
#include <string.h>
#include "capsule.h"
#include "capsule_intake.h"
#include "ed25519.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

static uint8_t seed[32], pk[32], grammar[32];

static mc_capsule_ctx_t endpoint(const char *self, const char *peer, int signer)
{
    mc_capsule_ctx_t c;
    memset(&c, 0, sizeof c);
    mc_node_id(self, c.self_id);
    mc_node_id(peer, c.peer_id);
    memcpy(c.grammar_hash, grammar, 32);
    c.sign_seed = signer ? seed : NULL;
    c.link_public = pk;
    return c;
}

int main(void)
{
    memset(seed, 0x33, 32);
    memset(grammar, 0xA5, 32);
    mc_ed25519_public_key(seed, pk);
    mc_capsule_ctx_t gate = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", 1);
    mc_capsule_ctx_t slot = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", 0);

    const uint8_t msg[] = { 0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2 };
    uint8_t cap[3][MC_CAPSULE_MAX];
    size_t len[3];
    for (int i = 0; i < 3; i++) {
        len[i] = mc_capsule_seal(&gate, (uint64_t)i, msg, sizeof msg, cap[i], sizeof cap[i]);
    }
    const uint8_t *payload;
    size_t payload_len;
    int err = 0;

    CHECK(slot_capsule_intake(&slot, true, 1024, cap[0], (uint32_t)len[0], &payload, &payload_len, &err) == INTAKE_DELIVER,
          "capsula 0, conexion viva: se entrega");
    /* La conexión de la cápsula 1 ya no existe (el invitado cerró, o el slot se reinició). */
    CHECK(slot_capsule_intake(&slot, false, 1024, cap[1], (uint32_t)len[1], &payload, &payload_len, &err) == INTAKE_ORPHAN,
          "capsula 1, conexion liberada: se descarta como huerfana");
    /* Lo que importa: la siguiente, para una conexión viva, tiene que seguir entrando. */
    intake_t r = slot_capsule_intake(&slot, true, 1024, cap[2], (uint32_t)len[2], &payload, &payload_len, &err);
    if (r != INTAKE_DELIVER) {
        printf("FALLA: tras una capsula huerfana el slot quedo desfasado: resultado %d, error de capsula %d (E_SEQ = %d)\n",
               (int)r, err, MC_CAP_E_SEQ);
        fails++;
    }
    CHECK(slot.seq == gate.seq, "el slot y el gate siguen en la misma secuencia");

    /* Sin lugar en el invitado: la cápsula se verifica igual, así que la secuencia avanza. */
    mc_capsule_ctx_t gate2 = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", 1);
    mc_capsule_ctx_t slot2 = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", 0);
    len[0] = mc_capsule_seal(&gate2, 0, msg, sizeof msg, cap[0], sizeof cap[0]);
    len[1] = mc_capsule_seal(&gate2, 1, msg, sizeof msg, cap[1], sizeof cap[1]);
    CHECK(slot_capsule_intake(&slot2, true, 4, cap[0], (uint32_t)len[0], &payload, &payload_len, &err) == INTAKE_NO_ROOM,
          "sin lugar: se descarta");
    CHECK(slot_capsule_intake(&slot2, true, 1024, cap[1], (uint32_t)len[1], &payload, &payload_len, &err) == INTAKE_DELIVER,
          "y la siguiente entra");

    /* Una cápsula que no verifica NO avanza la secuencia: si lo hiciera, cualquiera
     * que escriba basura en el anillo podría desfasar al slot. */
    mc_capsule_ctx_t gate3 = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", 1);
    mc_capsule_ctx_t slot3 = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", 0);
    len[0] = mc_capsule_seal(&gate3, 0, msg, sizeof msg, cap[0], sizeof cap[0]);
    memcpy(cap[1], cap[0], len[0]);
    cap[1][200] ^= 1;
    err = 0;
    CHECK(slot_capsule_intake(&slot3, true, 1024, cap[1], (uint32_t)len[0], &payload, &payload_len, &err) == INTAKE_BAD
          && err == MC_CAP_E_AUTH, "firma alterada: se rechaza con E_AUTH");
    CHECK(slot3.seq == 0, "y la secuencia no avanza");
    CHECK(slot_capsule_intake(&slot3, true, 1024, cap[0], (uint32_t)len[0], &payload, &payload_len, &err) == INTAKE_DELIVER,
          "la autentica sigue entrando");
    /* Lo mismo aunque la conexión ya no exista: basura para una conexión muerta tampoco desfasa. */
    CHECK(slot_capsule_intake(&slot3, false, 1024, cap[1], (uint32_t)len[0], &payload, &payload_len, &err) == INTAKE_BAD,
          "basura para una conexion liberada: se rechaza, no cuenta como huerfana");
    CHECK(slot3.seq == 1, "y tampoco mueve la secuencia");

    printf(fails ? "capsule_intake_test: %d fallas\n" : "capsule_intake_test: ok (huerfana, sin lugar y no verificada: la secuencia del enlace se conserva)\n", fails);
    return fails != 0;
}
