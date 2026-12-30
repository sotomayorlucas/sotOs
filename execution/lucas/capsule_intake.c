/* SPDX-License-Identifier: MIT */
#include "capsule_intake.h"

intake_t slot_capsule_intake(mc_capsule_ctx_t *rx, bool conn_exists, uint32_t inbox_room,
                             const uint8_t *capsule, uint32_t len,
                             const uint8_t **payload, size_t *payload_len, int *capsule_error)
{
    /* Primero se abre, siempre: es lo que mantiene la secuencia del enlace. */
    int rc = mc_capsule_open(rx, capsule, len, payload, payload_len);
    if (rc != MC_CAP_OK) {
        *capsule_error = rc;
        return INTAKE_BAD;
    }
    if (!conn_exists) {
        return INTAKE_ORPHAN;
    }
    if (*payload_len > inbox_room) {
        return INTAKE_NO_ROOM;
    }
    return INTAKE_DELIVER;
}
