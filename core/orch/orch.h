/* SPDX-License-Identifier: MIT
 * orch · orquestador de sotBoxes sobre Microkit.
 *
 * En sotOs, orch creaba cajas en tiempo de ejecución (retype de untyped, fork,
 * spawn). En Microkit la topología es estática: los slots existen desde el
 * arranque y orch solo gobierna qué corre adentro y bajo qué perfil. Su
 * autoridad es exactamente el conjunto de canales de control que el SDF le da;
 * `orch_peer()` devuelve NULL para todo lo demás.
 */
#pragma once
#include <stdint.h>
#include <sot/trace.h>
#include <stdbool.h>
#include <sot/ring.h>
#include <sot/ctl.h>

typedef struct orch_peer {
    const char *name;        /* nombre del PD en el SDF */
    const char *alias;       /* nombre corto para el operador */
    const char *verbs;       /* qué se le puede pedir */
    int ch;                  /* canal, o -1 si el SDF no lo da */
    bool present;
    sot_duplex_t io;
    uint32_t next_seq;
    uint32_t pending;        /* pedidos sin respuesta */
} orch_peer_t;

void orch_init(void);
int orch_npeers(void);
orch_peer_t *orch_peer_at(int i);
orch_peer_t *orch_peer(const char *alias);
orch_peer_t *orch_peer_by_ch(int ch);
/* Envía un pedido. false si no hay capacidad o el anillo está lleno. */
bool orch_request(orch_peer_t *p, uint16_t op, uint32_t a0, uint32_t a1);
/* Lo mismo, con hasta ORCH_DATA_MAX bytes a continuación del pedido. */
#define ORCH_DATA_MAX 1024u
bool orch_request_data(orch_peer_t *p, uint16_t op, uint32_t a0, uint32_t a1, const void *data, uint32_t len);
/* 1 si copió una respuesta a *r, 0 si no hay. */
int orch_poll(orch_peer_t *p, sot_ctl_resp_t *r);

/* Deja anotado para sotTrace (sot/trace.h) algo que este PD hizo o supo de un slot:
 * SOT_MEV_SLOT_START, _STOP o _STATE. No hace nada si el SDF no tiene ese registro. */
void orch_trace(uint8_t kind, uint8_t slot, uint16_t status);
/* Lo mismo, con un número más (lo que sotWeb pidió, v1.5). */
void orch_trace_arg(uint8_t kind, uint8_t slot, uint16_t status, uint32_t arg);
