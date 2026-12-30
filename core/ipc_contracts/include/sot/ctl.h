/* SPDX-License-Identifier: MIT
 * sot/ctl.h · plano de control: sotsh_orch <-> (mercury_gate, mercury_shadow, slots).
 *
 * Pedido y respuesta viajan como registros (sot_ring_put_rec) por un sot_duplex
 * en la región de control de cada par. sotsh_orch es siempre el extremo A.
 * La respuesta es texto para mostrar al operador más un `status`. El texto se
 * considera NO confiable: sotsh lo sanea (solo imprimibles y '\n') antes de
 * mandarlo a la terminal, venga de quien venga.
 */
#pragma once
#include <stdint.h>

enum {
    SOT_CTL_PING = 1,        /* responde "ok" */
    SOT_CTL_STATUS = 2,      /* estado legible del PD */
    SOT_CTL_SET_PROFILE = 3, /* arg[0] = SOT_PROFILE_*            (mercury_gate) */
    SOT_CTL_ATTENUATE = 4,   /* arg[0] = slot, arg[1] = máscara   (mercury_gate) */
    SOT_CTL_SLOT_START = 5,  /* (slot) */
    SOT_CTL_SLOT_STOP = 6,   /* (slot) */
    SOT_CTL_LOG = 7,         /* últimos eventos, texto */
};

enum { SOT_CTL_OK = 0, SOT_CTL_EINVAL = 1, SOT_CTL_EBUSY = 2, SOT_CTL_ENOSYS = 3 };

#define SOT_CTL_TEXT_MAX 1500u

typedef struct sot_ctl_req {
    uint16_t op;
    uint16_t _rsvd;
    uint32_t seq;
    uint32_t arg[4];
} sot_ctl_req_t;

typedef struct sot_ctl_resp {
    uint16_t op;
    uint16_t status;
    uint32_t seq;
    uint32_t len;                       /* bytes válidos de text */
    char text[SOT_CTL_TEXT_MAX];
} sot_ctl_resp_t;

#define SOT_CTL_RESP_HDR 12u

/* Máscara de atenuación semántica (Modbus): qué clases de función deja pasar el gate. */
#define SOT_ATT_READ   1u   /* funciones 01-04 */
#define SOT_ATT_WRITE  2u   /* funciones 05, 06, 15, 16 */

/* SOT_CTL_EXEC: lo envía un cliente de operador (sot-launcher) a sotsh_orch.
 * El registro es sot_ctl_req_t seguido de la línea de comando (sin NUL).
 * sotsh la ejecuta con su propia autoridad y la muestra en la terminal: el
 * lanzador es una interfaz, no tiene capacidades de control propias. */
#define SOT_CTL_EXEC 8

/* SOT_CTL_EVENT: aviso no solicitado de un slot a quien lo controla (terminó,
 * faltó). Viaja como una respuesta con op = SOT_CTL_EVENT y seq = 0; `status`
 * lleva el nuevo estado (SOT_SLOT_*). No responde a ningún pedido. */
#define SOT_CTL_EVENT 9
enum { SOT_SLOT_STOPPED = 0, SOT_SLOT_RUNNING = 1, SOT_SLOT_EXITED = 2, SOT_SLOT_FAULTED = 3 };
