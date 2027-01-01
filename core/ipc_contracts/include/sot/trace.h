/* SPDX-License-Identifier: MIT
 * sot/trace.h · sotTrace: un solo registro, ordenado y encadenado, de lo que pasó (v1.3).
 *
 * Hasta v1.2 cada PD contaba lo suyo en su propio registro de eventos: la frontera en el
 * suyo, Shadow Twin en el suyo, y lo que hacía el escritorio o el operador no quedaba en
 * ninguno. sotTrace (el PD `sot_trace`) junta esos registros en uno solo:
 *
 *   mercury_gate ───┐  cada fuente escribe SU registro (sot/mercury_events.h): una página
 *   mercury_shadow ─┤  con un solo escritor, que sot_trace mapea en solo lectura
 *   z_core ─────────┼──► sot_trace ──► sot_trace_rec_t ──► sotfs ──► sotDB ("trace/")
 *   sotsh_orch ─────┘     numera, encadena
 *
 * Qué garantiza:
 *  - Una fuente no se entera de que la leen y nunca espera: sot_trace no le manda nada. Por
 *    eso agregarlo no cambia lo que hay que creerle a la frontera.
 *  - Cada registro lleva un número `seq` sin saltos dentro de un arranque y un hash `chain`
 *    que compromete a todos los anteriores: sacar, cambiar o reordenar un registro se nota al
 *    recalcular la cadena (tools/verify_forensic_bundle.py).
 *  - Si sot_trace no llega a leer un evento antes de que su fuente lo pise, no lo esconde:
 *    deja un registro SOT_MEV_TRACE_LOST con cuántos se perdieron, que es parte de la cadena.
 *  - La fuente de un registro (`source`) la pone sot_trace según de qué página lo leyó: una
 *    fuente no puede hacerse pasar por otra.
 * Qué NO:
 *  - No es un registro de todo: las aperturas y cierres de conexión y las respuestas que
 *    salen bien no se guardan (sot_trace_wanted). Sí: lo aceptado, lo rechazado, lo atenuado,
 *    los señuelos, los diferenciales de Shadow Twin, los cambios de perfil, lo que hace el
 *    escritorio con un cliente que no es de confianza y el ciclo de vida de los slots.
 *  - La cadena prueba integridad del registro, no que sea completo: quien controla sot_trace
 *    puede no anotar. Y no hay hora: el sistema no tiene un reloj de pared.
 *  - `seq` vuelve a 1 en cada arranque; lo que ordena entre arranques es el número de montaje
 *    que sotfs le pone al guardarlo (`mount`) y la posición en sotDB.
 */
#pragma once
#include <stdint.h>
#include <sot/mercury_events.h>

/* De quién es un registro. El orden es el de las páginas que mapea sot_trace. */
enum { SOT_TRACE_GATE = 0, SOT_TRACE_SHADOW = 1, SOT_TRACE_ZCORE = 2, SOT_TRACE_ORCH = 3, SOT_TRACE_SOURCES = 4 };

/* Eventos que no son de la frontera. Usan el mismo sot_mev_t y siguen la numeración de
 * sot/mercury_events.h, que llega hasta 21.
 *
 * Los de z_core: `conn` es el cliente gráfico (su índice en la tabla de z_core) y `status` su
 * dominio de confianza (Z_TRUST_*, sot/zsurface.h). */
enum {
    SOT_MEV_Z_DECOY_CAPTURE = 32,   /* un cliente que no es el operador pidió una captura y recibió el cuadro señuelo;
                                     * `len` = ventanas ajenas que quedaron afuera */
    SOT_MEV_Z_WM_FAULT = 33,        /* z_wm faltó y z_core lo reinició; `len` = número de reinicio */
    SOT_MEV_Z_WM_HANG = 34,         /* z_wm dejó de contestar y el watchdog lo reinició; `len` = número de reinicio */
    SOT_MEV_Z_CLIP_BLOCKED = 35,    /* un pegado entre dominios quedó bloqueado; `field` = el cliente dueño de lo copiado */
    SOT_MEV_Z_CLIP_ALLOWED = 36,    /* el operador autorizó ese pegado, una vez */
    SOT_MEV_Z_WM_RESTART = 37,      /* el operador pidió reiniciar z_wm (`zwm restart`, o sotWeb); `len` = número de reinicio (v1.5) */
    /* Los de sotsh_orch: `slot` es el slot. */
    SOT_MEV_SLOT_START = 48,        /* el operador lo arrancó o lo reinició */
    SOT_MEV_SLOT_STOP = 49,         /* el operador lo detuvo */
    SOT_MEV_SLOT_STATE = 50,        /* el slot avisó que cambió de estado por su cuenta; `status` = SOT_SLOT_* (sot/ctl.h) */
    SOT_MEV_WEB_ACTION = 51,        /* sotsh_orch hizo algo porque sotWeb se lo pidió (v1.5): `status` = SOT_WEB_ACT_* (sot/web.h),
                                     * `len` = su argumento, `slot` = el slot o SOT_TRACE_NO_SLOT */
    SOT_MEV_WEB_REFUSED = 52,       /* sotWeb pidió algo fuera de la lista, o sobre un slot que no existe: no se hizo */
    SOT_MEV_WEB_DENIED = 53,        /* sotWeb avisó de pedidos sin token válido; `len` = cuántos van en este arranque */
    /* El de sot_trace. */
    SOT_MEV_TRACE_LOST = 63,        /* `len` eventos de esa fuente se pisaron antes de leerlos */
};

#define SOT_TRACE_NO_SLOT 0xffu     /* el evento no es de ningún slot */

typedef struct sot_trace_rec {
    uint64_t seq;           /* desde 1 en cada arranque, sin saltos */
    uint8_t source;         /* SOT_TRACE_* */
    uint8_t _pad[3];
    uint32_t mount;         /* 0 al salir de sot_trace; sotfs pone el número de montaje al guardarlo */
    sot_mev_t ev;           /* el evento tal cual lo escribió su fuente; ev.seq es su número ahí */
    uint8_t chain[32];      /* SHA-256(chain del registro anterior, seq, source, ev); el primero parte de 32 ceros */
} sot_trace_rec_t;          /* 112 bytes */

_Static_assert(sizeof(sot_trace_rec_t) == 112, "sot_trace_rec_t es parte del formato guardado en sotDB");

/* Lo que entra en la cadena, en este orden y sin relleno: 32 + 8 + 1 + 64 bytes. `mount` no entra:
 * lo pone otro PD, después. */
#define SOT_TRACE_CHAIN_INPUT (32u + 8u + 1u + sizeof(sot_mev_t))

/* De qué slot habla un evento, o SOT_TRACE_NO_SLOT si no es de ninguno. El cambio de perfil de la
 * frontera vale para todos los slots, aunque su evento traiga un número en ese campo. */
static inline uint8_t sot_trace_slot(const sot_mev_t *ev)
{
    return ev->kind == SOT_MEV_PROFILE ? SOT_TRACE_NO_SLOT : ev->slot;
}

/* Qué eventos se guardan. */
static inline int sot_trace_wanted(uint8_t kind)
{
    return kind != SOT_MEV_CONN_OPEN && kind != SOT_MEV_CONN_CLOSE && kind != SOT_MEV_EGRESS_OK;
}

static inline const char *sot_trace_source_name(uint8_t source)
{
    static const char *const names[SOT_TRACE_SOURCES] = { "gate", "shadow", "z_core", "orch" };
    return source < SOT_TRACE_SOURCES ? names[source] : "?";
}

/* El nombre de un evento, de cualquier fuente (para los de la frontera vale sot_mev_kind). */
static inline const char *sot_trace_kind(uint8_t kind)
{
    switch (kind) {
    case SOT_MEV_Z_DECOY_CAPTURE: return "CAPTURA-SENUELO";
    case SOT_MEV_Z_WM_FAULT: return "WM-FALTA";
    case SOT_MEV_Z_WM_HANG: return "WM-COLGADO";
    case SOT_MEV_Z_CLIP_BLOCKED: return "PEGADO-BLOQUEADO";
    case SOT_MEV_Z_CLIP_ALLOWED: return "PEGADO-AUTORIZADO";
    case SOT_MEV_Z_WM_RESTART: return "WM-REINICIO";
    case SOT_MEV_WEB_ACTION: return "WEB-ACCION";
    case SOT_MEV_WEB_REFUSED: return "WEB-RECHAZADA";
    case SOT_MEV_WEB_DENIED: return "WEB-SIN-TOKEN";
    case SOT_MEV_SLOT_START: return "SLOT-ARRANCA";
    case SOT_MEV_SLOT_STOP: return "SLOT-DETIENE";
    case SOT_MEV_SLOT_STATE: return "SLOT-ESTADO";
    case SOT_MEV_TRACE_LOST: return "PERDIDOS";
    default: return sot_mev_kind(kind);
    }
}

/* Control (sot/ctl.h) que atiende sot_trace, además de SOT_CTL_PING y SOT_CTL_STATUS. */
enum {
    SOT_CTL_TRACE_TAIL = 48,    /* arg[0] = cuántos (0: los que entren): los últimos registros, texto */
    SOT_CTL_TRACE_SLOT = 49,    /* arg[0] = slot: los últimos registros de ese slot */
};
