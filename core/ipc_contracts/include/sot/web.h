/* SPDX-License-Identifier: MIT
 * sot/web.h · sotWeb: el panel web del operador (v1.5).
 *
 * `sot_web` es un PD que atiende HTTP en un puerto de administración y le muestra a un navegador
 * lo que el operador ve en su consola: los slots, la frontera, sotTrace. Es el único PD del plano
 * del operador que habla con la red, y por eso está hecho para poder muy poco:
 *
 *   navegador ── red ── net_stack ══ anillos ══► sot_web ──┬─ LEE  la página de estado de Mercury
 *                                                          ├─ LEE  los últimos registros de sotTrace (sot_trace_tail_t)
 *                                                          ├─ LEE  lo que sotsh_orch publica (sot_web_state_t)
 *                                                          ├─ LEE  el paquete forense que sotfs le arma
 *                                                          └─ PIDE una de cinco cosas a sotsh_orch (sot_web_req_t)
 *                                                             (y le avisa cuando alguien prueba sin token)
 *
 * Qué garantiza el diseño:
 *  - sot_web no tiene canal ni memoria en común con mercury_gate, con ningún slot, con z_core ni
 *    con Shadow Twin. No puede atenuar nada: puede PEDÍRSELO a sotsh_orch, que es quien tiene esa
 *    autoridad, con un número de una lista cerrada (SOT_WEB_ACT_*). sotsh_orch arma la orden, la
 *    muestra en la terminal del operador como `[sotweb] ...` y la deja anotada en sotTrace.
 *  - El panel arranca CERRADO. El token del operador lo genera sotfs en cada arranque y se ve solo
 *    en sotsh, cuando el operador lo pide (`web token`); recién ahí sotsh_orch publica su SHA-256.
 *    sot_web no conoce el token: recibe ese hash y compara. Sin él no entrega estado ni pide nada.
 *    `web off` lo vuelve a cerrar.
 *  - Cada página compartida tiene un solo escritor (tests/check_sdf.py, I24).
 * Qué NO:
 *  - Va por HTTP en claro. Quien escucha la red ve el token y lo puede usar. Es un panel para una
 *    red de administración, no para Internet (docs/ARCHITECTURE.md, sección 6).
 *  - Un sot_web comprometido puede pedir cualquiera de las cinco cosas, sin token: el token lo
 *    comprueba él. Lo que no puede es pedir otra cosa.
 */
#pragma once
#include <stdint.h>
#include <sot/mercury_events.h>
#include <sot/trace.h>

/* ---- lo que sot_web le puede pedir a sotsh_orch: un anillo de registros de un solo escritor ---- */

enum {
    SOT_WEB_ACT_ATTENUATE = 1,  /* slot, arg = SOT_WEB_ATT_*: como `mercury attenuate slotN ...` */
    SOT_WEB_ACT_PROFILE = 2,    /* arg = 0 hardening, 1 deception: como `mercury profile ...` */
    SOT_WEB_ACT_SLOT_RESET = 3, /* slot: como `slot N reset` */
    SOT_WEB_ACT_WM_RESTART = 4, /* como `zwm restart` */
    SOT_WEB_ACT_BUNDLE = 5,     /* que sotfs le arme a sot_web el paquete forense */
    SOT_WEB_ACT_NOTE_DENIED = 6,/* no pide nada: avisa que hubo pedidos sin token válido (arg = cuántos van) */
};
enum { SOT_WEB_ATT_NONE = 0, SOT_WEB_ATT_RO = 1, SOT_WEB_ATT_RW = 3 };

typedef struct sot_web_req {
    uint32_t seq;               /* 1, 2, 3...: sotsh_orch dice en sot_web_state_t hasta cuál atendió */
    uint16_t action;            /* SOT_WEB_ACT_* */
    uint8_t slot;
    uint8_t _pad;
    uint32_t arg;
} sot_web_req_t;                /* 12 bytes */
_Static_assert(sizeof(sot_web_req_t) == 12, "un pedido de sotWeb mide 12 bytes");

/* ---- lo que sotsh_orch le publica a sot_web: una página, con contador par/impar ---- */

#define SOT_WEB_STATE_MAGIC 0x31424557u     /* "WEB1" */
#define SOT_WEB_SLOTS 16u
enum { SOT_WEB_DONE_OK = 0, SOT_WEB_DONE_REFUSED = 1 };     /* refused: fuera de la lista, o el slot no existe */

typedef struct sot_web_state {
    uint32_t seq;               /* impar mientras sotsh_orch escribe */
    uint32_t magic;
    uint8_t token_hash[32];     /* SHA-256 del token del operador, en ASCII; vale si token_ready */
    uint32_t token_ready;       /* 0: todavía no hay token (sin disco, o sotfs no montó): sot_web no atiende nada */
    uint32_t done_seq;          /* último sot_web_req_t atendido */
    uint32_t done_status;       /* SOT_WEB_DONE_* del último */
    uint32_t nslots;
    uint8_t slot_state[SOT_WEB_SLOTS];  /* SOT_SLOT_* (sot/ctl.h) de cada slot, o 0xff si no se sabe */
    uint32_t has_zserver;       /* 1: este sistema tiene escritorio, y `zwm restart` se puede pedir */
} sot_web_state_t;              /* 76 bytes */

/* ---- lo que sot_trace le publica a quien quiera mirar: sus últimos registros ---- */

#define SOT_TRACE_TAIL_MAGIC 0x314C4954u    /* "TIL1" */
#define SOT_TRACE_TAIL_RECS 128u

typedef struct sot_trace_tail {
    uint32_t seq;               /* impar mientras sot_trace escribe */
    uint32_t magic;
    uint64_t last;              /* el `seq` del registro más nuevo (0: ninguno todavía) */
    uint64_t lost[SOT_TRACE_SOURCES];   /* eventos perdidos, por fuente */
    uint64_t wm_restarts;       /* cuántas veces se reinició z_wm en este arranque, por lo que fuere */
    sot_trace_rec_t rec[SOT_TRACE_TAIL_RECS];   /* el registro n está en rec[(n - 1) % SOT_TRACE_TAIL_RECS] */
} sot_trace_tail_t;
_Static_assert(sizeof(sot_trace_tail_t) <= 0x4000, "los ultimos registros entran en cuatro paginas");

/* ---- el token ---- */

#define SOT_WEB_TOKEN_DOMAIN "sotOs Clementina: token de operador de sotWeb v1"
#define SOT_WEB_TOKEN_CHARS 24u             /* dígitos hexadecimales: 96 bits del SHA-256 */

/* ---- el paquete forense hacia sot_web: un anillo de bytes (sot/ring.h) que escribe sotfs ----
 * Son los mismos renglones que `trace export` saca por el serie, byte por byte, con la firma al
 * final: el archivo que baja el panel lo comprueba tools/verify_forensic_bundle.py sin cambios.
 * Después del último va un renglón con SOT_WEB_BUNDLE_END, que no es parte del paquete; sotfs lo
 * escribe siempre, también si no pudo armar nada. */
#define SOT_WEB_BUNDLE_END "#fin\n"
