/* SPDX-License-Identifier: MIT
 * sot/mercury_events.h · bitácora de eventos de Mercury.
 *
 * Un escritor (mercury_gate o mercury_shadow, cada uno con su región) y
 * cualquier número de lectores en solo lectura (mercury-ui). Es un anillo que
 * se pisa: el escritor nunca espera. Cada lector lleva su propio cursor y, si
 * se atrasó más de una vuelta, salta y cuenta lo perdido. Un evento se publica
 * escribiendo el registro y después avanzando `widx`.
 */
#pragma once
#include <stdint.h>

#define SOT_MEV_MAGIC 0x5645434Du /* "MCEV" */

enum {
    SOT_MEV_CONN_OPEN = 1, SOT_MEV_CONN_CLOSE = 2,
    SOT_MEV_ACCEPT = 3,        /* pedido aceptado por el contrato y entregado en cápsula */
    SOT_MEV_REJECT = 4,        /* pedido rechazado por el contrato (perfil hardening: se corta) */
    SOT_MEV_ATTENUATED = 5,    /* bien formado, pero la atenuación vigente no lo deja pasar */
    SOT_MEV_DECOY = 6,         /* rechazado y contestado por el gate (perfil deception) */
    SOT_MEV_FRAMING = 7,       /* el flujo no se puede delimitar en mensajes */
    SOT_MEV_EGRESS_OK = 8,     /* respuesta del sotBox aceptada y enviada */
    SOT_MEV_EGRESS_REJECT = 9, /* respuesta del sotBox fuera de contrato o sin pedido: no sale */
    SOT_MEV_PROFILE = 10,
    /* Agregados en v0.3. Perfil deception, pedido bien formado que la atenuación del slot
     * no deja pasar: lo contesta el gate con un señuelo de la tabla del slot. */
    SOT_MEV_DECOY_READ = 11,   /* una lectura, contestada con valores de la tabla */
    SOT_MEV_DECOY_WRITE = 12,  /* una escritura, contestada como si se hubiera hecho */
    SOT_MEV_SHADOW_I = 16,     /* comic rechaza, el legado acepta */
    SOT_MEV_SHADOW_II = 17,    /* comic acepta, el legado rechaza */
    SOT_MEV_SHADOW_III = 18,   /* los dos aceptan, difiere la proyección de un campo */
    SOT_MEV_SHADOW_IV = 19,    /* el legado falta en el dominio desechable */
    SOT_MEV_SHADOW_ORACLE = 20,/* el veredicto recalculado por comic-vm difiere del del gate */
    /* Agregados en v0.3 (los anteriores no cambiaron). */
    SOT_MEV_SHADOW_TIMEOUT = 21,/* el gemelo no terminó la muestra a tiempo: lo cortó el watchdog */
};

typedef struct sot_mev {
    uint64_t seq;
    uint8_t kind;
    uint8_t slot;
    uint16_t conn;
    uint16_t status;      /* código de comic (COMIC_E_*), o del legado en eventos de shadow */
    uint16_t field;       /* id de campo cuando aplica, 0xffff si no */
    uint32_t err_at;      /* offset del error dentro del mensaje */
    uint32_t len;         /* longitud del mensaje */
    uint8_t fc;           /* código de función Modbus, si se llegó a leer */
    uint8_t _pad[7];
    uint8_t head[32];     /* primeros bytes del mensaje */
} sot_mev_t;              /* 64 bytes */

typedef struct sot_mev_log {
    uint32_t magic;
    uint32_t cap;         /* registros */
    volatile uint64_t widx;
    uint64_t alerts;      /* shadow: alertas emitidas */
    uint64_t _rsvd[5];
    sot_mev_t ev[];
} sot_mev_log_t;

static inline void sot_mev_init(sot_mev_log_t *l, uint64_t bytes)
{
    l->magic = SOT_MEV_MAGIC;
    l->cap = (uint32_t)((bytes - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t));
}

static inline void sot_mev_put(sot_mev_log_t *l, const sot_mev_t *e)
{
    uint64_t w = l->widx;
    l->ev[w % l->cap] = *e;
    l->ev[w % l->cap].seq = w;
    __atomic_store_n(&l->widx, w + 1, __ATOMIC_RELEASE);
}

/* Lector: 1 = copió un evento y avanzó el cursor; 0 = no hay. `cap` es el
 * tamaño que el lector deduce de SU mapeo, no el del encabezado. */
static inline int sot_mev_next(const sot_mev_log_t *l, uint32_t cap, uint64_t *cursor, sot_mev_t *out)
{
    uint64_t w = __atomic_load_n(&l->widx, __ATOMIC_ACQUIRE);
    if (*cursor >= w) { *cursor = w; return 0; }
    if (w - *cursor > cap) *cursor = w - cap;
    *out = l->ev[*cursor % cap];
    if (__atomic_load_n(&l->widx, __ATOMIC_ACQUIRE) - *cursor > cap) return 0;   /* lo pisaron mientras se copiaba */
    (*cursor)++;
    return 1;
}

static inline const char *sot_mev_kind(uint8_t k)
{
    switch (k) {
    case SOT_MEV_CONN_OPEN: return "CONEXION";
    case SOT_MEV_CONN_CLOSE: return "CIERRE";
    case SOT_MEV_ACCEPT: return "ACEPTA";
    case SOT_MEV_REJECT: return "RECHAZA";
    case SOT_MEV_ATTENUATED: return "ATENUA";
    case SOT_MEV_DECOY: return "SENUELO";
    case SOT_MEV_FRAMING: return "TRAMA";
    case SOT_MEV_EGRESS_OK: return "SALE";
    case SOT_MEV_EGRESS_REJECT: return "NO-SALE";
    case SOT_MEV_PROFILE: return "PERFIL";
    case SOT_MEV_DECOY_READ: return "SENUELO-LEE";
    case SOT_MEV_DECOY_WRITE: return "SENUELO-ESCRIBE";
    case SOT_MEV_SHADOW_I: return "TIPO-I";
    case SOT_MEV_SHADOW_II: return "TIPO-II";
    case SOT_MEV_SHADOW_III: return "TIPO-III";
    case SOT_MEV_SHADOW_IV: return "TIPO-IV";
    case SOT_MEV_SHADOW_ORACLE: return "ORACULO";
    case SOT_MEV_SHADOW_TIMEOUT: return "TIMEOUT";
    default: return "?";
    }
}

/* Agregado en v0.4 (lo anterior no cambió). Un `status` de SOT_MEV_STATUS_STAGE en adelante no
 * es de comic: lo dio una etapa de validación anterior al reconocedor generado, y lo que sobra
 * es el código de esa etapa. Hoy hay una sola: la capa de enlace de DNP3 (CRC-16 y bloques,
 * mercury/dnp3/dnp3_link.h), y entonces `err_at` es un offset de la trama, no del registro.
 * El campo `fc` de sot_mev_t es el código de función del protocolo del slot, sea cual sea. */
#define SOT_MEV_STATUS_STAGE 64
/* Agregado en v0.8. De SOT_MEV_STATUS_SESSION en adelante el mensaje pertenece al contrato, pero
 * no le tocaba: lo rechazó la máquina de sesión de su conexión (mercury/gate/session.h). */
#define SOT_MEV_STATUS_SESSION 96

static inline const char *sot_comic_status(uint16_t s)
{
    static const char *n[] = { "OK", "TRUNC", "TRAIL", "CONST", "ENUM", "PAD", "BOOL", "WHERE", "ARITH",
                               "MATCH", "COUNT", "TOOLONG", "CAP", "TAPE" };
    if (s >= SOT_MEV_STATUS_SESSION) return "SESION";
    if (s >= SOT_MEV_STATUS_STAGE) return "PREVIA";
    return s < 14 ? n[s] : "?";
}

/* Una línea de texto ASCII por evento. Devuelve la longitud (sin NUL). */
static inline int sot_mev_fmt(const sot_mev_t *e, char *b, int cap)
{
    static const char hx[] = "0123456789abcdef";
    int n = 0;
#define SOT__S(s) do { const char *q = (s); while (*q && n < cap - 1) b[n++] = *q++; } while (0)
#define SOT__U(v) do { char t[24]; int k = 0; uint64_t x = (v); do { t[k++] = (char)('0' + x % 10); x /= 10; } while (x); \
                       while (k && n < cap - 1) b[n++] = t[--k]; } while (0)
    SOT__S("#"); SOT__U(e->seq); SOT__S(" "); SOT__S(sot_mev_kind(e->kind));
    if (e->kind == SOT_MEV_PROFILE) { SOT__S(e->status ? " deception" : " hardening"); b[n] = 0; return n; }
    SOT__S(" c"); SOT__U(e->conn);
    if (e->kind == SOT_MEV_CONN_OPEN || e->kind == SOT_MEV_CONN_CLOSE) { b[n] = 0; return n; }
    if (e->fc) { SOT__S(" fc="); SOT__U(e->fc); }
    if (e->status) { SOT__S(" "); SOT__S(e->kind >= SOT_MEV_SHADOW_I ? "st=" : "E_");
                     if (e->kind >= SOT_MEV_SHADOW_I) SOT__U(e->status); else SOT__S(sot_comic_status(e->status));
                     SOT__S("@"); SOT__U(e->err_at); }
    SOT__S(" "); SOT__U(e->len); SOT__S("b ");
    uint32_t show = e->len < 12 ? e->len : 12;
    for (uint32_t i = 0; i < show && n < cap - 3; i++) { b[n++] = hx[e->head[i] >> 4]; b[n++] = hx[e->head[i] & 15]; }
    if (e->len > show) SOT__S("..");
#undef SOT__S
#undef SOT__U
    b[n] = 0;
    return n;
}
