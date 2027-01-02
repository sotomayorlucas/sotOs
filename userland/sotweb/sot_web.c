/* SPDX-License-Identifier: MIT
 * sot_web · el panel web del operador (v1.5). El contrato está en sot/web.h; léalo primero.
 *
 * Este PD atiende HTTP en el puerto de gestión y hace cuatro cosas, nada más:
 *
 *   GET  /, /app.css, /app.js   la página: tres archivos que viajan dentro de este ELF (cero CDN)
 *   GET  /api/state             lo que se ve: slots, frontera, sotTrace          (con token)
 *   GET  /api/caps              el mapa de capacidades, generado del SDF         (con token)
 *   GET  /api/bundle            el paquete forense que sotfs le dejó             (con token)
 *   POST /api/action            pedirle UNA cosa de la lista a sotsh_orch        (con token)
 *
 * Cómo leerlo:
 *  - Todo lo que llega de la red se copia a un buffer propio y se valida ahí (web_http.c) antes de
 *    usarlo. Lo que no pasa se contesta con un código y la conexión se cierra.
 *  - Una conexión, un pedido, una respuesta, y se cierra. No hay sesiones ni cookies: cada pedido
 *    a /api trae el token en su cabecera.
 *  - El token no está acá. sotsh_orch publica su SHA-256; se calcula el del que llegó y se comparan
 *    sin cortar en la primera diferencia.
 *  - Este PD no decide nada del sistema: arma un pedido de 12 bytes con un número de acción y se
 *    lo deja a sotsh_orch, que es quien tiene la autoridad, lo muestra y lo anota.
 *  - No hay memoria dinámica: ocho conexiones, cada una con sus buffers, en tamaño fijo.
 *
 * Invariantes, en llano:
 *  - Una respuesta nunca mezcla conexiones: cada registro hacia la red lleva el lugar y la época de
 *    la conexión que lo pidió, y net_stack descarta lo que no coincide.
 *  - El JSON de estado se arma entero antes de mandar el primer byte; si no entra, se contesta 503.
 *  - Nada que venga de un slot se interpreta: los primeros bytes de un mensaje viajan como
 *    hexadecimal y es el navegador quien los muestra, como texto.
 */
#include <microkit.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ctl.h>
#include <sot/mercury_status.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include <sot/trace.h>
#include <sot/web.h>
#include "layout.h"
#include "sha256.h"
#include "web_http.h"

/* Los pone el SDF. */
uintptr_t net_vaddr, status_vaddr, tail_vaddr, state_vaddr, req_vaddr, bundle_vaddr;

#define CH_NET 1
#define CH_ORCH 2
#define CH_FS 3

#define DYN_MAX 0x8000u         /* el JSON más largo que se arma para una conexión */
#define HEAD_MAX 704u           /* las cabeceras de una respuesta */
#define FEED_MAX 64u            /* registros de sotTrace por respuesta */
#define DENIED_EVERY 32u        /* cada cuántos pedidos sin token se le avisa al operador (además del primero) */

/* ---- los tres archivos de la página y el mapa de capacidades: van dentro del ELF (assets.S) ---- */
extern const uint8_t web_index_html[], web_index_html_end[], web_app_css[], web_app_css_end[];
extern const uint8_t web_app_js[], web_app_js_end[], web_caps_json[], web_caps_json_end[];

typedef enum { C_FREE = 0, C_READING, C_SENDING } conn_state_t;

typedef struct conn {
    conn_state_t state;
    uint32_t epoch;                     /* la que net_stack le puso al abrirla (sot/stream.h) */
    uint32_t in_len;
    uint8_t in[WEB_HEAD_MAX + WEB_BODY_MAX];
    char head[HEAD_MAX];                /* cabeceras de la respuesta */
    uint32_t head_len, head_off;
    const uint8_t *body;                /* un archivo del ELF o `dyn`; NULL si el cuerpo es el paquete */
    uint32_t body_len, body_off;
    bool from_bundle;
    uint8_t dyn[DYN_MAX];
} conn_t;

static conn_t conns[L_WEB_CONNS];
static sot_duplex_t net;                /* rx: lo que llega de la red; tx: lo que sale */
static sot_ring_t req_ring, bundle;
static bool net_dirty;
static uint32_t req_seq;                /* el último pedido que se le hizo a sotsh_orch */
static uint64_t denied;                 /* pedidos a /api sin token válido */
static enum { B_NONE = 0, B_PENDING, B_READY } bundle_state;
static uint32_t bundle_seq, bundle_bytes;

/* ------------------------------------------------------------------ */
/* Un escritor de texto acotado: si no entra, lo anota y no escribe     */
/* ------------------------------------------------------------------ */

typedef struct out {
    char *p;
    uint32_t len, cap;
    bool over;
} out_t;

static void put_n(out_t *o, const char *s, uint32_t n)
{
    if (o->over || n > o->cap - o->len) {
        o->over = true;
        return;
    }
    memcpy(o->p + o->len, s, n);
    o->len += n;
}

static void put(out_t *o, const char *s)
{
    put_n(o, s, (uint32_t)strlen(s));
}

static void put_u(out_t *o, uint64_t v)
{
    char digits[21], *d = digits + sizeof digits - 1;
    *d = 0;
    do {
        *--d = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    put(o, d);
}

static void put_hex(out_t *o, const uint8_t *b, uint32_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) {
        char two[2] = { digits[b[i] >> 4], digits[b[i] & 15] };
        put_n(o, two, 2);
    }
}

/* Una cadena JSON. Solo se usa con textos de este sistema, pero escapa igual lo que haga falta. */
static void put_str(out_t *o, const char *s)
{
    put(o, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            char two[2] = { '\\', (char)c };
            put_n(o, two, 2);
        } else if (c < 0x20 || c >= 0x7f) {
            put(o, "?");
        } else {
            put_n(o, (const char *)&c, 1);
        }
    }
    put(o, "\"");
}

/* `"clave":` */
static void key(out_t *o, const char *name)
{
    put_str(o, name);
    put(o, ":");
}

/* ------------------------------------------------------------------ */
/* Respuestas                                                          */
/* ------------------------------------------------------------------ */

/* Las cabeceras que lleva toda respuesta. La política de contenido deja cargar solo lo que sirve este
 * mismo puerto: ni un script de otro lado, ni en línea, ni la página dentro de un marco ajeno. */
static const char COMMON[] =
    "Connection: close\r\n"
    "Cache-Control: no-store\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";

static void respond(conn_t *c, int code, const char *type, const uint8_t *body, uint32_t len, const char *extra)
{
    out_t h = { .p = c->head, .cap = sizeof c->head };
    put(&h, "HTTP/1.1 ");
    put_u(&h, (uint64_t)code);
    put(&h, " ");
    put(&h, web_http_reason(code));
    put(&h, "\r\nContent-Type: ");
    put(&h, type);
    put(&h, "\r\nContent-Length: ");
    put_u(&h, len);
    put(&h, "\r\n");
    put(&h, COMMON);
    if (extra) put(&h, extra);
    put(&h, "\r\n");
    c->head_len = h.len;
    c->head_off = 0;
    c->body = body;
    c->body_len = len;
    c->body_off = 0;
    c->from_bundle = false;
    c->state = C_SENDING;
}

/* Un error, o una respuesta corta: `{"error":"..."}` o el JSON que venga. */
static void respond_json(conn_t *c, int code, const char *json)
{
    uint32_t n = (uint32_t)strlen(json);
    memcpy(c->dyn, json, n);
    respond(c, code, "application/json", c->dyn, n, NULL);
}

static bool to_net(uint8_t type, const conn_t *c, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = (uint16_t)(c - conns), .len = len, .epoch = c->epoch };
    if (sot_ring_space(&net.tx) < 4 + sizeof h + len) return false;
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&net.tx, rec, (uint32_t)sizeof h + len)) return false;
    net_dirty = true;
    return true;
}

/* Manda lo que entre en el anillo de lo que le falta a esta conexión. Cuando termina, la cierra. */
static void pump(conn_t *c)
{
    static uint8_t chunk[SOT_STREAM_CHUNK];
    while (c->state == C_SENDING) {
        if (c->head_off < c->head_len) {
            uint32_t n = c->head_len - c->head_off > SOT_STREAM_CHUNK ? SOT_STREAM_CHUNK : c->head_len - c->head_off;
            if (!to_net(SOT_STREAM_DATA, c, c->head + c->head_off, n)) return;
            c->head_off += n;
        } else if (c->body_off < c->body_len) {
            uint32_t n = c->body_len - c->body_off > SOT_STREAM_CHUNK ? SOT_STREAM_CHUNK : c->body_len - c->body_off;
            const uint8_t *from = c->body + c->body_off;
            if (c->from_bundle) {
                /* El paquete se lee del anillo de sotfs sin consumirlo: se puede bajar otra vez. Si ya
                 * no está (se pidió otro), la descarga se corta: le va a faltar la firma y no verifica. */
                if (bundle_state != B_READY || sot_ring_peek(&bundle, c->body_off, chunk, n) != n) {
                    c->body_off = c->body_len;
                    continue;
                }
                from = chunk;
            }
            if (!to_net(SOT_STREAM_DATA, c, from, n)) return;
            c->body_off += n;
        } else {
            if (!to_net(SOT_STREAM_CLOSE, c, 0, 0)) return;
            c->state = C_FREE;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Lo que se lee de los otros PDs: siempre una copia, y entera          */
/* ------------------------------------------------------------------ */

static bool state_read(sot_web_state_t *out)
{
    const sot_web_state_t *page = (const sot_web_state_t *)state_vaddr;
    for (int tries = 0; tries < 8; tries++) {
        uint32_t s0 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) continue;
        memcpy(out, page, sizeof *out);
        if (__atomic_load_n(&page->seq, __ATOMIC_ACQUIRE) == s0) return out->magic == SOT_WEB_STATE_MAGIC;
    }
    return false;
}

typedef struct feed {
    uint64_t last, wm_restarts, lost[SOT_TRACE_SOURCES];
    uint32_t n;
    sot_trace_rec_t rec[FEED_MAX];      /* del más viejo al más nuevo */
} feed_t;

/* Los registros posteriores a `since`, los FEED_MAX más nuevos si son más. */
static bool feed_read(uint64_t since, feed_t *f)
{
    const sot_trace_tail_t *page = (const sot_trace_tail_t *)tail_vaddr;
    for (int tries = 0; tries < 8; tries++) {
        uint32_t s0 = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) continue;
        if (page->magic != SOT_TRACE_TAIL_MAGIC) {
            memset(f, 0, sizeof *f);        /* sot_trace todavía no publicó nada */
            return true;
        }
        f->last = page->last;
        f->wm_restarts = page->wm_restarts;
        memcpy(f->lost, page->lost, sizeof f->lost);
        uint64_t n = f->last > since ? f->last - since : 0;
        if (n > FEED_MAX) n = FEED_MAX;
        if (n > SOT_TRACE_TAIL_RECS) n = SOT_TRACE_TAIL_RECS;
        f->n = (uint32_t)n;
        for (uint32_t i = 0; i < f->n; i++) {
            uint64_t seq = f->last - n + 1 + i;
            f->rec[i] = page->rec[(seq - 1) % SOT_TRACE_TAIL_RECS];
        }
        if (__atomic_load_n(&page->seq, __ATOMIC_ACQUIRE) == s0) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* El token                                                            */
/* ------------------------------------------------------------------ */

static bool token_ok(const web_req_t *q, const sot_web_state_t *st)
{
    uint8_t hash[32], diff = 0;
    if (!st->token_ready || q->token_len != SOT_WEB_TOKEN_CHARS) return false;
    mc_sha256(q->token, q->token_len, hash);
    for (unsigned i = 0; i < sizeof hash; i++) {
        diff |= (uint8_t)(hash[i] ^ st->token_hash[i]);        /* sin cortar en la primera diferencia */
    }
    return diff == 0;
}

static bool ask_orch(uint16_t action, uint8_t slot, uint32_t arg, uint32_t *seq)
{
    sot_web_req_t q = { .seq = req_seq + 1, .action = action, .slot = slot, .arg = arg };
    if (!sot_ring_put_rec(&req_ring, &q, sizeof q)) return false;
    req_seq++;
    if (seq) *seq = req_seq;
    microkit_notify(CH_ORCH);
    return true;
}

static void count_denied(void)
{
    denied++;
    if (denied == 1 || denied % DENIED_EVERY == 0) {
        ask_orch(SOT_WEB_ACT_NOTE_DENIED, 0, (uint32_t)denied, NULL);
    }
}

/* ------------------------------------------------------------------ */
/* GET /api/state                                                      */
/* ------------------------------------------------------------------ */

static const char *attenuation_name(uint32_t mask)
{
    switch (mask & 3u) {
    case 3: return "rw";
    case 1: return "ro";
    case 2: return "wo";
    default: return "none";
    }
}

static const char *slot_state_name(uint8_t s)
{
    switch (s) {
    case SOT_SLOT_STOPPED: return "detenido";
    case SOT_SLOT_RUNNING: return "corriendo";
    case SOT_SLOT_EXITED: return "termino";
    case SOT_SLOT_FAULTED: return "fallo";
    default: return "?";
    }
}

/* sotfs termina todo paquete con un renglón de fin, también cuando no pudo armarlo. El único caso
 * en que ese renglón no llega es que sotsh_orch haya rechazado el pedido: entonces se deja de esperar. */
static void bundle_settle(const sot_web_state_t *st)
{
    if (bundle_state == B_PENDING && st->done_seq == bundle_seq && st->done_status != SOT_WEB_DONE_OK) {
        bundle_state = B_NONE;
    }
}

static uint64_t parse_since(const char *query)
{
    uint64_t v = 0;
    if (strncmp(query, "since=", 6)) return 0;
    for (const char *p = query + 6; *p; p++) {
        if (*p < '0' || *p > '9' || v > 0xffffffffffffull) return 0;
        v = v * 10 + (uint64_t)(*p - '0');
    }
    return v;
}

static void api_state(conn_t *c, const web_req_t *q, const sot_web_state_t *st)
{
    static const uint16_t ports[L_SLOT_COUNT] = L_SLOT_PORTS;
    static const uint8_t personas[L_SLOT_COUNT] = L_SLOT_PERSONAS;
    static const char *const ips[L_SLOT_COUNT] = L_SLOT_IPS;
    static const char *const kinds[L_SLOT_COUNT] = L_SLOT_KINDS;
    static const char *const protos[L_SLOT_COUNT] = L_SLOT_PROTOS;
    static const char *const persona_names[] = { "ninguna", "linux", "windows", "plc" };
    static feed_t feed;
    static sot_merc_status_t merc;
    out_t o = { .p = (char *)c->dyn, .cap = sizeof c->dyn };
    bool has_merc = sot_merc_status_read((const sot_merc_status_t *)status_vaddr, &merc) != 0;
    if (!feed_read(parse_since(q->query), &feed)) {
        respond_json(c, 503, "{\"error\":\"sot_trace esta escribiendo: proba de nuevo\"}");
        return;
    }
    put(&o, "{");
    key(&o, "sistema");
    put(&o, "{\"version\":\"1.5\",\"placa\":");
#if defined(__aarch64__)
    put_str(&o, "qemu_virt_aarch64");
#else
    put_str(&o, "qemu_virt_riscv64");
#endif
    put(&o, "},");

    key(&o, "frontera");
    put(&o, "{\"ok\":");
    put(&o, has_merc ? "true" : "false");
    if (has_merc) {
        put(&o, ",\"perfil\":");
        put_str(&o, merc.profile == SOT_PROFILE_DECEPTION ? "deception" : "hardening");
        put(&o, ",\"aceptados\":"); put_u(&o, merc.accepted);
        put(&o, ",\"rechazados\":"); put_u(&o, merc.rejected);
        put(&o, ",\"atenuados\":"); put_u(&o, merc.attenuated);
        put(&o, ",\"senuelos\":"); put_u(&o, merc.decoyed);
        put(&o, ",\"alertas_shadow\":"); put_u(&o, merc.shadow_alerts);
        put(&o, ",\"conexiones\":"); put_u(&o, merc.conns);
    }
    put(&o, "},");

    key(&o, "slots");
    put(&o, "[");
    for (unsigned i = 0, shown = 0; has_merc && i < L_SLOT_COUNT && i < merc.nslots && i < SOT_MERC_STATUS_SLOTS_MAX; i++) {
        uint32_t att = sot_merc_slot_attenuation(&merc, i);
        if (att == SOT_MERC_SLOT_ABSENT) continue;      /* esta placa no tiene ese slot */
        put(&o, shown++ ? ",{" : "{");
        put(&o, "\"n\":"); put_u(&o, i);
        put(&o, ",\"motor\":"); put_str(&o, kinds[i]);
        put(&o, ",\"protocolo\":"); put_str(&o, protos[i]);
        put(&o, ",\"puerto\":"); put_u(&o, ports[i]);
        put(&o, ",\"ip\":"); put_str(&o, ips[i]);
        put(&o, ",\"huella\":"); put_str(&o, persona_names[personas[i] & 3]);
        put(&o, ",\"senuelo\":"); put(&o, personas[i] != L_PERSONA_NONE ? "true" : "false");
        put(&o, ",\"atenuacion\":"); put_str(&o, attenuation_name(att));
        put(&o, ",\"senuelos\":"); put_u(&o, sot_merc_slot_decoyed(&merc, i));
        put(&o, ",\"estado\":"); put_str(&o, i < SOT_WEB_SLOTS ? slot_state_name(st->slot_state[i]) : "?");
        put(&o, "}");
    }
    put(&o, "],");

    key(&o, "zserver");
    put(&o, "{\"presente\":");
    put(&o, st->has_zserver ? "true" : "false");
    put(&o, ",\"reinicios_wm\":"); put_u(&o, feed.wm_restarts);
    put(&o, "},");

    key(&o, "panel");
    put(&o, "{\"atendido\":"); put_u(&o, st->done_seq);
    put(&o, ",\"resultado\":"); put_str(&o, st->done_status == SOT_WEB_DONE_OK ? "ok" : "rechazado");
    put(&o, ",\"pedidos\":"); put_u(&o, req_seq);
    put(&o, ",\"sin_token\":"); put_u(&o, denied);
    put(&o, ",\"paquete\":"); put_str(&o, bundle_state == B_READY ? "listo" : bundle_state == B_PENDING ? "armando" : "no");
    put(&o, ",\"paquete_bytes\":"); put_u(&o, bundle_state == B_READY ? bundle_bytes : 0);
    put(&o, "},");

    key(&o, "traza");
    put(&o, "{\"ultimo\":"); put_u(&o, feed.last);
    put(&o, ",\"perdidos\":[");
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {
        if (s) put(&o, ",");
        put_u(&o, feed.lost[s]);
    }
    put(&o, "],\"registros\":[");
    for (uint32_t i = 0, shown = 0; i < feed.n; i++) {
        const sot_trace_rec_t *r = &feed.rec[i];
        uint8_t slot = sot_trace_slot(&r->ev);
        if (r->source >= SOT_TRACE_SOURCES) continue;
        put(&o, shown++ ? ",{" : "{");
        put(&o, "\"seq\":"); put_u(&o, r->seq);
        put(&o, ",\"fuente\":"); put_str(&o, sot_trace_source_name(r->source));
        put(&o, ",\"tipo\":"); put_str(&o, sot_trace_kind(r->ev.kind));
        put(&o, ",\"slot\":");
        if (slot == SOT_TRACE_NO_SLOT) put(&o, "null"); else put_u(&o, slot);
        put(&o, ",\"conn\":"); put_u(&o, r->ev.conn);
        put(&o, ",\"estado\":"); put_u(&o, r->ev.status);
        put(&o, ",\"largo\":"); put_u(&o, r->ev.len);
        put(&o, ",\"cabeza\":\"");
        put_hex(&o, r->ev.head, r->ev.len < sizeof r->ev.head ? r->ev.len : (uint32_t)sizeof r->ev.head);
        put(&o, "\",\"cadena\":\"");
        put_hex(&o, r->chain, 8);      /* el comienzo: alcanza para reconocerlo en el paquete */
        put(&o, "\"}");
    }
    put(&o, "]}}");
    if (o.over) {
        respond_json(c, 503, "{\"error\":\"el estado no entra en la respuesta\"}");
        return;
    }
    respond(c, 200, "application/json", c->dyn, o.len, NULL);
}

/* ------------------------------------------------------------------ */
/* POST /api/action                                                    */
/* ------------------------------------------------------------------ */

static void api_action(conn_t *c, const web_req_t *q)
{
    uint16_t action;
    uint8_t slot;
    uint32_t arg, seq;
    out_t o = { .p = (char *)c->dyn, .cap = sizeof c->dyn };
    if (!web_action_parse(c->in + q->body_at, q->body_len, &action, &slot, &arg)) {
        respond_json(c, 400, "{\"error\":\"esa accion no esta en la lista\"}");
        return;
    }
    if (action == SOT_WEB_ACT_BUNDLE) {
        if (bundle_state == B_PENDING) {
            respond_json(c, 409, "{\"error\":\"ya se esta armando un paquete\"}");
            return;
        }
        /* Lo que quedó del paquete anterior se descarta antes de pedir otro: sotfs escribe desde cero. */
        sot_ring_skip(&bundle, sot_ring_used(&bundle));
        bundle_state = B_PENDING;
        bundle_seq = req_seq + 1;
    }
    if (!ask_orch(action, slot, arg, &seq)) {
        if (action == SOT_WEB_ACT_BUNDLE) bundle_state = B_NONE;
        respond_json(c, 503, "{\"error\":\"el operador tiene pedidos sin atender\"}");
        return;
    }
    put(&o, "{\"pedido\":");
    put_u(&o, seq);
    put(&o, "}");
    respond(c, 202, "application/json", c->dyn, o.len, NULL);
}

/* ------------------------------------------------------------------ */
/* Un pedido                                                           */
/* ------------------------------------------------------------------ */

static const struct asset {
    const char *path, *type;
    const uint8_t *start, *end;
    bool needs_token;
} ASSETS[] = {
    { "/", "text/html; charset=utf-8", web_index_html, web_index_html_end, false },
    { "/app.css", "text/css; charset=utf-8", web_app_css, web_app_css_end, false },
    { "/app.js", "text/javascript; charset=utf-8", web_app_js, web_app_js_end, false },
    { "/api/caps", "application/json", web_caps_json, web_caps_json_end, true },
};

static void handle(conn_t *c, const web_req_t *q)
{
    static sot_web_state_t st;
    bool api = !strncmp(q->path, "/api/", 5);
    bool has_state = state_read(&st);
    if (api) {
        /* Sin token del operador no hay estado ni acciones: ni siquiera se dice qué rutas existen. */
        if (!has_state || !st.token_ready) {
            respond_json(c, 503, "{\"error\":\"todavia no hay token: mira `web token` en sotsh\"}");
            return;
        }
        if (!token_ok(q, &st)) {
            count_denied();
            respond_json(c, 401, "{\"error\":\"token\"}");
            return;
        }
        bundle_settle(&st);
    }
    for (unsigned i = 0; i < sizeof ASSETS / sizeof ASSETS[0]; i++) {
        if (strcmp(q->path, ASSETS[i].path)) continue;
        if (q->method != WEB_GET) break;
        respond(c, 200, ASSETS[i].type, ASSETS[i].start, (uint32_t)(ASSETS[i].end - ASSETS[i].start), NULL);
        return;
    }
    if (!strcmp(q->path, "/api/state") && q->method == WEB_GET) {
        api_state(c, q, &st);
    } else if (!strcmp(q->path, "/api/action") && q->method == WEB_POST) {
        api_action(c, q);
    } else if (!strcmp(q->path, "/api/bundle") && q->method == WEB_GET) {
        if (bundle_state != B_READY) {
            respond_json(c, 409, "{\"error\":\"no hay paquete armado: pedilo primero\"}");
            return;
        }
        respond(c, 200, "text/plain; charset=utf-8", NULL, bundle_bytes,
                "Content-Disposition: attachment; filename=\"sotos-paquete-forense.txt\"\r\n");
        c->from_bundle = true;
    } else if (!strcmp(q->path, "/api/state") || !strcmp(q->path, "/api/action") || !strcmp(q->path, "/api/bundle")
               || !strcmp(q->path, "/api/caps") || !strcmp(q->path, "/") || !strcmp(q->path, "/app.css")
               || !strcmp(q->path, "/app.js")) {
        respond_json(c, 405, "{\"error\":\"ese metodo no va con esa ruta\"}");
    } else {
        respond_json(c, 404, "{\"error\":\"no existe\"}");
    }
}

static void on_data(conn_t *c, const uint8_t *data, uint32_t len)
{
    static web_req_t q;
    if (c->state != C_READING) return;          /* ya se está contestando: lo que siga llegando no se mira */
    if (len > sizeof c->in - c->in_len) {
        respond_json(c, 431, "{\"error\":\"pedido demasiado largo\"}");
        return;
    }
    memcpy(c->in + c->in_len, data, len);
    c->in_len += len;
    int r = web_http_parse(c->in, c->in_len, &q);
    if (r < 0) {
        respond_json(c, -r, "{\"error\":\"pedido mal formado\"}");
    } else if (r > 0) {
        handle(c, &q);
    }
}

static void from_net(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&net.rx, rec, sizeof rec)) != 0) {
        sot_stream_hdr_t h;
        if (n < (int)sizeof h) continue;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= L_WEB_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        conn_t *c = &conns[h.conn];
        if (h.type == SOT_STREAM_OPEN) {
            c->state = C_READING;
            c->epoch = h.epoch;
            c->in_len = 0;
        } else if (c->state == C_FREE || h.epoch != c->epoch) {
            continue;                           /* de una conexión que ya no existe */
        } else if (h.type == SOT_STREAM_DATA) {
            on_data(c, rec + sizeof h, h.len);
        } else if (h.type == SOT_STREAM_CLOSE) {
            c->state = C_FREE;
        }
    }
}

/* sotfs avisó: el paquete está en el anillo si termina con el renglón de fin. */
static void from_fs(void)
{
    char end[sizeof SOT_WEB_BUNDLE_END - 1];
    uint32_t used = sot_ring_used(&bundle);
    if (bundle_state != B_PENDING || used > bundle.cap || used < sizeof end) return;
    if (sot_ring_peek(&bundle, used - (uint32_t)sizeof end, end, sizeof end) != sizeof end
        || memcmp(end, SOT_WEB_BUNDLE_END, sizeof end)) return;
    bundle_bytes = used - (uint32_t)sizeof end;
    bundle_state = B_READY;
}

void init(void)
{
    sot_duplex_open(&net, (void *)net_vaddr, L_STREAM_RING, 1);
    sot_ring_init(&req_ring, (void *)req_vaddr, L_WEB_REQ_RING);
    sot_ring_attach(&bundle, (void *)bundle_vaddr, L_WEB_BUNDLE_RING);
    sddf_dprintf("sot_web: listo, panel en el puerto %u (pagina %lu bytes, mapa de capacidades %lu)\n", L_WEB_PORT,
                 (unsigned long)(web_index_html_end - web_index_html + web_app_css_end - web_app_css + web_app_js_end - web_app_js),
                 (unsigned long)(web_caps_json_end - web_caps_json));
}

void notified(microkit_channel ch)
{
    if (ch == CH_NET) {
        from_net();
    } else if (ch == CH_FS) {
        from_fs();
    }
    /* Cualquiera sea el aviso, puede haber lugar nuevo en el anillo hacia la red. */
    for (unsigned i = 0; i < L_WEB_CONNS; i++) {
        pump(&conns[i]);
    }
    if (net_dirty) {
        net_dirty = false;
        microkit_notify(CH_NET);
    }
}
