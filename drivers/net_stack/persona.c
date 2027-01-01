/* SPDX-License-Identifier: MIT
 * persona · ver persona.h.
 */
#include <stddef.h>
#include "layout.h"
#include "persona.h"

#define TCP_FLAGS 13
#define TCP_WINDOW 14
#define TCP_OPTIONS 20
#define TCP_SYN 0x02u
enum { OPT_END = 0, OPT_NOP = 1, OPT_MSS = 2, OPT_WSCALE = 3, OPT_SACK_OK = 4 };

/* Un servidor Linux, la pila de Windows y un PLC con pila propia. */
static const persona_t personas[] = {
    [L_PERSONA_LINUX] = { .name = "linux", .ttl = 64, .syn_window = 64240, .window_cap = 65535, .mss = 1460, .opts = PERSONA_OPTS_LINUX,
                          .wscale = 7, .delay_min_ms = 0, .delay_span_ms = 3 },
    [L_PERSONA_WINDOWS] = { .name = "windows", .ttl = 128, .syn_window = 65535, .window_cap = 65535, .mss = 1460, .opts = PERSONA_OPTS_WINDOWS,
                            .wscale = 8, .delay_min_ms = 1, .delay_span_ms = 5 },
    [L_PERSONA_PLC] = { .name = "plc", .ttl = 30, .syn_window = 8192, .window_cap = 8192, .mss = 1460, .opts = PERSONA_OPTS_MSS,
                        .wscale = 0, .delay_min_ms = 8, .delay_span_ms = 32 },
};

const persona_t *persona_by_id(unsigned id)
{
    if (id == L_PERSONA_NONE || id >= sizeof personas / sizeof personas[0] || !personas[id].name) return NULL;
    return &personas[id];
}

static uint16_t be16(const uint8_t *b)
{
    return (uint16_t)((b[0] << 8) | b[1]);
}

static void put16(uint8_t *b, uint16_t v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

/* De lo que el par ofreció, lo que este perfil contesta. */
static unsigned answered(const persona_t *p, unsigned peer)
{
    return p->opts == PERSONA_OPTS_MSS ? 0 : peer & (PERSONA_PEER_WSCALE | PERSONA_PEER_SACK);
}

unsigned persona_syn_extra(const persona_t *p, unsigned peer)
{
    unsigned with = answered(p, peer);
    return (with & PERSONA_PEER_WSCALE ? 4u : 0u) + (with & PERSONA_PEER_SACK ? 4u : 0u);
}

static uint8_t *put_wscale(uint8_t *at, uint8_t shift)
{
    at[0] = OPT_NOP;
    at[1] = OPT_WSCALE;
    at[2] = 3;
    at[3] = shift;
    return at + 4;
}

static uint8_t *put_sack_ok(uint8_t *at)
{
    at[0] = OPT_NOP;
    at[1] = OPT_NOP;
    at[2] = OPT_SACK_OK;
    at[3] = 2;
    return at + 4;
}

unsigned persona_shape(const persona_t *p, unsigned peer, uint8_t *tcp, unsigned opt_bytes)
{
    unsigned with = answered(p, peer);
    if (!(tcp[TCP_FLAGS] & TCP_SYN)) {
        /* La ventana de verdad, con el tope del perfil; escalada si se acordó escalar. Nunca
         * se anuncia más de lo que lwIP puede recibir. */
        uint16_t window = be16(tcp + TCP_WINDOW);
        window = window < p->window_cap ? window : p->window_cap;
        put16(tcp + TCP_WINDOW, with & PERSONA_PEER_WSCALE ? (uint16_t)(window >> p->wscale) : window);
        return 0;
    }
    put16(tcp + TCP_WINDOW, p->syn_window);
    uint8_t *mss = tcp + TCP_OPTIONS;
    if (opt_bytes >= 4 && mss[0] == OPT_MSS && mss[1] == 4 && be16(mss + 2) > p->mss) {
        put16(mss + 2, p->mss);                 /* se puede anunciar menos de lo que lwIP acepta, no más */
    }
    uint8_t *at = tcp + TCP_OPTIONS + opt_bytes;
    uint8_t *start = at;
    if (p->opts == PERSONA_OPTS_LINUX) {
        if (with & PERSONA_PEER_SACK) at = put_sack_ok(at);
        if (with & PERSONA_PEER_WSCALE) at = put_wscale(at, p->wscale);
    } else if (p->opts == PERSONA_OPTS_WINDOWS) {
        if (with & PERSONA_PEER_WSCALE) at = put_wscale(at, p->wscale);
        if (with & PERSONA_PEER_SACK) at = put_sack_ok(at);
    }
    return (unsigned)(at - start);
}

unsigned persona_peer_offers(const uint8_t *options, unsigned len)
{
    unsigned found = 0;
    for (unsigned i = 0; i < len;) {
        uint8_t kind = options[i];
        if (kind == OPT_END) break;
        if (kind == OPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= len || options[i + 1] < 2 || i + options[i + 1] > len) break;     /* mal formadas: hasta acá */
        if (kind == OPT_WSCALE && options[i + 1] == 3) {
            unsigned shift = options[i + 2] > 14 ? 14 : options[i + 2];         /* RFC 7323: como mucho 14 */
            found = (found & ~(15u << 4)) | PERSONA_PEER_WSCALE | (shift << 4);
        } else if (kind == OPT_SACK_OK) {
            found |= PERSONA_PEER_SACK;
        }
        i += options[i + 1];
    }
    return found;
}

uint16_t persona_peer_window(const persona_t *p, unsigned peer, uint16_t field)
{
    if (!(answered(p, peer) & PERSONA_PEER_WSCALE)) return field;
    uint32_t bytes = (uint32_t)field << PERSONA_PEER_SHIFT(peer);
    return bytes > 65535u ? 65535u : (uint16_t)bytes;
}

uint32_t persona_delay_ms(const persona_t *p, const uint8_t *payload, uint32_t len)
{
    uint32_t hash = 2166136261u;                /* FNV-1a: no hace falta que sea impredecible, sí que no sea constante */
    for (uint32_t i = 0; i < len; i++) {
        hash = (hash ^ payload[i]) * 16777619u;
    }
    return p->delay_min_ms + (p->delay_span_ms ? hash % (p->delay_span_ms + 1u) : 0u);
}
