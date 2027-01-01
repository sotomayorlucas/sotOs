/* SPDX-License-Identifier: MIT */
#include <string.h>
#include "slot_link.h"
#include "capsule_intake.h"

static bool put(slot_link_t *l, uint8_t type, uint16_t place, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = place, .len = len, .epoch = l->conns[place].epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&l->gate.tx, rec, (uint32_t)sizeof h + len)) return false;
    l->dirty = true;
    return true;
}

static uint32_t pending(const slot_conn_t *c)
{
    return c->tail - c->head;
}

static slot_conn_t *find(slot_link_t *l, slot_conn_name_t name)
{
    if (name.place >= SOT_STREAM_MAX_CONNS) return NULL;
    slot_conn_t *c = &l->conns[name.place];
    return c->state == SLOT_CONN_ACCEPTED && c->epoch == name.epoch ? c : NULL;
}

void slot_link_init(slot_link_t *l, void *rings, size_t ring_bytes, const char *self, const char *peer,
                    const uint8_t contract_hash[32], const uint8_t *link_public)
{
    memset(l, 0, sizeof *l);
    sot_duplex_open(&l->gate, rings, ring_bytes, 1);
    mc_node_id(self, l->capsules.self_id);
    mc_node_id(peer, l->capsules.peer_id);
    memcpy(l->capsules.grammar_hash, contract_hash, 32);
    l->capsules.link_public = link_public;
}

/* Una cápsula: se abre siempre, exista o no su conexión, porque la secuencia es del enlace
 * (execution/lucas/capsule_intake.h lo explica). Solo lo que verifica queda para leer. */
static void on_capsule(slot_link_t *l, slot_conn_t *c, bool current, const uint8_t *capsule, uint32_t len)
{
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint32_t room = current ? SLOT_INBOX_BYTES - pending(c) : 0;
    switch (slot_capsule_intake(&l->capsules, current, room, capsule, len, &payload, &payload_len, &l->last_capsule_error)) {
    case INTAKE_DELIVER:
        l->n_ok++;
        for (size_t i = 0; i < payload_len; i++) {
            c->inbox[c->tail++ % SLOT_INBOX_BYTES] = payload[i];
        }
        break;
    case INTAKE_ORPHAN:
        l->n_orphan++;
        break;
    default:
        l->n_bad++;
        break;
    }
}

void slot_link_receive(slot_link_t *l)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&l->gate.rx, rec, sizeof rec)) != 0) {
        sot_stream_hdr_t h;
        if (n < (int)sizeof h) continue;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= SOT_STREAM_MAX_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        slot_conn_t *c = &l->conns[h.conn];
        bool current = c->state != SLOT_CONN_FREE && h.epoch == c->epoch;
        if (h.type == SOT_STREAM_OPEN) {
            *c = (slot_conn_t){ .state = SLOT_CONN_PENDING, .epoch = h.epoch };
        } else if (h.type == SOT_STREAM_DATA) {
            on_capsule(l, c, current, rec + sizeof h, h.len);
        } else if (h.type == SOT_STREAM_CLOSE && current) {
            c->peer_closed = true;
        }
    }
}

bool slot_link_accept(slot_link_t *l, slot_conn_name_t *name)
{
    for (uint16_t i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (l->conns[i].state != SLOT_CONN_PENDING) continue;
        l->conns[i].state = SLOT_CONN_ACCEPTED;
        *name = (slot_conn_name_t){ i, l->conns[i].epoch };
        return true;
    }
    return false;
}

slot_read_t slot_link_read(slot_link_t *l, slot_conn_name_t name, uint8_t *dst, uint32_t len, uint32_t *got)
{
    slot_conn_t *c = find(l, name);
    *got = 0;
    if (!c) return SLOT_READ_END;
    uint32_t have = pending(c);
    if (have == 0) return c->peer_closed ? SLOT_READ_END : SLOT_READ_WAIT;
    *got = have < len ? have : len;
    for (uint32_t i = 0; i < *got; i++) {
        dst[i] = c->inbox[c->head++ % SLOT_INBOX_BYTES];
    }
    return SLOT_READ_DATA;
}

int slot_link_write(slot_link_t *l, slot_conn_name_t name, const uint8_t *src, uint32_t len)
{
    if (!find(l, name)) return -1;
    if (len > SOT_STREAM_CHUNK) {
        len = SOT_STREAM_CHUNK;
    }
    return put(l, SOT_STREAM_DATA, name.place, src, len) ? (int)len : 0;
}

static void release(slot_link_t *l, uint16_t place)
{
    put(l, SOT_STREAM_CLOSE, place, NULL, 0);
    l->conns[place].state = SLOT_CONN_FREE;
}

void slot_link_close(slot_link_t *l, slot_conn_name_t name)
{
    if (find(l, name)) release(l, name.place);
}

void slot_link_close_all(slot_link_t *l)
{
    for (uint16_t i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (l->conns[i].state != SLOT_CONN_FREE) release(l, i);
    }
}
