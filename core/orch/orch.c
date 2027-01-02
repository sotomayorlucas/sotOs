/* SPDX-License-Identifier: MIT */
#include <microkit.h>
#include <string.h>
#include "orch.h"
#include "sdf_manifest.h"
#include "layout.h"

/* setvar_vaddr en el SDF; quedan en 0 si el SDF no mapea la región. */
uintptr_t ctl_merc_vaddr, ctl_shadow_vaddr, ctl_slot0_vaddr, ctl_slot1_vaddr, ctl_fs_vaddr, ctl_slot2_vaddr, ctl_slot3_vaddr,
    ctl_slot4_vaddr, ctl_trace_vaddr, ctl_slot5_vaddr, ctl_slot6_vaddr;
/* El registro de eventos de este PD para sotTrace (sot/trace.h): lo que el operador hace con los
 * slots. Solo este PD lo escribe; sot_trace lo lee. */
uintptr_t trace_events_vaddr;
static sot_mev_log_t *trace_log;

/* Los slots se nombran por su número, que es el de la tabla de mercury_gate;
 * qué hay adentro (un proceso sobre LucAs, una nanoVM sobre sotHyper) lo dice
 * el nombre del PD. */
static orch_peer_t peers[] = {
    { .name = "mercury_gate",   .alias = "mercury", .verbs = "status profile attenuate log" },
    { .name = "mercury_shadow", .alias = "shadow",  .verbs = "status log inject" },
    { .name = "lucas_slot_0",   .alias = "slot0",   .verbs = "status start stop" },
    { .name = "sothyper_vmm_0", .alias = "slot1",   .verbs = "status start stop console send" },
    { .name = "sotfs",          .alias = "fs",      .verbs = "status log mrepro blobs put get export" },
    { .name = "lucas_slot_2",   .alias = "slot2",   .verbs = "status start stop" },
    { .name = "lucas_slot_3",   .alias = "slot3",   .verbs = "status start stop load" },
    { .name = "dave_slot_4",    .alias = "slot4",   .verbs = "status start stop load" },
    { .name = "sot_trace",      .alias = "trace",   .verbs = "status tail slot" },
    { .name = "lucas_slot_5",   .alias = "slot5",   .verbs = "status start stop" },
    { .name = "dave_slot_6",    .alias = "slot6",   .verbs = "status start stop" },
};
#define NPEERS ((int)(sizeof peers / sizeof peers[0]))

void orch_init(void)
{
    /* En el mismo orden que `peers`. */
    uintptr_t base[] = { ctl_merc_vaddr, ctl_shadow_vaddr, ctl_slot0_vaddr, ctl_slot1_vaddr, ctl_fs_vaddr, ctl_slot2_vaddr,
                         ctl_slot3_vaddr, ctl_slot4_vaddr, ctl_trace_vaddr, ctl_slot5_vaddr, ctl_slot6_vaddr };
    if (trace_events_vaddr) {
        trace_log = (sot_mev_log_t *)trace_events_vaddr;
        sot_mev_init(trace_log, L_EVENTS_SIZE);
    }
    _Static_assert(sizeof base / sizeof base[0] == sizeof peers / sizeof peers[0], "una region de control por par");
    for (int i = 0; i < NPEERS; i++) {
        peers[i].ch = -1;
        for (int k = 0; sdf_chans[k].ch >= 0; k++)
            if (!strcmp(sdf_chans[k].peer, peers[i].name)) peers[i].ch = sdf_chans[k].ch;
        peers[i].present = peers[i].ch >= 0 && base[i] != 0;
        if (peers[i].present) sot_duplex_open(&peers[i].io, (void *)base[i], L_CTL_RING, 0);
    }
}

void orch_trace_arg(uint8_t kind, uint8_t slot, uint16_t status, uint32_t arg)
{
    sot_mev_t e;
    if (!trace_log) return;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.slot = slot;
    e.status = status;
    e.len = arg;
    e.field = 0xffff;
    sot_mev_put(trace_log, &e);
}

void orch_trace(uint8_t kind, uint8_t slot, uint16_t status)
{
    orch_trace_arg(kind, slot, status, 0);
}

int orch_npeers(void) { return NPEERS; }
orch_peer_t *orch_peer_at(int i) { return &peers[i]; }

orch_peer_t *orch_peer(const char *alias)
{
    for (int i = 0; i < NPEERS; i++)
        if (peers[i].present && !strcmp(peers[i].alias, alias)) return &peers[i];
    return 0;
}

orch_peer_t *orch_peer_by_ch(int ch)
{
    for (int i = 0; i < NPEERS; i++) if (peers[i].present && peers[i].ch == ch) return &peers[i];
    return 0;
}

bool orch_request(orch_peer_t *p, uint16_t op, uint32_t a0, uint32_t a1)
{
    if (!p || !p->present) return false;
    sot_ctl_req_t q = { .op = op, .seq = ++p->next_seq, .arg = { a0, a1, 0, 0 } };
    if (!sot_ring_put_rec(&p->io.tx, &q, sizeof q)) return false;
    p->pending++;
    microkit_notify((microkit_channel)p->ch);
    return true;
}

/* Un pedido seguido de bytes (sot/fs_ctl.h, sot/image.h). */
bool orch_request_data(orch_peer_t *p, uint16_t op, uint32_t a0, uint32_t a1, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_ctl_req_t) + ORCH_DATA_MAX];
    if (!p || !p->present || len > ORCH_DATA_MAX) return false;
    sot_ctl_req_t q = { .op = op, .seq = ++p->next_seq, .arg = { a0, a1, 0, 0 } };
    memcpy(rec, &q, sizeof q);
    memcpy(rec + sizeof q, data, len);
    if (!sot_ring_put_rec(&p->io.tx, rec, (uint32_t)sizeof q + len)) return false;
    p->pending++;
    microkit_notify((microkit_channel)p->ch);
    return true;
}

int orch_poll(orch_peer_t *p, sot_ctl_resp_t *r)
{
    int n = sot_ring_get_rec(&p->io.rx, r, sizeof *r);
    if (n < (int)SOT_CTL_RESP_HDR) return 0;
    if (r->len > (uint32_t)n - SOT_CTL_RESP_HDR) r->len = (uint32_t)n - SOT_CTL_RESP_HDR;
    if (p->pending) p->pending--;
    return 1;
}
