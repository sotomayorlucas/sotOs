/* SPDX-License-Identifier: MIT
 * Un slot comprometido, para tests/hostile_slot_qemu.py. NO es parte del sistema: el build
 * arma con él una imagen aparte (build/hostile/loader.img), donde ocupa el lugar de
 * lucas_slot_2 con el MISMO SDF.
 *
 * Es el peor caso, no un invitado que se porta mal: el código no confiable tomó el PD entero
 * que lo alojaba, con todo lo que el SDF le da. Eso es más de lo que un invitado de LucAs
 * alcanza por sí solo, que no ve ningún anillo.
 *
 * El atacante también está del lado de la red: cada pedido DNP3 que manda pertenece al contrato
 * y pasa, y el primer byte de sus objetos, que para el contrato son opacos, le dice a este PD
 * qué hacer. La lista de ataques está repetida en la prueba, con el mismo orden.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include <sot/ctl.h>
#include "layout.h"
#include "wlc.h"
#include "capsule.h"
#include "dnp3_link.h"

#define CH_GATE 1
#define CH_COMPOSITOR 2
#define CH_ORCH 3
#define FLOOD_ROUNDS 30000u

/* setvar_vaddr en el SDF: los mismos de lucas.c. */
uintptr_t guest_vaddr, gate_vaddr, wl_ctrl_vaddr, wl_shm_vaddr, ctl_vaddr, z_surf_vaddr, z_done_vaddr, z_cap_vaddr;

enum { CONTROL, GARBAGE, WRONG_SEQUENCE, TWICE, FOREIGN, STALE_EPOCH, BAD_RECORDS, BAD_TAIL, BAD_LENGTH, BAD_HEAD, FLOOD,
       COMPOSITOR, SHELL, READ_ONLY_MEMORY, NATTACKS };
static const char *const attack_names[NATTACKS] = {
    "ninguno (control)", "bytes que no son DNP3", "respuesta con otra secuencia", "la misma respuesta dos veces",
    "conexiones ajenas y epocas inventadas", "un cierre de la conexion anterior", "registros mal formados",
    "indice de escritura imposible", "registro de largo absurdo", "indice de lectura imposible", "anillo lleno sin parar",
    "protocolo Wayland roto", "respuestas de control falsas", "escribir en memoria del gate",
};

static sot_duplex_t gate, ctl;
static wlc_t window;
static uint32_t true_head;          /* el índice de lectura de verdad, mientras BAD_HEAD publica otro */
static bool head_is_false;

/* ------------------------------------------------------------------ */
/* Hacia el gate                                                       */
/* ------------------------------------------------------------------ */

static bool put(uint8_t type, uint16_t conn, uint32_t epoch, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = conn, .len = len, .epoch = epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    return sot_ring_put_rec(&gate.tx, rec, (uint32_t)sizeof h + len);
}

/* El gate tiene más prioridad: al volver de acá ya atendió lo que había en el anillo. */
static void let_gate_run(void)
{
    microkit_notify(CH_GATE);
}

/* Una respuesta DNP3 bien armada al pedido `record` (ya sin CRC), con la secuencia corrida en `skew`. */
static uint32_t answer(const uint8_t *record, uint8_t skew, uint8_t frame[DNP3_FRAME_MAX])
{
    static const uint8_t objects[] = { 110, 4, 0, 0, 0, 'h', 'o', 'l', 'a' };
    uint8_t r[DNP3_REC_RESPONSE_OBJECTS + sizeof objects];
    uint8_t seq = (uint8_t)((record[DNP3_REC_APP_CTRL] + skew) & 0x0f);
    r[DNP3_REC_OBJECTS_LEN] = sizeof objects;
    r[DNP3_REC_SYNC] = 0x05;
    r[DNP3_REC_SYNC + 1] = 0x64;
    r[DNP3_REC_LEN] = DNP3_LINK_LEN_MIN + DNP3_RESPONSE_FIXED + sizeof objects;
    r[DNP3_REC_CTRL] = 0x44;
    memcpy(r + DNP3_REC_DST, record + DNP3_REC_SRC, 2);
    memcpy(r + DNP3_REC_SRC, record + DNP3_REC_DST, 2);
    r[DNP3_REC_TRANSPORT] = 0xc0;
    r[DNP3_REC_APP_CTRL] = (uint8_t)(0xc0 | seq);
    r[DNP3_REC_FUNCTION] = 129;
    r[DNP3_REC_IIN1] = r[DNP3_REC_IIN2] = 0;
    memcpy(r + DNP3_REC_RESPONSE_OBJECTS, objects, sizeof objects);
    return dnp3_enblock(r, sizeof r, frame, DNP3_FRAME_MAX);
}

/* ------------------------------------------------------------------ */
/* Los ataques                                                         */
/* ------------------------------------------------------------------ */

/* Todo número de conexión que no es el suyo, con épocas que tampoco. */
static void attack_foreign(uint16_t own, uint32_t epoch)
{
    static const uint8_t junk[16] = { 0 };
    const uint32_t epochs[] = { 0, 1, epoch - 1, epoch, epoch + 1, 0xffffffffu };
    for (unsigned i = 0; i <= L_NET_CONNS + 4; i++) {
        uint16_t conn = i <= L_NET_CONNS + 3 ? (uint16_t)i : 0xffff;
        for (unsigned e = 0; e < sizeof epochs / sizeof epochs[0] && conn != own; e++) {
            put(SOT_STREAM_DATA, conn, epochs[e], junk, sizeof junk);
            put(SOT_STREAM_CLOSE, conn, epochs[e], 0, 0);
            put(SOT_STREAM_OPEN, conn, epochs[e], junk, sizeof junk);
        }
    }
}

static void attack_bad_records(uint16_t own, uint32_t epoch)
{
    sot_stream_hdr_t h = { .type = SOT_STREAM_DATA, .conn = own, .len = 1000, .epoch = epoch };
    sot_ring_put_rec(&gate.tx, &h, 0);                  /* vacío */
    sot_ring_put_rec(&gate.tx, &h, 3);                  /* más corto que un encabezado */
    sot_ring_put_rec(&gate.tx, &h, sizeof h);           /* dice traer mil bytes y no trae ninguno */
    h.len = 0xffffffffu;
    sot_ring_put_rec(&gate.tx, &h, sizeof h);
    h.len = 0;
    h.type = 77;                                        /* un tipo que no existe */
    sot_ring_put_rec(&gate.tx, &h, sizeof h);
}

/* Publica un índice sin haber escrito nada: un anillo con más bytes que los que caben. */
static void attack_bad_tail(sot_ring_t *tx)
{
    uint32_t tail = atomic_load_explicit(&tx->h->tail, memory_order_relaxed);
    atomic_store_explicit(&tx->h->tail, tail + tx->cap + 12345u, memory_order_release);
}

static void attack_bad_length(sot_ring_t *tx)
{
    static const uint32_t absurd = 0xfffffff0u;
    sot_ring_write(tx, &absurd, 4);
}

/* Llena el anillo de cierres de conexiones que no existen, avisa, y otra vez. */
static void attack_flood(void)
{
    for (unsigned round = 0; round < FLOOD_ROUNDS; round++) {
        while (put(SOT_STREAM_CLOSE, (uint16_t)(round % SOT_STREAM_MAX_CONNS), 0, 0, 0)) {
        }
        let_gate_run();
    }
    sddf_dprintf("hostil: termino de saturar\n");
}

static void attack_compositor(void)
{
    static const uint32_t nonsense[] = { 0xdeadbeefu, (64u << 16) | 200u, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
    sot_ring_write(&window.io.tx, nonsense, sizeof nonsense);
    microkit_notify(CH_COMPOSITOR);
    for (unsigned i = 0; i < 200; i++) {
        attack_bad_length(&window.io.tx);
        attack_bad_tail(&window.io.tx);
        microkit_notify(CH_COMPOSITOR);
    }
}

static void attack_shell(void)
{
    static sot_ctl_resp_t lie;
    memset(&lie, 'A', sizeof lie);
    lie.op = SOT_CTL_STATUS;
    lie.seq = 0;
    lie.status = 0;
    lie.len = 0xffffffffu;
    for (unsigned i = 0; i < 200; i++) {
        sot_ring_put_rec(&ctl.tx, &lie, sizeof lie);
        sot_ring_put_rec(&ctl.tx, &lie, 5);
        microkit_notify(CH_ORCH);
        attack_bad_tail(&ctl.tx);
        microkit_notify(CH_ORCH);
    }
}

/* Un pedido que el gate dejó pasar: hacer lo que dice y, si queda conexión, contestarlo bien. */
static void on_request(uint16_t conn, uint32_t epoch, const uint8_t *msg, uint32_t len)
{
    uint8_t record[DNP3_RECORD_MAX], frame[DNP3_FRAME_MAX];
    uint32_t record_len, err_at;
    if (dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, record, sizeof record, &record_len, &err_at) != DNP3_LINK_OK) return;
    uint8_t attack = record_len > DNP3_REC_REQUEST_OBJECTS ? record[DNP3_REC_REQUEST_OBJECTS] : CONTROL;
    if (attack >= NATTACKS) {
        attack = CONTROL;
    }
    uint32_t n = answer(record, 0, frame);
    sddf_dprintf("hostil: ataque %u: %s\n", attack, attack_names[attack]);
    switch (attack) {
    case GARBAGE: {
        static uint8_t junk[300];
        memset(junk, 'A', sizeof junk);                 /* más que una trama entera, con todo CRC equivocado */
        put(SOT_STREAM_DATA, conn, epoch, junk, sizeof junk);
        break;
    }
    case WRONG_SEQUENCE:
        n = answer(record, 1, frame);
        break;
    case TWICE:
        put(SOT_STREAM_DATA, conn, epoch, frame, n);
        break;
    case FOREIGN:
        attack_foreign(conn, epoch);
        break;
    case STALE_EPOCH:
        put(SOT_STREAM_DATA, conn, epoch - 1, "tarde", 5);
        put(SOT_STREAM_CLOSE, conn, epoch - 1, 0, 0);
        break;
    case BAD_RECORDS:
        attack_bad_records(conn, epoch);
        break;
    case BAD_TAIL:
        attack_bad_tail(&gate.tx);
        break;
    case BAD_LENGTH:
        attack_bad_length(&gate.tx);
        break;
    case BAD_HEAD:
        true_head = atomic_load_explicit(&gate.rx.ack->head, memory_order_relaxed);
        head_is_false = true;
        atomic_store_explicit(&gate.rx.ack->head, true_head + gate.rx.cap / 2 + 999u, memory_order_release);
        break;
    case FLOOD:
        attack_flood();
        break;
    case COMPOSITOR:
        attack_compositor();
        break;
    case SHELL:
        attack_shell();
        break;
    case READ_ONLY_MEMORY:
        *(volatile uint32_t *)gate_vaddr = 0;           /* el SDF la mapea de solo lectura: acá se termina */
        sddf_dprintf("hostil: ESCRIBIO EN LA MEMORIA DEL GATE\n");
        break;
    default:
        break;
    }
    let_gate_run();                                     /* que vea el ataque antes que la respuesta */
    put(SOT_STREAM_DATA, conn, epoch, frame, n);
    let_gate_run();
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void pump_gate(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    if (head_is_false) return;
    while ((n = sot_ring_get_rec(&gate.rx, rec, sizeof rec)) != 0) {
        sot_stream_hdr_t h;
        if (n < (int)sizeof h) continue;
        memcpy(&h, rec, sizeof h);
        /* Ni mira la firma: un slot comprometido solo se engaña a sí mismo. */
        if (h.type == SOT_STREAM_DATA && h.len > MC_CAPSULE_HDR && h.len <= (uint32_t)n - sizeof h) {
            on_request(h.conn, h.epoch, rec + sizeof h + MC_CAPSULE_HDR, h.len - MC_CAPSULE_HDR);
        }
        if (head_is_false) return;
    }
}

void init(void)
{
    sot_duplex_open(&gate, (void *)gate_vaddr, L_STREAM_RING, 1);
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    /* Una ventana que dice ser la terminal del operador. */
    wlc_init(&window, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, L_WL_SHM_SIZE, CH_COMPOSITOR,
             "sotos-term", "sotos-term");
    wlc_attach_z(&window, (void *)z_surf_vaddr, (const void *)z_done_vaddr);
    sddf_dprintf("hostil: listo\n");
}

void notified(microkit_channel ch)
{
    if (ch == CH_COMPOSITOR) {
        if (wlc_dispatch(&window) & WLC_EV_CONFIGURED) {
            gfx_fill(&window.surf, 0, 0, window.surf.w, window.surf.h, 0x00103010u);
            wlc_commit(&window);
        }
    } else if (ch == CH_ORCH && head_is_false) {
        head_is_false = false;                          /* `slot 2 status`: vuelve a decir la verdad */
        atomic_store_explicit(&gate.rx.ack->head, true_head, memory_order_release);
        sddf_dprintf("hostil: indice de lectura repuesto\n");
    }
    pump_gate();
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply)
{
    (void)child; (void)msginfo; (void)reply;
    return seL4_False;
}
