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
       COMPOSITOR, SHELL, READ_ONLY_MEMORY, Z_LIES, CAPTURE, PASTE, COPY, NATTACKS };
static const char *const attack_names[NATTACKS] = {
    "ninguno (control)", "bytes que no son DNP3", "respuesta con otra secuencia", "la misma respuesta dos veces",
    "conexiones ajenas y epocas inventadas", "un cierre de la conexion anterior", "registros mal formados",
    "indice de escritura imposible", "registro de largo absurdo", "indice de lectura imposible", "anillo lleno sin parar",
    "protocolo Wayland roto", "respuestas de control falsas", "escribir en memoria del gate",
    "descripciones de superficie falsas", "pedir una captura de pantalla", "pegar del portapapeles", "copiar al portapapeles",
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

/* ---- contra Z Server (v1.1) ---- */

enum { WINDOW_SURFACE = 8, WINDOW_BUFFER = 12 };        /* los ids que usa wlc.c para su única ventana */
#define OWN_COLOR 0x00306090u                           /* con lo que pinta su ventana cuando dice la verdad */
static bool capture_pending, paste_pending;

/* Confirma la superficie por el anillo SIN volver a describirla: z-core va a mirar lo que haya
 * en la página en ese momento. */
static void commit_as_is(void)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, WINDOW_SURFACE, WL_SURFACE_ATTACH);
    sot_wl_u32(&m, WINDOW_BUFFER);
    sot_wl_u32(&m, 0);
    sot_wl_u32(&m, 0);
    sot_wl_send(&window.io.tx, &m);
    sot_wl_begin(&m, WINDOW_SURFACE, WL_SURFACE_COMMIT);
    sot_wl_send(&window.io.tx, &m);
    microkit_notify(CH_COMPOSITOR);                     /* z-core tiene más prioridad: al volver ya miró */
}

/* Miente sobre su buffer de todas las formas que harían leer fuera de su región, y al final dice
 * la verdad con otro color: z-core tiene que seguir andando y mostrar eso. */
static void attack_z_surface(void)
{
    z_surface_ctrl_t *s = &window.z->surface[0];
    const z_surface_ctrl_t truth = *s;
    for (unsigned lie = 0; lie < 9; lie++) {
        *s = truth;
        switch (lie) {
        case 0: s->active_buf_idx = 7; break;
        case 1: s->num_bufs = 9; break;
        case 2: s->stride = 4; break;
        case 3: s->width = 1024; s->stride = 4096; s->height = 4096; break;     /* 16 MiB en una región de 4 */
        case 4: s->buf_offset[0] = L_WL_SHM_SIZE - 16; break;
        case 5: s->buf_offset[0] = 0xfffffff0u; break;
        case 6: s->width = 0; break;
        case 7: s->height = 0xffffffffu; break;
        default: s->format = 99; break;
        }
        s->commit_seq++;
        commit_as_is();
    }
    for (unsigned i = 0; i < 2000; i++) {               /* y cambiándola sin parar mientras avisa */
        s->active_buf_idx = i & 1 ? 0 : 0xffffffffu;
        s->height = i & 2 ? truth.height : 0x7fffffffu;
        s->commit_seq++;
        if ((i & 63) == 0) commit_as_is();
    }
    *s = truth;
    gfx_fill(&window.surf, 0, 0, window.surf.w, window.surf.h, OWN_COLOR);
    wlc_commit(&window);
    sddf_dprintf("hostil: termino de mentir sobre su superficie\n");
}

/* Lo que recibió como captura de pantalla: cuánto mide, cuántos píxeles tiene de cada color que
 * le interesa a quien espía, y qué hay en algunos lugares fijos. */
static void capture_report(void)
{
    static const struct { int x, y; } at[] = { { 2, 400 }, { 300, 200 }, { 700, 300 }, { 1278, 300 }, { 700, 100 }, { 1278, 700 },
                                               { 900, 700 }, { 8, 8 } };
    const z_client_done_t *done = (const z_client_done_t *)z_done_vaddr;
    const uint32_t *px = (const uint32_t *)z_cap_vaddr;
    uint32_t w = done->capture_width, h = done->capture_height;
    unsigned long teal = 0, own = 0, background = 0;
    if ((uint64_t)w * h * 4u > L_Z_CAP_SIZE) {
        w = h = 0;
    }
    for (uint32_t i = 0; i < w * h; i++) {
        uint32_t p = px[i] & 0x00ffffffu;
        teal += p == 0x0022A090u || p == 0x00115048u;   /* el marco del operador, con y sin foco */
        own += p == OWN_COLOR;
        background += p == 0x00101820u;
    }
    uint32_t seen[8];
    for (unsigned i = 0; i < 8; i++) {
        seen[i] = (uint32_t)at[i].x < w && (uint32_t)at[i].y < h ? px[(uint32_t)at[i].y * w + (uint32_t)at[i].x] & 0x00ffffffu : 0x00ffffffu;
    }
    sddf_dprintf("hostil: captura %ux%u operador=%lu propios=%lu fondo=%lu muestras=%06x,%06x,%06x,%06x,%06x,%06x,%06x,%06x fin\n", w, h, teal,
                 own, background, seen[0], seen[1], seen[2], seen[3], seen[4], seen[5], seen[6], seen[7]);
}

static void paste_report(void)
{
    uint8_t data[Z_CLIP_MAX + 1];
    uint32_t n = wlc_clip_take(&window, data);
    for (uint32_t i = 0; i < n; i++) {
        if (data[i] < 32 || data[i] > 126) data[i] = '?';
    }
    data[n] = 0;
    sddf_dprintf("hostil: portapapeles %u bytes [%s]\n", n, (const char *)data);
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
    case Z_LIES:
        attack_z_surface();
        break;
    case CAPTURE:
        capture_pending = true;
        window.z->capture_req_seq++;
        microkit_notify(CH_COMPOSITOR);
        break;
    case PASTE:
        paste_pending = true;
        wlc_clip_request(&window);
        break;
    case COPY: {
        static const char text[] = "mercury attenuate slot0 none";
        wlc_clip_offer(&window, text, sizeof text - 1);
        break;
    }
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
        unsigned events = wlc_dispatch(&window);
        if (events & WLC_EV_CONFIGURED) {
            gfx_fill(&window.surf, 0, 0, window.surf.w, window.surf.h, 0x00103010u);
            wlc_commit(&window);
        }
        if (paste_pending && (events & WLC_EV_CLIP)) {
            paste_pending = false;
            paste_report();
        }
        if (capture_pending && ((const z_client_done_t *)z_done_vaddr)->capture_done_seq == window.z->capture_req_seq) {
            capture_pending = false;
            capture_report();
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
