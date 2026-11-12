/* sotOs · sottrace · per-line typing cadence. sotKernel-free (host-testable). */
#include <sottrace/cadence.h>
#include <sottrace/trace.h>
#include <sotguard/event.h>
#include <string.h>

typedef struct {
    uint16_t conn_id;        /* 0 = free slot                                  */
    uint8_t  active;         /* a line is in progress                          */
    uint8_t  _pad;
    uint32_t bytes;
    uint32_t backspaces;
    uint32_t flags;
    uint64_t first_tsc;      /* first byte of the line in progress             */
    uint64_t last_tsc;       /* previous byte (any line)                       */
    uint64_t max_gap;        /* largest inter-byte gap inside this line        */
    uint64_t prev_line_end;  /* last byte of the PREVIOUS line (idle baseline) */
    uint64_t last_seg_tsc;   /* arrival of the previous inbound segment         */
    uint32_t bound;          /* monotonic bind order, for eviction             */
    /* LAS RESPUESTAS DEL TERMINAL NO SE TIPEAN · el emulador contesta la consulta de cursor (ESC[6n) con ESC[fila;colR, y la shell la
     * lee de su entrada como si fueran teclas.  Contarlas inflaba los bytes de cada linea (medido: una persona en tmux daba 0,59
     * segmentos por byte en vez de ~1,0).  Se reconocen y no se cuentan; una secuencia que resulta ser otra cosa se devuelve al conteo. */
    uint8_t  esc_st;
    uint8_t  esc_n;
    uint8_t  esc_buf[24];
    uint64_t esc_tsc[24];
} cad_slot_t;

static cad_slot_t g_cad[SOTTRACE_CADENCE_SLOTS];
static uint32_t   g_cad_bound = 0;

static inline uint64_t cad_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* conn_id 0 is not a valid session here (it doubles as the free marker), which
 * matches sottrace_capture's own convention. */
static cad_slot_t *cad_slot(uint16_t conn_id) {
    if (conn_id == 0) return 0;
    cad_slot_t *free_slot = 0, *oldest = &g_cad[0];
    for (int i = 0; i < SOTTRACE_CADENCE_SLOTS; ++i) {
        if (g_cad[i].conn_id == conn_id) return &g_cad[i];
        if (!free_slot && g_cad[i].conn_id == 0) free_slot = &g_cad[i];
        if (g_cad[i].bound < oldest->bound) oldest = &g_cad[i];
    }
    cad_slot_t *s = free_slot ? free_slot : oldest;   /* LRU evict */
    memset(s, 0, sizeof(*s));
    s->conn_id = conn_id;
    s->bound = ++g_cad_bound;
    return s;
}

static void cad_flush(cad_slot_t *s, uint32_t extra_flags) {
    if (!s->active || s->bytes == 0) { s->active = 0; return; }
    uint64_t span = (s->last_tsc > s->first_tsc) ? s->last_tsc - s->first_tsc : 0;
    /* The FIRST line of a session has no previous line, so it has no meaningful
     * idle time; reporting 0 there is honest, and the host drops it rather than
     * reading it as an instant reply. */
    uint64_t idle = (s->prev_line_end && s->first_tsc > s->prev_line_end)
                  ? s->first_tsc - s->prev_line_end : 0;
    trace_emit_input_cadence(s->conn_id, s->bytes, span, s->max_gap, idle,
                             s->backspaces, s->flags | extra_flags);
    s->prev_line_end = s->last_tsc;
    s->active = 0;
    s->bytes = 0;
    s->backspaces = 0;
    s->flags = 0;
    s->max_gap = 0;
}

static void cad_count(cad_slot_t *s, uint8_t ch, uint64_t tsc);

void sottrace_cadence_byte_at(uint16_t conn_id, uint8_t ch, uint64_t tsc) {
    cad_slot_t *s = cad_slot(conn_id);
    if (!s) return;
    /* ESC [ digitos ; digitos R */
    for (;;) {
        uint8_t st = s->esc_st, next = 0xFF;
        if (st == 0 && ch == 0x1b) next = 1;
        else if (st == 1 && ch == '[') next = 2;
        else if ((st == 2 || st == 3) && ch >= '0' && ch <= '9') next = 3;
        else if (st == 3 && ch == ';') next = 4;
        else if ((st == 4 || st == 5) && ch >= '0' && ch <= '9') next = 5;
        else if (st == 5 && ch == 'R') { s->esc_st = 0; s->esc_n = 0; return; }   /* una respuesta del terminal: no se tipeo */
        if (next != 0xFF && s->esc_n < sizeof s->esc_buf) {
            s->esc_buf[s->esc_n] = ch; s->esc_tsc[s->esc_n] = tsc; s->esc_n++;
            s->esc_st = next;
            return;
        }
        if (st == 0) break;                                   /* nada pendiente: se cuenta como siempre */
        /* no era una respuesta: lo retenido vuelve al conteo, en orden, y el byte actual se re-examina desde cero */
        uint8_t n = s->esc_n; s->esc_st = 0; s->esc_n = 0;
        for (uint8_t i = 0; i < n; ++i) cad_count(s, s->esc_buf[i], s->esc_tsc[i]);
    }
    cad_count(s, ch, tsc);
}

static void cad_count(cad_slot_t *s, uint8_t ch, uint64_t tsc) {
    if (!s->active) {
        s->active = 1;
        s->first_tsc = tsc;
    } else {
        uint64_t gap = (tsc > s->last_tsc) ? tsc - s->last_tsc : 0;
        if (gap > s->max_gap) s->max_gap = gap;
    }
    s->last_tsc = tsc;
    s->bytes++;

    if (ch == 0x7F || ch == 0x08) s->backspaces++;
    else if (ch < 0x20 && ch != '\r' && ch != '\n' && ch != '\t')
        s->flags |= SOT_CAD_F_CTRL;

    if (ch == '\r' || ch == '\n')          cad_flush(s, SOT_CAD_F_LINE_END);
    else if (s->bytes >= SOTTRACE_CADENCE_MAXLINE) cad_flush(s, SOT_CAD_F_TRUNCATED);
}

void sottrace_cadence_byte(uint16_t conn_id, uint8_t ch) {
    sottrace_cadence_byte_at(conn_id, ch, cad_rdtsc());
}

/* ARRIVAL side · one inbound segment of attacker input, stamped on the wire.
 *
 * This is where the attacker's own timing lives.  A person typing produces one
 * small segment per keystroke, seconds apart in bursts; a script produces one
 * segment carrying a whole command line.  Neither the payload size nor the gap
 * passes through the canary shell's scheduler, so neither inherits its floor.
 *
 * `bytes` is the ciphertext length — we do not decrypt here, and do not need to:
 * a one-keystroke SSH packet and a pasted line differ in size regardless. */
void sottrace_cadence_segment_at(uint16_t conn_id, uint32_t bytes, uint64_t tsc) {
    cad_slot_t *s = cad_slot(conn_id);
    if (!s || bytes == 0) return;
    uint64_t gap = (s->last_seg_tsc && tsc > s->last_seg_tsc) ? tsc - s->last_seg_tsc : 0;
    s->last_seg_tsc = tsc;
    trace_emit_input_cadence(conn_id, bytes, 0 /*span*/, 0 /*max_gap*/,
                             gap, 0 /*backspaces*/, SOT_CAD_F_SEGMENT);
}

void sottrace_cadence_segment(uint16_t conn_id, uint32_t bytes) {
    sottrace_cadence_segment_at(conn_id, bytes, cad_rdtsc());
}

void sottrace_cadence_close(uint16_t conn_id, uint64_t tsc) {
    if (conn_id == 0) return;
    for (int i = 0; i < SOTTRACE_CADENCE_SLOTS; ++i) {
        if (g_cad[i].conn_id != conn_id) continue;
        if (g_cad[i].active) {
            if (tsc > g_cad[i].last_tsc) g_cad[i].last_tsc = tsc;
            cad_flush(&g_cad[i], 0);     /* a line left unsubmitted at close */
        }
        memset(&g_cad[i], 0, sizeof(g_cad[i]));
        return;
    }
}

void sottrace_cadence_reset_all(void) {
    memset(g_cad, 0, sizeof(g_cad));
    g_cad_bound = 0;
}
