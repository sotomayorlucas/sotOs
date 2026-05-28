/* sotOs · sotnano · gap-buffer text model. */
#include "sotnano.h"
#include <string.h>

void sotnano_gap_init(sotnano_gap_t *g) {
    g->gap_start = 0;
    g->gap_end   = SOTNANO_BUF_MAX;
}

uint32_t sotnano_gap_len(const sotnano_gap_t *g) {
    return SOTNANO_BUF_MAX - (g->gap_end - g->gap_start);
}

void sotnano_gap_move_to(sotnano_gap_t *g, uint32_t pos) {
    uint32_t len = sotnano_gap_len(g);
    if (pos > len) pos = len;
    if (pos < g->gap_start) {
        uint32_t n = g->gap_start - pos;             /* move n chars right across gap */
        memmove(&g->buf[g->gap_end - n], &g->buf[pos], n);
        g->gap_start -= n;
        g->gap_end   -= n;
    } else if (pos > g->gap_start) {
        uint32_t n = pos - g->gap_start;             /* move n chars left across gap */
        memmove(&g->buf[g->gap_start], &g->buf[g->gap_end], n);
        g->gap_start += n;
        g->gap_end   += n;
    }
}

int sotnano_gap_insert(sotnano_gap_t *g, char c) {
    if (g->gap_start >= g->gap_end) return -1;       /* gap empty → buffer full */
    g->buf[g->gap_start++] = c;
    return 0;
}

int sotnano_gap_delete_back(sotnano_gap_t *g) {
    if (g->gap_start == 0) return -1;
    g->gap_start--;
    return 0;
}

int sotnano_gap_delete_fwd(sotnano_gap_t *g) {
    if (g->gap_end >= SOTNANO_BUF_MAX) return -1;
    g->gap_end++;
    return 0;
}

char sotnano_gap_char_at(const sotnano_gap_t *g, uint32_t i) {
    if (i < g->gap_start) return g->buf[i];
    return g->buf[i + (g->gap_end - g->gap_start)];  /* skip the gap */
}

uint32_t sotnano_gap_serialize(const sotnano_gap_t *g, char *out, uint32_t max) {
    uint32_t len = sotnano_gap_len(g);
    if (len > max) len = max;
    for (uint32_t i = 0; i < len; ++i) out[i] = sotnano_gap_char_at(g, i);
    return len;
}

void sotnano_gap_cursor_rowcol(const sotnano_gap_t *g, int *row, int *col) {
    int r = 0, c = 0;
    for (uint32_t i = 0; i < g->gap_start; ++i) {   /* scan text before the gap */
        if (g->buf[i] == '\n') { r++; c = 0; }
        else c++;
    }
    *row = r; *col = c;
}
