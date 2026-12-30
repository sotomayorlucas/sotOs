/* Driver generico: lee casos por stdin y escribe un veredicto por linea. Se compila con
 * -include <generado.h> -DP=<prefijo> -DPU=<PREFIJO>. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define MAXB CAT(PU, _MAX_BYTES)
#define EVM CAT(PU, _EV_MAX)
static uint8_t *in, *out;
static comic_ev *ev;
static size_t unhex(const char *s, uint8_t *d, size_t cap) {
  size_t n = 0;
  if (s[0] == '-') return 0;
  while (s[0] && s[1] && s[0] != ' ' && s[0] != '\n' && n < cap) { unsigned x; sscanf(s, "%2x", &x); d[n++] = (uint8_t)x; s += 2; }
  return n;
}
int main(void) {
  size_t cap = (size_t)MAXB + 64, lcap = 4 * cap + 16;
  char *line = malloc(lcap + 4096 * 64);
  in = malloc(cap); out = malloc(cap); ev = malloc(sizeof(comic_ev) * (EVM + 8));
  while (fgets(line, (int)(lcap + 4096 * 64), stdin)) {
    if (line[0] == 'P') {
      size_t len = unhex(line + 2, in, cap), n = 0, at = 0, ol = 0;
      int s = CAT(P, _parse)(in, len, ev, EVM + 8, &n, &at);
      int v = CAT(P, _validate)(in, len, 0);
      printf("P %d %zu %d", s, at, v);
      if (s == 0) {
        for (size_t i = 0; i < n; i++) printf(" %u:%u:%u:%llu", ev[i].id, ev[i].off, ev[i].len, (unsigned long long)ev[i].val);
        int s2 = CAT(P, _encode)(ev, n, in, len, out, cap, &ol);
        printf(" | %d %d", s2, s2 == 0 && ol == len && memcmp(in, out, len) == 0);
      }
      printf("\n");
    } else if (line[0] == 'S') {
      /* S <hexsrc> id:off:len:val ... */
      size_t len = unhex(line + 2, in, cap), n = 0, ol = 0;
      char *q = strchr(line + 2, ' ');
      while (q && n < EVM + 8) {
        unsigned id, off, l; unsigned long long val;
        if (sscanf(q, " %u:%u:%u:%llu", &id, &off, &l, &val) != 4) break;
        ev[n].id = (uint16_t)id; ev[n].off = off; ev[n].len = l; ev[n].val = val; n++;
        q = strchr(q + 1, ' ');
      }
      int s = CAT(P, _encode)(ev, n, in, len, out, cap, &ol);
      printf("S %d ", s);
      if (s == 0) { for (size_t i = 0; i < ol; i++) printf("%02x", out[i]); if (!ol) printf("-"); }
      printf("\n");
    }
  }
  free(line); free(in); free(out); free(ev);
  return 0;
}
