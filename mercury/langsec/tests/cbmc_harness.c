/* Harness de CBMC para un contrato generado por comic.
 * Se compila con -include <generado.h> -DP=<prefijo> -DPU=<PREFIJO> [-DNO_ENCODE].
 *
 * Entrada: un buffer simbolico de MAX_BYTES + 16 bytes y una longitud simbolica cualquiera.
 * Para len > MAX_BYTES + 16 el buffer no se toca (la primera linea de _parse corta por TOOLONG),
 * y ese camino tambien queda cubierto aca porque len no se acota por arriba salvo para indexar.
 *
 * Propiedades:
 *   A1  sin accesos fuera de rango, sin desbordes, sin conversiones con perdida (flags de CBMC)
 *   A2  todo lazo termina dentro de la cota (--unwinding-assertions)
 *   A3  validate y parse dan el mismo veredicto
 *   A4  si acepta: MIN_BYTES <= len <= MAX_BYTES y la cinta entra en EV_MAX eventos
 *   A5  si acepta: encode(parse(b)) == b, byte por byte (canonicidad, un sentido)
 */
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define MAXB CAT(PU, _MAX_BYTES)
#define MINB CAT(PU, _MIN_BYTES)
#define EVM CAT(PU, _EV_MAX)
#define N (MAXB + 16)

size_t nondet_size(void);
void *malloc(size_t);

int main(void) {
#ifdef DYN
  /* Contratos grandes: el buffer es un objeto de tamano simbolico (exactamente len bytes). */
  size_t len = nondet_size();
  __CPROVER_assume(len <= N);
  uint8_t *buf = malloc(len);
  __CPROVER_assume(buf != 0);
#else
  uint8_t buf[N]; /* local sin inicializar: CBMC lo trata como totalmente simbolico */
  size_t len = nondet_size();
  __CPROVER_assume(len <= N || len >= 0x100000000ull);
#endif
  uint8_t out[N];
  comic_ev ev[EVM];
  size_t n = 0, at = 0, at2 = 0, ol = 0;

  int s = CAT(P, _parse)(buf, len, ev, EVM, &n, &at);
  int v = CAT(P, _validate)(buf, len, &at2);
  __CPROVER_assert(v == s && at == at2, "A3 validate y parse coinciden");
  __CPROVER_assert(s != COMIC_E_CAP, "A4 la cinta nunca excede EV_MAX");
  __CPROVER_assert(s == COMIC_E_TOOLONG || at <= len, "err_at dentro del buffer");
  if (s == COMIC_OK) {
    __CPROVER_assert(len >= MINB && len <= MAXB, "A4 cotas estaticas de tamano");
    __CPROVER_assert(n <= EVM, "A4 cantidad de eventos");
#ifndef NO_ENCODE
    int s2 = CAT(P, _encode)(ev, n, buf, len, out, N, &ol);
    __CPROVER_assert(s2 == COMIC_OK && ol == len, "A5 encode acepta la cinta de parse");
    size_t k = nondet_size();
    __CPROVER_assume(k < len);
    __CPROVER_assert(out[k] == buf[k], "A5 encode(parse(b)) == b");
#endif
  }
  return 0;
}
