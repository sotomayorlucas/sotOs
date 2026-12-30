"""Backend C de comic v0. Emite C11 freestanding: solo <stdint.h> y <stddef.h>, sin heap, sin
recursion, sin VLAs. No usa el interprete de referencia."""
from comic import PRIMS, base_of, padmask, prefix, ghash

RT = r'''#ifndef COMIC_RT_V0
#define COMIC_RT_V0
#include <stdint.h>
#include <stddef.h>
typedef struct { uint16_t id; uint32_t off, len; uint64_t val; } comic_ev;
enum { COMIC_OK = 0, COMIC_E_TRUNC = 1, COMIC_E_TRAIL = 2, COMIC_E_CONST = 3, COMIC_E_ENUM = 4,
       COMIC_E_PAD = 5, COMIC_E_BOOL = 6, COMIC_E_WHERE = 7, COMIC_E_ARITH = 8, COMIC_E_MATCH = 9,
       COMIC_E_COUNT = 10, COMIC_E_TOOLONG = 11, COMIC_E_CAP = 12, COMIC_E_TAPE = 13 };
typedef struct { const uint8_t *b; uint32_t pos, end, at; comic_ev *ev; uint32_t n, cap; int emit; } comic_rd;
typedef struct { const comic_ev *ev; uint32_t n, i; const uint8_t *src; uint32_t srclen; uint8_t *out; uint32_t pos, cap; } comic_wr;

static inline int comic_int(comic_rd *c, uint32_t w, int le, uint64_t *v) {
  if (w > c->end - c->pos) return COMIC_E_TRUNC;
  uint64_t x = 0;
  for (uint32_t i = 0; i < w; i++) {
    uint64_t y = c->b[c->pos + i];
    x |= y << (8 * (le ? i : w - 1 - i));
  }
  c->pos += w;
  *v = x;
  return COMIC_OK;
}
static inline int comic_const(comic_rd *c, const uint8_t *k, uint32_t n) {
  if (n > c->end - c->pos) return COMIC_E_TRUNC;
  for (uint32_t i = 0; i < n; i++) if (c->b[c->pos + i] != k[i]) return COMIC_E_CONST;
  c->pos += n;
  return COMIC_OK;
}
static inline int comic_emit(comic_rd *c, uint16_t id, uint32_t off, uint32_t len, uint64_t val) {
  if (!c->emit) return COMIC_OK;
  if (c->n >= c->cap) return COMIC_E_CAP;
  comic_ev *e = &c->ev[c->n++];
  e->id = id; e->off = off; e->len = len; e->val = val;
  return COMIC_OK;
}
static inline int comic_bytes(comic_rd *c, uint16_t id, uint64_t n) {
  if (n > c->end - c->pos) return COMIC_E_TRUNC;
  int s = comic_emit(c, id, c->pos, (uint32_t)n, 0);
  if (s) return s;
  c->pos += (uint32_t)n;
  return COMIC_OK;
}
static inline uint64_t comic_add(int *f, uint64_t a, uint64_t b) { if (a > UINT64_MAX - b) { *f = 1; return 0; } return a + b; }
static inline uint64_t comic_sub(int *f, uint64_t a, uint64_t b) { if (a < b) { *f = 1; return 0; } return a - b; }
static inline uint64_t comic_shl(int *f, uint64_t a, uint64_t b) { if (b >= 64) { *f = 1; return 0; } return a << b; }
static inline uint64_t comic_shr(int *f, uint64_t a, uint64_t b) { if (b >= 64) { *f = 1; return 0; } return a >> b; }
static inline int comic_in(uint64_t x, uint64_t a, uint64_t b) { return a <= x && x <= b; }
static inline int comic_next(comic_wr *w, uint16_t id, const comic_ev **e) {
  if (w->i >= w->n) return COMIC_E_TAPE;
  if (w->ev[w->i].id != id) return COMIC_E_TAPE;
  *e = &w->ev[w->i++];
  return COMIC_OK;
}
static inline int comic_put(comic_wr *w, uint32_t n, int le, uint64_t v) {
  if (n > w->cap - w->pos) return COMIC_E_CAP;
  for (uint32_t i = 0; i < n; i++) w->out[w->pos + i] = (uint8_t)(v >> (8 * (le ? i : n - 1 - i)));
  w->pos += n;
  return COMIC_OK;
}
static inline int comic_put_const(comic_wr *w, const uint8_t *k, uint32_t n) {
  if (n > w->cap - w->pos) return COMIC_E_CAP;
  for (uint32_t i = 0; i < n; i++) w->out[w->pos + i] = k[i];
  w->pos += n;
  return COMIC_OK;
}
static inline int comic_put_bytes(comic_wr *w, const comic_ev *e, uint64_t n) {
  if (e->len != n || e->val != 0) return COMIC_E_TAPE;
  if (e->off > w->srclen || e->len > w->srclen - e->off) return COMIC_E_TAPE;
  if (e->len > w->cap - w->pos) return COMIC_E_CAP;
  for (uint32_t i = 0; i < e->len; i++) w->out[w->pos + i] = w->src[e->off + i];
  w->pos += e->len;
  return COMIC_OK;
}
#endif
'''

BIN = {"and": "&", "or": "|", "xor": "^", "eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def ex(e):
    k = e[0]
    if k == "lit":
        return f"UINT64_C({e[1]})"
    if k == "ref":
        return "v_" + e[1]
    if k in ("add", "sub", "shl", "shr"):
        return f"comic_{k}(&f, {ex(e[1])}, {ex(e[2])})"
    if k == "in":
        return f"comic_in({ex(e[1])}, {ex(e[2])}, {ex(e[3])})"
    if k == "not":
        return f"(!{ex(e[1])})"
    if k in ("land", "lor"):
        return f"({ex(e[1])} {'&&' if k == 'land' else '||'} {ex(e[2])})"
    return f"({ex(e[1])} {BIN[k]} {ex(e[2])})"


def int_names(items):
    for it in items:
        if it[0] == "field" and it[3][0] != "bytes":
            yield it[1]
        elif it[0] == "match":
            for _, b in it[2]:
                yield from int_names(b)


def unwind(g, enc):
    """Mayor cantidad de iteraciones de cualquier lazo del codigo generado, mas 1."""
    from comic import interval
    m = 8

    def walk(items, ivs):
        nonlocal m
        for it in items:
            if it[0] == "const":
                m = max(m, len(it[2]))
            elif it[0] == "field" and it[3][0] != "bytes":
                ivs[it[1]] = interval(g, it[1], it[3], it[4])
            elif it[0] == "field" and enc:
                ln = it[3][1]
                m = max(m, ln[1] if ln[0] == "lit" else min(ln[2], ivs[ln[1]][1]))
            elif it[0] == "array":
                ln = it[3]
                m = max(m, ln[1] if ln[0] == "lit" else min(ln[2], ivs[ln[1]][1]))
            elif it[0] == "match":
                for _, b in it[2]:
                    walk(b, dict(ivs))
    for b in g.structs.values():
        walk(b, {})
    return m + 1


def emit(g):
    p, up, h = prefix(g), prefix(g).upper(), ghash(g)
    o = [f"/* GENERADO por comic v0. No editar.\n * modulo: {g.module} v{g.version}, entrypoint {g.entry}\n"
         f" * grammar_hash (SHA-256 de la IR canonica): {h}\n */", RT,
         f"#define {up}_MIN_BYTES {g.min}u", f"#define {up}_MAX_BYTES {g.max}u", f"#define {up}_EV_MAX {g.ev_max}u",
         f"#define {up}_DEPTH {g.depth}u",
         f"#define {up}_UNWIND_PARSE {unwind(g, False)}u  /* mayor cota de lazo del reconocedor, mas 1 */",
         f"#define {up}_UNWIND_ENCODE {unwind(g, True)}u  /* idem, incluyendo las copias del serializador */",
         f"static const uint8_t {up}_GRAMMAR_HASH[32] = {{{','.join('0x' + h[i:i + 2] for i in range(0, 64, 2))}}};",
         "enum {"]
    o += [f"  {up}_F_{n} = {i}," for i, n in enumerate(g.fields)] + ["};"]
    nconst = [0]

    def checks(kind, v):
        if kind == ("int", "bool_u8"):
            return [f"if ({v} > 1) return COMIC_E_BOOL;"]
        if kind[0] == "enum":
            cs = " ".join(f"case {x}:" for _, x in g.enums[kind[1]][1])
            return [f"switch ({v}) {{ {cs} break; default: return COMIC_E_ENUM; }}"]
        if kind[0] == "bits" and padmask(g, kind[1]):
            return [f"if ({v} & UINT64_C({padmask(g, kind[1])})) return COMIC_E_PAD;"]
        return []

    def where(wh):
        return [f"{{ int f = 0; int ok = {ex(wh)}; if (f) return COMIC_E_ARITH; if (!ok) return COMIC_E_WHERE; }}"] if wh else []

    def count(ln):
        if ln[0] == "lit":
            return f"UINT64_C({ln[1]})", []
        return "v_" + ln[1], [f"if (v_{ln[1]} > UINT64_C({ln[2]})) return COMIC_E_COUNT;"]

    def body(items, rd, ind):
        ls = []
        for it in items:
            if rd:
                ls.append("c->at = c->pos;")
            if it[0] == "const":
                k = f"{p}_k{nconst[0]}"
                nconst[0] += 1
                ls.append(f"{{ static const uint8_t {k}[{len(it[2])}] = {{{','.join(str(x) for x in it[2])}}};")
                ls.append(f"  if ((s = comic_{'const(c' if rd else 'put_const(w'}, {k}, {len(it[2])}))) return s; }}")
            elif it[0] == "field":
                _, n, fid, kind, wh = it
                idn = f"{up}_F_{n}"
                if kind[0] == "bytes":
                    cnt, chk = count(kind[1])
                    if rd:
                        ls += chk + [f"if ((s = comic_bytes(c, {idn}, {cnt}))) return s;"]
                    else:
                        ls += [f"if ((s = comic_next(w, {idn}, &e))) return s;"] + chk + [f"if ((s = comic_put_bytes(w, e, {cnt}))) return s;"]
                else:
                    w, le = PRIMS[base_of(g, kind)]
                    v = "v_" + n
                    if rd:
                        ls.append(f"if ((s = comic_int(c, {w}, {le}, &{v}))) return s;")
                    else:
                        ls.append(f"if ((s = comic_next(w, {idn}, &e))) return s;")
                        ls.append(f"{v} = e->val;")
                        ls.append(f"if (e->len != {w}{f' || ({v} >> {8 * w})' if w < 8 else ''}) return COMIC_E_TAPE;")
                    ls += checks(kind, v) + where(wh)
                    ls.append(f"if ((s = comic_emit(c, {idn}, c->at, {w}, {v}))) return s;" if rd else f"if ((s = comic_put(w, {w}, {le}, {v}))) return s;")
            elif it[0] == "sub":
                ls.append(f"if ((s = {p}_{'r' if rd else 'w'}_{it[2]}({'c' if rd else 'w'}))) return s;")
            elif it[0] == "array":
                cnt, chk = count(it[3])
                ls += chk + [f"for (uint64_t i = 0; i < {cnt}; i++) {{ if ((s = {p}_{'r' if rd else 'w'}_{it[2]}({'c' if rd else 'w'}))) return s; }}"]
            else:
                ls.append(f"switch (v_{it[1]}) {{")
                for v, b in it[2]:
                    ls.append(f"  case {v}: {{")
                    ls += body(b, rd, "    ")
                    ls.append("  } break;")
                ls.append("  default: return COMIC_E_MATCH;")
                ls.append("}")
        return [ind + l for l in ls]

    for n, items in g.structs.items():
        vs = "".join(f"  uint64_t v_{x} = 0; (void)v_{x};\n" for x in int_names(items))
        o.append(f"static int {p}_r_{n}(comic_rd *c) {{\n  int s = 0; (void)s; (void)c;\n{vs}" + "\n".join(body(items, True, "  ")) + "\n  return COMIC_OK;\n}")
        o.append(f"static int {p}_w_{n}(comic_wr *w) {{\n  int s = 0; const comic_ev *e = 0; (void)s; (void)e; (void)w;\n{vs}" + "\n".join(body(items, False, "  ")) + "\n  return COMIC_OK;\n}")
    o.append(f'''
/* Analiza b[0..len) completo. Con ev == 0 solo reconoce. Devuelve COMIC_OK o el primer error en
 * orden de cable; *err_at recibe el offset del item que fallo. */
static inline int {p}_parse(const uint8_t *b, size_t len, comic_ev *ev, size_t cap, size_t *n, size_t *err_at) {{
  size_t dummy;
  if (!err_at) err_at = &dummy;
  if (len > {up}_MAX_BYTES) {{ *err_at = {up}_MAX_BYTES; return COMIC_E_TOOLONG; }}
  comic_rd c = {{ b, 0, (uint32_t)len, 0, ev, 0, cap > 0xffffffffu ? 0xffffffffu : (uint32_t)cap, ev != 0 }};
  int s = {p}_r_{g.entry}(&c);
  if (s) {{ *err_at = c.at; return s; }}
  *err_at = c.pos;
  if (c.pos != c.end) return COMIC_E_TRAIL;
  if (n) *n = c.n;
  return COMIC_OK;
}}
static inline int {p}_validate(const uint8_t *b, size_t len, size_t *err_at) {{ return {p}_parse(b, len, 0, 0, 0, err_at); }}
/* Serializa la cinta ev[0..n). Los eventos de bytes apuntan a src. Rechaza toda cinta invalida. */
static inline int {p}_encode(const comic_ev *ev, size_t n, const uint8_t *src, size_t srclen, uint8_t *out, size_t cap, size_t *outlen) {{
  if (n > 0xffffffffu || srclen > 0xffffffffu) return COMIC_E_TAPE;
  comic_wr w = {{ ev, (uint32_t)n, 0, src, (uint32_t)srclen, out, 0, cap > {up}_MAX_BYTES ? {up}_MAX_BYTES : (uint32_t)cap }};
  int s = {p}_w_{g.entry}(&w);
  if (s) return s;
  if (w.i != w.n) return COMIC_E_TAPE;
  *outlen = w.pos;
  return COMIC_OK;
}}''')
    return "\n".join(o) + "\n"
