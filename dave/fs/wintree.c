/*
 * daVE · el arbol de archivos de Windows · el porque esta en wintree.h.
 */
#include "wintree.h"
/* El dato se elige al compilar · el del arbol real, o uno de prueba con resultados que se conocen de antemano. */
#ifndef DAVE_WT_DATA_H
#define DAVE_WT_DATA_H "wintree_data.h"
#endif
#include DAVE_WT_DATA_H
#include <string.h>

/* ── nombres ────────────────────────────────────────────────────────────── */

unsigned char dave_wt_upcase(unsigned char c)
{
    if (c >= 'a' && c <= 'z') return (unsigned char)(c - 32);
    if (c >= 0xE0 && c <= 0xFE && c != 0xF7) return (unsigned char)(c - 0x20);     /* Latin-1: à-þ → À-Þ (÷ no es una letra; ÿ y µ suben fuera de Latin-1) */
    return c;
}
static inline unsigned char up(unsigned char c) { return dave_wt_upcase(c); }

int dave_wt_namecmp(const char *a, size_t alen, const char *b, size_t blen)
{
    size_t n = alen < blen ? alen : blen;
    for (size_t i = 0; i < n; ++i) {
        unsigned char x = up((unsigned char)a[i]), y = up((unsigned char)b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return alen == blen ? 0 : (alen < blen ? -1 : 1);
}

/* ── la ruta ────────────────────────────────────────────────────────────── */

/* Quita los prefijos de espacio de nombres y deja `p` en la unidad.  Devuelve 0 si la ruta tiene forma de ruta
 * de unidad, o el DAVE_WT_* que corresponde. */
static int strip_prefix(const char **pp)
{
    const char *p = *pp;
    static const char *const PFX[] = { "\\??\\", "\\\\?\\", "\\DosDevices\\" };
    for (unsigned k = 0; k < sizeof(PFX) / sizeof(PFX[0]); ++k) {
        size_t n = strlen(PFX[k]);
        int ok = 1;
        for (size_t i = 0; i < n && ok; ++i)
            if (up((unsigned char)p[i]) != up((unsigned char)PFX[k][i])) ok = 0;
        if (ok) { p += n; break; }
    }
    if (!((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':')
        return DAVE_WT_BADNAME;
    if (up((unsigned char)p[0]) != 'C') return DAVE_WT_NOVOLUME;
    p += 2;
    if (*p != '\\' && *p != 0) return DAVE_WT_BADNAME;   /* `C:foo` es relativa a una unidad: no es de NT */
    *pp = p;
    return 0;
}

int dave_wt_find(int dir, const char *name, size_t nlen)
{
    if (dir < 0 || dir >= (int)dave_wt_n || !dave_wt_ent[dir].is_dir) return -1;
    int lo = 0, hi = (int)dave_wt_ent[dir].n_children - 1;
    const int base = dave_wt_ent[dir].first_child;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        const char *cn = dave_wt_name(base + mid);
        int c = dave_wt_namecmp(name, nlen, cn, strlen(cn));
        if (c == 0) return base + mid;
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return -1;
}

/* Un componente es valido si no esta vacio y no es `.` ni `..`: en NT esos dos no son nombres, los resuelve
 * RtlGetFullPathName_U antes de llegar al sistema de archivos. */
static int bad_component(const char *c, size_t n)
{
    if (n == 0) return 1;
    if (n == 1 && c[0] == '.') return 1;
    if (n == 2 && c[0] == '.' && c[1] == '.') return 1;
    return 0;
}

/* El nucleo de las dos resoluciones.  `stop_at_parent` deja la ultima componente sin resolver. */
static int walk(const char *path, int stop_at_parent, const char **leaf, size_t *leaf_len)
{
    if (!path) return DAVE_WT_BADNAME;
    const char *p = path;
    int r = strip_prefix(&p);
    if (r) return r;
    int cur = DAVE_WT_ROOT;
    /* La raiz sola · `C:` o `C:\`.  UNA barra separa la unidad del primer componente; dos son un componente
     * vacio y NT lo rechaza (`\??\C:\\Windows` es OBJECT_NAME_INVALID). */
    if (*p == '\\') ++p;
    if (*p == '\\') return DAVE_WT_BADNAME;
    if (!*p) {
        if (stop_at_parent) return DAVE_WT_BADNAME;      /* `C:\` no tiene hoja */
        return cur;
    }
    for (;;) {
        const char *s = p;
        while (*p && *p != '\\') ++p;
        size_t n = (size_t)(p - s);
        const char *after = p;
        while (*after == '\\') ++after;
        int last = (*after == 0);
        /* Un `\\` (en el medio o al final) es un componente vacio · NT lo rechaza como nombre invalido.  UNA
         * barra final se ignora (ver wintree.h). */
        if (after - p > 1) return DAVE_WT_BADNAME;
        if (bad_component(s, n)) return DAVE_WT_BADNAME;
        if (last && stop_at_parent) { if (leaf) *leaf = s; if (leaf_len) *leaf_len = n; return cur; }
        int c = dave_wt_find(cur, s, n);
        if (c < 0) return last ? DAVE_WT_NOENT : DAVE_WT_NOPATH;
        if (!last && !dave_wt_ent[c].is_dir) return DAVE_WT_NOPATH;
        if (last) return c;
        cur = c;
        p = after;
    }
}

int dave_wt_resolve(const char *path) { return walk(path, 0, NULL, NULL); }

int dave_wt_resolve_parent(const char *path, const char **leaf, size_t *leaf_len)
{
    return walk(path, 1, leaf, leaf_len);
}

/* ── atributos y fechas ─────────────────────────────────────────────────── */

uint32_t dave_wt_attrs(int i)
{
    uint32_t a = dave_wt_ent[i].attrs;
    if (dave_wt_ent[i].is_dir) a |= DAVE_WT_ATTR_DIRECTORY;
    return a ? a : 0x80u;                               /* FILE_ATTRIBUTE_NORMAL */
}

/* Segundos desde 1970 → FILETIME.  11644473600 es la diferencia entre las dos epocas. */
static uint64_t to_filetime(uint32_t unix_s)
{ return ((uint64_t)unix_s + 11644473600ull) * 10000000ull; }

void dave_wt_times(int i, uint64_t *creation, uint64_t *access, uint64_t *write)
{
    const dave_wt_entry_t *e = &dave_wt_ent[i];
    if (creation) *creation = to_filetime(e->ctime);
    if (write)    *write    = to_filetime(e->mtime);
    if (access)   *access   = to_filetime(e->mtime);
}

size_t dave_wt_path(int i, char *out, size_t cap)
{
    if (i < 0 || i >= (int)dave_wt_n || !out || cap < 4) return 0;
    /* De la hoja a la raiz, y se arma al reves · la profundidad de un arbol de Windows no pasa de unas
     * pocas decenas; 64 sobra y un arbol que la pase es un dato roto, no un caso. */
    int chain[64], n = 0;
    for (int k = i; k != DAVE_WT_ROOT; k = dave_wt_ent[k].parent) {
        if (n >= 64) return 0;
        chain[n++] = k;
    }
    size_t w = 0;
    out[w++] = 'C'; out[w++] = ':'; 
    if (n == 0) { out[w++] = '\\'; out[w] = 0; return w; }
    while (n--) {
        const char *nm = dave_wt_name(chain[n]);
        size_t l = strlen(nm);
        if (w + 1 + l + 1 > cap) return 0;
        out[w++] = '\\';
        memcpy(out + w, nm, l);
        w += l;
    }
    out[w] = 0;
    return w;
}

/* ── el contenido ───────────────────────────────────────────────────────── */

/* splitmix64 · una funcion de (semilla, indice) a 64 bits: cualquier desplazamiento se calcula sin recorrer lo
 * anterior, que es lo que deja leer un archivo de 700 KiB a partir del byte 500.000 sin generar el resto. */
static uint64_t mix(uint64_t x)
{
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

static void rand_fill(uint64_t seed, uint64_t off, uint8_t *dst, uint32_t n)
{
    for (uint32_t k = 0; k < n; ) {
        uint64_t pos = off + k;
        uint64_t w = mix(seed ^ (pos >> 3) * 0xD6E8FEB86659FD93ull);
        unsigned sh = (unsigned)(pos & 7);
        for (; sh < 8 && k < n; ++sh, ++k) dst[k] = (uint8_t)(w >> (sh * 8));
    }
}

static void put16(uint8_t *b, size_t o, uint16_t v) { b[o] = (uint8_t)v; b[o + 1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *b, size_t o, uint32_t v) { for (int k = 0; k < 4; ++k) b[o + (size_t)k] = (uint8_t)(v >> (8 * k)); }
static void put64(uint8_t *b, size_t o, uint64_t v) { for (int k = 0; k < 8; ++k) b[o + (size_t)k] = (uint8_t)(v >> (8 * k)); }

#define PE_HDR   0x400u       /* SizeOfHeaders · y FileAlignment es 0x200 */
#define PE_FALIGN 0x200u
#define PE_SALIGN 0x1000u

static uint32_t align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

/* La cabecera de una imagen PE que dice la verdad sobre el archivo: cuatro secciones cuyos tamaños en disco suman lo que mide el archivo
 * (menos lo que queda como «superposicion»: la firma Authenticode, que real o no va despues de las secciones).  PE32+ (AMD64) o PE32
 * (i386, `aux & 8`: lo que trae SysWOW64).  No tiene codigo: el cuerpo es pseudoaleatorio, y esta dicho en wintree.h. */
static void pe_header(int i, uint8_t *h /* PE_HDR bytes */)
{
    const dave_wt_entry_t *e = &dave_wt_ent[i];
    memset(h, 0, PE_HDR);
    uint64_t total = dave_wt_size(i);
    uint32_t body = total > PE_HDR ? (uint32_t)((total - PE_HDR) & ~(uint64_t)(PE_FALIGN - 1)) : 0;
    if (body > 0x70000000u) body = 0x70000000u;

    /* El reparto de las secciones · .text la mayor parte, despues .rdata, .data y .rsrc.  Los tamaños se
     * redondean al alineamiento de archivo y la ultima toma lo que falta, para que sumen EXACTO. */
    uint32_t raw[4];
    raw[0] = body ? align_up(body * 55u / 100u, PE_FALIGN) : 0;
    raw[1] = body ? align_up(body * 25u / 100u, PE_FALIGN) : 0;
    raw[2] = body ? align_up(body *  5u / 100u, PE_FALIGN) : 0;
    uint32_t used = raw[0] + raw[1] + raw[2];
    raw[3] = body > used ? body - used : 0;
    int nsec = 4;
    while (nsec > 0 && raw[nsec - 1] == 0) --nsec;
    if (nsec == 0) nsec = 1;        /* un PE sin secciones no es cargable: hay una, vacia */

    uint32_t rva[4], vsz[4], rawoff[4];
    uint32_t next_rva = PE_SALIGN, next_off = PE_HDR;
    for (int s = 0; s < 4; ++s) {
        rva[s] = next_rva;
        vsz[s] = raw[s] ? raw[s] : PE_SALIGN;
        rawoff[s] = raw[s] ? next_off : 0;
        next_rva += align_up(vsz[s], PE_SALIGN);
        next_off += raw[s];
    }

    h[0] = 'M'; h[1] = 'Z';
    put16(h, 2, 0x90); put16(h, 4, 3); put16(h, 8, 4); put16(h, 12, 0xFFFF);
    put16(h, 16, 0xB8); put16(h, 24, 0x40);
    put32(h, 0x3C, 0x80);                                   /* e_lfanew */
    static const char STUB[] = "This program cannot be run in DOS mode.\r\n$";
    memcpy(h + 0x4E, STUB, sizeof(STUB) - 1);
    memcpy(h + 0x80, "PE\0\0", 4);

    int dll = e->aux & 1, pe32 = (e->aux & 8) != 0, sub = (e->aux & 4) ? 1 : ((e->aux & 2) ? 2 : 3);
    uint8_t *c = h + 0x84;
    put16(c, 0, pe32 ? 0x014C : 0x8664);                    /* Machine: i386 o AMD64 */
    put16(c, 2, (uint16_t)nsec);
    put32(c, 4, e->mtime);                                  /* TimeDateStamp: la fecha de compilacion */
    put16(c, 16, pe32 ? 0xE0 : 0xF0);                       /* SizeOfOptionalHeader */
    put16(c, 18, (uint16_t)((pe32 ? 0x0102 : 0x0022) | (dll ? 0x2000 : 0)));   /* EXECUTABLE | (32BIT_MACHINE | LARGE_ADDRESS_AWARE) | DLL */

    uint8_t *o = h + 0x98;
    put16(o, 0, pe32 ? 0x10B : 0x20B);                      /* PE32 o PE32+ */
    o[2] = 14; o[3] = 38;                                   /* linker 14.38 */
    put32(o, 4, raw[0]); put32(o, 8, raw[1] + raw[2]);
    put32(o, 16, rva[0] + 0x1000u);                         /* AddressOfEntryPoint · dentro de .text */
    put32(o, 20, rva[0]);                                   /* BaseOfCode */
    uint8_t *sh;
    if (pe32) {
        put32(o, 24, rva[1]);                               /* BaseOfData (solo PE32) */
        put32(o, 28, dll ? 0x10000000u : 0x00400000u);      /* ImageBase */
        put32(o, 32, PE_SALIGN); put32(o, 36, PE_FALIGN);
        put16(o, 40, 10); put16(o, 48, 10);
        put32(o, 56, next_rva); put32(o, 60, PE_HDR);
        put16(o, 68, (uint16_t)sub);
        put16(o, 70, 0x4140);                               /* DllCharacteristics: ASLR, NX, CFG (sin HighEntropyVA: es de 32 bits) */
        put32(o, 72, 0x100000); put32(o, 76, 0x1000);
        put32(o, 80, 0x100000); put32(o, 84, 0x1000);
        put32(o, 92, 16);                                   /* NumberOfRvaAndSizes */
        sh = h + 0x178;
    } else {
        put64(o, 24, dll ? 0x180000000ull : 0x140000000ull);/* ImageBase */
        put32(o, 32, PE_SALIGN); put32(o, 36, PE_FALIGN);
        put16(o, 40, 10); put16(o, 48, 10);                 /* SO 10.0 */
        put32(o, 56, next_rva);                             /* SizeOfImage */
        put32(o, 60, PE_HDR);                               /* SizeOfHeaders */
        put16(o, 68, (uint16_t)sub);
        put16(o, 70, 0x4160);                               /* DllCharacteristics: ASLR, HighEntropyVA, NX, CFG */
        put64(o, 72, 0x100000); put64(o, 80, 0x1000);
        put64(o, 88, 0x100000); put64(o, 96, 0x1000);
        put32(o, 108, 16);                                  /* NumberOfRvaAndSizes */
        sh = h + 0x188;
    }

    static const char *const SN[4] = { ".text", ".rdata", ".data", ".rsrc" };
    static const uint32_t SC[4] = { 0x60000020u, 0x40000040u, 0xC0000040u, 0x40000040u };
    for (int s = 0; s < nsec; ++s) {
        uint8_t *r = sh + (size_t)s * 40;
        memcpy(r, SN[s], strlen(SN[s]));
        put32(r, 8, vsz[s]); put32(r, 12, rva[s]);
        put32(r, 16, raw[s]); put32(r, 20, rawoff[s]);
        put32(r, 36, SC[s]);
    }
}

/* Los textos conocidos · el dato esta en wintree_data.h porque el TAMAÑO del archivo en el manifiesto tiene
 * que ser el de este texto: un solo registro del mismo hecho. */
static uint32_t text_read(int i, uint64_t off, uint8_t *dst, uint32_t n)
{
    unsigned id = dave_wt_ent[i].aux;
    if (id >= dave_wt_ntexts) return 0;
    const char *t = dave_wt_texts[id];
    uint64_t len = dave_wt_text_len[id];
    if (off >= len) return 0;
    if (n > len - off) n = (uint32_t)(len - off);
    memcpy(dst, t + off, n);
    return n;
}

static struct { int i; const uint8_t *data; uint64_t len; } dave_wt_real[16];
static unsigned dave_wt_nreal;

int dave_wt_set_real(int i, const uint8_t *data, uint64_t len)
{
    if (i < 0 || i >= (int)dave_wt_n || dave_wt_ent[i].is_dir || !data || len != dave_wt_size(i)) return 0;
    for (unsigned k = 0; k < dave_wt_nreal; ++k)
        if (dave_wt_real[k].i == i) { dave_wt_real[k].data = data; return 1; }
    if (dave_wt_nreal >= 16) return 0;
    dave_wt_real[dave_wt_nreal].i = i; dave_wt_real[dave_wt_nreal].data = data; dave_wt_real[dave_wt_nreal].len = len;
    dave_wt_nreal++;
    return 1;
}

uint32_t dave_wt_read(int i, uint64_t off, void *vdst, uint32_t n)
{
    for (unsigned k = 0; k < dave_wt_nreal; ++k)
        if (dave_wt_real[k].i == i && vdst) {
            if (off >= dave_wt_real[k].len) return 0;
            if (n > dave_wt_real[k].len - off) n = (uint32_t)(dave_wt_real[k].len - off);
            memcpy(vdst, dave_wt_real[k].data + off, n);
            return n;
        }
    if (i < 0 || i >= (int)dave_wt_n || !vdst || dave_wt_ent[i].is_dir) return 0;
    uint64_t size = dave_wt_size(i);
    if (off >= size) return 0;
    if (n > size - off) n = (uint32_t)(size - off);
    uint8_t *dst = vdst;
    switch (dave_wt_ent[i].kind) {
    case DAVE_WT_C_TEXT: return text_read(i, off, dst, n);
    case DAVE_WT_C_ZERO: memset(dst, 0, n); return n;
    case DAVE_WT_C_PE: {
        uint8_t hdr[PE_HDR];
        pe_header(i, hdr);
        uint32_t k = 0;
        if (off < PE_HDR) {
            uint32_t m = (uint32_t)(PE_HDR - off);
            if (m > n) m = n;
            memcpy(dst, hdr + off, m);
            k = m;
        }
        if (k < n) rand_fill(0x57494E50ull ^ (uint64_t)i * 0x9E3779B97F4A7C15ull, off + k, dst + k, n - k);
        return n;
    }
    default:
        rand_fill(0x57494E52ull ^ (uint64_t)i * 0x9E3779B97F4A7C15ull, off, dst, n);
        return n;
    }
}

/* ── comodines ──────────────────────────────────────────────────────────── */

#define EXPR_MAX 512

/* El automata de la seccion 2.1.4.4 de MS-FSA, con un conjunto de estados por posicion del nombre.  `st[j]`
 * dice que la posicion `j` de la expresion esta activa; `j == elen` es «la expresion se consumio». */
static void closure(const char *e, size_t elen, const char *nm, size_t nlen, size_t k, uint8_t *st)
{
    int at_dot_or_end = (k == nlen) || nm[k] == '.';
    for (size_t j = 0; j < elen; ++j) {
        if (!st[j]) continue;
        char c = e[j];
        if (c == '*' || c == '<') st[j + 1] = 1;
        else if (c == '>' && at_dot_or_end) st[j + 1] = 1;
        else if (c == '"' && k == nlen) st[j + 1] = 1;
    }
}

int dave_name_in_expression(const char *expr, const char *name, int ignore_case)
{
    if (!expr || !name) return 0;
    size_t elen = strlen(expr), nlen = strlen(name);
    if (elen > EXPR_MAX) return 0;
    /* LA ESTRELLA DEL DOS (`<`) · lo que se midio contra Wine, no lo que dice el nombre.
     *
     * «Cero o mas caracteres hasta el ultimo punto» sugiere un tope fijo, y los datos lo desmienten: `<<` casa `A.A` (una
     * estrella sola no) y `A.<` casa `A.AB`.  Lo que se ajusta a todo es que el tope vale para cada ESTRELLA, desde donde
     * ella empieza:
     *   · antes del ultimo punto come lo que sea y sigue siendo la misma estrella;
     *   · en el ultimo punto se lo come y TERMINA (pasa al elemento siguiente: no puede seguir comiendo);
     *   · si empieza despues del ultimo punto, no tiene tope y es una `*`.
     * Asi `<` sola no casa `A.A` (come `A.` y termina, y sobra una `A`), `<<` si (la segunda empieza despues del punto),
     * `<A` casa `A.A` (come `A.` y la `A` de la expresion casa la ultima) y `A<` no. */
    size_t last_dot = nlen;
    for (size_t k = 0; k < nlen; ++k) if (name[k] == '.') last_dot = k;

    uint8_t cur[EXPR_MAX + 2], nxt[EXPR_MAX + 2];
    memset(cur, 0, sizeof(cur));
    cur[0] = 1;
    for (size_t k = 0; k <= nlen; ++k) {
        closure(expr, elen, name, nlen, k, cur);
        if (k == nlen) break;
        unsigned char nc = (unsigned char)name[k];
        unsigned char cmp = ignore_case ? up(nc) : nc;
        memset(nxt, 0, sizeof(nxt));
        int any = 0;
        for (size_t j = 0; j < elen; ++j) {
            if (!cur[j]) continue;
            char c = expr[j];
            switch (c) {
            case '*': nxt[j] = 1; any = 1; break;
            case '<': nxt[k == last_dot ? j + 1 : j] = 1; any = 1; break;
            case '?': nxt[j + 1] = 1; any = 1; break;
            case '>': if (nc != '.') { nxt[j + 1] = 1; any = 1; } break;
            case '"': if (nc == '.') { nxt[j + 1] = 1; any = 1; } break;
            default:  if ((unsigned char)c == cmp) { nxt[j + 1] = 1; any = 1; } break;
            }
        }
        if (!any) return 0;
        memcpy(cur, nxt, sizeof(cur));
    }
    return cur[elen] ? 1 : 0;
}

/* ── invariantes ────────────────────────────────────────────────────────── */

int dave_wt_check(void)
{
    if (dave_wt_n == 0 || !dave_wt_ent[0].is_dir || dave_wt_ent[0].parent != 0) return 1;
    for (uint32_t i = 0; i < dave_wt_n; ++i) {
        const dave_wt_entry_t *e = &dave_wt_ent[i];
        if (i != 0 && e->parent >= dave_wt_n) return 2;
        if (i != 0 && !dave_wt_ent[e->parent].is_dir) return 3;
        if (!e->is_dir && e->n_children) return 4;
        if (e->is_dir && (uint32_t)e->first_child + e->n_children > dave_wt_n) return 5;
        if (!e->is_dir && e->kind == DAVE_WT_C_TEXT &&
            (e->aux >= dave_wt_ntexts || dave_wt_size(i) != dave_wt_text_len[e->aux])) return 6;
        for (uint32_t k = 0; k < e->n_children; ++k) {
            uint32_t c = (uint32_t)e->first_child + k;
            if (dave_wt_ent[c].parent != i) return 7;
            if (c == i) return 8;
            if (k) {
                const char *a = dave_wt_name((int)c - 1), *b = dave_wt_name((int)c);
                if (dave_wt_namecmp(a, strlen(a), b, strlen(b)) >= 0) return 9;   /* ordenado y sin repetidos */
            }
        }
    }
    return 0;
}
