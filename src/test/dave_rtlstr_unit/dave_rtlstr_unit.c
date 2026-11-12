/*
 * daVE · prueba de host de las funciones de CADENA del ntdll nativo que el oraculo rtlstr.c de Wine ejercita con tablas: UTF-8, enteros <-> cadena, etc.
 *
 * Las TABLAS de casos son las de rtlstr.c de la suite de Wine (tools/dave_wine_tables.py las saca a un .h; no se copian al repo), y las comprobaciones de
 * parametros, longitud y truncado son las de las funciones de prueba de Wine, transcritas.  El codigo que corre es dave/nt/native/ntdll_native.c compilado
 * para el host: el MISMO que va al blob.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define MS __attribute__((ms_abi))
typedef uint16_t u16;
extern MS int32_t RtlUTF8ToUnicodeN(u16 *, uint32_t, uint32_t *, const char *, uint32_t);
extern MS int32_t RtlUnicodeToUTF8N(char *, uint32_t, uint32_t *, const u16 *, uint32_t);
typedef struct { uint16_t Length, MaximumLength; void *Buffer; } USTR;   /* UNICODE_STRING / STRING: los dos de 16+16+puntero */
extern MS int32_t RtlCharToInteger(const char *, uint32_t, uint32_t *);
extern MS int32_t RtlUnicodeStringToInteger(const USTR *, uint32_t, uint32_t *);
extern MS int32_t RtlIntegerToChar(uint32_t, uint32_t, uint32_t, char *);
extern MS int32_t RtlIntegerToUnicodeString(uint32_t, uint32_t, USTR *);
extern MS uint32_t RtlDuplicateUnicodeString(uint32_t, const USTR *, USTR *);
extern MS int32_t RtlUnicodeStringToAnsiString(USTR *, const USTR *, uint8_t);
extern MS int32_t RtlFindCharInUnicodeString(uint32_t, const USTR *, const USTR *, uint16_t *);
extern MS uint8_t RtlIsTextUnicode(const void *, int32_t, int32_t *);
extern volatile void *dave_native_imports[];

/* NtAllocateVirtualMemory(process, &base, zero_bits, &size, type, protect): lo unico que el ntdll nativo pide al sistema para su monton */
static MS int32_t host_alloc_vm(void *proc, void **base, uint64_t zb, uint64_t *size, uint32_t type, uint32_t prot)
{
    (void)proc; (void)zb; (void)type; (void)prot;
    void *p = mmap(0, (*size + 4095) & ~4095ull, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return (int32_t)0xC0000017;
    *base = p;
    return 0;
}
#include WINE_RTLSTR_TABLES

#define SUCCESS 0
#define SOME_NOT_MAPPED 0x107
#define BUFFER_OVERFLOW_ST ((int32_t)0x80000005)
#define BUFFER_TOO_SMALL ((int32_t)0xC0000023)
#define INVALID_PARAMETER ((int32_t)0xC000000D)
#define PARAM_4 ((int32_t)0xC00000F2)
#define PARAM_5 ((int32_t)0xC00000F3)

static int total, bad;
#define CHK(cond, ...) do { ++total; if (!(cond)) { ++bad; if (bad <= 40) { printf("FALLA · "); printf(__VA_ARGS__); printf("\n"); } } } while (0)

static void utf8_expect(const unsigned char *out, uint32_t buflen, uint32_t out_bytes, const u16 *in, uint32_t in_bytes, int32_t want, int line)
{
    char buffer[128]; uint32_t bo = 0x55555555;
    if (buflen == (uint32_t)-1) buflen = sizeof buffer;
    memset(buffer, 0x55, sizeof buffer);
    int32_t st = RtlUnicodeToUTF8N(out ? buffer : 0, buflen, &bo, in, in_bytes);
    CHK(st == want, "l.%d: status 0x%x, esperado 0x%x", line, (unsigned)st, (unsigned)want);
    CHK(bo == out_bytes, "l.%d: bytes_out %u, esperado %u", line, bo, out_bytes);
}
static void unicode_expect(uint32_t buflen, uint32_t out_chars, const char *in, uint32_t in_chars, int32_t want, int use_dst, int line)
{
    u16 buffer[128]; uint32_t bo = 0x55555555;
    if (buflen == (uint32_t)-1) buflen = sizeof buffer;
    memset(buffer, 0x55, sizeof buffer);
    int32_t st = RtlUTF8ToUnicodeN(use_dst ? buffer : 0, buflen, &bo, in, in_chars);
    CHK(st == want, "l.%d: status 0x%x, esperado 0x%x", line, (unsigned)st, (unsigned)want);
    CHK(bo == out_chars * 2, "l.%d: bytes_out %u, esperado %u", line, bo, out_chars * 2);
    if (use_dst)
        for (uint32_t i = bo / 2; i < 128; ++i) CHK(buffer[i] == 0x5555, "l.%d: buffer[%u] pisado: %04x", line, i, buffer[i]);
}

int main(void)
{
    uint32_t bo, bo2[2];
    dave_native_imports[0] = (void *)host_alloc_vm;
    void *const invalid_pointer = (void *)0x8;
    const u16 empty_w[] = {0};
    const char empty_s[] = "";

    /* ───────────── RtlUnicodeToUTF8N ───────────── */
    memset(bo2, 0x55, sizeof bo2);
    CHK(RtlUnicodeToUTF8N(0, 0, bo2, empty_w, 0) == 0 && bo2[0] == 0 && bo2[1] == 0x55555555, "bytes_out es ULONG");
    CHK(RtlUnicodeToUTF8N(0, 0, 0, 0, 0) == PARAM_4, "src NULL y reslen NULL: parametro 4");
    CHK(RtlUnicodeToUTF8N(0, 0, 0, empty_w, 0) == INVALID_PARAMETER, "reslen NULL: INVALID_PARAMETER");
    bo = 0x55555555; CHK(RtlUnicodeToUTF8N(0, 0, &bo, 0, 0) == PARAM_4 && bo == 0x55555555, "src NULL: parametro 4 y reslen intacto");
    bo = 0x55555555; CHK(RtlUnicodeToUTF8N(0, 0, &bo, invalid_pointer, 0) == 0 && bo == 0, "largo 0: src no se desreferencia");
    bo = 0x55555555; CHK(RtlUnicodeToUTF8N(0, 0, &bo, empty_w, 1) == 0 && bo == 0, "sin destino un largo impar se redondea");
    bo = 0x55555555; CHK(RtlUnicodeToUTF8N(invalid_pointer, 0, &bo, empty_w, 1) == PARAM_5 && bo == 0x55555555, "con destino un largo impar es el parametro 5");
    bo = 0x55555555; CHK(RtlUnicodeToUTF8N(invalid_pointer, 8, &bo, empty_w, 1) == PARAM_5 && bo == 0x55555555, "con destino un largo impar es el parametro 5 (8)");
    {
        const u16 special[] = {'X', 0x80, 0xd800, 0};
        const unsigned char exp[] = {'X', 0xc2, 0x80, 0xef, 0xbf, 0xbd, 0};
        const uint32_t lens[] = {0, 1, 1, 3, 3, 3, 6, 7};
        char buffer[128];
        utf8_expect(0, 0, 0, special, 0, SUCCESS, __LINE__);
        utf8_expect(0, 0, 1, special, 2, SUCCESS, __LINE__);
        utf8_expect(0, 0, 3, special, 4, SUCCESS, __LINE__);
        utf8_expect(0, 0, 6, special, 6, SOME_NOT_MAPPED, __LINE__);
        utf8_expect(0, 0, 7, special, 8, SOME_NOT_MAPPED, __LINE__);
        for (int i = 0; i <= 6; ++i) {
            memset(buffer, 0x55, sizeof buffer); bo = 0xdeadbeef;
            int32_t st = RtlUnicodeToUTF8N(buffer, i, &bo, special, sizeof special);
            CHK(st == BUFFER_TOO_SMALL, "%d: status 0x%x", i, (unsigned)st);
            CHK(bo == lens[i], "%d: esperado %u, obtenido %u", i, lens[i], bo);
            CHK(memcmp(buffer, exp, lens[i]) == 0, "%d: conversion", i);
        }
        int32_t st = RtlUnicodeToUTF8N(buffer, 7, &bo, special, sizeof special);
        CHK(st == SOME_NOT_MAPPED && bo == lens[7] && memcmp(buffer, exp, 7) == 0, "buffer de 7 alcanza: SOME_NOT_MAPPED");
    }
    {
        const u16 ts[] = {'A', 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 0};
        for (unsigned il = 0; il <= sizeof ts; ++il) {
            utf8_expect(0, 0, il / 2, ts, il, SUCCESS, __LINE__);
            char buffer[128]; uint32_t b = 0x55555555; memset(buffer, 0x55, sizeof buffer);
            int32_t st = RtlUnicodeToUTF8N(buffer, sizeof buffer, &b, ts, il);
            if (il % 2 == 0) {
                CHK(st == 0 && b == il / 2, "(len %u) st 0x%x b %u", il, (unsigned)st, b);
                for (uint32_t i = 0; i < b; ++i) CHK((unsigned char)buffer[i] == ts[i], "(len %u) buffer[%u]", il, i);
                for (uint32_t i = b; i < sizeof buffer; ++i) CHK((unsigned char)buffer[i] == 0x55, "(len %u) pisado %u", il, i);
            } else {
                CHK(st == PARAM_5 && b == 0x55555555, "(len %u) impar con destino: parametro 5 (0x%x)", il, (unsigned)st);
            }
        }
    }
    for (size_t t = 0; t < sizeof wine_unicode_to_utf8 / sizeof *wine_unicode_to_utf8; ++t) {
        const struct wine_u2u8 *r = &wine_unicode_to_utf8[t];
        char buf[128]; uint32_t b;
        memset(buf, 0x55, sizeof buf); b = 0x55555555;
        int32_t st = RtlUnicodeToUTF8N(buf, sizeof buf, &b, r->uni, r->n16 * 2);
        CHK((uint32_t)st == r->status && b == r->n8 && memcmp(buf, r->utf8, r->n8) == 0 && (unsigned char)buf[r->n8] == 0x55, "(test %zu): st 0x%x b %u/%u", t, (unsigned)st, b, r->n8);
        u16 w2[200]; memcpy(w2, r->uni, r->n16 * 2); w2[r->n16] = 0;
        memset(buf, 0x55, sizeof buf); b = 0x55555555;
        st = RtlUnicodeToUTF8N(buf, sizeof buf, &b, w2, (r->n16 + 1) * 2);
        CHK((uint32_t)st == r->status && b == r->n8 + 1 && memcmp(buf, r->utf8, r->n8) == 0 && buf[r->n8] == 0, "(test %zu, con NUL): st 0x%x b %u/%u", t, (unsigned)st, b, r->n8 + 1);
    }

    /* ───────────── RtlUTF8ToUnicodeN ───────────── */
    memset(bo2, 0x55, sizeof bo2);
    CHK(RtlUTF8ToUnicodeN(0, 0, bo2, empty_s, 0) == 0 && bo2[0] == 0 && bo2[1] == 0x55555555, "bytes_out es ULONG (UTF8→U)");
    CHK(RtlUTF8ToUnicodeN(0, 0, 0, 0, 0) == PARAM_4, "src NULL y reslen NULL: parametro 4 (UTF8→U)");
    CHK(RtlUTF8ToUnicodeN(0, 0, 0, empty_s, 0) == INVALID_PARAMETER, "reslen NULL (UTF8→U)");
    bo = 0x55555555; CHK(RtlUTF8ToUnicodeN(0, 0, &bo, 0, 0) == PARAM_4 && bo == 0x55555555, "src NULL (UTF8→U)");
    bo = 0x55555555; CHK(RtlUTF8ToUnicodeN(0, 0, &bo, invalid_pointer, 0) == 0 && bo == 0, "largo 0: src no se desreferencia (UTF8→U)");
    bo = 0x55555555; CHK(RtlUTF8ToUnicodeN(0, 0, &bo, empty_s, 1) == 0 && bo == 2, "el NUL cuenta como un caracter");
    {
        const char special[] = {'X', (char)0xc2, (char)0x80, (char)0xF0, (char)0x90, (char)0x80, (char)0x80, 0};
        unicode_expect(0, 0, special, 0, SUCCESS, 0, __LINE__);
        unicode_expect(0, 1, special, 1, SUCCESS, 0, __LINE__);
        unicode_expect(0, 2, special, 2, SOME_NOT_MAPPED, 0, __LINE__);
        unicode_expect(0, 2, special, 3, SUCCESS, 0, __LINE__);
        unicode_expect(0, 3, special, 4, SOME_NOT_MAPPED, 0, __LINE__);
        unicode_expect(0, 3, special, 5, SOME_NOT_MAPPED, 0, __LINE__);
        unicode_expect(0, 3, special, 6, SOME_NOT_MAPPED, 0, __LINE__);
        unicode_expect(0, 4, special, 7, SUCCESS, 0, __LINE__);
        unicode_expect(0, 5, special, 8, SUCCESS, 0, __LINE__);
        const uint32_t tr[][2] = {{0, 0}, {1, 0}, {2, 1}, {3, 1}, {4, 2}, {5, 2}, {6, 3}, {7, 3}, {8, 4}, {9, 4}};
        for (unsigned b = 0; b < 10; ++b) unicode_expect(b, tr[b][1], special, sizeof special, BUFFER_TOO_SMALL, 1, __LINE__);
        unicode_expect(10, 5, special, sizeof special, SUCCESS, 1, __LINE__);
    }
    {
        const char ts[] = "A\0abcdefg";
        for (unsigned il = 0; il <= sizeof ts; ++il) { unicode_expect(0, il, ts, il, SUCCESS, 0, __LINE__); unicode_expect((uint32_t)-1, il, ts, il, SUCCESS, 1, __LINE__); }
    }
    for (size_t t = 0; t < sizeof wine_utf8_to_unicode / sizeof *wine_utf8_to_unicode; ++t) {
        const struct wine_u82u *r = &wine_utf8_to_unicode[t];
        u16 buf[128]; uint32_t b;
        memset(buf, 0x55, sizeof buf); b = 0x55555555;
        int32_t st = RtlUTF8ToUnicodeN(buf, sizeof buf, &b, (const char *)r->utf8, r->n8);
        CHK((uint32_t)st == r->status && b == r->n16 * 2 && !memcmp(buf, r->uni, b) && buf[b / 2] == 0x5555, "(test %zu): st 0x%x b %u/%u", t, (unsigned)st, b, r->n16 * 2);
        char in2[200]; memcpy(in2, r->utf8, r->n8); in2[r->n8] = 0;
        memset(buf, 0x55, sizeof buf); b = 0x55555555;
        st = RtlUTF8ToUnicodeN(buf, sizeof buf, &b, in2, r->n8 + 1);
        CHK((uint32_t)st == r->status && b == (r->n16 + 1) * 2 && !memcmp(buf, r->uni, r->n16 * 2) && buf[r->n16] == 0, "(test %zu, con NUL): st 0x%x b %u/%u", t, (unsigned)st, b, (r->n16 + 1) * 2);
    }

    /* ───────────── cadena → entero ───────────── */
    for (size_t t = 0; t < sizeof wine_str2int / sizeof *wine_str2int; ++t) {
        const struct wine_s2i *r = &wine_str2int[t];
        uint32_t v;
        if (r->s[0]) {                                              /* «w2k se salta un \0 inicial»: el oraculo no prueba la cadena vacia en la version estrecha */
            v = 0xdeadbeef;
            int32_t st = RtlCharToInteger((const char *)r->s, r->base, &v);
            CHK((uint32_t)st == r->status || (r->alt && (uint32_t)st == r->alt), "CharToInteger(test %zu, \"%s\", %d): status 0x%x", t, r->s, r->base, (unsigned)st);
            if ((uint32_t)st == 0) CHK(v == r->value, "CharToInteger(test %zu, \"%s\", %d): valor %d, esperado %d", t, r->s, r->base, (int)v, (int)r->value);
            else CHK(v == 0 || v == 0xdeadbeef, "CharToInteger(test %zu): valor %d tras un fallo", t, (int)v);
        }
        u16 w[64]; unsigned i;
        for (i = 0; i < r->slen; ++i) w[i] = r->s[i];
        w[i] = 0;
        USTR us = { (uint16_t)(r->slen * 2), (uint16_t)(r->slen * 2 + 2), w };
        v = 0xdeadbeef;
        int32_t st = RtlUnicodeStringToInteger(&us, r->base, &v);
        CHK((uint32_t)st == r->status || (r->alt && (uint32_t)st == r->alt), "UnicodeStringToInteger(test %zu, \"%s\", %d): status 0x%x", t, r->s, r->base, (unsigned)st);
        if ((uint32_t)st == 0) CHK(v == r->value, "UnicodeStringToInteger(test %zu, \"%s\", %d): valor %d, esperado %d", t, r->s, r->base, (int)v, (int)r->value);
        else CHK(v == 0 || v == 0xdeadbeef, "UnicodeStringToInteger(test %zu): valor %d tras un fallo", t, (int)v);
    }
    {
        uint32_t v = 0;
        CHK(RtlCharToInteger((const char *)wine_str2int[1].s, wine_str2int[1].base, 0) == (int32_t)0xC0000005, "CharToInteger con salida NULL: ACCESS_VIOLATION");
        CHK(RtlCharToInteger((const char *)wine_str2int[1].s, 20, 0) == INVALID_PARAMETER, "CharToInteger con base 20 y salida NULL: INVALID_PARAMETER");
        u16 w[8] = {'1','2','3','4','5','6','7',0};
        USTR us = { 14, 16, w };
        CHK(RtlUnicodeStringToInteger(&us, 0, 0) == (int32_t)0xC0000005, "UnicodeStringToInteger con salida NULL: ACCESS_VIOLATION");
        int32_t st = RtlUnicodeStringToInteger(&us, 20, 0);
        CHK(st == INVALID_PARAMETER || st == (int32_t)0xC0000005, "UnicodeStringToInteger con base 20 y salida NULL");
        us.Length = 10; CHK(RtlUnicodeStringToInteger(&us, 0, &v) == 0 && v == 12345, "Length 10 = 5 caracteres (%u)", v);
        us.Length = 5;  st = RtlUnicodeStringToInteger(&us, 0, &v);
        CHK((st == 0 && v == 12) || st == INVALID_PARAMETER, "Length impar (st 0x%x v %u)", (unsigned)st, v);
        us.Length = 2;  CHK(RtlUnicodeStringToInteger(&us, 0, &v) == 0 && v == 1, "Length 2 = 1 caracter (%u)", v);
    }

    /* ───────────── entero → cadena ───────────── */
    for (size_t t = 0; t < sizeof wine_int2str / sizeof *wine_int2str; ++t) {
        const struct wine_i2s *r = &wine_int2str[t];
        {   /* RtlIntegerToChar */
            char dest[36];
            memset(dest, '-', 35); dest[35] = 0;
            int32_t st = RtlIntegerToChar(r->value, r->base, r->MaximumLength, dest);
            CHK((uint32_t)st == r->status, "IntegerToChar(test %zu: %u, %d, %u): status 0x%x, esperado 0x%x", t, r->value, r->base, r->MaximumLength, (unsigned)st, r->status);
            CHK(memcmp(dest, r->buf, 35) == 0, "IntegerToChar(test %zu: %u, %d, %u): buffer \"%.35s\", esperado \"%.35s\"", t, r->value, r->base, r->MaximumLength, dest, (const char *)r->buf);
        }
        {   /* RtlIntegerToUnicodeString */
            u16 exp[36], got[36];
            for (int i = 0; i < 35; ++i) { exp[i] = r->buf[i]; got[i] = '-'; }
            USTR us = { 0, (uint16_t)(r->MaximumLength * 2), got };
            uint32_t exp_len = r->Length * 2;
            int32_t st = RtlIntegerToUnicodeString(r->value, r->base, &us);
            if (st == (int32_t)0x80000005) {
                for (int i = 0; i < 35; ++i) exp[i] = '-';
                if (exp_len > 32 && us.Length == 0) exp_len = 0;
            } else {
                CHK((uint32_t)st == r->status, "IntegerToUnicodeString(test %zu: %u, %d): status 0x%x, esperado 0x%x", t, r->value, r->base, (unsigned)st, r->status);
                if (st == 0) CHK(got[us.Length / 2] == 0, "IntegerToUnicodeString(test %zu): sin terminador", t);
            }
            CHK(memcmp(got, exp, 35 * 2) == 0, "IntegerToUnicodeString(test %zu: %u, %d, max %u): buffer distinto", t, r->value, r->base, r->MaximumLength);
            CHK(us.Length == exp_len || (r->broken_len && us.Length == 0), "IntegerToUnicodeString(test %zu): Length %u, esperado %u", t, us.Length, exp_len);
            CHK(us.MaximumLength == r->MaximumLength * 2, "IntegerToUnicodeString(test %zu): MaximumLength %u", t, us.MaximumLength);
        }
    }
    {
        const struct wine_i2s *z = &wine_int2str[0];
        CHK(RtlIntegerToChar(z->value, 20, z->MaximumLength, 0) == INVALID_PARAMETER, "IntegerToChar (a): base mala con destino NULL");
        CHK(RtlIntegerToChar(z->value, 20, 0, 0) == INVALID_PARAMETER, "IntegerToChar (b): base mala, largo 0, destino NULL");
        CHK(RtlIntegerToChar(z->value, z->base, 0, 0) == BUFFER_OVERFLOW_ST, "IntegerToChar (c): largo 0, destino NULL: BUFFER_OVERFLOW");
        CHK(RtlIntegerToChar(z->value, z->base, z->MaximumLength, 0) == (int32_t)0xC0000005, "IntegerToChar (d): destino NULL: ACCESS_VIOLATION");
    }

    /* ───────────── RtlDuplicateUnicodeString ───────────── */
    for (size_t t = 0; t < sizeof wine_dupl_ustr / sizeof *wine_dupl_ustr; ++t) {
        const struct wine_dup *r = &wine_dupl_ustr[t];
        u16 sbuf[257] = {0}, dbuf[257] = {0}, rbuf[257] = {0};
        for (unsigned i = 0; i < r->sbs / 2; ++i) sbuf[i] = r->sb[i];
        for (unsigned i = 0; i < r->dbs / 2; ++i) dbuf[i] = r->db[i];
        for (unsigned i = 0; i < r->rbs / 2; ++i) rbuf[i] = r->rb[i];
        USTR src = { (uint16_t)r->sl, (uint16_t)r->sm, r->sb_null ? 0 : sbuf };
        USTR dst = { (uint16_t)r->dl, (uint16_t)r->dm, r->db_null ? 0 : dbuf };
        uint32_t st = RtlDuplicateUnicodeString((uint32_t)r->add, &src, &dst);
        CHK(st == r->status, "(Duplicate test %zu, add %d): result %x, esperado %x", t, r->add, st, r->status);
        CHK(dst.Length == r->rl, "(Duplicate test %zu): Length %d, esperado %d", t, dst.Length, r->rl);
        CHK(dst.MaximumLength == r->rm, "(Duplicate test %zu): MaximumLength %d, esperado %d", t, dst.MaximumLength, r->rm);
        if (st == (uint32_t)INVALID_PARAMETER)
            CHK((dst.Buffer == 0 && r->rb_null) || dst.Buffer == dbuf, "(Duplicate test %zu): el destino cambio %p", t, dst.Buffer);
        else
            CHK(dst.Buffer != dbuf, "(Duplicate test %zu): el destino no cambio", t);
        if (dst.Buffer && !r->rb_null)
            CHK(memcmp(dst.Buffer, rbuf, r->rbs) == 0, "(Duplicate test %zu, add %d): contenido distinto", t, r->add);
        else
            CHK(dst.Buffer == 0 && r->rb_null, "(Duplicate test %zu): destino %p, esperado %s", t, dst.Buffer, r->rb_null ? "NULL" : "buffer");
    }

    /* ───────────── RtlUnicodeStringToAnsiString ───────────── */
    for (size_t t = 0; t < sizeof wine_ustr2astr / sizeof *wine_ustr2astr; ++t) {
        const struct wine_u2a *r = &wine_ustr2astr[t];
        char abuf[257]; u16 ubuf[257];
        if (!r->ab_null) { memcpy(abuf, r->ab, r->abs_); abuf[r->abs_] = 0; }
        for (int i = 0; i < r->ubs / 2; ++i) ubuf[i] = r->ub[i];
        USTR as = { (uint16_t)r->al, (uint16_t)r->am, r->ab_null ? 0 : abuf };
        USTR us = { (uint16_t)r->ul, (uint16_t)r->um, r->ub_null ? 0 : ubuf };
        int32_t st = RtlUnicodeStringToAnsiString(&as, &us, (uint8_t)r->doalloc);
        CHK((uint32_t)st == r->status, "(UnicodeStringToAnsi test %zu): result %x, esperado %x", t, (unsigned)st, r->status);
        CHK(as.Length == r->rl || (r->broken_len && !as.Length), "(UnicodeStringToAnsi test %zu): Length %d, esperado %d", t, as.Length, r->rl);
        CHK(as.MaximumLength == r->rm, "(UnicodeStringToAnsi test %zu): MaximumLength %d, esperado %d", t, as.MaximumLength, r->rm);
        CHK(memcmp(as.Buffer, r->rb, r->rbs) == 0, "(UnicodeStringToAnsi test %zu): contenido distinto", t);
    }

    /* ───────────── RtlFindCharInUnicodeString ───────────── */
    for (size_t t = 0; t < sizeof wine_find_ch / sizeof *wine_find_ch; ++t) {
        const struct wine_find *r = &wine_find_ch[t];
        u16 mb[64], sb[64]; USTR m, c; uint16_t pos = 12345;
        unsigned ml = r->m_null ? 0 : (unsigned)strlen((const char *)r->m), sl = r->s_null ? 0 : (unsigned)strlen((const char *)r->s);
        for (unsigned i = 0; i < ml; ++i) mb[i] = r->m[i];
        for (unsigned i = 0; i < sl; ++i) sb[i] = r->s[i];
        m = (USTR){ (uint16_t)(ml * 2), (uint16_t)(ml ? ml * 2 + 2 : 0), r->m_null ? 0 : mb };
        c = (USTR){ (uint16_t)(sl * 2), (uint16_t)(sl ? sl * 2 + 2 : 0), r->s_null ? 0 : sb };
        int32_t st = RtlFindCharInUnicodeString((uint32_t)r->flags, &m, &c, &pos);
        CHK((uint32_t)st == r->status, "(FindChar test %zu, flags %d): result %x, esperado %x", t, r->flags, (unsigned)st, r->status);
        CHK(pos == r->pos, "(FindChar test %zu, flags %d, \"%s\", \"%s\"): pos %u, esperado %u", t, r->flags, r->m_null ? "" : (const char *)r->m, r->s_null ? "" : (const char *)r->s, pos, r->pos);
    }

    /* ───────────── RtlIsTextUnicode (test_RtlIsTextUnicode de rtlstr.c, transcrito) ───────────── */
    {
        enum { ASCII16 = 1, STATISTICS = 2, CONTROLS = 4, SIGNATURE = 8, UMASK = 0xF, RASCII16 = 0x10, RSTATISTICS = 0x20, RCONTROLS = 0x40, RSIGNATURE = 0x80, RMASK = 0xF0, ODD = 0x200 };
        char ascii[] = "A simple string";
        u16 unicode[] = {'A',' ','U','n','i','c','o','d','e',' ','s','t','r','i','n','g',0};
        u16 unicode_no_controls[] = {'A','U','n','i','c','o','d','e','s','t','r','i','n','g',0};
        u16 mixed_controls[] = {'\t',0x9000,0x0d00,'\n',0};
        u16 be_unicode[18] = {0}, be_nc[18] = {0};
        be_unicode[0] = 0xfffe; for (int i = 0; i < 17; ++i) be_unicode[i + 1] = (u16)((unicode[i] >> 8) | ((unicode[i] & 0xff) << 8));
        be_nc[0] = 0xfffe; for (int i = 0; i < 15; ++i) be_nc[i + 1] = (u16)((unicode_no_controls[i] >> 8) | ((unicode_no_controls[i] & 0xff) << 8));
        int32_t fl;
        CHK(!RtlIsTextUnicode(ascii, sizeof ascii, 0), "ASCII detectado como Unicode");
        CHK(RtlIsTextUnicode(unicode, sizeof unicode, 0), "el texto es Unicode");
        CHK(!RtlIsTextUnicode(unicode, sizeof unicode - 1, 0), "largo impar: no es Unicode");
        fl = UMASK; CHK(RtlIsTextUnicode(unicode, sizeof unicode, &fl) && fl == (STATISTICS | CONTROLS), "pruebas hacia delante (flags 0x%x)", fl);
        fl = RMASK; CHK(!RtlIsTextUnicode(unicode, sizeof unicode, &fl) && fl == 0, "pruebas de reverso sobre texto normal (flags 0x%x)", fl);
        fl = ODD; CHK(!RtlIsTextUnicode(unicode, sizeof unicode - 1, &fl) && fl == ODD, "largo impar informado (flags 0x%x)", fl);
        CHK(!RtlIsTextUnicode(be_unicode, sizeof unicode + 2, 0), "reverso con marca: no es Unicode");
        CHK(!RtlIsTextUnicode(&be_unicode[1], sizeof unicode, 0), "reverso sin marca: no es Unicode");
        fl = RMASK; CHK(!RtlIsTextUnicode(&be_unicode[1], sizeof unicode, &fl) && fl == (RASCII16 | RSTATISTICS | RCONTROLS), "reverso sin marca (flags 0x%x, esperado 0x70)", fl);
        fl = RMASK; CHK(!RtlIsTextUnicode(be_unicode, sizeof unicode + 2, &fl) && fl == (RCONTROLS | RSIGNATURE), "reverso con marca (flags 0x%x, esperado 0xc0)", fl);
        fl = CONTROLS; CHK(!RtlIsTextUnicode(unicode_no_controls, sizeof unicode_no_controls, &fl) && fl == 0, "CONTROLS sin controles (0x%x)", fl);
        fl = CONTROLS; CHK(!RtlIsTextUnicode(be_nc, sizeof unicode_no_controls, &fl) && fl == 0, "CONTROLS en reverso sin controles (0x%x)", fl);
        fl = CONTROLS; CHK(RtlIsTextUnicode(unicode, sizeof unicode, &fl) && fl == CONTROLS, "CONTROLS con controles (0x%x)", fl);
        fl = CONTROLS; CHK(RtlIsTextUnicode(mixed_controls, sizeof mixed_controls, &fl) && fl == CONTROLS, "CONTROLS mixtos (0x%x)", fl);
        fl = RCONTROLS; CHK(!RtlIsTextUnicode(be_nc, sizeof unicode_no_controls, &fl) && fl == 0, "RCONTROLS sin controles (0x%x)", fl);
        fl = RCONTROLS; CHK(!RtlIsTextUnicode(unicode_no_controls, sizeof unicode_no_controls, &fl) && fl == 0, "RCONTROLS en normal sin controles (0x%x)", fl);
        fl = RCONTROLS; CHK(!RtlIsTextUnicode(unicode, sizeof unicode, &fl) && fl == 0, "RCONTROLS en texto normal (0x%x)", fl);
        fl = RCONTROLS; CHK(!RtlIsTextUnicode(be_unicode, sizeof unicode + 2, &fl) && fl == RCONTROLS, "RCONTROLS en reverso (0x%x)", fl);
        fl = RCONTROLS; CHK(!RtlIsTextUnicode(mixed_controls, sizeof mixed_controls, &fl) && fl == RCONTROLS, "RCONTROLS mixtos (0x%x)", fl);
        fl = CONTROLS | RCONTROLS; CHK(!RtlIsTextUnicode(mixed_controls, sizeof mixed_controls, &fl) && fl == (CONTROLS | RCONTROLS), "ambos CONTROLS (0x%x)", fl);
        u16 false_negative = 0x0d0a;
        CHK(!RtlIsTextUnicode(&false_negative, sizeof false_negative, 0), "0x0d0a (MALAYALAM LETTER UU) no es Unicode");
    }

    printf("dave_rtlstr_unit · %d comprobaciones · %d fallas\n", total, bad);
    return bad ? 1 : 0;
}
