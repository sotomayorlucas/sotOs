/*
 * daVE · prueba de host de las funciones de CADENA del ntdll nativo (dave/nt/native/ntdll_native.c).
 *
 * El archivo se compila para el host y se ENLAZA tal cual: lo que corre aqui es el MISMO codigo que va al blob
 * (las funciones son ms_abi, asi que se llaman con ese atributo).  No hay una segunda implementacion «de prueba».
 *
 * Que mide: lo que el oraculo (la suite ntdll de Wine, `string.c` y `rtlstr.c`) exige y que la VM tarda minutos
 * en decir —y que antes daba 1,2 MILLONES de lineas de fallo cada archivo—:
 *   · la tabla de mayusculas/minusculas de NT: Latin-1, latin extendido, griego, cirilico, armenio, georgiano y las
 *     excepciones de NT respecto de Unicode (U+00B5, U+0131, U+017F, U+03C2…);
 *   · la ASIMETRIA de Windows: `towlower` solo baja A-Z y Latin-1, `_wcslwr`/`_wcsupr` solo ASCII, `towupper` es
 *     `RtlUpcaseUnicodeChar` entera;
 *   · que las comparaciones devuelven la DIFERENCIA (no -1/0/1) y que `ci` SUBE a mayuscula;
 *   · `_strnicmp` x64: -2 para ("a","C").
 * Las formulas de los 65536 caracteres son las de Wine; la tabla no se re-deriva aqui.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define MS __attribute__((ms_abi))
typedef uint16_t u16;
typedef struct { u16 Length, MaximumLength; u16 *Buffer; } UNICODE_STRING;

#ifdef HAVE_WINE_TABLES
#include "/tmp/wine_ctype_tables.h"
#include "/tmp/wine_printf_tables.h"
#endif
extern MS int32_t isalnum(int32_t); extern MS int32_t isalpha(int32_t); extern MS int32_t iscntrl(int32_t); extern MS int32_t isdigit(int32_t);
extern MS int32_t isgraph(int32_t); extern MS int32_t islower(int32_t); extern MS int32_t isprint(int32_t); extern MS int32_t ispunct(int32_t);
extern MS int32_t isspace(int32_t); extern MS int32_t isupper(int32_t); extern MS int32_t isxdigit(int32_t);
extern MS int32_t iswctype(u16, u16); extern MS int32_t iswalpha(u16); extern MS int32_t iswdigit(u16); extern MS int32_t iswlower(u16);
extern MS int32_t iswspace(u16); extern MS int32_t iswxdigit(u16);
extern MS int32_t tolower(int32_t); extern MS int32_t toupper(int32_t);
extern MS u16 RtlAnsiCharToUnicodeChar(uint8_t **);
extern MS int32_t RtlMultiByteToUnicodeN(u16 *, uint32_t, uint32_t *, const char *, uint32_t);
extern MS int32_t RtlUnicodeToMultiByteN(char *, uint32_t, uint32_t *, const u16 *, uint32_t);
extern MS u16 RtlUpcaseUnicodeChar(u16);
extern MS u16 RtlDowncaseUnicodeChar(u16);
extern MS u16 towlower(u16);
extern MS u16 towupper(u16);
extern MS int32_t _snprintf(char *, uint64_t, const char *, ...);
extern MS int32_t _snprintf_s(char *, uint64_t, uint64_t, const char *, ...);
extern MS int32_t _snwprintf(u16 *, uint64_t, const u16 *, ...);
typedef int32_t (MS *cmpfn)(const void *, const void *);
extern MS void qsort(void *, uint64_t, uint64_t, cmpfn);
static MS int32_t icmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static MS int32_t scmp_i(const void *a, const void *b) { return strcasecmp(*(const char *const *)a, *(const char *const *)b); }
extern MS int32_t wcstol(const u16 *, u16 **, int32_t);
extern MS uint32_t wcstoul(const u16 *, u16 **, int32_t);
extern MS u16 *_wcslwr(u16 *);
extern MS u16 *_wcsupr(u16 *);
extern MS int32_t _wcsicmp(const u16 *, const u16 *);
extern MS int32_t _wcsnicmp(const u16 *, const u16 *, uint64_t);
extern MS int32_t _strnicmp(const char *, const char *, uint64_t);
extern MS int RtlCompareUnicodeString(const UNICODE_STRING *, const UNICODE_STRING *, uint8_t);
extern MS uint8_t RtlEqualUnicodeString(const UNICODE_STRING *, const UNICODE_STRING *, uint8_t);
extern MS int32_t RtlCompareUnicodeStrings(const u16 *, uint64_t, const u16 *, uint64_t, uint8_t);

static int total, bad;
#define CHK(cond, ...) do { ++total; if (!(cond)) { ++bad; if (bad <= 40) { printf("FALLA · "); printf(__VA_ARGS__); printf("\n"); } } } while (0)

static u16 buffer[65536];

int main(void)
{
    /* ── la tabla: hechos conocidos de NT ── */
    CHK(RtlUpcaseUnicodeChar('a') == 'A' && RtlUpcaseUnicodeChar('z') == 'Z', "ASCII sube");
    CHK(RtlDowncaseUnicodeChar('A') == 'a' && RtlDowncaseUnicodeChar('Z') == 'z', "ASCII baja");
    CHK(RtlUpcaseUnicodeChar(0xE9) == 0xC9 && RtlDowncaseUnicodeChar(0xC9) == 0xE9, "Latin-1 e acute");
    CHK(RtlUpcaseUnicodeChar(0xFF) == 0x178, "y diaeresis sube a U+0178 (fuera de Latin-1): got %04x", RtlUpcaseUnicodeChar(0xFF));
    CHK(RtlUpcaseUnicodeChar(0x3B1) == 0x391 && RtlDowncaseUnicodeChar(0x391) == 0x3B1, "griego alfa");
    CHK(RtlUpcaseUnicodeChar(0x44F) == 0x42F && RtlDowncaseUnicodeChar(0x42F) == 0x44F, "cirilico ya");
    CHK(RtlUpcaseUnicodeChar(0x561) == 0x531, "armenio");
    CHK(RtlUpcaseUnicodeChar(0x1C6) == 0x1C4 && RtlDowncaseUnicodeChar(0x1C4) == 0x1C6, "digrafo DZ con caron");
    /* lo que NT NO mapea aunque Unicode si */
    CHK(RtlUpcaseUnicodeChar(0xB5) == 0xB5, "U+00B5 (micro) no se mapea en NT: got %04x", RtlUpcaseUnicodeChar(0xB5));
    CHK(RtlUpcaseUnicodeChar(0x131) == 0x131, "U+0131 (i sin punto) no se mapea");
    CHK(RtlUpcaseUnicodeChar(0x17F) == 0x17F, "U+017F (s larga) no se mapea");
    CHK(RtlUpcaseUnicodeChar(0x3C2) == 0x3C2, "U+03C2 (sigma final) no se mapea");
    CHK(RtlUpcaseUnicodeChar(0xDF) == 0xDF, "sharp s queda (no tiene mayuscula de un caracter)");
    for (u16 c = 0xD800; c < 0xE000; ++c) CHK(RtlUpcaseUnicodeChar(c) == c && RtlDowncaseUnicodeChar(c) == c, "sustituto %04x se mapeo", c);
    /* propiedades: idempotencia y que cada mayuscula es una minuscula bajada */
    for (uint32_t i = 0; i < 65536; ++i) {
        u16 u = RtlUpcaseUnicodeChar((u16)i), l = RtlDowncaseUnicodeChar((u16)i);
        CHK(RtlUpcaseUnicodeChar(u) == u, "%04x: mayuscula no idempotente", i);
        CHK(RtlDowncaseUnicodeChar(l) == l, "%04x: minuscula no idempotente", i);
    }

    /* ── string.c · los 65536: towlower / towupper / _wcslwr / _wcsupr ── */
    for (uint32_t i = 0; i < 65536; ++i) {
        u16 lwr = ((i >= 'A' && i <= 'Z') || (i >= 0xc0 && i <= 0xd6) || (i >= 0xd8 && i <= 0xde)) ? (u16)(i + 32) : (u16)i;
        CHK(towlower((u16)i) == lwr, "%04x: towlower got %04x expected %04x", i, towlower((u16)i), lwr);
        CHK(towupper((u16)i) == RtlUpcaseUnicodeChar((u16)i), "%04x: towupper != RtlUpcaseUnicodeChar", i);
    }
    for (uint32_t i = 1; i < 65536; ++i) buffer[i - 1] = (u16)i;
    buffer[65535] = 0;
    _wcslwr(buffer);
    for (uint32_t i = 1; i < 65536; ++i) CHK(buffer[i - 1] == (i >= 'A' && i <= 'Z' ? i + 32 : i), "_wcslwr %04x: got %04x", i, buffer[i - 1]);
    for (uint32_t i = 1; i < 65536; ++i) buffer[i - 1] = (u16)i;
    buffer[65535] = 0;
    _wcsupr(buffer);
    for (uint32_t i = 1; i < 65536; ++i) CHK(buffer[i - 1] == (i >= 'a' && i <= 'z' ? i - 32 : i), "_wcsupr %04x: got %04x", i, buffer[i - 1]);
    CHK(_wcslwr(0) == 0 && _wcsupr(0) == 0, "NULL devuelve NULL");

    /* ── string.c · _wcsicmp / _wcsnicmp: la DIFERENCIA, 0x300 x 0x300 ── */
    {
        u16 a[2] = {0, 0}, b[2] = {0, 0};
        for (int i = 0; i < 0x300; ++i) {
            int la = (i >= 'A' && i <= 'Z') ? i + 32 : i;
            a[0] = (u16)i;
            for (int j = 0; j < 0x300; ++j) {
                int lb = (j >= 'A' && j <= 'Z') ? j + 32 : j;
                b[0] = (u16)j;
                int r1 = _wcsicmp(a, b), r2 = (int)_wcsnicmp(a, b, 2);
                CHK(r1 == la - lb, "%04x:%04x _wcsicmp %d (esperado %d)", i, j, r1, la - lb);
                CHK(r2 == la - lb, "%04x:%04x _wcsnicmp %d (esperado %d)", i, j, r2, la - lb);
            }
        }
    }

    /* ── string.c · _strnicmp x64 ── */
    CHK(_strnicmp("a", "C", 1) == -2 && _strnicmp("a", "c", 1) == -2, "_strnicmp(a,C) = -2");
    CHK(_strnicmp("C", "a", 1) == 2 && _strnicmp("c", "a", 1) == 2, "_strnicmp(C,a) = 2");
    CHK(_strnicmp("ijk0", "IJK1", 3) == 0 && _strnicmp("ijk0", "IJK1", 4) == -1, "_strnicmp ijk");
    CHK(_strnicmp("ijk\0X", "IJK\0Y", 5) == 0, "_strnicmp se detiene en el NUL");

    /* ── rtlstr.c · RtlCompareUnicodeString(s) · 512 x 1024 ── */
    {
        u16 c1 = 0, c2 = 0;
        UNICODE_STRING s1 = {2, 2, &c1}, s2 = {2, 2, &c2};
        for (c1 = 0; c1 < 512; ++c1) {
            for (c2 = 0; c2 < 1024; ++c2) {
                int r = RtlCompareUnicodeString(&s1, &s2, 0);
                CHK(r == (int)c1 - (int)c2, "CompareUnicodeString %04x %04x: %d", c1, c2, r);
                int up = (int)RtlUpcaseUnicodeChar(c1) - (int)RtlUpcaseUnicodeChar(c2);
                r = RtlCompareUnicodeString(&s1, &s2, 1);
                CHK(r == up, "CompareUnicodeString ci %04x %04x: %d (esperado %d)", c1, c2, r, up);
                r = (int)RtlCompareUnicodeStrings(&c1, 1, &c2, 1, 0);
                CHK(r == (int)c1 - (int)c2, "CompareUnicodeStrings %04x %04x: %d", c1, c2, r);
                r = (int)RtlCompareUnicodeStrings(&c1, 1, &c2, 1, 1);
                CHK(r == up, "CompareUnicodeStrings ci %04x %04x: %d (esperado %d)", c1, c2, r, up);
            }
        }
    }
    /* el orden con ci es el de las MAYUSCULAS: '_' (0x5F) vs 'a' → 'A' (0x41): '_' es MAYOR */
    {
        u16 x = '_', y = 'a';
        UNICODE_STRING sx = {2, 2, &x}, sy = {2, 2, &y};
        CHK(RtlCompareUnicodeString(&sx, &sy, 1) > 0, "'_' vs 'a' con ci: NT sube a mayuscula, asi que '_' > 'A'");
        CHK(RtlCompareUnicodeString(&sx, &sy, 0) < 0, "'_' vs 'a' sin ci: 0x5F < 0x61");
    }
    /* largos distintos: la diferencia de largos en CARACTERES */
    {
        u16 ab[2] = {'a', 'b'}, a[1] = {'a'};
        UNICODE_STRING sab = {4, 4, ab}, sa = {2, 2, a};
        CHK(RtlCompareUnicodeString(&sa, &sab, 0) == -1 && RtlCompareUnicodeString(&sab, &sa, 0) == 1, "diferencia de largos");
        CHK(!RtlEqualUnicodeString(&sa, &sab, 1), "largos distintos no son iguales");
    }
    /* nombres con acentos: ci los iguala (lo que importa para archivos, claves y objetos) */
    {
        u16 p[3] = {0xE9, 'a', 0x3B1}, q[3] = {0xC9, 'A', 0x391};
        UNICODE_STRING sp = {6, 6, p}, sq = {6, 6, q};
        CHK(RtlEqualUnicodeString(&sp, &sq, 1) && !RtlEqualUnicodeString(&sp, &sq, 0), "e-acute/a/alfa iguales solo con ci");
    }

    /* ── la ANSI es Windows-1252: € ‚ ƒ „ … † ‡ ˆ ‰ Š ‹ Œ Ž ‘ ’ “ ” • – — ˜ ™ š › œ ž Ÿ ── */
    {
        uint8_t in[2] = {0x80, 0};  uint8_t *p = in;
        CHK(RtlAnsiCharToUnicodeChar(&p) == 0x20AC && p == in + 1, "0x80 es el euro, no un control");
        in[0] = 0x9F; p = in; CHK(RtlAnsiCharToUnicodeChar(&p) == 0x178, "0x9F es Y diaeresis");
        in[0] = 0x81; p = in; CHK(RtlAnsiCharToUnicodeChar(&p) == 0x81, "0x81 no existe en la 1252: queda como control");
        in[0] = 0xE9; p = in; CHK(RtlAnsiCharToUnicodeChar(&p) == 0xE9, "0xE9 sigue siendo e acute");
        char a[4] = {(char)0x80, (char)0x9A, 'x', 0}; u16 w[4] = {0}; uint32_t n = 0;
        CHK(RtlMultiByteToUnicodeN(w, sizeof w, &n, a, 3) == 0 && n == 6 && w[0] == 0x20AC && w[1] == 0x161 && w[2] == 'x', "MultiByteToUnicodeN 1252");
        u16 u[4] = {0x20AC, 0x161, 0x0100, 'x'}; char o[8] = {0}; n = 0;
        CHK(RtlUnicodeToMultiByteN(o, sizeof o, &n, u, 8) == 0 && n == 4 && (uint8_t)o[0] == 0x80 && (uint8_t)o[1] == 0x9A && o[2] == '?' && o[3] == 'x', "UnicodeToMultiByteN 1252 y «?» para lo que no esta");
        CHK(toupper(0x9A) == 0x8A && toupper(0x9C) == 0x8C && toupper(0xFF) == 0x9F && toupper(0xE9) == 0xC9, "toupper hace el viaje por la 1252 (s caron → S caron, y diaeresis → 0x9F)");
    }
    CHK(tolower(-447) == -415 && tolower('A') == 'a' && tolower(0xC9) == 0xC9 && tolower(-1) == -1, "tolower: el byte bajo con signo, y suma al entero entero");
    CHK(toupper(-512) == 0 && toupper(0x141) == 0x41, "toupper mira el byte bajo");
    /* toupper en TODO el rango del oraculo (string.c: -512 .. 0xfffe): ANSI → Unicode → mayuscula → ANSI, y el caracter por defecto `?` para lo que no esta */
    for (int i = -512; i < 0xffff; ++i) {
        uint8_t str[3] = { (uint8_t)i, (uint8_t)(i >> 8), 0 }, *p = str; char out[2] = { 0, 0 }; uint32_t n = 0;
        u16 wc = RtlUpcaseUnicodeChar(RtlAnsiCharToUnicodeChar(&p));
        RtlUnicodeToMultiByteN(out, 2, &n, &wc, 2);
        CHK((u16)toupper(i) == (u16)(n ? (uint8_t)out[0] : (u16)i), "toupper(%x) = %x, esperado %x", i, (u16)toupper(i), n ? (uint8_t)out[0] : (u16)i);
    }
    /* wcstol / wcstoul: la tabla de test_wcstol (transcrita), con digitos de otros sistemas de escritura */
    {
        static const struct { u16 str[24]; int32_t res; uint32_t ures; int base; } T[] = {
            { {'9',0}, 9, 9, 10 }, { {' ',0}, 0, 0, 0 }, { {'-','1','2','3','4',0}, -1234, (uint32_t)-1234, 0 },
            { {9,10,11,12,13,' ','-','1','2','3',0}, -123, (uint32_t)-123, 0 }, { {0xa0,' ','+','4','4',0}, 44, 44, 0 },
            { {0x2002,0x2003,' ','+','5','5',0}, 0, 0, 0 }, { {0x3000,' ','+','6','6',0}, 0, 0, 0 },
            { {0x3231,0}, 0, 0, 0 }, { {0x4e00,0}, 0, 0, 0 }, { {0x0bef,0}, 0, 0, 0 }, { {0x0e59,0}, 9, 9, 0 }, { {0xff19,0}, 9, 9, 0 }, { {0x00b9,0}, 0, 0, 0 },
            { {'-',0x0e50,'x',0xff19,'1',0}, -0x91, (uint32_t)-0x91, 0 }, { {'+',0x0e50,0xff17,'1',0}, 071, 071, 0 }, { {0xff19,'f',0x0e59,0xff46,0}, 0x9f9, 0x9f9, 16 },
            { {'2','1','4','7','4','8','3','6','4','7',0}, 2147483647, 2147483647u, 0 },
            { {'2','1','4','7','4','8','3','6','4','8',0}, 2147483647, 2147483648u, 0 },
            { {'4','2','9','4','9','6','7','2','9','5',0}, 2147483647, 4294967295u, 0 },
            { {'4','2','9','4','9','6','7','2','9','6',0}, 2147483647, 4294967295u, 0 },
            { {'-','2','1','4','7','4','8','3','6','4','8',0}, (int32_t)0x80000000, 0x80000000u, 0 },
            { {'-','4','2','9','4','9','6','7','2','9','5',0}, (int32_t)0x80000000, 1, 0 },
        };
        for (unsigned i = 0; i < sizeof T / sizeof *T; ++i) {
            u16 *end = 0;
            int32_t r = wcstol(T[i].str, &end, T[i].base);
            CHK(r == T[i].res, "wcstol(test %u) = %08x, esperado %08x", i, r, T[i].res);
            if (!r) CHK(end == T[i].str, "wcstol(test %u): endpos", i);
            uint32_t ur = wcstoul(T[i].str, &end, T[i].base);
            CHK(ur == T[i].ures, "wcstoul(test %u) = %08x, esperado %08x", i, ur, T[i].ures);
        }
        static const u16 zeros[] = { 0x0660, 0x06f0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0c66, 0x0ce6, 0x0d66, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x17e0, 0x1810, 0xff10 };
        for (unsigned i = 0; i < sizeof zeros / sizeof *zeros; ++i) {
            u16 tmp[4] = { (u16)(zeros[i] + 4), zeros[i], (u16)(zeros[i] + 5), 0 };
            CHK(wcstol(tmp, 0, 0) == 405 && wcstoul(tmp, 0, 0) == 405, "wcstol con cero U+%04X", zeros[i]);
            tmp[1] = (u16)(zeros[i] + 10);
            CHK(wcstol(tmp, 0, 16) == 4 && wcstoul(tmp, 0, 16) == 4, "wcstol base 16 con cero U+%04X", zeros[i]);
        }
    }
    /* _snprintf / _snprintf_s / _snwprintf: las filas de test__snprintf, test__snprintf_s y test__snwprintf de string.c, transcritas */
    {
        char b[32]; int r;
        const char *hw = "hello world";
        CHK(_snprintf(0, 0, "%s", hw) == 11, "_snprintf(NULL, 0) devuelve el largo");
        CHK(_snprintf(0, 1, "%s", hw) < 0, "_snprintf(NULL, 1) es negativo");
        CHK(_snprintf(b, 10, "%s", hw) < 0, "no entra: -1");
        memcpy(b, "XXXXXXXXXXXX", 13); r = _snprintf(b, 11, "%s", hw);
        CHK(r == 11 && !memcmp(b, "hello worldX", 13), "llena justo: 11 y SIN cero");
        memcpy(b, "XXXXXXXXXXXX", 13); r = _snprintf(b, 12, "%s", hw);
        CHK(r == 11 && !strcmp(b, hw), "sobra uno: con cero");
        memset(b, 0x7c, sizeof b); r = _snprintf(b, 4, "test");
        CHK(r == 4 && !memcmp(b, "test", 4) && b[4] == 0x7c, "4 de 4: sin cero");
        memset(b, 0x7c, sizeof b); r = _snprintf(b, 3, "test");
        CHK(r == -1 && !memcmp(b, "tes", 3) && b[3] == 0x7c, "3 de 4: -1 y 3 caracteres");
        static const u16 Lt[] = { 't', 'e', 's', 't', 0 };
        r = _snprintf(b, sizeof b, "%ls", Lt); CHK(r == 4 && !strcmp(b, "test"), "%%ls");
        r = _snprintf(b, sizeof b, "%Ls", "test"); CHK(r == 4 && !strcmp(b, "test"), "%%Ls: la L no cuenta (%d '%s')", r, b);
        r = _snprintf(b, sizeof b, "%I64x %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%I64x");
        r = _snprintf(b, sizeof b, "%I32x %d", 0x123456, 1); CHK(!strcmp(b, "123456 1"), "%%I32x (%s)", b);
        r = _snprintf(b, sizeof b, "%#x %#x", 0, 1); CHK(!strcmp(b, "0 0x1"), "%%#x de 0 no lleva 0x");
        r = _snprintf(b, sizeof b, "%hx %hd", 0x123456, 987654); CHK(!strcmp(b, "3456 4614"), "%%hx %%hd son de 16 bits (%s)", b);
        r = _snprintf(b, sizeof b, "%Ix %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%Ix");
        r = _snprintf(b, sizeof b, "%zx %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%zx (%s)", b);
        r = _snprintf(b, sizeof b, "%tx %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%tx");
        r = _snprintf(b, sizeof b, "%jx %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%jx");
        r = _snprintf(b, sizeof b, "%llx %d", (uint64_t)0x1234567890ull, 1); CHK(!strcmp(b, "1234567890 1"), "%%llx");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, sizeof b, sizeof b, "test"); CHK(r == 4 && !strcmp(b, "test"), "_snprintf_s cabe");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 4, 4, "test"); CHK(r == -1 && !b[0], "_snprintf_s(4,4): vacio y -1");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 5, 4, "test"); CHK(r == 4 && !strcmp(b, "test"), "_snprintf_s(5,4)");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 5, 3, "test"); CHK(r == -1 && !strcmp(b, "tes"), "_snprintf_s(5,3): corta a 3 con cero");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 4, 10, "test"); CHK(r == -1 && !b[0], "_snprintf_s(4,10): vacio y -1");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 6, 5, "test%c", 0); CHK(r == 5 && !memcmp(b, "test\0", 6), "_snprintf_s con un NUL dentro");
        memset(b, 0xcc, sizeof b); r = _snprintf_s(b, 4, (uint64_t)-1, "test"); CHK(r == -1 && !strcmp(b, "tes"), "_TRUNCATE corta a size-1");
        u16 w[32]; static const u16 Lhw[] = { 'h','e','l','l','o',' ','w','o','r','l','d',0 };
        CHK(_snwprintf(0, 0, Lhw) == 11, "_snwprintf(NULL, 0)");
        memset(w, 0xcc, sizeof w); r = _snwprintf(w, 4, Lt); CHK(r == 4 && !memcmp(w, Lt, 8) && w[4] == 0xcccc, "_snwprintf 4 de 4");
        memset(w, 0xcc, sizeof w); r = _snwprintf(w, 3, Lt); CHK(r == -1 && !memcmp(w, Lt, 6) && w[3] == 0xcccc, "_snwprintf 3 de 4");
    }

    /* qsort de Microsoft: ordena (muchas formas y tamaños) y deja los iguales en el orden del oraculo (string.c: wine, WINE, Wine) */
    {
        static int cnt;
        for (int n = 0; n < 300; ++n) {
            static int a[300]; unsigned seed = 12345u + (unsigned)n * 977u;
            for (int i = 0; i < n; ++i) { seed = seed * 1103515245u + 12345u; a[i] = (int)((seed >> 16) % (n / 3 + 2)); }   /* muchos repetidos */
            qsort(a, n, sizeof(int), icmp);
            int ok = 1; for (int i = 1; i < n; ++i) if (a[i - 1] > a[i]) ok = 0;
            CHK(ok, "qsort ordena %d enteros con repetidos", n);
        }
        for (int mode = 0; mode < 3; ++mode) {                       /* ya ordenado, al reves, todo igual */
            static int a[5000]; int n = 5000;
            for (int i = 0; i < n; ++i) a[i] = mode == 0 ? i : mode == 1 ? n - i : 7;
            qsort(a, n, sizeof(int), icmp);
            int ok = 1; for (int i = 1; i < n; ++i) if (a[i - 1] > a[i]) ok = 0;
            CHK(ok, "qsort ordena %d (modo %d)", n, mode);
        }
        (void)cnt;
        const char *st[7] = { "Hello", "Wine", "World", "!", "wine", "Sorted", "WINE" };
        qsort((void *)st, 7, sizeof(char *), scmp_i);
        CHK(!strcmp(st[0], "!") && !strcmp(st[1], "Hello") && !strcmp(st[2], "Sorted") && !strcmp(st[3], "wine") && !strcmp(st[4], "WINE") && !strcmp(st[5], "Wine") && !strcmp(st[6], "World"),
            "qsort sin distinguir mayusculas deja wine, WINE, Wine (%s %s %s %s %s %s %s)", st[0], st[1], st[2], st[3], st[4], st[5], st[6]);
    }
#ifdef HAVE_WINE_TABLES
    /* test_printf_format de string.c: cada fila, con la cadena de formato estrecha y con la ancha */
    for (size_t i = 0; i < sizeof wine_printf / sizeof *wine_printf; ++i) {
        const struct wine_pf *t = &wine_printf[i];
        char spec[64], s[256], expected[256]; u16 specw[64], ws[256], expectedw[256]; int len = 0;
        snprintf(spec, sizeof spec, "%s|%%s", t->spec);
        { size_t j = 0; do specw[j] = (u16)(uint8_t)spec[j]; while (spec[j++]); }
        const void *argp = t->arg_kind == 0 ? 0 : (const void *)t->astr;
        static char narrow_arg[16]; static u16 wide_arg[16];
        if (t->arg_kind == 1) { for (int k = 0; k < 16; ++k) narrow_arg[k] = (char)t->astr[k]; argp = narrow_arg; }
        else if (t->arg_kind == 2) { for (int k = 0; k < 16; ++k) wide_arg[k] = t->astr[k]; argp = wide_arg; }
        static char argw_narrow[16];
        for (int k = 0; k < 16; ++k) argw_narrow[k] = (char)t->argw_n[k];
        static const u16 Lend[] = { 'e', 'n', 'd', 0 };
        s[0] = 0; ws[0] = 0;
        if (t->argw_kind) len = _snwprintf(ws, ~(uint64_t)0, specw, t->argw_kind == 1 ? (const void *)t->argw : (const void *)argw_narrow, Lend);
        switch (t->arg_size) {
        case 0: _snprintf(s, ~(uint64_t)0, spec, "end"); len = _snwprintf(ws, ~(uint64_t)0, specw, Lend); break;
        case 1: case 2: case 4:
            _snprintf(s, sizeof s, spec, (uint32_t)t->arg, "end");
            if (!t->argw_kind) len = _snwprintf(ws, ~(uint64_t)0, specw, (uint32_t)t->arg, Lend);
            break;
        case 8:
            if (t->arg_kind) { _snprintf(s, ~(uint64_t)0, spec, argp, "end"); if (!t->argw_kind) len = _snwprintf(ws, ~(uint64_t)0, specw, argp, Lend); }
            else { _snprintf(s, ~(uint64_t)0, spec, (uint64_t)t->arg, "end"); if (!t->argw_kind) len = _snwprintf(ws, ~(uint64_t)0, specw, (uint64_t)t->arg, Lend); }
            break;
        }
        snprintf(expected, sizeof expected, "%s|end", (const char *)t->expected);
        CHK(len == (int)strlen(expected), "printf '%s': largo %d, esperado %d", t->spec, len, (int)strlen(expected));
        CHK(!strcmp(s, expected), "printf '%s': estrecho '%s', esperado '%s'", t->spec, s, expected);
        if (t->has_expw) { size_t j = 0; for (; t->expw[j]; ++j) expectedw[j] = t->expw[j]; expectedw[j++] = '|'; expectedw[j++] = 'e'; expectedw[j++] = 'n'; expectedw[j++] = 'd'; expectedw[j] = 0; }
        else { size_t j = 0; for (; expected[j]; ++j) expectedw[j] = (u16)(uint8_t)expected[j]; expectedw[j] = 0; }
        int same = 1; { size_t j = 0; while (ws[j] && ws[j] == expectedw[j]) ++j; same = ws[j] == expectedw[j]; }
        CHK(same, "printf '%s': ancho distinto (primer caracter %04x)", t->spec, ws[0]);
    }
#endif
    /* las mascaras de ctype, como numeros */
    CHK(isalpha('A') == 1 && isalpha('a') == 2 && isdigit('7') == 4 && isalnum('Z') == 1 && isxdigit('f') == 0x80 && isspace(' ') == 8 && ispunct('!') == 0x10 && iscntrl(0) == 0x20, "los is* devuelven la mascara enmascarada");
    CHK(isgraph('!') == 0x10 && isprint(' ') == 0x40 && isprint('a') == 2 && isprint('\t') == 0, "isgraph / isprint");
    CHK(isalpha(0xE9) == 0 && isalpha(-1) == 0 && isspace(0xA0) == 0, "las de un byte solo conocen ASCII");
    CHK(iswctype(0xE9, 0xFFFF) == 0x102 && iswctype(0xC9, 0xFFFF) == 0x101 && iswctype(0xA0, 0xFFFF) == 0x48 && iswctype(0x3B1, 0xFFFF) == 0, "iswctype: Latin-1 si, mas arriba no");
    CHK(iswctype(0x09, 0xFFFF) == 0x68 && isspace(0x09) == 8 && isprint(0x09) == 0, "el TAB lleva BLANK en la tabla ancha y no en la de un byte");
#ifdef HAVE_WINE_TABLES
    for (int i = 0; i < 65536; ++i) {
        unsigned short type = i < 256 ? wine_wctypes[i] : 0;
        CHK((iswctype((u16)i, 0xffff) & 0xFFFF) == type, "%u: wctype %x/%x", i, iswctype((u16)i, 0xffff), type);
        CHK(iswalpha((u16)i) == (type & 0x103), "%u: iswalpha", i);
        CHK(iswdigit((u16)i) == (type & 4) && iswlower((u16)i) == (type & 2) && iswspace((u16)i) == (type & 8) && iswxdigit((u16)i) == (type & 0x80), "%u: isw*", i);
    }
    for (int i = -1; i < 256; ++i) {
        unsigned short type = i >= 0 ? wine_ctypes[i] : 0;
        CHK(isalnum(i) == (type & 7) && isalpha(i) == (type & 3) && iscntrl(i) == (type & 0x20) && isdigit(i) == (type & 4) && isgraph(i) == (type & 0x17) && islower(i) == (type & 2) &&
            isprint(i) == (type & 0x57) && ispunct(i) == (type & 0x10) && isspace(i) == (type & 8) && isupper(i) == (type & 1) && isxdigit(i) == (type & 0x80), "%d: is* contra la tabla de Wine", i);
    }
#endif

    printf("dave_strings_unit · %d comprobaciones · %d fallas\n", total, bad);
    return bad ? 1 : 0;
}
