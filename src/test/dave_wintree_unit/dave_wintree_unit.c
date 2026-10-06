/*
 * daVE · el arbol de archivos de Windows · prueba unitaria.
 *
 * Corre contra un dato de PRUEBA (fixture.tsv → fixture_data.h, generado por el mismo generador que el
 * real) para poder afirmar cada resultado de antemano.  El arbol REAL se prueba aparte, con las
 * propiedades que tiene que cumplir cualquier arbol (dave_wintree_real).
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "wintree.h"

static int fails, checks;
#define CHECK(c, ...) do { ++checks; if (!(c)) { ++fails; printf("FALLA %s:%d · ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const char HOSTS_HEAD[] = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n";

int main(void)
{
    CHECK(dave_wt_check() == 0, "invariantes del dato: %d", dave_wt_check());

    /* ── resolver · mayusculas, prefijos, barras ────────────────────────── */
    int k32 = dave_wt_resolve("C:\\Windows\\System32\\kernel32.dll");
    CHECK(k32 > 0 && !dave_wt_is_dir(k32), "kernel32 existe y es un archivo (%d)", k32);
    CHECK(dave_wt_resolve("c:\\windows\\system32\\KERNEL32.DLL") == k32, "no distingue mayusculas");
    CHECK(dave_wt_resolve("\\??\\C:\\Windows\\System32\\kernel32.dll") == k32, "prefijo \\??\\");
    CHECK(dave_wt_resolve("\\\\?\\C:\\Windows\\System32\\kernel32.dll") == k32, "prefijo \\\\?\\");
    CHECK(dave_wt_resolve("\\DosDevices\\C:\\Windows\\System32\\kernel32.dll") == k32, "prefijo \\DosDevices\\");
    CHECK(dave_wt_resolve("C:") == DAVE_WT_ROOT && dave_wt_resolve("C:\\") == DAVE_WT_ROOT && dave_wt_resolve("\\??\\c:\\") == DAVE_WT_ROOT, "la raiz");
    int win = dave_wt_resolve("C:\\Windows");
    CHECK(win > 0 && dave_wt_is_dir(win), "Windows es un directorio");
    CHECK(dave_wt_resolve("C:\\Windows\\") == win, "una barra final se ignora");
    CHECK(dave_wt_resolve("C:\\Windows\\System32\\") == dave_wt_ent[k32].parent, "el padre de kernel32 es System32");

    /* ── errores · cada uno con su codigo ───────────────────────────────── */
    CHECK(dave_wt_resolve("D:\\x") == DAVE_WT_NOVOLUME, "otra unidad");
    CHECK(dave_wt_resolve("C:\\nope") == DAVE_WT_NOENT, "hoja inexistente");
    CHECK(dave_wt_resolve("C:\\Windows\\nope\\x") == DAVE_WT_NOPATH, "directorio intermedio inexistente");
    CHECK(dave_wt_resolve("C:\\Windows\\System32\\cmd.exe\\x") == DAVE_WT_NOPATH, "un archivo hace de directorio");
    CHECK(dave_wt_resolve("C:\\\\Windows") == DAVE_WT_BADNAME, "dos barras seguidas");
    CHECK(dave_wt_resolve("C:\\Windows\\\\") == DAVE_WT_BADNAME, "dos barras al final");
    CHECK(dave_wt_resolve("C:\\Windows\\.\\System32") == DAVE_WT_BADNAME, "componente `.`");
    CHECK(dave_wt_resolve("C:\\Windows\\..\\Windows") == DAVE_WT_BADNAME, "componente `..`");
    CHECK(dave_wt_resolve("Windows\\System32") == DAVE_WT_BADNAME, "sin unidad");
    CHECK(dave_wt_resolve("C:Windows") == DAVE_WT_BADNAME, "ruta relativa a la unidad");
    CHECK(dave_wt_resolve(NULL) == DAVE_WT_BADNAME && dave_wt_resolve("") == DAVE_WT_BADNAME, "nulo y vacio");

    /* ── resolver el padre ──────────────────────────────────────────────── */
    const char *leaf = NULL; size_t ll = 0;
    int par = dave_wt_resolve_parent("C:\\Windows\\System32\\nuevo.txt", &leaf, &ll);
    CHECK(par == dave_wt_ent[k32].parent && ll == 9 && memcmp(leaf, "nuevo.txt", 9) == 0, "padre de un archivo nuevo");
    par = dave_wt_resolve_parent("C:\\Windows\\System32\\nuevo.txt\\", &leaf, &ll);
    CHECK(par == dave_wt_ent[k32].parent && ll == 9, "la barra final no cuenta en la hoja");
    CHECK(dave_wt_resolve_parent("C:\\Windows\\nope\\nuevo.txt", &leaf, &ll) == DAVE_WT_NOPATH, "el padre no existe: NOPATH");
    CHECK(dave_wt_resolve_parent("C:\\nuevo.txt", &leaf, &ll) == DAVE_WT_ROOT, "hoja directamente bajo la raiz");
    CHECK(dave_wt_resolve_parent("C:\\", &leaf, &ll) == DAVE_WT_BADNAME, "la raiz no tiene hoja");

    /* ── orden de enumeracion · como NTFS (mayusculas, por valor) ───────── */
    int sys32 = dave_wt_ent[k32].parent;
    static const char *const ORD[] = { "a b.dll", "a-b.dll", "a.dll", "ab.dll", "B.DLL", "cmd.exe", "Config" };
    unsigned base = dave_wt_ent[sys32].first_child, nk = dave_wt_ent[sys32].n_children;
    CHECK(nk >= 7, "System32 tiene al menos 7 hijos (%u)", nk);
    for (unsigned i = 0; i < 7 && i < nk; ++i)
        CHECK(strcmp(dave_wt_name((int)(base + i)), ORD[i]) == 0, "orden %u: %s esperaba %s", i, dave_wt_name((int)(base + i)), ORD[i]);

    /* ── atributos, tamaños y fechas ────────────────────────────────────── */
    CHECK(dave_wt_attrs(k32) == 0x20, "attrs de un archivo normal 0x%x", dave_wt_attrs(k32));
    CHECK(dave_wt_attrs(win) == DAVE_WT_ATTR_DIRECTORY, "attrs de un directorio 0x%x", dave_wt_attrs(win));
    int sam = dave_wt_resolve("C:\\Windows\\System32\\config\\sam");
    CHECK(sam > 0 && dave_wt_attrs(sam) == 0x6, "SAM oculto+sistema 0x%x", dave_wt_attrs(sam));
    int emp = dave_wt_resolve("C:\\Windows\\empty.txt");
    CHECK(emp > 0 && dave_wt_attrs(emp) == 0x80 && dave_wt_size(emp) == 0, "sin atributos = NORMAL, y vacio");
    int pf = dave_wt_resolve("C:\\pagefile.sys");
    CHECK(pf > 0 && dave_wt_size(pf) == 6442450944ull, "tamaños de 40 bits: %llu", (unsigned long long)dave_wt_size(pf));
    CHECK(dave_wt_size(k32) == 786432, "tamaño de kernel32");
    uint64_t ct, at, wt;
    dave_wt_times(k32, &ct, &at, &wt);
    CHECK(wt == (1700000000ull + 11644473600ull) * 10000000ull, "FILETIME de escritura");
    CHECK(ct == (1600000000ull + 11644473600ull) * 10000000ull, "FILETIME de creacion");
    CHECK(at == wt, "acceso = escritura");

    /* ── ida y vuelta de la ruta ────────────────────────────────────────── */
    for (uint32_t i = 0; i < dave_wt_n; ++i) {
        char p[260];
        size_t l = dave_wt_path((int)i, p, sizeof(p));
        CHECK(l > 0 && dave_wt_resolve(p) == (int)i, "ida y vuelta de la entrada %u (%s)", i, p);
    }
    char p[8];
    CHECK(dave_wt_path(k32, p, sizeof(p)) == 0, "no cabe: devuelve 0");

    /* ── contenido · texto ──────────────────────────────────────────────── */
    int hosts = dave_wt_resolve("C:\\Windows\\System32\\drivers\\etc\\hosts");
    uint8_t buf[2048];
    uint32_t n = dave_wt_read(hosts, 0, buf, sizeof(buf));
    CHECK(hosts > 0 && n == 824 && dave_wt_size(hosts) == 824, "hosts mide 824 (%u)", n);
    CHECK(memcmp(buf, HOSTS_HEAD, sizeof(HOSTS_HEAD) - 1) == 0, "hosts empieza por su copyright");
    CHECK(dave_wt_read(hosts, 824, buf, 10) == 0 && dave_wt_read(hosts, 100000, buf, 10) == 0, "pasado el final: 0");
    CHECK(dave_wt_read(hosts, 820, buf, 100) == 4, "una lectura que cruza el final se corta");
    int ini = dave_wt_resolve("C:\\Windows\\win.ini");
    n = dave_wt_read(ini, 0, buf, sizeof(buf));
    CHECK(n == 92 && memcmp(buf, "; for 16-bit app support\r\n[fonts]", 33) == 0, "win.ini");

    /* ── contenido · determinista y sin importar como se trocee ─────────── */
    static uint8_t whole[786432], parts[786432], again[786432];
    CHECK(dave_wt_read(k32, 0, whole, sizeof(whole)) == sizeof(whole), "kernel32 se lee entero");
    CHECK(dave_wt_read(k32, 0, again, sizeof(again)) == sizeof(again) && memcmp(whole, again, sizeof(whole)) == 0, "determinista");
    uint32_t off = 0, step = 1;
    while (off < sizeof(parts)) {
        uint32_t m = dave_wt_read(k32, off, parts + off, step);
        if (m == 0) break;
        off += m;
        step = step * 3 + 1; if (step > 70000) step = 1;
    }
    CHECK(off == sizeof(parts) && memcmp(whole, parts, sizeof(whole)) == 0, "el mismo contenido troceado de cualquier forma");
    CHECK(whole[0] == 'M' && whole[1] == 'Z', "MZ");
    uint32_t lfanew = whole[0x3C] | whole[0x3D] << 8 | whole[0x3E] << 16 | (uint32_t)whole[0x3F] << 24;
    CHECK(lfanew == 0x80 && memcmp(whole + lfanew, "PE\0\0", 4) == 0, "firma PE en e_lfanew");
    const uint8_t *co = whole + lfanew + 4;
    CHECK(co[0] == 0x64 && co[1] == 0x86, "Machine AMD64");
    unsigned nsec = co[2] | co[3] << 8;
    CHECK(nsec >= 1 && nsec <= 4, "secciones %u", nsec);
    CHECK((co[18] & 0x00) == 0 && (co[19] & 0x20), "es una DLL (IMAGE_FILE_DLL)");
    const uint8_t *opt = co + 20;
    uint32_t soi = opt[56] | opt[57] << 8 | opt[58] << 16 | (uint32_t)opt[59] << 24;
    const uint8_t *sh = opt + 0xF0;
    uint32_t last_rva_end = 0, raw_end = 0;
    for (unsigned s = 0; s < nsec; ++s) {
        const uint8_t *r = sh + s * 40;
        uint32_t vsz = r[8] | r[9] << 8 | r[10] << 16 | (uint32_t)r[11] << 24;
        uint32_t rva = r[12] | r[13] << 8 | r[14] << 16 | (uint32_t)r[15] << 24;
        uint32_t rsz = r[16] | r[17] << 8 | r[18] << 16 | (uint32_t)r[19] << 24;
        uint32_t roff = r[20] | r[21] << 8 | r[22] << 16 | (uint32_t)r[23] << 24;
        CHECK(rva % 0x1000 == 0 && rsz % 0x200 == 0 && roff % 0x200 == 0, "alineamientos de la seccion %u", s);
        CHECK(roff + rsz <= 786432, "la seccion %u cabe en el archivo", s);
        if (rva + ((vsz + 0xFFF) & ~0xFFFu) > last_rva_end) last_rva_end = rva + ((vsz + 0xFFF) & ~0xFFFu);
        if (roff + rsz > raw_end) raw_end = roff + rsz;
    }
    CHECK(soi == last_rva_end, "SizeOfImage %u == fin de la ultima seccion %u", soi, last_rva_end);
    CHECK(raw_end == 786432, "las secciones cubren el archivo entero (%u)", raw_end);
    int ex = dave_wt_resolve("C:\\Windows\\System32\\cmd.exe");
    n = dave_wt_read(ex, 0, whole, 0x400);
    CHECK(n == 0x400 && !(whole[0x84 + 19] & 0x20), "cmd.exe no es una DLL");
    CHECK(whole[0x98 + 68] == 3, "cmd.exe es de consola (subsistema 3)");
    int np = dave_wt_resolve("C:\\Windows\\System32\\notepad.exe");
    dave_wt_read(np, 0, whole, 0x400);
    CHECK(whole[0x98 + 68] == 2, "notepad.exe es GUI (subsistema 2)");
    int sy = dave_wt_resolve("C:\\Windows\\System32\\drivers\\disk.sys");
    dave_wt_read(sy, 0, whole, 0x400);
    CHECK(whole[0x98 + 68] == 1, "un .sys es nativo (subsistema 1)");

    /* ── contenido · un PE de 32 bits (lo que trae SysWOW64) ───────────── */
    {
        int kw = dave_wt_resolve("C:\\Windows\\SysWOW64\\kernel32.dll");
        static uint8_t w32[655360];
        CHECK(kw > 0 && dave_wt_read(kw, 0, w32, sizeof(w32)) == sizeof(w32), "kernel32 de 32 bits se lee entero");
        uint32_t lf = w32[0x3C];
        CHECK(lf == 0x80 && memcmp(w32 + lf, "PE\0\0", 4) == 0, "firma PE");
        const uint8_t *co2 = w32 + lf + 4;
        CHECK(co2[0] == 0x4C && co2[1] == 0x01, "Machine i386");
        CHECK((co2[16] | co2[17] << 8) == 0xE0, "SizeOfOptionalHeader 0xE0 (PE32)");
        CHECK((co2[18] | co2[19] << 8) == 0x2102, "DLL | EXECUTABLE | 32BIT_MACHINE");
        const uint8_t *op = co2 + 20;
        CHECK((op[0] | op[1] << 8) == 0x10B, "magia PE32");
        CHECK(op[68] == 3, "subsistema de consola");
        unsigned ns = co2[2] | co2[3] << 8;
        const uint8_t *sec = w32 + 0x178;
        uint32_t rawend = 0, rvaend = 0;
        for (unsigned q = 0; q < ns; ++q) {
            const uint8_t *r = sec + q * 40;
            uint32_t vs = r[8] | r[9] << 8 | r[10] << 16 | (uint32_t)r[11] << 24, rv = r[12] | r[13] << 8 | r[14] << 16 | (uint32_t)r[15] << 24;
            uint32_t rs = r[16] | r[17] << 8 | r[18] << 16 | (uint32_t)r[19] << 24, ro = r[20] | r[21] << 8 | r[22] << 16 | (uint32_t)r[23] << 24;
            if (ro + rs > rawend) rawend = ro + rs;
            if (rv + ((vs + 0xFFF) & ~0xFFFu) > rvaend) rvaend = rv + ((vs + 0xFFF) & ~0xFFFu);
        }
        uint32_t soi2 = op[56] | op[57] << 8 | op[58] << 16 | (uint32_t)op[59] << 24;
        CHECK(rawend == sizeof(w32) && soi2 == rvaend, "las secciones de 32 bits cubren el archivo y SizeOfImage cuadra (%u/%u)", soi2, rvaend);
    }

    /* ── contenido · lo opaco y lo vacio ────────────────────────────────── */
    static uint8_t r1[4096], r2[4096];
    CHECK(dave_wt_read(sam, 0, r1, 4096) == 4096 && dave_wt_read(sam, 0, r2, 4096) == 4096 && memcmp(r1, r2, 4096) == 0, "rand determinista");
    int nz = 0; for (int i = 0; i < 4096; ++i) nz += r1[i] != 0;
    CHECK(nz > 3500, "rand no es ceros (%d no nulos)", nz);
    CHECK(dave_wt_read(pf, 5000000000ull, r1, 16) == 16 && !r1[0] && !r1[15], "pagefile.sys son ceros, tambien a 5 GB");
    CHECK(dave_wt_read(win, 0, r1, 16) == 0, "un directorio no se lee");
    CHECK(dave_wt_read(-1, 0, r1, 16) == 0 && dave_wt_read((int)dave_wt_n, 0, r1, 16) == 0, "indice fuera de rango");

    /* ── comodines · lo que cada metacaracter promete ───────────────────── */
    struct { const char *e, *n; int ic, want; } W[] = {
        { "*", "a", 1, 1 }, { "*", ".", 1, 1 }, { "*", "", 1, 1 }, { "*", "abc.txt", 1, 1 },
        { "*.TXT", "A.TXT", 1, 1 }, { "*.TXT", "a.txt", 1, 1 }, { "*.TXT", "A.TXT.BAK", 1, 0 },
        { "A?C", "ABC", 1, 1 }, { "A?C", "AC", 1, 0 }, { "A?C", "ABBC", 1, 0 },
        { "ABC", "abc", 1, 1 }, { "abc", "ABC", 1, 0 }, { "abc", "abc", 0, 1 }, { "ABC", "abc", 0, 0 },
        { "<.TXT", "A.B.TXT", 1, 1 }, { "<.TXT", "A.TXT", 1, 1 }, { "<\"", "ABC", 1, 1 },
        { "<\"", "A.B", 1, 0 }, { "<\"", "A.", 1, 1 }, { "A>>.TXT", "A.TXT", 1, 1 }, { "A>>.TXT", "AB.TXT", 1, 1 },
        { "A>>.TXT", "ABC.TXT", 1, 1 }, { "A>>.TXT", "ABCD.TXT", 1, 0 },
        { "ABC\"", "ABC", 1, 1 }, { "ABC\"", "ABC.", 1, 1 }, { "ABC\"", "ABCD", 1, 0 },
        { "", "", 1, 1 }, { "", "A", 1, 0 }, { "A", "", 1, 0 },
    };
    for (unsigned i = 0; i < sizeof(W) / sizeof(W[0]); ++i)
        CHECK(dave_name_in_expression(W[i].e, W[i].n, W[i].ic) == W[i].want, "comodin `%s` contra `%s` (ic=%d) esperaba %d", W[i].e, W[i].n, W[i].ic, W[i].want);

    printf("dave_wintree_unit · %d comprobaciones · %d fallos\n", checks, fails);
    return fails ? 1 : 0;
}
