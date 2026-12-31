/* SPDX-License-Identifier: MIT
 * Prueba de host del cargador de PE32+ de dAVE (execution/dave/pe_image.c), con
 * el ejecutable de verdad que corre en el slot 4 y con copias rotas de él.
 *
 * Qué comprueba: que el archivo se carga donde se pide aunque no sea su
 * dirección preferida (las reubicaciones quedan aplicadas), que cada import
 * apunta al trampolín de su función y que los trampolines son las instrucciones
 * que dicen ser; que cada cosa que no se admite se rechaza por su nombre; y que
 * con CUALQUIER byte del archivo cambiado, o el archivo cortado en cualquier
 * lugar, la carga termina sin tocar un byte fuera de la región.
 *
 * Límite: el código ARM64 no se ejecuta acá. Eso lo hace tests/smoke_qemu.py.
 *
 * uso: pe_test ARCHIVO.exe
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dave_api.h"
#include "pe_image.h"

static unsigned checks, fails;
#define CHECK(c, msg) do { checks++; if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

#define REGION 0x400000u
#define GUARD 4096u
#define BASE 0x400000ull
static uint8_t *arena;                  /* guarda | región | guarda */
static pe_mem_t mem;
static char missing[PE_MISSING_MAX];

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static pe_status_t load(const uint8_t *file, size_t len, pe_start_t *out)
{
    /* La copia mide lo justo: una lectura de más la ve un sanitizador. */
    uint8_t *exact = malloc(len ? len : 1);
    memcpy(exact, file, len);
    pe_status_t st = pe_load(&mem, exact, len, out, missing);
    free(exact);
    return st;
}

static bool guards_intact(void)
{
    for (unsigned i = 0; i < GUARD; i++) {
        if (arena[i] != 0xA5 || arena[GUARD + REGION + i] != 0xA5) return false;
    }
    return true;
}

static const uint8_t *guest(uint64_t addr, uint64_t len) { return pe_ptr(&mem, addr, len); }

static void test_loads(const uint8_t *file, size_t len)
{
    pe_start_t s;
    CHECK(load(file, len, &s) == PE_OK, "el ejecutable del slot 4 se carga");
    uint32_t pe = rd32(file + 0x3c);
    const uint8_t *opt = file + pe + 24;
    uint64_t preferred = rd64(opt + 24);
    CHECK(preferred != BASE, "control: su direccion preferida no es la de la region");
    CHECK(s.entry == BASE + rd32(opt + 16) && s.sp % 16 == 0 && s.heap < s.heap_end && s.heap_end < s.sp, "entrada, pila y heap en su lugar");

    /* Los trampolines: el número de la función, x7 fuera de los de seL4, la llamada y el retorno. */
    bool good = true;
    for (uint32_t n = 0; n < DAVE_API_COUNT; n++) {
        const uint8_t *t = guest(s.trampolines + n * PE_TRAMPOLINE_BYTES, 16);
        good = good && rd32(t) == (0x52800010u | (n << 5)) && rd32(t + 4) == 0xD2800027u && rd32(t + 8) == 0xD4000001u && rd32(t + 12) == 0xD65F03C0u;
    }
    CHECK(good, "cada trampolin pone el numero de su funcion y hace la llamada");

    /* Los imports: se camina la tabla del archivo y se mira la IAT ya cargada. */
    unsigned bound = 0;
    for (uint32_t d = rd32(opt + 112 + 8);; d += 20) {
        const uint8_t *desc = guest(BASE + d, 20);
        if (rd32(desc + 12) == 0) break;
        for (uint32_t i = 0;; i++) {
            uint64_t name_at = rd64(guest(BASE + rd32(desc) + 8 * i, 8)), slot = rd64(guest(BASE + rd32(desc + 16) + 8 * i, 8));
            if (name_at == 0) break;
            static const char *const names[] = {
#define X(lib, name) #name,
                DAVE_API_LIST(X)
#undef X
            };
            uint64_t n = (slot - s.trampolines) / PE_TRAMPOLINE_BYTES;
            CHECK(slot >= s.trampolines && n < DAVE_API_COUNT && !strcmp(names[n], (const char *)guest(BASE + name_at + 2, 1)),
                  "un import apunta al trampolin de su funcion");
            bound++;
        }
    }
    CHECK(bound >= 14, "el ejecutable importa las funciones que se esperaban");

    /* Reubicaciones: el puntero de BANNER apunta adentro de la imagen, en la región. */
    uint32_t reloc_at = rd32(opt + 112 + 8 * 5), reloc_size = rd32(opt + 112 + 8 * 5 + 4);
    CHECK(reloc_size > 8, "control: el ejecutable tiene reubicaciones");
    const uint8_t *block = guest(BASE + reloc_at, reloc_size);
    unsigned moved = 0;
    for (uint32_t i = 0; i < (rd32(block + 4) - 8) / 2; i++) {
        uint16_t e = (uint16_t)(block[8 + 2 * i] | (block[9 + 2 * i] << 8));
        if (e >> 12 != 10) continue;
        uint64_t v = rd64(guest(BASE + rd32(block) + (e & 0xfff), 8));
        moved += v >= BASE && v < BASE + rd32(opt + 56);
    }
    CHECK(moved > 0, "y despues de cargarlo sus punteros caen dentro de la imagen, en la region");
    CHECK(guards_intact(), "nada se escribio fuera de la region");
}

/* Un solo cambio en el archivo, y el rechazo que le toca. */
static void test_refuses(const uint8_t *file, size_t len)
{
    uint32_t pe = rd32(file + 0x3c), opt = pe + 24;
    const struct { uint32_t at; uint32_t value; int bytes; pe_status_t want; const char *what; } cases[] = {
        { 0, 'X', 1, PE_E_FORMAT, "sin MZ" },
        { pe, 'X', 1, PE_E_FORMAT, "sin la firma PE" },
        { 0x3c, 0xfffffff0u, 4, PE_E_FORMAT, "con el encabezado fuera del archivo" },
        { pe + 4, 0x8664, 2, PE_E_MACHINE, "para x86-64" },
        { pe + 4, 0x5064, 2, PE_E_MACHINE, "para RISC-V 64" },
        { pe + 6, 0, 2, PE_E_FORMAT, "sin secciones" },
        { pe + 6, 17, 2, PE_E_FORMAT, "con mas secciones que la cota" },
        { pe + 22, 0x2002, 2, PE_E_KIND, "una DLL" },
        { opt, 0x10b, 2, PE_E_FORMAT, "de 32 bits" },
        { opt + 16, 0, 4, PE_E_RANGE, "sin punto de entrada" },
        { opt + 16, 0x7ffffff0u, 4, PE_E_RANGE, "con el punto de entrada fuera de la imagen" },
        { opt + 56, 0x7fffffffu, 4, PE_E_RANGE, "con una imagen enorme" },
        { opt + 56, 0x1000, 4, PE_E_RANGE, "con una imagen donde no entran sus secciones" },
        { opt + 68, 2, 2, PE_E_KIND, "con interfaz grafica" },
        { opt + 108, 17, 4, PE_E_FORMAT, "con mas directorios que los que existen" },
        { opt + 112 + 8 * 9 + 4, 40, 4, PE_E_KIND, "con TLS" },
        { opt + 112 + 8 * 13 + 4, 32, 4, PE_E_KIND, "con imports demorados" },
        { opt + 112 + 8 * 14 + 4, 72, 4, PE_E_KIND, "de .NET" },
        { opt + 112 + 8 * 5 + 4, 0, 4, PE_E_RELOC, "sin reubicaciones, fuera de su direccion preferida" },
        { opt + 112 + 8, 0x7ffffff0u, 4, PE_E_RANGE, "con los imports fuera de la imagen" },
    };
    uint8_t *copy = malloc(len);
    pe_start_t s;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        memcpy(copy, file, len);
        memcpy(copy + cases[i].at, &cases[i].value, (size_t)cases[i].bytes);
        pe_status_t got = load(copy, len, &s);
        CHECK(got == cases[i].want, cases[i].what);
        if (got != cases[i].want) printf("   dio %d, se esperaba %d\n", got, cases[i].want);
    }
    /* Una función que no está en la lista: se rechaza y se dice cuál. */
    memcpy(copy, file, len);
    for (size_t i = 0; i + 9 < len; i++) {
        if (!memcmp(copy + i, "HeapAlloc", 10)) memcpy(copy + i, "WinExecXX", 10);
    }
    CHECK(load(copy, len, &s) == PE_E_IMPORT && !strcmp(missing + strlen(missing) - 9, "WinExecXX") && strstr(missing, "!"),
          "un import que no esta en la lista congelada se rechaza, y se dice cual es");
    free(copy);
}

/* Cualquier corte y cualquier byte cambiado: que termine y no escriba afuera. */
static void test_hostile(const uint8_t *file, size_t len)
{
    uint8_t *copy = malloc(len);
    pe_start_t s;
    unsigned loaded = 0;
    for (size_t cut = 0; cut < len; cut++) {
        CHECK(load(file, cut, &s) != PE_OK || cut > len - 512, "un archivo cortado no se carga");
    }
    static const uint8_t values[] = { 0x00, 0x01, 0x7f, 0x80, 0xff };
    size_t headers = rd32(file + 0x3c) + 24 + 240 + 40 * 5;
    for (size_t at = 0; at < len; at++) {
        for (unsigned v = 0; v < sizeof values; v++) {
            if (at > headers && v != at % sizeof values) continue;      /* todos los valores en los encabezados; uno en el resto */
            memcpy(copy, file, len);
            copy[at] = values[v];
            loaded += load(copy, len, &s) == PE_OK;
        }
    }
    CHECK(guards_intact(), "con cualquier byte cambiado, nada se escribe fuera de la region");
    CHECK(loaded > 0, "control: hay bytes que se pueden cambiar sin que deje de cargarse");
    free(copy);
}

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (!f) {
        printf("uso: pe_test ARCHIVO.exe\n");
        return 2;
    }
    static uint8_t file[1 << 20];
    size_t len = fread(file, 1, sizeof file, f);
    fclose(f);
    arena = malloc(REGION + 2 * GUARD);
    memset(arena, 0xA5, REGION + 2 * GUARD);
    mem = (pe_mem_t){ arena + GUARD, BASE, REGION };
    test_loads(file, len);
    test_refuses(file, len);
    test_hostile(file, len);
    printf("pe_test: %u comprobaciones, %u fallas (%zu bytes)\n", checks, fails, len);
    return fails ? 1 : 0;
}
