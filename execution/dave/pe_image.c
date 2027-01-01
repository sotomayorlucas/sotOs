/* SPDX-License-Identifier: MIT */
#include <stdbool.h>
#include <string.h>
#include "pe_image.h"
#include "dave_api.h"

#define PAGE 4096ull
#define STACK_BYTES 0x40000ull
#define MACHINE_ARM64 0xAA64u
#define MAGIC_PE32PLUS 0x20Bu
#define FILE_EXECUTABLE 0x0002u
#define FILE_DLL 0x2000u
#define SUBSYSTEM_CONSOLE 3u
#define DIRECTORIES 16u
#define RELOC_BLOCKS_MAX 64u
#define DLLS_MAX 8u
enum { DIR_IMPORT = 1, DIR_BASERELOC = 5, DIR_TLS = 9, DIR_DELAY_IMPORT = 13, DIR_CLR = 14 };
enum { RELOC_ABSOLUTE = 0, RELOC_DIR64 = 10 };

/* Posiciones en el encabezado opcional de PE32+ (documentación del formato PE de Microsoft). */
enum { OPT_MAGIC = 0, OPT_ENTRY = 16, OPT_IMAGE_BASE = 24, OPT_SECTION_ALIGN = 32, OPT_SIZE_OF_IMAGE = 56, OPT_SIZE_OF_HEADERS = 60,
       OPT_SUBSYSTEM = 68, OPT_NUMBER_OF_DIRS = 108, OPT_DIRS = 112 };
enum { SEC_VSIZE = 8, SEC_VADDR = 12, SEC_RAW_SIZE = 16, SEC_RAW_AT = 20, SEC_BYTES = 40 };

static const struct { const char *lib, *name; } api[DAVE_API_COUNT] = {
#define X(lib, name) { #lib ".dll", #name },
    DAVE_API_LIST(X)
#undef X
};

typedef struct image {
    uint8_t *base;              /* la imagen ya copiada, en la región */
    uint32_t size;              /* SizeOfImage */
    uint64_t preferred;         /* ImageBase */
    uint32_t dir_at[DIRECTORIES], dir_size[DIRECTORIES];
} image_t;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) | ((uint32_t)rd16(p + 2) << 16); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* Un rango de la imagen cargada, o NULL si no está entero adentro. */
static uint8_t *in_image(const image_t *im, uint64_t rva, uint64_t len)
{
    if (rva > im->size || len > im->size - rva) return NULL;
    return im->base + rva;
}

/* El texto terminado en NUL en `rva`, o NULL si no termina dentro de la imagen en `max` bytes. */
static const char *text_at(const image_t *im, uint64_t rva, uint32_t max)
{
    for (uint32_t n = 0; n < max; n++) {
        const uint8_t *c = in_image(im, rva + n, 1);
        if (!c) return NULL;
        if (*c == 0) return (const char *)in_image(im, rva, n + 1);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Encabezados y secciones                                             */
/* ------------------------------------------------------------------ */

static pe_status_t check_headers(const uint8_t *file, size_t len, const uint8_t **opt, uint32_t *opt_size, uint32_t *nsections)
{
    if (len < 64 || file[0] != 'M' || file[1] != 'Z') return PE_E_FORMAT;
    uint32_t at = rd32(file + 0x3c);
    if (at > len || len - at < 24 || memcmp(file + at, "PE\0\0", 4)) return PE_E_FORMAT;
    const uint8_t *coff = file + at + 4;
    *nsections = rd16(coff + 2);
    *opt_size = rd16(coff + 16);
    *opt = coff + 20;
    if (len - at - 24 < *opt_size || *opt_size < OPT_DIRS || rd16(*opt + OPT_MAGIC) != MAGIC_PE32PLUS) return PE_E_FORMAT;
    if (rd16(coff) != MACHINE_ARM64) return PE_E_MACHINE;
    uint16_t characteristics = rd16(coff + 18);
    if (!(characteristics & FILE_EXECUTABLE)) return PE_E_FORMAT;
    if ((characteristics & FILE_DLL) || rd16(*opt + OPT_SUBSYSTEM) != SUBSYSTEM_CONSOLE) return PE_E_KIND;
    if (*nsections == 0 || *nsections > PE_SECTIONS_MAX) return PE_E_FORMAT;
    if (len - at - 24 - *opt_size < (uint64_t)*nsections * SEC_BYTES) return PE_E_FORMAT;
    return PE_OK;
}

static pe_status_t read_directories(const uint8_t *opt, uint32_t opt_size, image_t *im)
{
    uint32_t count = rd32(opt + OPT_NUMBER_OF_DIRS);
    if (count > DIRECTORIES || opt_size - OPT_DIRS < count * 8) return PE_E_FORMAT;
    for (uint32_t i = 0; i < DIRECTORIES; i++) {
        im->dir_at[i] = i < count ? rd32(opt + OPT_DIRS + 8 * i) : 0;
        im->dir_size[i] = i < count ? rd32(opt + OPT_DIRS + 8 * i + 4) : 0;
    }
    if (im->dir_size[DIR_TLS] || im->dir_size[DIR_DELAY_IMPORT] || im->dir_size[DIR_CLR]) return PE_E_KIND;
    return PE_OK;
}

static pe_status_t copy_sections(const uint8_t *file, size_t len, const uint8_t *table, uint32_t nsections, const image_t *im)
{
    for (uint32_t i = 0; i < nsections; i++) {
        const uint8_t *s = table + i * SEC_BYTES;
        uint32_t vsize = rd32(s + SEC_VSIZE), raw_size = rd32(s + SEC_RAW_SIZE), raw_at = rd32(s + SEC_RAW_AT);
        /* En el archivo una sección puede ser más larga que en memoria (relleno) o más corta (ceros). */
        uint32_t copy = raw_size < vsize ? raw_size : vsize;
        uint8_t *dst = in_image(im, rd32(s + SEC_VADDR), vsize);
        if (!dst) return PE_E_RANGE;
        if (raw_at > len || copy > len - raw_at) return PE_E_FORMAT;
        memcpy(dst, file + raw_at, copy);
    }
    return PE_OK;
}

/* ------------------------------------------------------------------ */
/* Reubicaciones                                                       */
/* ------------------------------------------------------------------ */

static pe_status_t relocate(const image_t *im, uint64_t delta)
{
    uint32_t at = im->dir_at[DIR_BASERELOC], left = im->dir_size[DIR_BASERELOC];
    if (delta == 0) return PE_OK;
    if (left == 0) return PE_E_RELOC;                   /* no se puede mover y no está donde quiere */
    for (uint32_t blocks = 0; left >= 8; blocks++) {
        const uint8_t *b = in_image(im, at, 8);
        if (!b || blocks == RELOC_BLOCKS_MAX) return PE_E_RANGE;
        uint32_t page = rd32(b), size = rd32(b + 4);
        if (size < 8 || size > left || size > PAGE || (size & 1)) return PE_E_FORMAT;
        const uint8_t *entries = in_image(im, (uint64_t)at + 8, size - 8);
        if (!entries) return PE_E_RANGE;
        for (uint32_t i = 0; i < (size - 8) / 2; i++) {
            uint16_t e = rd16(entries + 2 * i);
            if ((e >> 12) == RELOC_ABSOLUTE) continue;  /* relleno */
            if ((e >> 12) != RELOC_DIR64) return PE_E_RELOC;
            uint8_t *target = in_image(im, (uint64_t)page + (e & 0xfff), 8);
            if (!target) return PE_E_RANGE;
            wr64(target, rd64(target) + delta);
        }
        at += size;
        left -= size;
    }
    return PE_OK;
}

/* ------------------------------------------------------------------ */
/* Imports                                                             */
/* ------------------------------------------------------------------ */

static bool same_library(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
        if (c != *b) return false;
    }
    return !*a && !*b;
}

static int find_api(const char *lib, const char *name)
{
    for (int i = 0; i < DAVE_API_COUNT; i++) {
        if (same_library(lib, api[i].lib) && !strcmp(name, api[i].name)) return i;
    }
    return -1;
}

static void note_missing(char *missing, const char *lib, const char *name)
{
    uint32_t n = 0;
    for (const char *s = lib; *s && n < PE_MISSING_MAX / 2; s++) missing[n++] = *s;
    missing[n++] = '!';
    for (const char *s = name; *s && n < PE_MISSING_MAX - 1; s++) missing[n++] = *s;
    missing[n] = 0;
}

/* Las funciones que se importan de una biblioteca: cada entrada de la IAT pasa a ser la
 * dirección del trampolín de la suya. `*total` las cuenta entre todas las bibliotecas. */
static pe_status_t bind_library(const image_t *im, const char *lib, uint32_t names, uint32_t iat, uint64_t trampolines, uint32_t *total,
                                char *missing)
{
    for (uint64_t i = 0;; i++) {
        const uint8_t *entry = in_image(im, names + 8 * i, 8);
        uint8_t *slot = in_image(im, iat + 8 * i, 8);
        if (!entry || !slot) return PE_E_RANGE;
        uint64_t v = rd64(entry);
        if (v == 0) return PE_OK;
        if ((*total)++ == PE_IMPORTS_MAX) return PE_E_RANGE;
        const char *name = v >> 63 ? NULL : text_at(im, (v & 0x7fffffff) + 2, PE_MISSING_MAX);     /* +2: el hint */
        if (!name) {
            note_missing(missing, lib, v >> 63 ? "(por ordinal)" : "(nombre ilegible)");
            return PE_E_IMPORT;
        }
        int n = find_api(lib, name);
        if (n < 0) {
            note_missing(missing, lib, name);
            return PE_E_IMPORT;
        }
        wr64(slot, trampolines + (uint64_t)n * PE_TRAMPOLINE_BYTES);
    }
}

static pe_status_t bind_imports(const image_t *im, uint64_t trampolines, char *missing)
{
    uint32_t total = 0;
    if (im->dir_size[DIR_IMPORT] == 0) return PE_OK;
    for (uint32_t i = 0; i <= DLLS_MAX; i++) {
        const uint8_t *d = in_image(im, (uint64_t)im->dir_at[DIR_IMPORT] + 20 * i, 20);
        if (!d) return PE_E_RANGE;
        uint32_t names = rd32(d), lib_at = rd32(d + 12), iat = rd32(d + 16);
        if (lib_at == 0 && iat == 0) return PE_OK;      /* el descriptor vacío del final */
        const char *lib = text_at(im, lib_at, 32);
        if (!lib) return PE_E_RANGE;
        pe_status_t st = bind_library(im, lib, names ? names : iat, iat, trampolines, &total, missing);
        if (st != PE_OK) return st;
    }
    return PE_E_RANGE;                                  /* más bibliotecas que las que puede haber */
}

static void write_trampolines(uint8_t *page)
{
    for (uint32_t n = 0; n < DAVE_API_COUNT; n++) {
        uint8_t *t = page + n * PE_TRAMPOLINE_BYTES;
        wr32(t, 0x52800010u | (n << 5));                /* movz w16, #n */
        wr32(t + 4, 0xD2800027u);                       /* movz x7, #1 */
        wr32(t + 8, 0xD4000001u);                       /* svc  #0 */
        wr32(t + 12, 0xD65F03C0u);                      /* ret */
    }
}
_Static_assert(DAVE_API_COUNT * PE_TRAMPOLINE_BYTES <= PAGE, "los trampolines entran en una pagina");

pe_status_t pe_load(const pe_mem_t *m, const uint8_t *file, size_t len, pe_start_t *out, char missing[PE_MISSING_MAX])
{
    const uint8_t *opt;
    uint32_t opt_size, nsections;
    image_t im = { 0 };
    missing[0] = 0;
    pe_status_t st = check_headers(file, len, &opt, &opt_size, &nsections);
    if (st == PE_OK) st = read_directories(opt, opt_size, &im);
    if (st != PE_OK) return st;

    im.size = rd32(opt + OPT_SIZE_OF_IMAGE);
    im.preferred = rd64(opt + OPT_IMAGE_BASE);
    uint32_t headers = rd32(opt + OPT_SIZE_OF_HEADERS), entry = rd32(opt + OPT_ENTRY);
    uint64_t image_end = (im.size + PAGE - 1) & ~(PAGE - 1);
    if (im.size == 0 || im.size > PE_IMAGE_MAX || image_end + PAGE + PE_ARGS_BYTES + 2 * STACK_BYTES > m->size) return PE_E_RANGE;
    if (headers > len || headers > im.size || entry == 0 || entry > im.size - 4 || (entry & 3)) return PE_E_RANGE;

    memset(m->host, 0, m->size);                        /* un arranque no hereda nada del anterior */
    im.base = m->host;
    memcpy(im.base, file, headers);
    st = copy_sections(file, len, opt + opt_size, nsections, &im);
    if (st == PE_OK) st = relocate(&im, m->guest_base - im.preferred);
    if (st == PE_OK) st = bind_imports(&im, m->guest_base + image_end, missing);
    if (st != PE_OK) return st;
    write_trampolines(m->host + image_end);

    out->entry = m->guest_base + entry;
    out->trampolines = m->guest_base + image_end;
    out->args = out->trampolines + PAGE;
    out->heap = out->args + PE_ARGS_BYTES;
    out->heap_end = m->guest_base + m->size - STACK_BYTES;
    out->sp = m->guest_base + m->size - 64;             /* alineada a 16, con el espacio de cortesía de la convención */
    return PE_OK;
}
