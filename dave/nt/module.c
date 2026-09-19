/*
 * daVE · ntdll sintetizado · el porque esta en module.h.
 */
#include "module.h"
#include "../nt_table.h"
#include "../nt_syscalls.h"
#include <string.h>

static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

long dave_module_stub_sysno(const uint8_t *img, size_t cap, uint32_t rva)
{
    if (!img || (size_t)rva + 12 > cap) return -1;
    const uint8_t *s = img + rva;
    if (s[0] != 0x4C || s[1] != 0x8B || s[2] != 0xD1) return -1;   /* mov r10,rcx */
    if (s[3] != 0xB8) return -1;                                   /* mov eax,imm32 */
    if (s[8] != 0x0F || s[9] != 0x05) return -1;                   /* syscall */
    if (s[10] != 0xC3) return -1;                                  /* ret */
    return (long)((uint32_t)s[4] | ((uint32_t)s[5] << 8) |
                  ((uint32_t)s[6] << 16) | ((uint32_t)s[7] << 24));
}

int dave_module_build_ntdll(uint8_t *img, size_t cap, uint64_t base,
                            uint32_t build, dave_module_info_t *out)
{
    if (!img || cap < DAVE_MODULE_MIN_SIZE) return -1;
    if (out) memset(out, 0, sizeof(*out));

    const dave_syscall_build_t *b = dave_syscalls_for_build(build);
    if (!b) return -2;                     /* sin tabla de numeros · no se inventa */

    size_t ntab = 0;
    const dave_nt_entry_t *tbl = dave_nt_table(&ntab);
    if (!tbl || ntab == 0) return -3;

    memset(img, 0, cap);

    /* ── que se exporta ───────────────────────────────────────────────────
     * Solo lo que ES syscall en este build · ver la nota de module.h sobre
     * NtGetTickCount y NtQuerySystemTime. */
    static uint16_t idx[512];
    static uint16_t sysno[512];
    uint32_t n = 0, skipped = 0;
    for (size_t i = 0; i < ntab && n < 512; ++i) {
        int found = -1;
        for (size_t k = 0; k < b->n; ++k)
            if (strcmp(b->rows[k].name, tbl[i].name) == 0) { found = (int)b->rows[k].sysno; break; }
        if (found < 0) { skipped++; continue; }
        idx[n] = (uint16_t)i;
        sysno[n] = (uint16_t)found;
        n++;
    }
    if (n == 0) return -4;

    /* Orden alfabetico · AddressOfNames lo exige (busqueda binaria). */
    for (uint32_t i = 1; i < n; ++i) {
        uint16_t ki = idx[i], ks = sysno[i];
        int j = (int)i - 1;
        while (j >= 0 && strcmp(tbl[idx[j]].name, tbl[ki].name) > 0) {
            idx[j + 1] = idx[j]; sysno[j + 1] = sysno[j]; --j;
        }
        idx[j + 1] = ki; sysno[j + 1] = ks;
    }

    /* ── los stubs ────────────────────────────────────────────────────────*/
    uint32_t text_rva = DAVE_MODULE_TEXT_RVA;
    uint32_t text_size = n * DAVE_MODULE_STUB_SIZE;
    if ((size_t)text_rva + text_size > cap) return -5;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t *s = img + text_rva + i * DAVE_MODULE_STUB_SIZE;
        s[0] = 0x4C; s[1] = 0x8B; s[2] = 0xD1;          /* mov r10, rcx */
        s[3] = 0xB8; w32(s + 4, sysno[i]);              /* mov eax, N    */
        s[8] = 0x0F; s[9] = 0x05;                        /* syscall      */
        s[10] = 0xC3;                                    /* ret          */
        /* El relleno hasta 16 es 0xCC (int3) y no 0x00 · caer en el relleno
         * por un salto mal calculado tiene que PARAR, no ejecutar `add
         * [rax],al` y seguir corrompiendo. */
        for (int k = 11; k < DAVE_MODULE_STUB_SIZE; ++k) s[k] = 0xCC;
    }

    /* ── el directorio de exportaciones ───────────────────────────────────
     * IMAGE_EXPORT_DIRECTORY (40 B) · AddressOfFunctions (4*n) ·
     * AddressOfNames (4*n) · AddressOfNameOrdinals (2*n) · los nombres. */
    uint32_t ed = DAVE_MODULE_EDATA_RVA;
    uint32_t afun = ed + 40;
    uint32_t anam = afun + n * 4;
    uint32_t aord = anam + n * 4;
    uint32_t strs = aord + n * 2;
    uint32_t p = strs;

    /* El nombre del modulo va primero · `Name` del directorio lo apunta y
     * GetModuleHandleA/las herramientas lo leen de ahi. */
    uint32_t modname_rva = p;
    static const char MODNAME[] = "ntdll.dll";
    if ((size_t)p + sizeof(MODNAME) > cap) return -5;
    memcpy(img + p, MODNAME, sizeof(MODNAME));
    p += (uint32_t)sizeof(MODNAME);

    for (uint32_t i = 0; i < n; ++i) {
        const char *nm = tbl[idx[i]].name;
        size_t l = strlen(nm) + 1;
        if ((size_t)p + l > cap) return -5;
        memcpy(img + p, nm, l);
        w32(img + anam + i * 4, p);
        w32(img + afun + i * 4, text_rva + i * DAVE_MODULE_STUB_SIZE);
        /* El ordinal que va en AddressOfNameOrdinals es el INDICE dentro de
         * AddressOfFunctions, no el ordinal publico.  Confundirlos hace que
         * GetProcAddress devuelva la funcion de al lado — y eso no falla:
         * ejecuta otra cosa. */
        w16(img + aord + i * 2, (uint16_t)i);
        p += (uint32_t)l;
    }

    w32(img + ed + 12, modname_rva);
    w32(img + ed + 16, 1);          /* Base · el primer ordinal publico */
    w32(img + ed + 20, n);          /* NumberOfFunctions */
    w32(img + ed + 24, n);          /* NumberOfNames */
    w32(img + ed + 28, afun);
    w32(img + ed + 32, anam);
    w32(img + ed + 36, aord);

    uint32_t size_of_image = (p + 0xFFFu) & ~0xFFFu;
    if (size_of_image > cap) return -5;

    /* ── las cabeceras ────────────────────────────────────────────────────*/
    img[0] = 'M'; img[1] = 'Z';
    w32(img + 0x3C, 0x80);
    uint8_t *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    w16(pe + 4, 0x8664);            /* Machine */
    w16(pe + 6, 2);                 /* NumberOfSections · .text y .edata */
    w16(pe + 20, 240);              /* SizeOfOptionalHeader */
    w16(pe + 22, 0x2022);           /* DLL | EXECUTABLE | LARGE_ADDRESS */
    uint8_t *opt = pe + 24;
    w16(opt, 0x020B);               /* PE32+ */
    w32(opt + 16, 0);               /* AddressOfEntryPoint · un ntdll sintetico
                                     * no tiene DllMain: no hay nada que correr
                                     * y poner una direccion falsa seria invitar
                                     * al cargador a saltar a ella. */
    w64(opt + 24, base);
    w32(opt + 32, 0x1000);          /* SectionAlignment */
    w32(opt + 36, 0x200);           /* FileAlignment */
    w16(opt + 40, 10);              /* MajorOperatingSystemVersion */
    w32(opt + 56, size_of_image);
    w32(opt + 60, 0x400);           /* SizeOfHeaders */
    w16(opt + 68, 3);
    w32(opt + 108, 16);             /* NumberOfRvaAndSizes */
    w32(opt + 112, ed);             /* DataDirectory[0] · EXPORT */
    w32(opt + 116, p - ed);

    uint8_t *sec = opt + 240;
    memcpy(sec, ".text\0\0\0", 8);
    w32(sec + 8, text_size);
    w32(sec + 12, text_rva);
    w32(sec + 16, text_size);
    w32(sec + 20, text_rva);
    w32(sec + 36, 0x60000020);      /* CODE | EXECUTE | READ */
    sec += 40;
    memcpy(sec, ".edata\0\0", 8);
    w32(sec + 8, p - ed);
    w32(sec + 12, ed);
    w32(sec + 16, p - ed);
    w32(sec + 20, ed);
    w32(sec + 36, 0x40000040);      /* INITIALIZED_DATA | READ */

    if (out) {
        out->n_exported = n;
        out->n_no_syscall = skipped;
        out->size = size_of_image;
    }
    return 0;
}
