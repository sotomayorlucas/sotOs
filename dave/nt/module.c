/*
 * daVE · ntdll sintetizado · el porque esta en module.h.
 */
#include "module.h"
#include "../nt_table.h"
#include "../nt_syscalls.h"
#include <string.h>

/* ── ALIAS · un nombre mas para una direccion QUE YA EXISTE ───────────
 *
 * No toda exportacion de ntdll es una funcion distinta.  Algunas son DOS
 * NOMBRES DE LA MISMA DIRECCION, y eso no es un detalle interno: es
 * observable.  `GetProcAddress(ntdll,"RtlGetNativeSystemInformation")` y
 * `GetProcAddress(ntdll,"NtQuerySystemInformation")` devuelven el MISMO
 * puntero en Windows, y un binario que los compare lo ve.
 *
 * Comprobado sobre el ntdll de este disco (10.0.26100), leyendo su tabla
 * de exportaciones y no de memoria:
 *
 *   NtQuerySystemInformation        RVA 0x161470
 *   RtlGetNativeSystemInformation   RVA 0x161470   ← la misma
 *
 * Tenerlas como dos cosas distintas era el mismo defecto de siempre —
 * dos registros del mismo hecho — y costaba 251 aserciones de info.c en
 * un solo bucle: el test recorre las 256 clases llamando a las dos y
 * exige que contesten IGUAL.  Con una apuntando a «no implementada» no
 * coincidian en ninguna.
 *
 * En x64 nativo no hay diferencia que modelar: «native» y «emulada» son
 * la misma maquina.  La distincion solo existe bajo WoW64, y cuando el
 * hito 7 la traiga, ESTA es la linea que deja de ser un alias. */
static const struct { const char *name; const char *of; } ALIAS[] = {
    { "RtlGetNativeSystemInformation", "NtQuerySystemInformation" },
};
#define DAVE_N_ALIAS ((uint32_t)(sizeof(ALIAS) / sizeof(ALIAS[0])))

const char *dave_module_alias_of(const char *name)
{
    if (!name) return 0;
    for (uint32_t i = 0; i < DAVE_N_ALIAS; ++i)
        if (!strcmp(ALIAS[i].name, name)) return ALIAS[i].of;
    return 0;
}

static uint32_t g_notimpl_rva;
uint32_t dave_module_notimpl_rva(void) { return g_notimpl_rva; }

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

    /* ── exportaciones con CODIGO DE VERDAD, no stubs de syscall ──────────
     *
     * Hay funciones de ntdll que NO son syscalls: se ejecutan en usuario.  El
     * oraculo pidio la primera (RtlInitUnicodeString, que usa sync.c) y el
     * hallazgo F1 ya habia señalado otras dos (NtGetTickCount,
     * NtQuerySystemTime, que leen KUSER_SHARED_DATA).
     *
     * Exportarlas como stubs de syscall seria inventar una diferencia que un
     * binario puede medir comparando el codigo de ntdll.  Asi que se emiten
     * como lo que son: codigo.
     *
     * RtlInitUnicodeString(dst en rcx, src en rdx)
     *
     *   31 c0              xor  eax,eax
     *   66 89 01           mov  [rcx],ax        Length = 0
     *   66 89 41 02        mov  [rcx+2],ax      MaximumLength = 0
     *   48 89 51 08        mov  [rcx+8],rdx     Buffer = src
     *   48 85 d2           test rdx,rdx
     *   74 18              je   done            (src NULL · longitud 0)
     * loop:
     *   66 83 3c 42 00     cmpw [rdx+rax*2],0
     *   74 05              je   set
     *   48 ff c0           inc  rax
     *   eb f4              jmp  loop
     * set:
     *   01 c0              add  eax,eax         caracteres → BYTES
     *   66 89 01           mov  [rcx],ax        Length
     *   83 c0 02           add  eax,2           + el NUL
     *   66 89 41 02        mov  [rcx+2],ax      MaximumLength
     * done:
     *   c3                 ret
     *
     * El `add eax,eax` es lo que importa: `Length` va en BYTES y no en
     * caracteres.  Confundirlo hace que el nombre se lea a la mitad o al
     * doble, y las dos cosas producen un nombre que «casi» coincide. */
    static const uint8_t RTL_INIT_US[] = {
        0x31,0xC0, 0x66,0x89,0x01, 0x66,0x89,0x41,0x02, 0x48,0x89,0x51,0x08,
        0x48,0x85,0xD2, 0x74,0x18,
        0x66,0x83,0x3C,0x42,0x00, 0x74,0x05, 0x48,0xFF,0xC0, 0xEB,0xF4,
        0x01,0xC0, 0x66,0x89,0x01, 0x83,0xC0,0x02, 0x66,0x89,0x41,0x02,
        0xC3
    };
    /* El stub de «no implementada» · b8 02 00 00 c0 · c3
     *   mov eax, 0xC0000002   (STATUS_NOT_IMPLEMENTED)
     *   ret
     * Es la unica exportacion que NO corresponde a una funcion de Windows: es
     * el destino de las importaciones que el cargador no sabe resolver.  Lleva
     * un nombre que ningun ntdll real exporta, justo para que se note. */
    static const uint8_t NOT_IMPL[] = { 0xB8, 0x02, 0x00, 0x00, 0xC0, 0xC3 };

    /* RtlImageNtHeader(Base en rcx) → PIMAGE_NT_HEADERS, o NULL.
     *
     * No es una syscall: es aritmetica sobre la cabecera de un modulo que YA
     * esta mapeado, y se ejecuta entera en usuario.  Se emite como codigo por
     * el mismo motivo que RtlInitUnicodeString — exportarla como stub de
     * syscall inventaria una diferencia que un binario puede medir.
     *
     * Estaba atada al stub de «no implementada», y eso no fallaba una
     * asercion: devolvia 0xC0000002 en eax, el test lo tomaba por un puntero
     * y leia `nt->OptionalHeader.MajorSubsystemVersion` en 0xC000004A.  La
     * direccion del fault era literalmente esa.  Treinta funciones de prueba
     * detras.
     *
     *   48 85 c9              test rcx,rcx
     *   74 18                 je   fail
     *   66 81 39 4d 5a        cmpw [rcx],0x5A4D      ¿«MZ»?
     *   75 11                 jne  fail
     *   8b 41 3c              mov  eax,[rcx+0x3C]    e_lfanew
     *   48 98                 cdqe                   ← SIGNO, no cero
     *   48 01 c8              add  rax,rcx
     *   81 38 50 45 00 00     cmpl [rax],0x00004550  ¿«PE\0\0»?
     *   75 01                 jne  fail
     *   c3                    ret
     * fail:
     *   31 c0                 xor  eax,eax
     *   c3                    ret
     *
     * El `cdqe` es lo que importa y lo que es facil de perder: `e_lfanew` es
     * un LONG con signo.  Ampliarlo a cero funciona para todo PE sensato y
     * deja de funcionar exactamente cuando alguien pone un e_lfanew negativo
     * a proposito — o sea, en la muestra que uno queria analizar. */
    static const uint8_t RTL_IMAGE_NT_HDR[] = {
        0x48,0x85,0xC9,
        0x74,0x18,
        0x66,0x81,0x39,0x4D,0x5A,
        0x75,0x11,
        0x8B,0x41,0x3C,
        0x48,0x98,
        0x48,0x01,0xC8,
        0x81,0x38,0x50,0x45,0x00,0x00,
        0x75,0x01,
        0xC3,
        0x31,0xC0,
        0xC3
    };

    /* Funciones que EXISTEN en un ntdll real pero NO son syscalls · se
     * ejecutan en usuario.  daVE todavia no las implementa, asi que se
     * exportan apuntando al stub de «no implementada».
     *
     * Exportarlas es MAS fiel que no hacerlo: en Windows `GetProcAddress` las
     * encuentra, asi que devolver NULL seria la divergencia.  Y devolver NULL
     * tenia ademas un coste concreto — info.c llamaba al puntero igual y la
     * corrida moria en la direccion 0, perdiendo las 2770 aserciones que
     * venian detras.
     *
     * Cada nombre esta COMPROBADO contra la tabla de exportaciones del ntdll
     * real de este disco, no escrito de memoria. */
    static const char *const NOT_IMPL_EXPORTS[] = {
        "RtlNtStatusToDosError",
        "LdrProcessRelocationBlock",
        "DbgUiConvertStateChangeStructure",
        "DbgUiGetThreadDebugObject",
        "DbgUiSetThreadDebugObject",
    };
    const uint32_t n_notimpl = (uint32_t)(sizeof(NOT_IMPL_EXPORTS) /
                                          sizeof(NOT_IMPL_EXPORTS[0]));

    const uint32_t n_alias = DAVE_N_ALIAS;

    static const struct { const char *name; const uint8_t *code; uint32_t len; }
    NATIVE[] = {
        { "RtlInitUnicodeString", RTL_INIT_US, (uint32_t)sizeof(RTL_INIT_US) },
        { "RtlImageNtHeader", RTL_IMAGE_NT_HDR, (uint32_t)sizeof(RTL_IMAGE_NT_HDR) },
        { "DaveNotImplemented",   NOT_IMPL,    (uint32_t)sizeof(NOT_IMPL) },
    };
    const uint32_t n_native = (uint32_t)(sizeof(NATIVE) / sizeof(NATIVE[0]));

    uint32_t nat_rva = (text_rva + text_size + 15u) & ~15u;
    uint32_t nat_off[8];
    {
        uint32_t at = nat_rva;
        for (uint32_t i = 0; i < n_native; ++i) {
            if ((size_t)at + NATIVE[i].len > cap) return -5;
            memcpy(img + at, NATIVE[i].code, NATIVE[i].len);
            nat_off[i] = at;
            at = (at + NATIVE[i].len + 15u) & ~15u;
        }
        text_size = at - text_rva;
    }

    /* ── el directorio de exportaciones ───────────────────────────────────
     * IMAGE_EXPORT_DIRECTORY (40 B) · AddressOfFunctions (4*n) ·
     * AddressOfNames (4*n) · AddressOfNameOrdinals (2*n) · los nombres. */
    uint32_t total = n + n_native + n_notimpl + n_alias;
    uint32_t ed = DAVE_MODULE_EDATA_RVA;
    uint32_t afun = ed + 40;
    uint32_t anam = afun + total * 4;
    uint32_t aord = anam + total * 4;
    uint32_t strs = aord + total * 2;
    uint32_t p = strs;

    /* El nombre del modulo va primero · `Name` del directorio lo apunta y
     * GetModuleHandleA/las herramientas lo leen de ahi. */
    uint32_t modname_rva = p;
    static const char MODNAME[] = "ntdll.dll";
    if ((size_t)p + sizeof(MODNAME) > cap) return -5;
    memcpy(img + p, MODNAME, sizeof(MODNAME));
    p += (uint32_t)sizeof(MODNAME);

    /* Las nativas se MEZCLAN en el orden alfabetico, no se pegan al final ·
     * AddressOfNames tiene que salir ordenado ENTERO o la busqueda binaria
     * falla justo en las que se agregaron. */
    static const char *names[512 + 32];
    static uint32_t    rvas[512 + 32];
    for (uint32_t i = 0; i < n; ++i) {
        names[i] = tbl[idx[i]].name;
        rvas[i]  = text_rva + i * DAVE_MODULE_STUB_SIZE;
    }
    for (uint32_t i = 0; i < n_native; ++i) {
        names[n + i] = NATIVE[i].name;
        rvas[n + i]  = nat_off[i];
    }
    /* Todas al MISMO stub · comparten codigo porque comparten respuesta. */
    for (uint32_t i = 0; i < n_notimpl; ++i) {
        names[n + n_native + i] = NOT_IMPL_EXPORTS[i];
        rvas[n + n_native + i]  = nat_off[n_native - 1];
    }
    /* El alias NO copia codigo · busca la RVA que ya se emitio y la repite.
     * Si el nombre apuntado no esta en la tabla se ABORTA la construccion:
     * un alias que resuelve a 0 seria peor que no exportarlo. */
    for (uint32_t i = 0; i < n_alias; ++i) {
        uint32_t k = 0;
        for (; k < n; ++k) if (!strcmp(tbl[idx[k]].name, ALIAS[i].of)) break;
        if (k == n) return -6;
        names[n + n_native + n_notimpl + i] = ALIAS[i].name;
        rvas[n + n_native + n_notimpl + i]  = text_rva + k * DAVE_MODULE_STUB_SIZE;
    }
    for (uint32_t i = 1; i < total; ++i) {
        const char *kn = names[i]; uint32_t kr = rvas[i];
        int j = (int)i - 1;
        while (j >= 0 && strcmp(names[j], kn) > 0)
        { names[j + 1] = names[j]; rvas[j + 1] = rvas[j]; --j; }
        names[j + 1] = kn; rvas[j + 1] = kr;
    }

    for (uint32_t i = 0; i < total; ++i) {
        const char *nm = names[i];
        size_t l = strlen(nm) + 1;
        if ((size_t)p + l > cap) return -5;
        memcpy(img + p, nm, l);
        w32(img + anam + i * 4, p);
        w32(img + afun + i * 4, rvas[i]);
        /* El ordinal que va en AddressOfNameOrdinals es el INDICE dentro de
         * AddressOfFunctions, no el ordinal publico.  Confundirlos hace que
         * GetProcAddress devuelva la funcion de al lado — y eso no falla:
         * ejecuta otra cosa. */
        w16(img + aord + i * 2, (uint16_t)i);
        p += (uint32_t)l;
    }

    w32(img + ed + 12, modname_rva);
    w32(img + ed + 16, 1);          /* Base · el primer ordinal publico */
    w32(img + ed + 20, total);      /* NumberOfFunctions */
    w32(img + ed + 24, total);      /* NumberOfNames */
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

    g_notimpl_rva = nat_off[n_native - 1];
    if (out) {
        out->n_exported = total;
        out->n_stubs = n;
        out->n_native = n_native + n_notimpl + n_alias;
        out->n_no_syscall = skipped;
        out->size = size_of_image;
    }
    return 0;
}
