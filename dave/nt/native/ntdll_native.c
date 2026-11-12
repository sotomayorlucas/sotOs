/*
 * daVE · EL TROZO DE ntdll QUE SE COMPILA.
 *
 * POR QUE EXISTE ESTE ARCHIVO
 *
 * Un ntdll real exporta cientos de funciones que NO son syscalls: se ejecutan
 * enteras en usuario.  daVE las venia emitiendo ESCRIBIENDO CODIGO MAQUINA A
 * MANO, byte a byte, en dave/nt/module.c.  Eso alcanzo para dos
 * —RtlInitUnicodeString y RtlImageNtHeader, las dos con su prueba de
 * mutacion— y no escala: `reg.c` del oraculo se detiene en su primera linea
 * pidiendo RtlCreateUnicodeStringFromAsciiz, y detras vienen
 * RtlQueryRegistryValues, RtlNtStatusToDosError y el resto.
 *
 * Asi que se compila.  El arbol ya tiene la cadena —mingw-w64 bajo wine, la
 * misma con la que se compilan los binarios del oraculo— y el resultado es un
 * blob plano que module.c coloca en una RVA fija de la imagen sintetizada.
 *
 * COMO LLAMA A LAS SYSCALLS · LA TABLA, NO UNA DIRECCION FIJA
 *
 * Lo que este codigo necesita del nucleo (pedir memoria, sobre todo) NO se
 * resuelve cableando la direccion del stub: el orden de los stubs depende del
 * orden alfabetico de la tabla de exportaciones, y cablearlo ataria este
 * archivo a un detalle que cambia solo.
 *
 * En su lugar hay una TABLA DE IMPORTACIONES propia —`dave_native_imports`—
 * al principio de los datos, en un offset conocido.  module.c la rellena con
 * las direcciones de los stubs que acaba de emitir, y este codigo llama a
 * traves de ella.  Es una IAT hecha a mano, de siete entradas, y su contrato
 * esta en un solo sitio: el enum de abajo.
 *
 * SIN libc
 *
 * Se compila con -nostdlib.  No hay memcpy del sistema ni nada parecido; lo
 * que haga falta esta aqui y es aburrido a proposito.
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef long long          s64;
typedef int                s32;
typedef signed char s8;
typedef int                NTSTATUS;

#define STATUS_SUCCESS            0x00000000
#define STATUS_NO_MEMORY          0xC0000017
#define STATUS_INVALID_PARAMETER  0xC000000D
#define STATUS_INVALID_PARAMETER_3 ((NTSTATUS)0xC00000F1u)
#define STATUS_INVALID_PARAMETER_2 ((NTSTATUS)0xC00000F0u)
#define STATUS_NAME_TOO_LONG       ((NTSTATUS)0xC0000106u)
#define STATUS_BUFFER_TOO_SMALL   0xC0000023
#define STATUS_BUFFER_OVERFLOW    0x80000005
#define STATUS_TIMEOUT            0x00000102
#define STATUS_ACCESS_VIOLATION   0xC0000005

#define MEM_COMMIT_RESERVE  0x3000
#define PAGE_READWRITE      0x04

typedef struct { u16 Length, MaximumLength; u8 *Buffer; } ANSI_STRING;
typedef struct { u16 Length, MaximumLength; u16 *Buffer; } UNICODE_STRING;

/* ── MAYUSCULAS Y MINUSCULAS DE UNICODE · UN DATO, NO UN ALGORITMO ────────
 *
 * La tabla es la de NT en el formato de `l_intl.nls` (la genera tools/dave-gen-casemap.py): tres niveles que
 * devuelven un DELTA.  Hasta que existio, `RtlUpcaseUnicodeChar` sabia ASCII y la mitad de Latin-1, y todo
 * lo que compara nombres sin distinguir mayusculas —archivos, claves, objetos con nombre, mutex— se
 * equivocaba fuera de ASCII.  NT compara SUBIENDO a mayuscula, no bajando: comparar «_» con «a» da otro
 * signo segun el sentido del pliegue (0x5F < 0x61, pero 0x5F > 0x41). */
#include "casemap.h"
static u16 dn_casemap(u32 base, u16 c)
{
    const unsigned short *t = dn_casetable + base;
    return (u16)(c + t[t[t[c >> 8] + ((c >> 4) & 15)] + (c & 15)]);
}
static u16 dn_upcase(u16 c)   { return dn_casemap(2u, c); }
static u16 dn_downcase(u16 c) { return dn_casemap(2u + dn_casetable[1], c); }

/* ── LA PAGINA DE CODIGOS ANSI: WINDOWS-1252 ──────────────────────────────
 *
 * La ANSI de un Windows en ingles o en español es la 1252, NO Latin-1: los bytes 0x80..0x9F son «€ ‚ ƒ „ … † ‡ ˆ ‰ Š ‹ Œ Ž ‘ ’ “ ” • – — ˜ ™ š › œ ž Ÿ» y no controles C1.  daVE los convertia como Latin-1 en un lado y
 * como «?» en otro; una nota de rescate con «€» (0x80) salia como un caracter de control.  Los datos salen de
 * tools/dave-gen-ctype.py.  Lo que queda sin tabla y dicho: la pagina OEM (437 en un Windows en ingles) es la
 * misma que la ANSI aca, y las demas paginas (DBCS, UTF-8 como ANSI) no existen. */
#include "ctype_nt.h"
static u16 dn_acp_to_wc(u8 b) { return (b >= 0x80 && b < 0xA0) ? dn_cp1252[b - 0x80] : (u16)b; }
/* 1 y el byte si el caracter existe en la 1252; 0 si no (quien llama pone «?») */
static int dn_wc_to_acp(u16 wc, u8 *out)
{
    if (wc < 0x80 || (wc >= 0xA0 && wc < 0x100)) { *out = (u8)wc; return 1; }
    for (u32 i = 0; i < 32; ++i)
        if (dn_cp1252[i] == wc) { *out = (u8)(0x80 + i); return 1; }
    return 0;
}
static u8 dn_acp_char(u16 wc) { u8 b; return dn_wc_to_acp(wc, &b) ? b : (u8)'?'; }

/* ── LA TABLA · el contrato con module.c ─────────────────────────────────
 *
 * El ORDEN es el contrato.  module.c rellena estas entradas por indice, asi
 * que agregar una en el medio las corre todas — por eso se agregan AL FINAL y
 * por eso el nombre de cada una esta escrito al lado del indice. */
enum {
    DN_IMP_AllocVM = 0,     /* NtAllocateVirtualMemory */
    DN_IMP_FreeVM,          /* NtFreeVirtualMemory     */
    DN_IMP_OpenKey,         /* NtOpenKey               */
    DN_IMP_CreateKey,       /* NtCreateKey             */
    DN_IMP_Continue_,       /* NtContinue              */
    DN_IMP_RaiseException_, /* NtRaiseException        */
    /* AL FINAL · las cuatro que necesita `RtlQueryRegistryValues`.  Ponerlas
     * junto a las otras dos del registro habria sido mas prolijo de leer y
     * habria corrido TODOS los indices de abajo, que es justo lo que el
     * comentario de arriba prohibe. */
    DN_IMP_QueryValueKey,   /* NtQueryValueKey         */
    DN_IMP_SetValueKey,     /* NtSetValueKey           */
    DN_IMP_DeleteValueKey,  /* NtDeleteValueKey        */
    DN_IMP_Close,           /* NtClose                 */
    DN_IMP_EnumValueKey,    /* NtEnumerateValueKey     */
    DN_IMP_Delay,           /* NtDelayExecution        */
    DN_IMP_CreateThread,    /* NtCreateThreadEx        */
    DN_IMP_QueryThread,     /* NtQueryInformationThread */
    DN_IMP_TerminateThread, /* NtTerminateThread       */
    DN_IMP_TerminateProcess,/* NtTerminateProcess      */
    DN_IMP_QueryPerf,       /* NtQueryPerformanceCounter */
    DN_IMP_InitNls,         /* NtInitializeNlsFiles    */
    DN_IMP_OpenFile,        /* NtOpenFile              */
    DN_IMP_ReadFile,        /* NtReadFile              */
    DN_IMP_QueryInfoFile,   /* NtQueryInformationFile  */
    DN_IMP_QuerySysInfo,    /* NtQuerySystemInformation */
    DN_IMP_QueryAttr,       /* NtQueryAttributesFile   */
    DN_IMP_CreateSem,       /* NtCreateSemaphore       */
    DN_IMP_ReleaseSem,      /* NtReleaseSemaphore      */
    DN_IMP_CreateEvent,     /* NtCreateEvent           */
    DN_IMP_SetEvent,        /* NtSetEvent              */
    DN_IMP_Wait1,           /* NtWaitForSingleObject   */
    DN_IMP_WaitN,           /* NtWaitForMultipleObjects */
    DN_IMP_ReleaseMutant,   /* NtReleaseMutant         */
    DN_IMP_OpenProcTok,     /* NtOpenProcessToken      */
    DN_IMP_QueryTok,        /* NtQueryInformationToken */
    DN_IMP_DupTok,          /* NtDuplicateToken        */
    DN_IMP_SetInfoThr,      /* NtSetInformationThread  */
    DN_IMP_MkDbg,           /* NtCreateDebugObject     */
    DN_IMP_DbgActive,       /* NtDebugActiveProcess    */
    DN_IMP_DbgWait,         /* NtWaitForDebugEvent     */
    DN_IMP_DbgCont,         /* NtDebugContinue         */
    DN_IMP_DbgRemove,       /* NtRemoveProcessDebug    */
    DN_IMP_COUNT
};

/* Vive en .data y module.c la escribe.  `volatile` porque quien la rellena es
 * otro: sin eso el compilador puede probar que siempre es cero y borrar las
 * llamadas enteras. */
__attribute__((section(".dndata"), used))
volatile void *dave_native_imports[DN_IMP_COUNT];

typedef NTSTATUS (__attribute__((ms_abi)) *alloc_fn)(void *, void **, u64,
                                                     u64 *, u32, u32);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_vmfree_fn)(void *, void **, u64 *, u32);

/* ── EL MONTON ────────────────────────────────────────────────────────────
 *
 * Antes era un bump de 256 KiB que NO liberaba: «una caja daVE corre un binario y muere».  Falso para lo que mas importa —una muestra que se queda un rato
 * en un bucle, y mas aun si es de la que reservan y liberan cadenas— porque a las ~3000 conversiones de ruta (cada una reserva su `UNICODE_STRING`, y quien la
 * llama la devuelve con RtlFreeUnicodeString) la caja se quedaba sin monton y empezaba a devolver STATUS_NO_MEMORY.
 *
 * Ahora es un asignador de listas libres por clase de tamaño (potencias de dos desde 32 B), con una cabecera de 16 bytes por bloque que guarda el tamaño
 * pedido —asi RtlSizeHeap y RtlReAllocateHeap saben cuanto hay—, trozos de 1 MiB pedidos a NtAllocateVirtualMemory segun hacen falta, y bloques grandes
 * (> 64 KiB) que se piden y se devuelven enteros.  Un cerrojo de giro serializa las listas: los hilos de una caja comparten monton.
 *
 * Lo que NO hace, dicho: no junta bloques contiguos (una carga que reserve mucho de un tamaño y despues otro mayor deja el primero en su lista), no mira
 * dobles liberaciones salvo la marca de la cabecera, y `heap` se sigue ignorando (hay UN monton). */
#define DN_HDR       16u
#define DN_CHUNK     (1024u * 1024u)
#define DN_NCLS      12u                          /* 32 B ... 64 KiB */
#define DN_BIGMIN    (65536u - DN_HDR)
#define DN_MAXCHUNK  256u
#define DN_MAXBIG    256u
#define DN_HMAGIC    0x4D484E44u                  /* «DNHM» */
#define DN_HFREE     0x45454652u
#define DN_HEAP0_HDR 0x300u                          /* la cabecera de monton de NT al principio del primer trozo */

typedef struct { u32 magic; u32 cls; u64 size; } dn_hdr;
static u8 *dn_cur, *dn_end;
static void *dn_flist[DN_NCLS];
static struct { u8 *base; u64 size; u64 used; } dn_chunks[DN_MAXCHUNK], dn_bigs[DN_MAXBIG];   /* used: hasta donde se corto un trozo viejo (HeapWalk) */
static u32 dn_nchunks, dn_nbigs;
static volatile int dn_hlock;

static void dn_hacq(void) { while (__atomic_exchange_n(&dn_hlock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause(); }
static void dn_hrel(void) { __atomic_store_n(&dn_hlock, 0, __ATOMIC_RELEASE); }

static void *dn_vm(u64 bytes)
{
    alloc_fn f = (alloc_fn)dave_native_imports[DN_IMP_AllocVM];
    if (!f) return 0;
    void *base = 0; u64 size = bytes;
    if (f((void *)(s64)-1, &base, 0, &size, MEM_COMMIT_RESERVE, PAGE_READWRITE) != STATUS_SUCCESS) return 0;
    return base;
}

/* LOS PARAMETROS DEL PROCESO NACEN FUERA DEL MONTON Y SE ADOPTAN · env.c:515-544 mide que `PEB->ProcessParameters` y su `Environment`
 * son bloques del monton del proceso (HeapSize los contesta, AllocationSize == Size == HeapSize, EnvironmentSize == HeapSize del entorno,
 * y el entorno es un bloque APARTE), y lo mide ANTES de que el programa pida nada.  En NT los pone ahi LdrpInitializeProcess; aqui el
 * bloque lo arma el espacio de la caja antes de que corra nada (dave/nt/peb.c) y la adopcion la hace LdrInitializeThunk, por donde entra el
 * hilo inicial (mas abajo).  El bloque original queda mapeado y valido —un programa que haya guardado un puntero a el sigue leyendo lo
 * mismo.  No se adopta desde dn_alloc: eso obligaria a leer el TEB en cada primer monton, y los unit del host que no arman TEB morian. */
static void dn_params_adopt(void);
static int dn_adopted;

static void *dn_alloc(u64 n)
{
    u64 need = n + DN_HDR;
    if (need < n) return 0;
    dn_hdr *h;
    if (n > DN_BIGMIN) {                           /* grande: un bloque propio */
        u64 sz = (need + 4095u) & ~(u64)4095u;
        dn_hacq();
        if (dn_nbigs >= DN_MAXBIG) { dn_hrel(); return 0; }
        dn_hrel();
        u8 *base = (u8 *)dn_vm(sz);
        if (!base) return 0;
        dn_hacq();
        if (dn_nbigs >= DN_MAXBIG) { dn_hrel(); return 0; }
        dn_bigs[dn_nbigs].base = base; dn_bigs[dn_nbigs].size = sz; ++dn_nbigs;
        dn_hrel();
        h = (dn_hdr *)base; h->magic = DN_HMAGIC; h->cls = 0xFF; h->size = n;
        return base + DN_HDR;
    }
    u32 cls = 0; u64 bs = 32;
    while (bs < need) { bs <<= 1; ++cls; }
    dn_hacq();
    u8 *blk = (u8 *)dn_flist[cls];
    if (blk) { dn_flist[cls] = *(void **)(blk + DN_HDR); dn_hrel(); }
    else {
        if (!dn_cur || (u64)(dn_end - dn_cur) < bs) {
            dn_hrel();
            u8 *c = (u8 *)dn_vm(DN_CHUNK);
            if (!c) return 0;
            dn_hacq();
            if (dn_nchunks >= DN_MAXCHUNK) { dn_hrel(); return 0; }
            if (dn_nchunks) dn_chunks[dn_nchunks - 1].used = (u64)(dn_cur - dn_chunks[dn_nchunks - 1].base);
            dn_chunks[dn_nchunks].base = c; dn_chunks[dn_nchunks].size = DN_CHUNK; dn_chunks[dn_nchunks].used = 0; ++dn_nchunks;
            dn_cur = c; dn_end = c + DN_CHUNK;           /* lo que quedaba del trozo anterior se pierde */
            /* EL PRIMER TROZO ES EL HANDLE DEL MONTON DEL PROCESO (PEB->ProcessHeap) y empieza con la cabecera de un monton de NT: la
             * firma de segmento (+0x10), Flags = HEAP_GROWABLE (+0x70) y ForceFlags = 0 (+0x74).  La deteccion de depurador «por las
             * banderas del monton» lee esos dos campos (bajo depurador valen 0x40000062 / 0x40000060); antes leia bloques del
             * asignador (medido: Flags=0x30002e).  Los bloques empiezan despues. */
            if (dn_nchunks == 1) {
                for (u32 k = 0; k < DN_HEAP0_HDR; ++k) c[k] = 0;
                *(u32 *)(c + 0x10) = 0xFFEEFFEEu;
                *(u32 *)(c + 0x70) = 0x00000002u;
                *(u32 *)(c + 0x74) = 0;
                dn_cur = c + DN_HEAP0_HDR;
            }
        }
        blk = dn_cur; dn_cur += bs;
        dn_hrel();
    }
    h = (dn_hdr *)blk; h->magic = DN_HMAGIC; h->cls = cls; h->size = n;
    return blk + DN_HDR;
}

/* ¿Es un bloque nuestro? · por rango, SIN leer la cabecera de un puntero cualquiera (que podria no ser legible). */
static dn_hdr *dn_hdr_of(void *p)
{
    u8 *q = (u8 *)p;
    if (!q || ((u64)q & 15u)) return 0;
    for (u32 i = 0; i < dn_nchunks; ++i)
        if (q >= dn_chunks[i].base + DN_HDR && q < dn_chunks[i].base + dn_chunks[i].size) { dn_hdr *h = (dn_hdr *)(q - DN_HDR); return h->magic == DN_HMAGIC ? h : 0; }
    for (u32 i = 0; i < dn_nbigs; ++i)
        if (q == dn_bigs[i].base + DN_HDR) { dn_hdr *h = (dn_hdr *)(q - DN_HDR); return h->magic == DN_HMAGIC ? h : 0; }
    return 0;
}

static u8 dn_free(void *p)
{
    dn_hacq();
    dn_hdr *h = dn_hdr_of(p);
    if (!h) { dn_hrel(); return 0; }
    if (h->cls == 0xFF) {
        u8 *base = (u8 *)h;
        for (u32 i = 0; i < dn_nbigs; ++i) if (dn_bigs[i].base == base) { dn_bigs[i] = dn_bigs[--dn_nbigs]; break; }
        h->magic = DN_HFREE;
        dn_hrel();
        dn_vmfree_fn f = (dn_vmfree_fn)dave_native_imports[DN_IMP_FreeVM];
        if (f) { void *b = base; u64 z = 0; f((void *)(s64)-1, &b, &z, 0x8000 /* MEM_RELEASE */); }
        return 1;
    }
    h->magic = DN_HFREE;
    *(void **)p = dn_flist[h->cls]; dn_flist[h->cls] = h;
    dn_hrel();
    return 1;
}

static u64 dn_strlen(const char *s) { u64 n = 0; while (s[n]) ++n; return n; }
static u64 dn_wcslen(const u16 *s) { u64 n = 0; while (s[n]) ++n; return n; }

/* ── LO QUE SE EXPORTA ────────────────────────────────────────────────────
 *
 * Todas ms_abi · este codigo vive dentro de un ntdll y lo llaman binarios de
 * Windows.  Compilar con la ABI de SysV aqui daria funciones que leen sus
 * argumentos de los registros equivocados, y el sintoma es basura plausible.
 */
#define DN_EXPORT __attribute__((ms_abi, used))

/* `Length` va en BYTES y sin el NUL; `MaximumLength` lo incluye.  Es la
 * misma distincion que en la version escrita a mano, y confundirla da un
 * nombre que «casi» coincide — la mitad o el doble de largo. */
DN_EXPORT void RtlInitUnicodeString(UNICODE_STRING *d, const u16 *s)
{
    if (!d) return;
    if (!s) { d->Length = d->MaximumLength = 0; d->Buffer = 0; return; }
    u64 n = dn_wcslen(s);
    d->Length = (u16)(n * 2);
    d->MaximumLength = (u16)(n * 2 + 2);
    d->Buffer = (u16 *)s;
}

DN_EXPORT void RtlInitAnsiString(ANSI_STRING *d, const char *s)
{
    if (!d) return;
    if (!s) { d->Length = d->MaximumLength = 0; d->Buffer = 0; return; }
    u64 n = dn_strlen(s);
    d->Length = (u16)n;
    d->MaximumLength = (u16)(n + 1);
    d->Buffer = (u8 *)s;
}

/* La que detenia a reg.c en su primera linea.  Copia y convierte: el
 * resultado es del llamador y sobrevive al buffer de origen — que es toda la
 * diferencia con RtlInitUnicodeString, que solo apunta. */
DN_EXPORT u8 RtlCreateUnicodeStringFromAsciiz(UNICODE_STRING *d, const char *s)
{
    if (!d || !s) return 0;
    u64 n = dn_strlen(s);
    u16 *b = (u16 *)dn_alloc((n + 1) * 2);
    if (!b) return 0;
    for (u64 i = 0; i < n; ++i) b[i] = (u8)s[i];
    b[n] = 0;
    d->Length = (u16)(n * 2);
    d->MaximumLength = (u16)(n * 2 + 2);
    d->Buffer = b;
    return 1;
}

/* RtlDuplicateUnicodeString · copia una UNICODE_STRING a memoria nueva.
 *
 * `add` es una mascara: 1 = terminar la copia con un NUL, 2 = ALLOCATE_NULL_STRING (asignar aunque la cadena sea vacia), que solo vale junto con 1:
 * `2` suelto es INVALID_PARAMETER, igual que cualquier bit mas alla de los dos primeros.  Una fuente con `Length > MaximumLength`, o sin buffer pero
 * con `MaximumLength` distinto de cero, no es una cadena valida: INVALID_PARAMETER y el destino queda INTACTO.  Una fuente vacia con `add` sin el
 * bit 2 da un destino vacio y SIN buffer (Length = MaximumLength = 0, Buffer NULL); con `add = 3` da una cadena vacia con su NUL
 * (Length 0, MaximumLength 2).  Sin el bit 1 la copia NO va terminada y quien la use como cadena C lee mas alla — que es exactamente lo que
 * hace `debugstr_w` del oraculo.
 *
 * FALTABA, y no fallaba diciendolo: om.c la llama en `add_object_type` para
 * guardarse el nombre de cada tipo, se quedaba con Buffer NULL, y la vuelta
 * siguiente del bucle saltaba a traves de el.  El fault decia `faultIP=0x0`
 * sin nombrar a nadie.  Es el hallazgo O9 otra vez: en un ntdll sintetizado,
 * NO EXPORTAR cuesta mas que no implementar. */
DN_EXPORT u32 RtlDuplicateUnicodeString(u32 add, const UNICODE_STRING *src,
                                        UNICODE_STRING *dst)
{
    if (!src || !dst) return 0xC000000Du;            /* INVALID_PARAMETER */
    if ((add & ~3u) || add == 2u) return 0xC000000Du;
    if (src->Length > src->MaximumLength || (!src->Buffer && src->MaximumLength))
        return 0xC000000Du;
    if (src->Length == 0 && add != 3u) {
        dst->Length = dst->MaximumLength = 0;
        dst->Buffer = 0;
        return 0;
    }
    u64 n = src->Length / 2;
    u64 extra = (add & 1u) ? 1 : 0;
    u16 *b = (u16 *)dn_alloc((n + extra) * 2 + 2);
    if (!b) return 0xC0000017u;                      /* NO_MEMORY */
    for (u64 i = 0; i < n; ++i) b[i] = src->Buffer[i];
    if (extra) b[n] = 0;
    dst->Length = (u16)(n * 2);
    dst->MaximumLength = (u16)((n + extra) * 2);
    dst->Buffer = b;
    return 0;
}

DN_EXPORT u8 RtlCreateUnicodeString(UNICODE_STRING *d, const u16 *s)
{
    if (!d || !s) return 0;
    u64 n = dn_wcslen(s);
    u16 *b = (u16 *)dn_alloc((n + 1) * 2);
    if (!b) return 0;
    for (u64 i = 0; i <= n; ++i) b[i] = s[i];
    d->Length = (u16)(n * 2);
    d->MaximumLength = (u16)(n * 2 + 2);
    d->Buffer = b;
    return 1;
}

/* Liberar no libera · ver el comentario del monton.  Lo que SI hace es dejar
 * la cadena vacia, que es lo observable: un programa que la reusa despues de
 * liberarla tiene que ver una cadena vacia y no la de antes. */
/* Devuelven el buffer al monton (un puntero que no es del monton no se toca: `dn_free` lo ignora) y dejan la cadena en cero. */
DN_EXPORT void RtlFreeUnicodeString(UNICODE_STRING *s)
{
    if (!s) return;
    if (s->Buffer) dn_free(s->Buffer);
    s->Length = s->MaximumLength = 0;
    s->Buffer = 0;
}

DN_EXPORT void RtlFreeAnsiString(ANSI_STRING *s)
{
    if (!s) return;
    if (s->Buffer) dn_free(s->Buffer);
    s->Length = s->MaximumLength = 0;
    s->Buffer = 0;
}

DN_EXPORT NTSTATUS RtlUnicodeStringToAnsiString(ANSI_STRING *d,
                                                const UNICODE_STRING *s,
                                                u8 alloc)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u64 n = s->Length / 2;
    if (n + 1 > 0xFFFFu) return (NTSTATUS)0xC00000F0u;   /* STATUS_INVALID_PARAMETER_2: no cabe en un USHORT */
    u64 cap, nw = n;
    NTSTATUS st = STATUS_SUCCESS;
    if (alloc) {
        u8 *b = (u8 *)dn_alloc(n + 1);
        if (!b) return STATUS_NO_MEMORY;
        d->Buffer = b;
        d->MaximumLength = (u16)(n + 1);
    } else if (d->MaximumLength < n + 1) {
        /* SIN asignar y no cabe · NO es un fallo duro sino un AVISO (STATUS_BUFFER_OVERFLOW, bit alto 01): se copia lo que entra, dejando
         * sitio para el cero, y quien mire `Length` ve lo copiado.  Con `MaximumLength` cero no se escribe nada (Windows 11 deja
         * `Length` en 0; versiones anteriores dejaban el largo completo, y el oraculo acepta las dos). */
        st = STATUS_BUFFER_OVERFLOW;
        cap = d->MaximumLength;
        nw = cap ? cap - 1 : 0;
        if (!cap) { d->Length = 0; return st; }
    }
    for (u64 i = 0; i < nw; ++i) {
        u16 w = s->Buffer[i];
        /* Lo que la pagina 1252 no tiene se marca con «?» y no se trunca a la brava: un '?' es un caracter que el
         * programa puede ver; los ocho bits bajos de uno cualquiera son basura que parece texto. */
        d->Buffer[i] = dn_acp_char(w);
    }
    d->Buffer[nw] = 0;
    d->Length = (u16)nw;
    return st;
}

/* Comparar cadenas UNICODE · `ci` SUBE a mayuscula con la tabla de NT (no solo ASCII).  Devuelve la DIFERENCIA
 * de los primeros caracteres que difieren, y si todos coinciden la de los largos en caracteres —no -1/0/1—:
 * el oraculo (rtlstr.c) lo exige, y un programa que ordene por ese numero ve el de Windows.  La usa medio
 * mundo para comparar nombres de objeto, y hacerla sensible a mayusculas cuando el llamador pidio que no lo
 * sea es como se esconde un nombre detras de una capitalizacion. */
static u16 dn_fold(u16 c) { return dn_upcase(c); }

DN_EXPORT int RtlCompareUnicodeString(const UNICODE_STRING *a,
                                      const UNICODE_STRING *b, u8 ci)
{
    u64 na = a ? a->Length / 2 : 0, nb = b ? b->Length / 2 : 0;
    u64 n = na < nb ? na : nb;
    for (u64 i = 0; i < n; ++i) {
        u16 x = a->Buffer[i], y = b->Buffer[i];
        if (ci) { x = dn_fold(x); y = dn_fold(y); }
        if (x != y) return (int)x - (int)y;
    }
    return (int)na - (int)nb;
}

DN_EXPORT u8 RtlEqualUnicodeString(const UNICODE_STRING *a,
                                   const UNICODE_STRING *b, u8 ci)
{
    if (!a || !b || a->Length != b->Length) return 0;
    return RtlCompareUnicodeString(a, b, ci) == 0;
}


/* ── EL MONTON, COMO LO VE UN BINARIO ─────────────────────────────────────
 *
 * RtlAllocateHeap y companyia sobre el asignador de arriba.  `heap` se ignora: daVE tiene UN monton, y un programa que pase el handle de otro recibe
 * memoria igual en vez de un fallo.  Es una divergencia ANOTADA y del lado seguro — el fallo contrario (devolver NULL porque el handle no coincide)
 * rompe programas correctos.
 *
 * HEAP_ZERO_MEMORY (0x8) se honra · es el unico flag que cambia lo que el llamador ve, y no honrarlo devuelve basura donde el programa espera ceros. */
#define HEAP_ZERO_MEMORY 0x00000008
#define HEAP_REALLOC_IN_PLACE_ONLY 0x00000010

static void dn_uv_alloc(void *p, u32 flags);
static void dn_uv_move(void *from, void *to);
static void dn_uv_drop(void *p);
static u32 dn_uv_used;
DN_EXPORT void *RtlAllocateHeap(void *heap, u32 flags, u64 size)
{
    (void)heap;
    void *p = dn_alloc(size ? size : 1);
    if (p && (flags & HEAP_ZERO_MEMORY)) {
        u8 *b = (u8 *)p;
        for (u64 i = 0; i < size; ++i) b[i] = 0;
    }
    if (p && (flags & 0xF00u)) dn_uv_alloc(p, flags);           /* HEAP_SETTABLE_USER_VALUE/FLAGS (lote 11) */
    return p;
}

/* Libera de verdad.  Un puntero que no salio de este monton (o ya liberado) es FALSE, que es lo que Windows contesta, y no corrompe nada. */
DN_EXPORT u8 RtlFreeHeap(void *heap, u32 flags, void *p)
{
    (void)heap; (void)flags;
    if (p && dn_uv_used) { dn_hacq(); dn_uv_drop(p); dn_hrel(); }
    return p ? dn_free(p) : 1;
}

DN_EXPORT u64 RtlSizeHeap(void *heap, u32 flags, void *p)
{
    (void)heap; (void)flags;
    dn_hacq(); dn_hdr *h = dn_hdr_of(p); u64 n = h ? h->size : (u64)-1; dn_hrel();
    return n;
}

/* Reasignar conserva `min(viejo, nuevo)` bytes y los de mas, si hay, quedan a cero con HEAP_ZERO_MEMORY.  Con HEAP_REALLOC_IN_PLACE_ONLY solo vale si el
 * bloque ya cabe (aqui, si la clase de tamaño alcanza); sin el flag se mueve. */
DN_EXPORT void *RtlReAllocateHeap(void *heap, u32 flags, void *p, u64 size)
{
    if (!p) return RtlAllocateHeap(heap, flags, size);
    dn_hacq(); dn_hdr *h = dn_hdr_of(p); u64 old = h ? h->size : 0; u32 cls = h ? h->cls : 0; dn_hrel();
    if (!h) return 0;
    u64 cap = (cls == 0xFF) ? old : ((u64)32 << cls) - DN_HDR;
    if (size <= cap && cls != 0xFF) {                                  /* cabe en el mismo bloque */
        dn_hacq(); h->size = size; dn_hrel();
        if ((flags & HEAP_ZERO_MEMORY) && size > old) { u8 *b = (u8 *)p; for (u64 i = old; i < size; ++i) b[i] = 0; }
        return p;
    }
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) return 0;
    void *q = dn_alloc(size ? size : 1);
    if (!q) return 0;
    u64 keep = old < size ? old : size;
    u8 *a = (u8 *)q; const u8 *b = (const u8 *)p;
    for (u64 i = 0; i < keep; ++i) a[i] = b[i];
    if (flags & HEAP_ZERO_MEMORY) for (u64 i = keep; i < size; ++i) a[i] = 0;
    dn_uv_move(p, q);
    dn_free(p);
    return q;
}

/* El resto de la familia, para que quien las resuelva por nombre no salte a cero (hallazgo O9). */
DN_EXPORT void *RtlCreateHeap(u32 flags, void *base, u64 reserve, u64 commit, void *lock, void *params)
{ (void)flags; (void)base; (void)reserve; (void)commit; (void)lock; (void)params; return (void *)(u64)0x00A10000; }
DN_EXPORT void *RtlDestroyHeap(void *heap) { (void)heap; return 0; }
DN_EXPORT u8 RtlValidateHeap(void *heap, u32 flags, void *p) { (void)heap; (void)flags; dn_hacq(); u8 ok = !p || dn_hdr_of(p) != 0; dn_hrel(); return ok; }
DN_EXPORT NTSTATUS RtlLockHeap(void *heap) { (void)heap; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlUnlockHeap(void *heap) { (void)heap; return STATUS_SUCCESS; }
DN_EXPORT u64 RtlCompactHeap(void *heap, u32 flags) { (void)heap; (void)flags; return 0; }

DN_EXPORT void RtlZeroMemory(void *d, u64 n)
{ u8 *b = (u8 *)d; for (u64 i = 0; i < n; ++i) b[i] = 0; }

DN_EXPORT void RtlFillMemory(void *d, u64 n, u8 v)
{ u8 *b = (u8 *)d; for (u64 i = 0; i < n; ++i) b[i] = v; }

DN_EXPORT void RtlMoveMemory(void *d, const void *s, u64 n)
{
    u8 *a = (u8 *)d; const u8 *b = (const u8 *)s;
    if (a < b) { for (u64 i = 0; i < n; ++i) a[i] = b[i]; }
    else       { for (u64 i = n; i-- > 0; ) a[i] = b[i]; }
}

/* Añade al final · si no cabe, NO escribe nada y lo dice.  Escribir lo que
 * quepa dejaria una cadena a medias que el programa cree completa. */
DN_EXPORT NTSTATUS RtlAppendUnicodeToString(UNICODE_STRING *d, const u16 *s)
{
    if (!d) return STATUS_INVALID_PARAMETER;
    /* `NULL` y la cadena VACIA son lo mismo aqui: no hay nada que añadir, y
     * no se toca el destino · ver la nota en la hermana de abajo. */
    if (!s) return STATUS_SUCCESS;
    u64 n = dn_wcslen(s);
    if (!n) return STATUS_SUCCESS;
    if (d->Length + n * 2 > d->MaximumLength) return STATUS_BUFFER_TOO_SMALL;
    for (u64 i = 0; i < n; ++i) d->Buffer[d->Length / 2 + i] = s[i];
    d->Length = (u16)(d->Length + n * 2);
    if (d->Length + 2 <= d->MaximumLength) d->Buffer[d->Length / 2] = 0;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlAppendUnicodeStringToString(UNICODE_STRING *d,
                                                  const UNICODE_STRING *s)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    /* UNA FUENTE VACIA NO TOCA NADA · ni siquiera para poner el terminador.
     *
     * Suena a detalle y no lo es: el oraculo llama con un destino cuyo
     * `Buffer` es NULL y `MaximumLength` no, y NT devuelve exito sin mirarlo.
     * daVE escribia el cero y se llevaba un fault dentro de ntdll — o sea que
     * la biblioteca del sistema mataba al programa por una llamada que en
     * Windows no hace nada. */
    if (!s->Length) return STATUS_SUCCESS;
    if (d->Length + s->Length > d->MaximumLength) return STATUS_BUFFER_TOO_SMALL;
    for (u64 i = 0; i < (u64)(s->Length / 2); ++i)
        d->Buffer[d->Length / 2 + i] = s->Buffer[i];
    d->Length = (u16)(d->Length + s->Length);
    if (d->Length + 2 <= d->MaximumLength) d->Buffer[d->Length / 2] = 0;
    return STATUS_SUCCESS;
}

/* ── EL REGISTRO, DESDE USUARIO ───────────────────────────────────────────
 *
 * `\Registry\User` es la raiz del usuario actual.  En Windows de verdad lleva
 * el SID detras (`\Registry\User\S-1-5-21-…`), y daVE no tiene SIDs: usa la
 * raiz a secas.  Es una divergencia ANOTADA y observable — un binario que
 * compare la ruta con un patron de SID no la reconoce — y el dia que haya
 * modelo de usuarios sale de aqui. */
static const u16 DN_USER_PATH[] = {
    '\\','R','e','g','i','s','t','r','y','\\','U','s','e','r',0 };

typedef struct { u32 Length; u32 _pad; void *Root; UNICODE_STRING *Name;
                 u32 Attributes; u32 _pad2; void *Sd; void *Sqos; } DN_OA;

typedef NTSTATUS (__attribute__((ms_abi)) *openkey_fn)(void **, u32, DN_OA *);
typedef NTSTATUS (__attribute__((ms_abi)) *createkey_fn)(void **, u32, DN_OA *,
                                                         u32, void *, u32, u32 *);

DN_EXPORT NTSTATUS RtlFormatCurrentUserKeyPath(UNICODE_STRING *out)
{
    if (!out) return STATUS_INVALID_PARAMETER;
    return RtlCreateUnicodeString(out, DN_USER_PATH) ? STATUS_SUCCESS
                                                     : STATUS_NO_MEMORY;
}

DN_EXPORT NTSTATUS RtlOpenCurrentUser(u32 access, void **key)
{
    openkey_fn f = (openkey_fn)dave_native_imports[DN_IMP_OpenKey];
    if (!f || !key) return STATUS_INVALID_PARAMETER;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, DN_USER_PATH);
    DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa); oa.Name = &name;
    oa.Attributes = 0x40;                       /* OBJ_CASE_INSENSITIVE */
    return f(key, access, &oa);
}

/* ── LAS RAICES RELATIVAS DE LA FAMILIA `Rtl*RegistryValue*` ─────────────
 *
 * Media docena de funciones de ntdll toman un `RelativeTo` en vez de una ruta
 * entera, y ese numero nombra una de seis raices FIJAS.  Son las que usan los
 * drivers y el arranque del sistema, y por eso importan aqui: una muestra que
 * se instale como servicio escribe bajo `…\CurrentControlSet\Services`, y si
 * daVE ignora la raiz —que es lo que hacia— la escritura cae en una ruta
 * RELATIVA sin padre y el analisis no ve la persistencia por ningun lado.
 *
 * Los valores no se eligen: son los de `RTL_REGISTRY_*` en ntddk.h, y el
 * oraculo comprueba que el primero que NO existe (6) sea INVALID_PARAMETER
 * (reg.c:2332).  Las dos banderas de arriba no son raices —`OPTIONAL` y
 * `HANDLE`— y se sacan antes de mirar el numero.
 *
 * `ABSOLUTE` (0) es el caso especial: la ruta es la ruta, y una ruta VACIA o
 * ausente no es «la raiz», es una peticion que no dice nada —
 * `OBJECT_PATH_SYNTAX_BAD`.  Con cualquier otra raiz, en cambio, no decir
 * nada SI significa «la raiz misma» (reg.c:2319 y :2325). */
#define DN_RTL_REG_OPTIONAL 0x80000000u
#define DN_RTL_REG_HANDLE   0x40000000u
#define DN_RTL_REG_MAXIMUM  6u

static const u16 *dn_reg_root(u32 rel)
{
    static const u16 SERVICES[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','u','r','r','e','n','t',
        'C','o','n','t','r','o','l','S','e','t','\\','S','e','r','v','i',
        'c','e','s',0 };
    static const u16 CONTROL[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','y','s','t','e','m','\\','C','u','r','r','e','n','t',
        'C','o','n','t','r','o','l','S','e','t','\\','C','o','n','t','r',
        'o','l',0 };
    static const u16 WINDOWS_NT[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','S','o','f','t','w','a','r','e','\\','M','i','c','r','o','s',
        'o','f','t','\\','W','i','n','d','o','w','s',' ','N','T','\\',
        'C','u','r','r','e','n','t','V','e','r','s','i','o','n',0 };
    static const u16 DEVICEMAP[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
        '\\','H','a','r','d','w','a','r','e','\\','D','e','v','i','c','e',
        'M','a','p',0 };
    static const u16 USER[] = {
        '\\','R','e','g','i','s','t','r','y','\\','U','s','e','r','\\',
        'C','u','r','r','e','n','t','U','s','e','r',0 };
    switch (rel) {
    case 1: return SERVICES;
    case 2: return CONTROL;
    case 3: return WINDOWS_NT;
    case 4: return DEVICEMAP;
    case 5: return USER;
    default: return 0;
    }
}

/* Arma la ruta completa en `out` (en caracteres, `cap` incluidos el cero).
 * Devuelve el NTSTATUS de la validacion. */
static NTSTATUS dn_reg_path(u32 rel, const u16 *path, u16 *out, u64 cap)
{
    u32 root = rel & ~(DN_RTL_REG_OPTIONAL | DN_RTL_REG_HANDLE);
    if (root >= DN_RTL_REG_MAXIMUM) return STATUS_INVALID_PARAMETER;

    u64 o = 0;
    if (root == 0) {
        /* ABSOLUTE · sin ruta no hay nada que nombrar. */
        if (!path || !path[0]) return (NTSTATUS)0xC000003Bu
                                      /*OBJECT_PATH_SYNTAX_BAD*/;
    } else {
        const u16 *r = dn_reg_root(root);
        for (; r && r[o] && o + 1 < cap; ++o) out[o] = r[o];
    }
    if (path && path[0]) {
        /* Una barra de separacion, salvo que la ruta ya la traiga o que no
         * haya raiz delante. */
        if (o && path[0] != '\\' && o + 1 < cap) out[o++] = '\\';
        for (u64 i = 0; path[i] && o + 1 < cap; ++i) out[o++] = path[i];
    }
    out[o] = 0;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlCreateRegistryKey(u32 rel, const u16 *path)
{
    createkey_fn f = (createkey_fn)dave_native_imports[DN_IMP_CreateKey];
    if (!f) return STATUS_INVALID_PARAMETER;
    static u16 full[512];
    NTSTATUS pst = dn_reg_path(rel, path, full, 512);
    if (pst != STATUS_SUCCESS) return pst;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, full);
    DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa); oa.Name = &name; oa.Attributes = 0x40;
    void *k = 0; u32 disp = 0;
    return f(&k, 0x000F003F /*KEY_ALL_ACCESS*/, &oa, 0, 0, 0, &disp);
}

DN_EXPORT NTSTATUS RtlCheckRegistryKey(u32 rel, const u16 *path)
{
    openkey_fn f = (openkey_fn)dave_native_imports[DN_IMP_OpenKey];
    if (!f) return STATUS_INVALID_PARAMETER;
    static u16 full[512];
    NTSTATUS pst = dn_reg_path(rel, path, full, 512);
    if (pst != STATUS_SUCCESS) return pst;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, full);
    DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa); oa.Name = &name; oa.Attributes = 0x40;
    void *k = 0;
    return f(&k, 0x00020019 /*KEY_READ*/, &oa);
}

/* ── LAS DOS QUE FALTAN PARA QUE reg.c ARRANQUE ──────────────────────────
 *
 * `RtlQueryRegistryValues` es un motor entero: recorre una tabla de
 * descriptores, aplica valores por defecto, llama a rutinas de callback y
 * sabe de tipos expandibles.  `RtlpNtQueryValueKey` es la variante interna.
 * Ninguna de las dos se modela todavia.
 *
 * Se exportan igual y devuelven STATUS_NOT_IMPLEMENTED.  Es la misma
 * decision que el hallazgo O9, y por el mismo motivo concreto: reg.c pide las
 * diecisiete con GetProcAddress y, si UNA falta, se salta el archivo entero
 * sin ejecutar una sola asercion.  Exportarlas diciendo que no convierte
 * «2000 aserciones sin medir» en «unas pocas rojas, en su linea».
 *
 * CERO STUBS SILENCIOSOS: no devuelven exito, no devuelven basura.  Dicen que
 * no. */
/* ── EL MOTOR · `RtlQueryRegistryValues` ─────────────────────────────────
 *
 * No es una consulta: es un INTERPRETE de una tabla de descriptores.  Cada
 * fila puede cambiar la clave actual, leer un valor, aplicar un valor por
 * defecto, partir una multi-cadena en varias llamadas o volcar el resultado
 * directo en una estructura del llamador.  Por eso el oraculo le dedica
 * cincuenta y tres filas: cada una es una combinacion.
 *
 * Las reglas de abajo NO son de memoria · salen de la tabla de
 * `reg.c:2664-2918`, que dice para cada combinacion el estado, cuantas veces
 * se llama a la rutina, y con que tipo, dato y tamanio.
 *
 * LO QUE HACE FALTA ENTENDER DE `DIRECT` · es donde esta la unica sutileza de
 * disposicion.  `EntryContext` significa DOS cosas segun el tipo del valor:
 *
 *   · tipo CADENA (SZ, EXPAND_SZ, MULTI_SZ) → es un UNICODE_STRING, y se
 *     copia respetando `MaximumLength`.  Si no entra, NO se copia nada y
 *     `Length` queda en cero: media copia de una cadena es peor que ninguna.
 *
 *   · cualquier otro tipo → es un ULONG con el TAMANIO, y su SIGNO elige la
 *     disposicion de lo que sigue:
 *         positivo →  +4 recibe el TIPO y +8 los datos
 *         negativo →  +4 recibe los datos y el tipo NO se informa
 *     Es un campo cuyo signo cambia el significado de los de al lado — la
 *     clase de cosa que este arbol persigue, pero aca es el contrato de NT y
 *     hay que reproducirlo, no arreglarlo.  Queda escrito para que se lea. */
#define DN_RQ_SUBKEY    0x00000001u
#define DN_RQ_TOPKEY    0x00000002u
#define DN_RQ_REQUIRED  0x00000004u
#define DN_RQ_NOVALUE   0x00000008u
#define DN_RQ_NOEXPAND  0x00000010u
#define DN_RQ_DIRECT    0x00000020u
#define DN_RQ_DELETE    0x00000040u

#define DN_REG_NONE       0u
#define DN_REG_SZ         1u
#define DN_REG_EXPAND_SZ  2u
#define DN_REG_MULTI_SZ   7u

#define STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034
#define STATUS_DATA_OVERRUN          0xC000003C
#define STATUS_BUFFER_OVERFLOW       0x80000005

static u8 *dn_teb(void);

/* ── `%VARIABLE%` · LA EXPANSION SALE DEL PEB, NO DE UNA TABLA ───────────
 *
 * El bloque de entorno vive en `PEB->ProcessParameters->Environment` y es una
 * ristra de `NOMBRE=VALOR\0` cerrada por un `\0` de mas.  Llegar hasta el es
 * `gs:[0x30]` → TEB+0x60 → PEB+0x20 → +0x80.
 *
 * Una variable que NO ESTA se deja TAL CUAL, con sus dos porcientos.  Es lo
 * que hace NT, y es la respuesta correcta: borrarla dejaria un camino
 * truncado que parece valido, y el que lo abra fallara en otro sitio. */
static const u16 *dn_env_block(void)
{
    u8 *teb = dn_teb();
    if (!teb) return 0;
    u8 *peb = *(u8 **)(teb + 0x60);
    if (!peb) return 0;
    u8 *par = *(u8 **)(peb + 0x20);
    if (!par) return 0;
    return *(const u16 **)(par + 0x80);
}

/* EL NOMBRE DE UNA ENTRADA termina en el primer `=` QUE NO SEA EL PRIMER CARACTER · `=C:=C:\x` es la variable `=C:` (las de unidad
 * actual del cmd), `=oOH=III` es `=oOH` (env.c:78, medido) y `==also` es `=` (env.c:716).  Con el corte en el primer `=` a secas, un nombre
 * vacio casaba con cualquiera de ellas (env.c:79: `""` tiene que ser VARIABLE_NOT_FOUND). */
static u32 dn_env_namelen(const u16 *e)
{
    u32 k = (e[0] == '=') ? 1 : 0;
    while (e[k] && e[k] != '=') ++k;
    return k;
}

/* Busca `name` (largo `n`, sin distinguir mayusculas) en `env` (NULL = el del proceso) y devuelve el valor. */
static const u16 *dn_env_find(const u16 *env, const u16 *name, u32 n, u32 *vlen)
{
    const u16 *e = env ? env : dn_env_block();
    if (!e || !n) return 0;
    while (*e) {
        u32 k = dn_env_namelen(e);
        if (k == n && e[k] == '=') {
            u32 i = 0;
            while (i < n && dn_fold(e[i]) == dn_fold(name[i])) ++i;
            if (i == n) {
                const u16 *v = e + k + 1;
                u32 m = 0;
                while (v[m]) ++m;
                *vlen = m;
                return v;
            }
        }
        while (*e) ++e;
        ++e;
    }
    return 0;
}

/* Expande `src` en `dst` (capacidad `cap` en CARACTERES) usando `env` (NULL = el del proceso).  Devuelve el largo TOTAL de la expansion
 * sin el cero, aunque no entre, para que el llamador sepa cuanto pedir.
 *
 * LO QUE SE ESCRIBE CUANDO NO ENTRA ESTA MEDIDO, y no es «lo que cabe» (env.c:250-350, 49 casos con el buffer envenenado con
 * «abcdefghijklmnopqrstuv» y comparando lo que queda):
 *   · un TEXTO (lo que no es variable, y tambien `%NOEXISTE%` y un `%` sin cerrar, que se copian tal cual) entra caracter a caracter
 *     mientras quede sitio para el y para un cero (`cap - o - 1`); si se corta, NO se escribe ningun cero y ahi termina la salida;
 *   · el VALOR de una variable entra entero o no entra: si cabe con su cero se copia con el cero; si no, se escribe un cero en la
 *     posicion actual (si hay sitio) y ahi termina la salida;
 *   · si todo entro, un cero al final.
 * El largo total se sigue contando despues de cortar. */
static u32 dn_expand(const u16 *env, const u16 *src, u32 n, u16 *dst, u32 cap)
{
    u32 o = 0, total = 0;
    int stopped = (dst == 0);
    u32 i = 0;
    while (i < n) {
        const u16 *lit = 0; u32 L = 0;              /* un tramo literal, o */
        const u16 *val = 0; u32 vl = 0;             /* el valor de una variable */
        if (src[i] != '%') {
            u32 j = i; while (j < n && src[j] != '%') ++j;
            lit = src + i; L = j - i; i = j;
        } else {
            u32 j = i + 1; while (j < n && src[j] != '%') ++j;
            if (j < n && (val = dn_env_find(env, src + i + 1, j - i - 1, &vl)) != 0) {
                i = j + 1;
            } else if (j < n) {                     /* `%nombre%` que no existe: literal, con sus dos porcientos */
                lit = src + i; L = j - i + 1; i = j + 1;
            } else {                                /* `%` sin cerrar: literal hasta el final */
                lit = src + i; L = n - i; i = n;
            }
        }
        if (lit) {
            total += L;
            if (!stopped) {
                u32 room = (cap > o + 1) ? cap - o - 1 : 0;
                u32 c = L < room ? L : room;
                for (u32 k = 0; k < c; ++k) dst[o + k] = lit[k];
                o += c;
                if (c < L) stopped = 1;
            }
        } else {
            total += vl;
            if (!stopped) {
                if (o + vl + 1 <= cap) { for (u32 k = 0; k < vl; ++k) dst[o + k] = val[k]; o += vl; dst[o] = 0; }
                else { if (o < cap) dst[o] = 0; stopped = 1; }
            }
        }
    }
    if (!stopped && o < cap) dst[o] = 0;
    return total;
}

/* ── `NtQuerySystemTime` Y `NtGetTickCount` NO SON SYSCALLS ──────────────
 *
 * En x64 ntdll las exporta como codigo de usuario que LEE
 * `KUSER_SHARED_DATA` — cinco instrucciones, sin entrar al nucleo.  Por eso
 * no tienen numero de syscall, y por eso daVE las tenia como «no
 * implementadas»: no habia pagina que leer.
 *
 * Ahora la hay, y esto es la version fiel.  Rutearlas por el nucleo «para que
 * funcionen» habria sido contestar por un camino que Windows no usa: un
 * gancho de TIEMPO se aplicaria en la syscall y no en la pagina, y esa
 * diferencia es observable restando una de la otra.
 *
 * `KSYSTEM_TIME` son TRES campos y no uno · LowPart, High1Time y High2Time.
 * El nucleo escribe High2 primero y High1 al final, asi que un lector que vea
 * los dos altos iguales sabe que el bajo no cambio mientras leia.  Es un
 * protocolo sin cerrojo, y saltarselo —leer los ocho bytes de una— devuelve
 * un valor partido justo en el cambio de segundo. */
#define DN_KUSER      0x7FFE0000ull
#define DN_KUSER_TIME 0x14u      /* KSYSTEM_TIME SystemTime */
#define DN_KUSER_TICK 0x320u     /* KSYSTEM_TIME TickCount  */
#define DN_KUSER_MULT 0x04u      /* TickCountMultiplier     */

static u64 dn_ksystime(u64 off)
{
    volatile const u32 *p = (volatile const u32 *)(DN_KUSER + off);
    for (;;) {
        u32 hi1 = p[1], lo = p[0], hi2 = p[2];
        if (hi1 == hi2) return ((u64)hi1 << 32) | lo;
    }
}

DN_EXPORT NTSTATUS NtQuerySystemTime(s64 *out)
{
    if (!out) return STATUS_ACCESS_VIOLATION;
    *out = (s64)dn_ksystime(DN_KUSER_TIME);
    return STATUS_SUCCESS;
}

/* El TICK no son milisegundos · son unidades del reloj, y para pasarlas a
 * milisegundos hay que multiplicar por `TickCountMultiplier` y quedarse con
 * los 32 bits de arriba de un producto de 64.  Dividir por una constante
 * «porque da lo mismo» hace que el resultado se separe del que sale de la
 * pagina en cuanto el quantum no sea el de esta maquina. */
DN_EXPORT u32 NtGetTickCount(void)
{
    u64 t = dn_ksystime(DN_KUSER_TICK);
    u32 mult = *(volatile const u32 *)(DN_KUSER + DN_KUSER_MULT);
    return (u32)((t * mult) >> 24);
}

/* `RtlGetEnabledExtendedFeatures` · la interseccion entre `mask` y las
 * caracteristicas XState habilitadas.  daVE no habilita ninguna, asi que
 * devuelve 0: el oraculo lo trata como «no hay XState» y se salta la bateria
 * (virtual.c:1993).  Era un stub NOT_IMPLEMENTED (0xC0000002 leido como u64),
 * que el test leia como un feature_mask inventado y comparaba contra un
 * EnabledFeatures en cero — un tell. */
DN_EXPORT u64 RtlGetEnabledExtendedFeatures(u64 mask)
{
    (void)mask;
    return 0;
}

/* `RtlFindExportedRoutineByName` · la exportacion por nombre es una busqueda
 * binaria sobre la tabla ORDENADA de exportaciones del PE.  No es un stub ni
 * un puntero a una tabla a mano: es el mismo algoritmo que usa el cargador, y
 * por eso sirve tanto para el ntdll sintetizado como para la COPIA mapeada
 * (virtual.c:2138, :2140) — las dos tienen la misma estructura, a distinto
 * base. */
static int dn_streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { ++a; ++b; }
    return (int)(u8)*a - (int)(u8)*b;
}

DN_EXPORT void *RtlFindExportedRoutineByName(void *base, const char *name)
{
    if (!base || !name) return 0;
    const u8 *b = (const u8 *)base;
    if (b[0] != 'M' || b[1] != 'Z') return 0;
    u32 e = *(const u32 *)(b + 0x3C);              /* e_lfanew */
    if (*(const u32 *)(b + e) != 0x00004550u) return 0;  /* "PE\0\0" */
    const u8 *opt = b + e + 4 + 20;                /* optional header */
    u16 magic = *(const u16 *)opt;
    u32 ddir  = (magic == 0x020Bu) ? 112 : 96;     /* DataDirectory */
    u32 ed    = *(const u32 *)(opt + ddir);        /* export RVA */
    if (!ed) return 0;
    u32 n_names = *(const u32 *)(b + ed + 24);
    u32 afun    = *(const u32 *)(b + ed + 28);
    u32 anam    = *(const u32 *)(b + ed + 32);
    u32 aord    = *(const u32 *)(b + ed + 36);
    u32 lo = 0, hi = n_names;
    while (lo < hi) {
        u32 mid = (lo + hi) >> 1;
        const char *n = (const char *)(b + *(const u32 *)(b + anam + mid * 4));
        int c = dn_streq(name, n);
        if (c == 0) {
            u16 ord = *(const u16 *)(b + aord + mid * 2);
            u32 rva = *(const u32 *)(b + afun + (u32)ord * 4);
            return (void *)(b + rva);
        }
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}

/* ── `RtlWaitOnAddress` · UN FUTEX, Y daVE TIENE UN SOLO HILO ────────────
 *
 * «Esperar en una direccion» es: si el valor sigue siendo el que creo, duermo;
 * si ya cambio, sigo.  Toda la utilidad esta en esa comparacion — sin ella el
 * llamador se duerme sobre una condicion que ya se cumplio y no despierta
 * nunca.
 *
 * daVE corre un hilo por caja, asi que nadie va a cambiar el valor mientras se
 * espera: la espera SIEMPRE termina en el tiempo.  Eso no es una
 * simplificacion silenciosa, es lo que de verdad pasa aqui, y se nota desde
 * fuera — el reloj avanza el intervalo entero.  El dia que haya varios hilos,
 * este es el sitio.
 *
 * LO QUE NO SE PUEDE HACER es devolver exito de inmediato cuando los valores
 * COINCIDEN.  Eso convierte un `while (!listo) RtlWaitOnAddress(...)` en un
 * bucle que gira sin parar, y la caja se cuelga en vez de terminar.
 *
 * Tamanios validos: 1, 2, 4 y 8.  Cualquier otro es INVALID_PARAMETER, y el
 * oraculo prueba el 5 a proposito (sync.c:560). */
DN_EXPORT NTSTATUS RtlWaitOnAddress(const void *addr, const void *cmp,
                                    u64 size, const s64 *timeout)
{
    typedef NTSTATUS (__attribute__((ms_abi)) *delay_fn)(u8, const s64 *);
    if (!addr || !cmp) return STATUS_INVALID_PARAMETER;
    if (size != 1 && size != 2 && size != 4 && size != 8)
        return STATUS_INVALID_PARAMETER;

    const u8 *a = addr, *b = cmp;
    for (u64 i = 0; i < size; ++i)
        if (a[i] != b[i]) return STATUS_SUCCESS;   /* ya cambio - no se espera */

    /* Sin tiempo limite la espera seria para siempre - con un solo hilo eso es
     * colgar la caja, asi que se dice que no en vez de no volver.  Queda
     * anotado: es la unica divergencia de esta funcion. */
    if (!timeout) return STATUS_TIMEOUT;

    delay_fn d = (delay_fn)dave_native_imports[DN_IMP_Delay];
    if (d) d(0, timeout);
    return STATUS_TIMEOUT;
}

/* Despertar a los que esperan - con un solo hilo no hay a quien, y lo unico
 * que el oraculo comprueba es que NO toquen la direccion (sync.c:599).  Una
 * implementacion que escribiera ahi para senializar romperia justamente el
 * valor sobre el que otro esta comparando. */
DN_EXPORT void RtlWakeAddressAll(const void *addr)    { (void)addr; }
DN_EXPORT void RtlWakeAddressSingle(const void *addr) { (void)addr; }

DN_EXPORT NTSTATUS RtlExpandEnvironmentStrings_U(void *env,
                                                 const UNICODE_STRING *src,
                                                 UNICODE_STRING *dst,
                                                 u32 *ret_len)
{
    if (!src || !dst) return STATUS_INVALID_PARAMETER;
    u32 cap = dst->Buffer ? dst->MaximumLength / 2 : 0;
    u32 n = dn_expand((const u16 *)env, src->Buffer, (u32)(src->Length / 2), dst->Buffer ? dst->Buffer : 0, cap);
    if (ret_len) *ret_len = (n + 1) * 2;
    if (n + 1 <= cap) { dst->Length = (u16)(n * 2); return STATUS_SUCCESS; }
    dst->Length = (u16)((n < cap ? n : (cap ? cap - 1 : 0)) * 2);
    return STATUS_BUFFER_TOO_SMALL;
}

/* ── `RtlCreateUserStack` · UNA PILA NO ES UNA ASIGNACION MAS ────────────
 *
 * Reserva un rango y COMPROMETE solo el final · una pila crece hacia abajo, y
 * comprometerla entera desde el principio desperdicia el megabyte que casi
 * ningun hilo usa.  Por eso devuelve TRES punteros y no uno:
 *
 *   DeallocationStack  el principio del rango · lo que hay que liberar
 *   StackBase          el TOPE · donde empieza a crecer hacia abajo
 *   StackLimit         hasta donde esta comprometida AHORA
 *
 * Confundir `StackBase` con «el principio» es el error clasico aqui, y no
 * avisa: el hilo arranca con rsp en medio de memoria sin comprometer.
 *
 * LOS TAMAÑOS POR OMISION SALEN DE LA IMAGEN.  `SizeOfStackReserve` y
 * `SizeOfStackCommit` del `OptionalHeader` son lo que el enlazador pidio, y es
 * lo que el oraculo compara (virtual.c:1264).  Inventar un numero aqui haria
 * que un binario con una pila grande pedida a proposito reciba la de otro.
 *
 * Y HAY UN MINIMO DE UN MEGABYTE · una reserva de 0x20000 sale valiendo
 * 0x100000 (virtual.c:1271).  No es redondeo: es un piso.
 *
 * `zero_bits` TIENE DOS FORMAS · un CONTEO si es menor que 32, y una MASCARA
 * del tope si es mayor.  Las dos dan el mismo limite para el mismo tope, y
 * tratarlas como una sola es el defecto de siempre — un campo con dos
 * significados.  Si la reserva NO PUEDE entrar debajo del limite, la respuesta
 * es INVALID_PARAMETER_3 (el argumento es el tercero) y no «no hay sitio»:
 * son dos cosas distintas y el oraculo las separa (virtual.c:1337). */
typedef struct { void *OldBase, *OldLimit, *Base, *Limit, *Dealloc; } DN_INITIAL_TEB;

static u64 dn_zero_bits_limit(u64 zb)
{
    if (!zb) return 0;                      /* sin techo */
    u32 shift;
    if (zb < 32) shift = 32 + (u32)zb;
    else {
        shift = 63;
        if (zb >> 32) { shift -= 32; zb >>= 32; }
        if (zb >> 16) { shift -= 16; zb >>= 16; }
        if (zb >> 8)  { shift -= 8;  zb >>= 8;  }
        if (zb >> 4)  { shift -= 4;  zb >>= 4;  }
        if (zb >> 2)  { shift -= 2;  zb >>= 2;  }
        if (zb >> 1)  { shift -= 1; }
    }
    return (~(u64)0) >> shift;
}

static u64 dn_round_up(u64 v, u64 a)
{ return a > 1 ? ((v + a - 1) / a) * a : v; }

/* El `OptionalHeader` de la imagen del proceso · `gs:[0x30]` → TEB+0x60 →
 * PEB+0x10.  Devuelve 0 si no hay cabecera creible; el llamador pone su
 * propio minimo, que es mejor que devolver un numero inventado. */
static void dn_image_stack(u64 *reserve, u64 *commit)
{
    *reserve = 0; *commit = 0;
    u8 *teb = dn_teb();
    if (!teb) return;
    u8 *peb = *(u8 **)(teb + 0x60);
    if (!peb) return;
    u8 *img = *(u8 **)(peb + 0x10);
    if (!img || img[0] != 'M' || img[1] != 'Z') return;
    u32 lfanew = *(u32 *)(img + 0x3C);
    u8 *nt = img + lfanew;
    if (nt[0] != 'P' || nt[1] != 'E') return;
    /* IMAGE_NT_HEADERS64 · Signature(4) + FileHeader(20) → OptionalHeader en
     * +0x18, y dentro de el SizeOfStackReserve en +0x48 y Commit en +0x50. */
    *reserve = *(u64 *)(nt + 0x18 + 0x48);
    *commit  = *(u64 *)(nt + 0x18 + 0x50);
}

#define DN_STACK_MIN_RESERVE  0x100000ull

DN_EXPORT NTSTATUS RtlCreateUserStack(u64 commit, u64 reserve, u64 zero_bits,
                                      u64 commit_align, u64 reserve_align,
                                      DN_INITIAL_TEB *out)
{
    alloc_fn alloc = (alloc_fn)dave_native_imports[DN_IMP_AllocVM];
    if (!out || !alloc) return STATUS_INVALID_PARAMETER;
    /* Una alineacion de CERO no es «la de por omision»: es una division por
     * cero esperando.  NT la rechaza y aqui tambien. */
    if (!commit_align || !reserve_align) return STATUS_INVALID_PARAMETER;

    u64 dr = 0, dc = 0;
    dn_image_stack(&dr, &dc);
    if (!commit) commit = dc;
    if (!reserve) reserve = dr;

    commit = dn_round_up(commit, commit_align);
    if (reserve < DN_STACK_MIN_RESERVE) reserve = DN_STACK_MIN_RESERVE;
    if (reserve < commit) reserve = commit;
    reserve = dn_round_up(reserve, reserve_align);
    if (!reserve) return STATUS_INVALID_PARAMETER;
    if (commit > reserve) commit = reserve;

    u64 limit = dn_zero_bits_limit(zero_bits);
    /* `STATUS_INVALID_PARAMETER_3` es 0xC00000F1 · la familia empieza en
     * 0xC00000EF y va de a uno.  La primera version puso 0xC000021B, que es
     * `STATUS_DATA_NOT_ACCEPTED` y no tiene nada que ver: el numero estaba
     * escrito a mano en el sitio de uso en vez de salir de la tabla, que es
     * la forma mas barata de que un hecho quede mal guardado. */
    if (limit && reserve > limit + 1) return STATUS_INVALID_PARAMETER_3;

    void *base = 0;
    u64 size = reserve;
    NTSTATUS st = alloc((void *)(long long)-1, &base, zero_bits, &size,
                        0x2000 /*MEM_RESERVE*/, PAGE_READWRITE);
    if (st != STATUS_SUCCESS) return st;

    if (commit) {
        void *cb = (u8 *)base + reserve - commit;
        u64 cs = commit;
        st = alloc((void *)(long long)-1, &cb, 0, &cs, 0x1000 /*MEM_COMMIT*/,
                   PAGE_READWRITE);
        if (st != STATUS_SUCCESS) return st;
    }

    out->OldBase = 0; out->OldLimit = 0;       /* el oraculo los comprueba */
    out->Dealloc = base;
    out->Base    = (u8 *)base + reserve;
    out->Limit   = (u8 *)base + reserve - commit;
    return STATUS_SUCCESS;
}

/* ── `DbgUiConvertStateChangeStructure` · DOS FORMAS DEL MISMO SUCESO ────
 *
 * NT entrega los sucesos de depuracion como `DBGUI_WAIT_STATE_CHANGE`, y
 * Win32 los quiere como `DEBUG_EVENT`.  La conversion la hace ntdll en
 * USUARIO —no hay syscall detras— y por eso vive aqui.
 *
 * No es relleno: es la funcion que separa «daVE puede ser depurador» de «no».
 * `WaitForDebugEvent` no hace otra cosa que llamar a `NtWaitForDebugEvent` y
 * pasar el resultado por aqui, y un depurador que reciba basura en el primer
 * suceso no llega al segundo.
 *
 * LO QUE **NO** SE TOCA CUANDO NO HAY CONVERSION.  `DbgIdle`,
 * `DbgReplyPending` y cualquier estado que no exista devuelven
 * STATUS_UNSUCCESSFUL y dejan el `DEBUG_EVENT` COMO ESTABA.  El oraculo lo
 * comprueba llenandolo de 0xcc antes de llamar y exigiendo que siga
 * (info.c:3662).  Escribir «por las dudas» le daria al depurador un suceso
 * que no ocurrio.
 *
 * Y TRES CAMPOS SALEN DE LA NADA, a proposito:
 *   · `lpThreadLocalBase` es NULL · el TEB del hilo no viaja en el suceso;
 *   · `lpImageName` de un proceso es NULL · el nombre viene despues;
 *   · `fUnicode` es TRUE · los nombres de NT son UTF-16 y no hay otra
 *     opcion, asi que decirlo es informacion y no adorno.
 *
 * Los desplazamientos son de x64 y estan escritos como constantes con
 * nombre: una estructura de union que se arma con `struct` se alinea sola, y
 * un solo campo corrido rompe TODO lo que viene detras sin decir cual. */
#define DBGUI_NEWSTATE      0x00
#define DBGUI_CLIENT_PROC   0x08
#define DBGUI_CLIENT_THREAD 0x10
#define DBGUI_INFO          0x18   /* la union, alineada a 8 */

/* DEBUG_EVENT · codigo(4) pid(4) tid(4) + relleno, union en +0x10. */
#define DEVT_CODE           0x00
#define DEVT_PID            0x04
#define DEVT_TID            0x08
#define DEVT_U              0x10

enum { DN_DBG_IDLE = 0, DN_DBG_REPLY_PENDING, DN_DBG_CREATE_THREAD,
       DN_DBG_CREATE_PROCESS, DN_DBG_EXIT_THREAD, DN_DBG_EXIT_PROCESS,
       DN_DBG_EXCEPTION, DN_DBG_BREAKPOINT, DN_DBG_SINGLE_STEP,
       DN_DBG_LOAD_DLL, DN_DBG_UNLOAD_DLL, DN_DBG_MAX };

static u32  dn_ld32(const u8 *p, u64 o) { u32 v; RtlMoveMemory(&v, p + o, 4); return v; }
static u64  dn_ld64(const u8 *p, u64 o) { u64 v; RtlMoveMemory(&v, p + o, 8); return v; }
static void dn_st32(u8 *p, u64 o, u32 v) { RtlMoveMemory(p + o, &v, 4); }
static void dn_st64(u8 *p, u64 o, u64 v) { RtlMoveMemory(p + o, &v, 8); }
static void dn_st16(u8 *p, u64 o, u16 v) { RtlMoveMemory(p + o, &v, 2); }

DN_EXPORT NTSTATUS DbgUiConvertStateChangeStructure(void *state, void *event)
{
    if (!state || !event) return STATUS_INVALID_PARAMETER;
    const u8 *s = (const u8 *)state;
    u8 *e = (u8 *)event;
    u32 ns = dn_ld32(s, DBGUI_NEWSTATE);
    const u8 *si = s + DBGUI_INFO;

    /* EL PID Y EL TID SE ESCRIBEN SIEMPRE · incluso cuando la conversion
     * FALLA.
     *
     * Es lo contrario de lo que parece razonable, y el oraculo no deja lugar
     * a dudas: llena el `DEBUG_EVENT` de 0xcc, pide convertir un `DbgIdle`
     * —que no es un suceso— y despues exige que el pid y el tid SI traigan
     * lo que habia en el `CLIENT_ID` (info.c:3661-3663).  La primera version
     * los escribia solo en el camino bueno, con el argumento de que «un
     * suceso que no ocurrio no se escribe», y el oraculo la corrigio.
     *
     * Tiene sentido si se mira de donde salen: el `CLIENT_ID` esta en el
     * estado ANTES de la union, o sea que ya se sabe de quien es el aviso
     * aunque no se sepa que aviso es. */
    dn_st32(e, DEVT_PID, (u32)dn_ld64(s, DBGUI_CLIENT_PROC));
    dn_st32(e, DEVT_TID, (u32)dn_ld64(s, DBGUI_CLIENT_THREAD));

    /* Lo que NO es un suceso no escribe nada MAS · ni el codigo ni la union.
     * El oraculo lo comprueba dejando el resto en 0xcc. */
    if (ns <= DN_DBG_REPLY_PENDING || ns >= DN_DBG_MAX)
        return (NTSTATUS)0xC0000001u /*STATUS_UNSUCCESSFUL*/;

    switch (ns) {
    case DN_DBG_CREATE_THREAD:
        /* DBGUI_CREATE_THREAD · HandleToThread(+0), NewThread{SubSystemKey(+8),
         * StartAddress(+16)}.  CREATE_THREAD_DEBUG_INFO · hThread,
         * lpThreadLocalBase, lpStartAddress. */
        dn_st32(e, DEVT_CODE, 2 /*CREATE_THREAD_DEBUG_EVENT*/);
        dn_st64(e, DEVT_U + 0x00, dn_ld64(si, 0x00));   /* hThread */
        dn_st64(e, DEVT_U + 0x08, 0);                   /* lpThreadLocalBase */
        dn_st64(e, DEVT_U + 0x10, dn_ld64(si, 0x10));   /* lpStartAddress */
        break;

    case DN_DBG_CREATE_PROCESS:
        /* DBGUI_CREATE_PROCESS · HandleToProcess(+0), HandleToThread(+8),
         * NewProcess{ SubSystemKey(+16), FileHandle(+24), BaseOfImage(+32),
         * DebugInfoFileOffset(+40), DebugInfoSize(+44),
         * InitialThread{ SubSystemKey(+48), StartAddress(+56) } }. */
        dn_st32(e, DEVT_CODE, 3 /*CREATE_PROCESS_DEBUG_EVENT*/);
        dn_st64(e, DEVT_U + 0x00, dn_ld64(si, 0x18));   /* hFile        */
        dn_st64(e, DEVT_U + 0x08, dn_ld64(si, 0x00));   /* hProcess     */
        dn_st64(e, DEVT_U + 0x10, dn_ld64(si, 0x08));   /* hThread      */
        dn_st64(e, DEVT_U + 0x18, dn_ld64(si, 0x20));   /* lpBaseOfImage*/
        dn_st32(e, DEVT_U + 0x20, dn_ld32(si, 0x28));   /* dwDebugInfoFileOffset */
        dn_st32(e, DEVT_U + 0x24, dn_ld32(si, 0x2C));   /* nDebugInfoSize */
        dn_st64(e, DEVT_U + 0x28, 0);                   /* lpThreadLocalBase */
        dn_st64(e, DEVT_U + 0x30, dn_ld64(si, 0x38));   /* lpStartAddress */
        dn_st64(e, DEVT_U + 0x38, 0);                   /* lpImageName  */
        dn_st16(e, DEVT_U + 0x40, 1);                   /* fUnicode     */
        break;

    case DN_DBG_EXIT_THREAD:
        dn_st32(e, DEVT_CODE, 4 /*EXIT_THREAD_DEBUG_EVENT*/);
        dn_st32(e, DEVT_U + 0x00, dn_ld32(si, 0x00));   /* dwExitCode */
        break;

    case DN_DBG_EXIT_PROCESS:
        dn_st32(e, DEVT_CODE, 5 /*EXIT_PROCESS_DEBUG_EVENT*/);
        dn_st32(e, DEVT_U + 0x00, dn_ld32(si, 0x00));   /* dwExitCode */
        break;

    case DN_DBG_LOAD_DLL:
        /* DBGKM_LOAD_DLL · FileHandle(+0), BaseOfDll(+8),
         * DebugInfoFileOffset(+16), DebugInfoSize(+20), NamePointer(+24). */
        dn_st32(e, DEVT_CODE, 6 /*LOAD_DLL_DEBUG_EVENT*/);
        dn_st64(e, DEVT_U + 0x00, dn_ld64(si, 0x00));   /* hFile       */
        dn_st64(e, DEVT_U + 0x08, dn_ld64(si, 0x08));   /* lpBaseOfDll */
        dn_st32(e, DEVT_U + 0x10, dn_ld32(si, 0x10));   /* dwDebugInfoFileOffset */
        dn_st32(e, DEVT_U + 0x14, dn_ld32(si, 0x14));   /* nDebugInfoSize */
        dn_st64(e, DEVT_U + 0x18, dn_ld64(si, 0x18));   /* lpImageName  */
        dn_st16(e, DEVT_U + 0x20, 1);                   /* fUnicode     */
        break;

    case DN_DBG_UNLOAD_DLL:
        dn_st32(e, DEVT_CODE, 7 /*UNLOAD_DLL_DEBUG_EVENT*/);
        dn_st64(e, DEVT_U + 0x00, dn_ld64(si, 0x00));   /* lpBaseOfDll */
        break;

    default: {
        /* Las tres formas de excepcion · DBGKM_EXCEPTION lleva un
         * EXCEPTION_RECORD (152 bytes en x64) y un FirstChance detras.
         *
         * Y DOS CODIGOS DE EXCEPCION NO SON EXCEPCIONES: `DBG_PRINTEXCEPTION_C`
         * es un `OutputDebugString` y `DBG_RIPEXCEPTION` un aviso del sistema.
         * Entregarlos como excepcion haria que el depurador crea que el
         * programa fallo cuando lo unico que hizo fue imprimir. */
        u32 code = dn_ld32(si, 0x00);
        if (code == 0x40010006u /*DBG_PRINTEXCEPTION_C*/ ||
            code == 0x4001000Au /*DBG_PRINTEXCEPTION_WIDE_C*/) {
            /* OUTPUT_DEBUG_STRING_INFO · lpDebugStringData, fUnicode,
             * nDebugStringLength · salen de los parametros del record. */
            dn_st32(e, DEVT_CODE, 8 /*OUTPUT_DEBUG_STRING_EVENT*/);
            dn_st64(e, DEVT_U + 0x00, dn_ld64(si, 0x28));  /* param[1] */
            dn_st16(e, DEVT_U + 0x08, (u16)(code == 0x4001000Au));
            dn_st16(e, DEVT_U + 0x0A, (u16)dn_ld64(si, 0x20)); /* param[0] */
            break;
        }
        if (code == 0x40010007u /*DBG_RIPEXCEPTION*/) {
            dn_st32(e, DEVT_CODE, 9 /*RIP_EVENT*/);
            dn_st32(e, DEVT_U + 0x00, (u32)dn_ld64(si, 0x20));
            dn_st32(e, DEVT_U + 0x04, (u32)dn_ld64(si, 0x28));
            break;
        }
        dn_st32(e, DEVT_CODE, 1 /*EXCEPTION_DEBUG_EVENT*/);
        RtlMoveMemory(e + DEVT_U, si, 152);             /* EXCEPTION_RECORD */
        dn_st32(e, DEVT_U + 152, dn_ld32(si, 152));     /* dwFirstChance    */
        break;
    }
    }
    return STATUS_SUCCESS;
}

/* ── LAS QUE FALTABAN PARA QUE CUATRO ARCHIVOS DEL ORACULO ARRANQUEN ─────
 *
 * El oraculo resuelve sus punteros con `GetProcAddress` y llama SIN
 * comprobar, asi que una sola exportacion que falte manda el archivo entero
 * a la direccion cero y no mide nada.  Es el hallazgo O9 de este arbol, y van
 * seis veces.  Las de abajo son las doce que faltaban para string.c, rtlstr.c
 * y env.c.
 *
 * Ninguna es adorno: `RtlUpcaseUnicodeChar` es lo que hay debajo de toda
 * comparacion de nombres de NT —que no distinguen mayusculas— y el bloque de
 * entorno es de donde una muestra saca `%TEMP%`, `%APPDATA%` y `%USERNAME%`
 * antes de decidir donde copiarse. */

/* Mayuscula y minuscula de UN caracter · la tabla de NT completa (ver arriba).  Los sustitutos y lo que NT no
 * mapea salen tal cual, que es mejor que devolver otra letra. */
DN_EXPORT u16 RtlUpcaseUnicodeChar(u16 c)   { return dn_upcase(c); }
DN_EXPORT u16 RtlDowncaseUnicodeChar(u16 c) { return dn_downcase(c); }

/* Un caracter ANSI a Unicode · AVANZA el puntero que recibe, que es la parte
 * que sorprende: la firma es `WCHAR (CHAR **)` porque en una pagina de codigo
 * DBCS un caracter puede ocupar dos bytes.  Aqui es ASCII, asi que avanza
 * uno — y eso queda dicho en vez de escondido. */
DN_EXPORT u16 RtlAnsiCharToUnicodeChar(u8 **src)
{
    if (!src || !*src) return 0;
    u16 c = dn_acp_to_wc(**src);
    (*src)++;
    return c;
}

/* `STRING` es el mismo layout que `ANSI_STRING` · NT los usa como sinonimos y
 * por eso `RtlInitString` y `RtlInitAnsiString` hacen lo mismo.  Se
 * implementa LLAMANDO a la otra, no copiandola: dos cuerpos iguales se
 * separan el dia que uno aprenda algo. */
DN_EXPORT void RtlInitString(ANSI_STRING *d, const char *s)
{ RtlInitAnsiString(d, s); }

/* Compara dos `STRING` · devuelve <0, 0 o >0 como `memcmp`, y el signo sale
 * de la diferencia del PRIMER byte distinto.  Con `ci` puesto, pliega. */
DN_EXPORT s32 RtlCompareString(const ANSI_STRING *a, const ANSI_STRING *b,
                               u8 ci)
{
    if (!a || !b) return 0;
    u16 n = a->Length < b->Length ? a->Length : b->Length;
    for (u16 i = 0; i < n; ++i) {
        u8 x = a->Buffer[i], y = b->Buffer[i];
        if (ci) {
            if (x >= 'a' && x <= 'z') x = (u8)(x - 32);
            if (y >= 'a' && y <= 'z') y = (u8)(y - 32);
        }
        if (x != y) return (s32)x - (s32)y;
    }
    return (s32)a->Length - (s32)b->Length;
}

/* Copia `src` en `dst` EN MAYUSCULAS, hasta donde entre.
 *
 * `MaximumLength` manda: NT recorta y NO falla, y `Length` queda diciendo
 * cuanto hay de verdad.  Escribir mas alla seria pisar la pila del llamador,
 * que es el defecto que ya costo veinticinco aserciones en sync.c. */
DN_EXPORT void RtlUpperString(ANSI_STRING *dst, const ANSI_STRING *src)
{
    if (!dst || !src) return;
    u16 n = src->Length;
    if (n > dst->MaximumLength) n = dst->MaximumLength;
    for (u16 i = 0; i < n; ++i) {
        u8 c = src->Buffer[i];
        dst->Buffer[i] = (c >= 'a' && c <= 'z') ? (u8)(c - 32) : c;
    }
    dst->Length = n;
}

/* ── EL BLOQUE DE ENTORNO ────────────────────────────────────────────────
 *
 * Es una ristra de `NOMBRE=VALOR\0` cerrada por un `\0` de mas.  Vive en
 * `PEB->ProcessParameters->Environment` y es de donde una muestra saca
 * `%TEMP%`, `%APPDATA%` y `%USERNAME%` antes de decidir donde copiarse — o
 * sea que es superficie de analisis, no relleno.
 *
 * `env == NULL` quiere decir EL DEL PROCESO, en las cuatro funciones.  Es la
 * convencion de NT y tenerla en un solo sitio (`dn_env_of`) evita que una la
 * respete y otra no. */
static const u16 *dn_env_of(const u16 *env)
{ return env ? env : dn_env_block(); }

static u64 dn_env_bytes(const u16 *e)
{
    if (!e) return 0;
    const u16 *p = e;
    while (*p) { while (*p) ++p; ++p; }
    return (u64)(p - e + 1) * 2;      /* incluye el cero de cierre */
}

/* La adopcion · ver arriba de dn_alloc y LdrInitializeThunk.  Los `Buffer` que apuntan DENTRO del bloque viejo se trasladan (los que apuntan fuera, como el directorio
 * actual cuando vive aparte, quedan); si el entorno esta dentro del bloque, el bloque nuevo termina donde empieza el entorno (es lo que
 * `Size` significa en un bloque de proceso: env.c:534-537 recorre las cadenas y exige llegar justo a `params + Size`). */
static void dn_params_adopt(void)
{
    u8 *teb = dn_teb(); if (!teb) return;
    u8 *peb = *(u8 **)(teb + 0x60); if (!peb) return;
    u8 *par = *(u8 **)(peb + 0x20); if (!par) return;
    dn_hacq(); dn_hdr *own = dn_hdr_of(par); dn_hrel();
    if (own) return;
    u64 size = *(u32 *)(par + 4); if (size < 0x410) size = 0x410;
    u16 *env = *(u16 **)(par + 0x80); u64 envsz = *(u64 *)(par + 0x3F0);
    u64 psz = size;
    if (env && (u8 *)env > par && (u8 *)env < par + size) psz = (u64)((u8 *)env - par);
    u8 *np = (u8 *)dn_alloc(psz); if (!np) return;
    for (u64 k = 0; k < psz; ++k) np[k] = par[k];
    static const u16 OFF[8] = { 0x38, 0x50, 0x60, 0x70, 0xB0, 0xC0, 0xD0, 0xE0 };
    for (u32 k = 0; k < 8; ++k) {
        u8 **b = (u8 **)(np + OFF[k] + 8);
        if (*b >= par && *b < par + size) *b = np + (*b - par);
    }
    *(u32 *)(np + 0) = (u32)psz; *(u32 *)(np + 4) = (u32)psz;
    if (env) {
        if (!envsz) envsz = dn_env_bytes(env);
        u8 *ne = (u8 *)dn_alloc(envsz);
        if (ne) {
            for (u64 k = 0; k < envsz; ++k) ne[k] = ((u8 *)env)[k];
            *(u16 **)(np + 0x80) = (u16 *)ne; *(u64 *)(np + 0x3F0) = envsz;
        }
    }
    *(u8 **)(peb + 0x20) = np;
}

/* Busca la entrada `name` y devuelve su principio, o 0. */
static const u16 *dn_env_entry(const u16 *e, const u16 *name, u32 n)
{
    if (!e || !n) return 0;
    while (*e) {
        u32 k = dn_env_namelen(e);
        if (k == n && e[k] == '=') {
            u32 i = 0;
            while (i < n && dn_fold(e[i]) == dn_fold(name[i])) ++i;
            if (i == n) return e;
        }
        while (*e) ++e;
        ++e;
    }
    return 0;
}

DN_EXPORT NTSTATUS RtlCreateEnvironment(u8 inherit, u16 **env)
{
    if (!env) return STATUS_INVALID_PARAMETER;
    *env = 0;
    if (inherit) {
        const u16 *cur = dn_env_block();
        u64 nb = dn_env_bytes(cur);
        if (!nb) nb = 4;
        u16 *p = (u16 *)dn_alloc(nb + 4);
        if (!p) return STATUS_NO_MEMORY;
        if (cur) { for (u64 i = 0; i < nb / 2; ++i) p[i] = cur[i]; }
        else { p[0] = 0; p[1] = 0; }
        *env = p;
        return STATUS_SUCCESS;
    }
    /* Un bloque VACIO no es un puntero nulo: son dos ceros.  Devolver NULL
     * haria que quien lo recorra lea lo que haya delante. */
    u16 *p = (u16 *)dn_alloc(8);
    if (!p) return STATUS_NO_MEMORY;
    p[0] = 0; p[1] = 0;
    *env = p;
    return STATUS_SUCCESS;
}

/* El arena del blob NO libera · se dice en vez de fingir que si.  Devolver
 * SUCCESS es correcto —la operacion no puede fallar— y la divergencia es de
 * memoria, no de comportamiento observable. */
DN_EXPORT NTSTATUS RtlDestroyEnvironment(u16 *env)
{ (void)env; return STATUS_SUCCESS; }

DN_EXPORT NTSTATUS RtlQueryEnvironmentVariable_U(u16 *env,
                                                 const UNICODE_STRING *name,
                                                 UNICODE_STRING *value)
{
    if (!name || !value) return STATUS_INVALID_PARAMETER;
    const u16 *e = dn_env_of(env);
    const u16 *ent = dn_env_entry(e, name->Buffer, (u32)(name->Length / 2));
    if (!ent) return (NTSTATUS)0xC0000100u /*STATUS_VARIABLE_NOT_FOUND*/;

    const u16 *v = ent + dn_env_namelen(ent) + 1;
    u32 m = 0;
    while (v[m]) ++m;

    /* `Length` trae lo que HACE FALTA aunque no entre · asi el llamador sabe
     * cuanto reservar, que es el punto entero de BUFFER_TOO_SMALL. */
    value->Length = (u16)(m * 2);
    if (value->MaximumLength < (u16)(m * 2 + 2))
        return (NTSTATUS)0xC0000023u /*STATUS_BUFFER_TOO_SMALL*/;
    for (u32 i = 0; i < m; ++i) value->Buffer[i] = v[i];
    value->Buffer[m] = 0;
    return STATUS_SUCCESS;
}

/* `ProcessParameters->EnvironmentSize` · lo que MIDE el bloque, y es el tamaño del bloque de monton si lo es (env.c:596-643: se compara
 * contra HeapSize), o el largo del contenido si no (el bloque inicial, que escribe la caja y no esta en el monton). */
static void dn_env_set_size(u8 *par, u16 *env)
{
    u64 sz = RtlSizeHeap(0, 0, env);
    if (sz == (u64)-1) sz = dn_env_bytes(env);
    *(u64 *)(par + 0x3F0) = sz;
}

DN_EXPORT NTSTATUS RtlSetCurrentEnvironment(u16 *env, u16 **old)
{
    u8 *teb = dn_teb();
    if (!teb) return STATUS_INVALID_PARAMETER;
    u8 *peb = *(u8 **)(teb + 0x60);
    if (!peb) return STATUS_INVALID_PARAMETER;
    u8 *par = *(u8 **)(peb + 0x20);
    if (!par) return STATUS_INVALID_PARAMETER;
    u16 **slot = (u16 **)(par + 0x80);
    if (old) *old = *slot;
    *slot = env;
    dn_env_set_size(par, env);
    return STATUS_SUCCESS;
}

/* Poner o BORRAR una variable · `value == NULL` borra.
 *
 * El bloque se rearma ENTERO (en un temporal) en vez de parchearse en el sitio: una ristra de cadenas no tiene hueco donde crecer, y
 * escribir «un poco mas» sobre la que sigue es como se pierde la mitad del entorno sin que nada lo diga.  Pero el resultado VUELVE AL
 * MISMO BLOQUE si cabe en el (lo que midio env.c:627-643: borrar variables del entorno actual no cambia `EnvironmentSize` ni el bloque que
 * HeapSize ve), y si no, al nuevo, del tamaño EXACTO del contenido (env.c:594-604: `EnvironmentSize == largo == HeapSize`).
 *
 * El `=` en el NOMBRE partiria la entrada al releerla · salvo como PRIMER caracter, que NT admite (`=C:`, `=too`, `=`; env.c:708-717). */
DN_EXPORT NTSTATUS RtlSetEnvironmentVariable(u16 **env,
                                             const UNICODE_STRING *name,
                                             const UNICODE_STRING *value)
{
    if (!name || !name->Length) return STATUS_INVALID_PARAMETER;
    for (u16 i = 1; i < name->Length / 2; ++i)
        if (name->Buffer[i] == '=') return STATUS_INVALID_PARAMETER;

    u16 *cur = env ? *env : (u16 *)dn_env_block();
    const u16 *src = cur;
    u32 nn = (u32)(name->Length / 2);
    u32 vn = value ? (u32)(value->Length / 2) : 0;

    /* Borrar lo que no esta es EXITO (env.c:689-690, 700-701): no hay nada que hacer, y no es un error. */
    if (!value && !dn_env_entry(src, name->Buffer, nn)) return STATUS_SUCCESS;

    u64 have = dn_env_bytes(src);
    u64 cap = have + (u64)(nn + vn + 3) * 2 + 8;
    u16 *tmp = (u16 *)dn_alloc(cap);
    if (!tmp) return STATUS_NO_MEMORY;

    u64 o = 0;
    if (src) {
        const u16 *e = src;
        while (*e) {
            u32 k = dn_env_namelen(e);
            int same = 0;
            if (k == nn && e[k] == '=') {
                u32 i = 0;
                while (i < nn && dn_fold(e[i]) == dn_fold(name->Buffer[i])) ++i;
                same = (i == nn);
            }
            u32 len = 0;
            while (e[len]) ++len;
            if (!same) { for (u32 i = 0; i <= len; ++i) tmp[o++] = e[i]; }
            e += len + 1;
        }
    }
    if (value) {
        for (u32 i = 0; i < nn; ++i) tmp[o++] = name->Buffer[i];
        tmp[o++] = '=';
        for (u32 i = 0; i < vn; ++i) tmp[o++] = value->Buffer[i];
        tmp[o++] = 0;
    }
    tmp[o++] = 0;   /* el cero de cierre */
    u64 need = o * 2;

    u16 *dst;
    u64 cursz = cur ? RtlSizeHeap(0, 0, cur) : (u64)-1;
    if (cursz != (u64)-1 && cursz >= need) {
        for (u64 i = 0; i < o; ++i) cur[i] = tmp[i];     /* cabe donde estaba */
        dn_free(tmp);
        dst = cur;
    } else {
        dst = (u16 *)dn_alloc(need);                      /* del tamaño exacto */
        if (!dst) { dn_free(tmp); return STATUS_NO_MEMORY; }
        for (u64 i = 0; i < o; ++i) dst[i] = tmp[i];
        dn_free(tmp);
    }

    if (env) *env = dst;
    else (void)RtlSetCurrentEnvironment(dst, 0);
    return STATUS_SUCCESS;
}

/* ══ EL RUNTIME DE C QUE ntdll EXPORTA ══════════════════════════════════
 *
 * ntdll no es solo la puerta de las syscalls: EXPORTA un subconjunto del
 * runtime de C —`atoi`, `_itoa`, `qsort`, `sscanf`, `_snprintf`, `wcschr`,
 * los `is*`— porque el propio nucleo en modo usuario lo necesita antes de
 * que ninguna otra DLL este cargada.
 *
 * No es compatibilidad de adorno.  Una muestra que no quiera importar de
 * msvcrt —porque eso es una firma— llama a las de ntdll, que estan siempre
 * ahi.  daVE contestaba a todas con un salto a la direccion cero, o sea que
 * `string.c` del oraculo (mil aserciones) moria en su primera linea.
 *
 * LO QUE NO ESTA, Y ESTA DICHO: los formatos de PUNTO FLOTANTE (`%f`, `%e`,
 * `%g`).  Formatear un double correctamente sin biblioteca es un problema
 * aparte —redondeo, notacion, denormales— y hacerlo a medias daria numeros
 * que parecen bien y no lo estan, que es peor que no tenerlo.  Se emite `%f`
 * literal y el oraculo lo marca en rojo donde corresponde.
 */

/* ── CLASIFICACION DE CARACTERES ─────────────────────────────────────────
 *
 * Las mascaras son las de `ctype.h` de Microsoft y el oraculo las compara
 * como numeros (`iswctype` recibe la mascara directa), asi que estan
 * escritas como constantes con nombre y no a ojo. */
#define DN_UPPER   0x0001
#define DN_LOWER   0x0002
#define DN_DIGIT   0x0004
#define DN_SPACE   0x0008
#define DN_PUNCT   0x0010
#define DN_CONTROL 0x0020
#define DN_BLANK   0x0040
#define DN_HEX     0x0080
#define DN_ALPHA   0x0100

/* La tabla ANCHA (la de `iswctype`): las mascaras de los 256 primeros caracteres (tools/dave-gen-ctype.py; sale de
 * las categorias de Unicode mas las once excepciones de NT) y CERO para todo lo de arriba.  Las funciones de un byte
 * (`isalpha`…) son otra cosa: solo conocen ASCII —0x80..0xFF dan cero, como en la configuracion «C»— y el TAB no lleva
 * BLANK en ellas (si en la ancha).  El oraculo (string.c) mide las dos, caracter por caracter. */
static u16 dn_ctype(u32 c) { return c < 256 ? dn_wctype[c] : 0; }
static u16 dn_ctype8(s32 c)
{
    if (c < 0 || c > 0x7F) return 0;
    return c == 0x09 ? (u16)(DN_CONTROL | DN_SPACE) : dn_wctype[c];
}

/* Y devuelven la MASCARA ENMASCARADA, no 0/1: `isalpha('A')` es 1 (UPPER), `isalpha('a')` es 2 (LOWER), `isdigit('7')` es 4. */
DN_EXPORT s32 isalnum(s32 c)  { return dn_ctype8(c) & (DN_DIGIT|DN_LOWER|DN_UPPER); }
DN_EXPORT s32 isalpha(s32 c)  { return dn_ctype8(c) & (DN_LOWER|DN_UPPER); }
DN_EXPORT s32 iscntrl(s32 c)  { return dn_ctype8(c) & DN_CONTROL; }
DN_EXPORT s32 isdigit(s32 c)  { return dn_ctype8(c) & DN_DIGIT; }
DN_EXPORT s32 isgraph(s32 c)  { return dn_ctype8(c) & (DN_DIGIT|DN_PUNCT|DN_LOWER|DN_UPPER); }
DN_EXPORT s32 islower(s32 c)  { return dn_ctype8(c) & DN_LOWER; }
DN_EXPORT s32 isprint(s32 c)  { return dn_ctype8(c) & (DN_DIGIT|DN_BLANK|DN_PUNCT|DN_LOWER|DN_UPPER); }
DN_EXPORT s32 ispunct(s32 c)  { return dn_ctype8(c) & DN_PUNCT; }
DN_EXPORT s32 isspace(s32 c)  { return dn_ctype8(c) & DN_SPACE; }
DN_EXPORT s32 isupper(s32 c)  { return dn_ctype8(c) & DN_UPPER; }
DN_EXPORT s32 isxdigit(s32 c) { return dn_ctype8(c) & DN_HEX; }

/* `tolower` mira el BYTE bajo —como un `char` con signo— y si es A-Z suma 32 al ENTERO entero (`tolower(-447)` es -415);
 * `toupper` hace el viaje de verdad: el byte a la pagina ANSI, a Unicode, a mayuscula y de vuelta, y si no vuelve a
 * entrar en la pagina deja el valor como vino.  Las dos formas las mide string.c sobre -512..65534. */
DN_EXPORT s32 tolower(s32 c)
{ s32 b = (s32)(signed char)c; return (b >= 'A' && b <= 'Z') ? c + 32 : c; }
/* Solo cuenta el BYTE BAJO de `c` (el CRT lo pasa por la pagina de codigos: ANSI → Unicode → mayuscula → ANSI), y lo que la pagina no tiene sale como el
 * caracter por defecto `?`: toupper(0x...fe83) = 0x3f porque 0x83 es «ƒ» y su mayuscula (U+0191) no existe en 1252. */
DN_EXPORT s32 toupper(s32 c)
{
    return (s32)dn_acp_char(RtlUpcaseUnicodeChar(dn_acp_to_wc((u8)c)));
}

DN_EXPORT s32 iswalpha(u16 c)  { return dn_ctype(c) & (DN_ALPHA|DN_LOWER|DN_UPPER); }
DN_EXPORT s32 iswdigit(u16 c)  { return dn_ctype(c) & DN_DIGIT; }
DN_EXPORT s32 iswlower(u16 c)  { return dn_ctype(c) & DN_LOWER; }
DN_EXPORT s32 iswspace(u16 c)  { return dn_ctype(c) & DN_SPACE; }
DN_EXPORT s32 iswxdigit(u16 c) { return dn_ctype(c) & DN_HEX; }
DN_EXPORT s32 iswctype(u16 c, u16 mask) { return dn_ctype(c) & mask; }
/* `towlower` de ntdll NO es la tabla de NT: solo sube A-Z y los pares de Latin-1 (C0-D6, D8-DE), y lo demas sale
 * igual.  `towupper`, en cambio, SI es `RtlUpcaseUnicodeChar`.  Es una asimetria de Windows —no un olvido— y el
 * oraculo la mide caracter por caracter (string.c, los 65536). */
DN_EXPORT u16 towlower(u16 c)
{
    if ((c >= 'A' && c <= 'Z') || (c >= 0xC0 && c <= 0xD6) || (c >= 0xD8 && c <= 0xDE)) return (u16)(c + 32);
    return c;
}
DN_EXPORT u16 towupper(u16 c) { return RtlUpcaseUnicodeChar(c); }

/* ── CADENA → ENTERO ─────────────────────────────────────────────────────
 *
 * Un solo motor con dos lectores (estrecho y ancho) en vez de ocho copias.
 * Ocho copias de una regla de parseo se separan, y el sintoma seria que
 * `atoi` y `_wtoi` difieren en el espacio inicial o en el signo. */
typedef struct { const void *p; u64 i; int wide; } dn_rd;
static u32 dn_rd_at(const dn_rd *r, u64 k)
{ return r->wide ? ((const u16 *)r->p)[k] : (u32)((const u8 *)r->p)[k]; }

/* El CRT ancho acepta los digitos decimales de ALGUNOS sistemas de escritura como cifras (U+0E59 «tailandes nueve» vale 9; el tamil, no: la tabla de NT
 * solo los marca en estos bloques).  Devuelve 0..9, o -1 si no es una cifra. */
static int dn_udigit(u32 d, int wide)
{
    if (d >= '0' && d <= '9') return (int)(d - '0');
    if (!wide || d < 0x660) return -1;
    static const u16 Z[] = { 0x0660, 0x06f0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0c66, 0x0ce6, 0x0d66, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x17e0, 0x1810, 0xff10 };
    for (u32 k = 0; k < sizeof Z / sizeof *Z; ++k) if (d >= Z[k] && d < (u32)Z[k] + 10) return (int)(d - Z[k]);
    return -1;
}

/* Un motor, varios sombreros: devuelve la magnitud SATURADA (para strtol / strtoul), la que da la vuelta (lo que acumulan atoi y compañia) y el signo. */
typedef struct { u64 mag; u64 wrapped; int neg; int any; } dn_num;

static dn_num dn_strtox(dn_rd *r, u32 base)
{
    dn_num o = { 0, 0, 0, 0 };
    u64 i = 0;
    while (dn_ctype(dn_rd_at(r, i)) & DN_SPACE) ++i;
    u32 c = dn_rd_at(r, i);
    if (c == '-') { o.neg = 1; ++i; } else if (c == '+') ++i;
    /* `0x` solo cuando la base lo admite · con base 10 el `0` es un digito y
     * la `x` termina el numero, que es lo que hace el CRT. */
    if ((base == 0 || base == 16) && dn_udigit(dn_rd_at(r, i), r->wide) == 0 &&
        (dn_rd_at(r, i + 1) == 'x' || dn_rd_at(r, i + 1) == 'X')) {
        base = 16; i += 2;
    } else if (base == 0) {
        base = (dn_udigit(dn_rd_at(r, i), r->wide) == 0) ? 8 : 10;
    }
    for (;; ++i) {
        u32 d = dn_rd_at(r, i), n;
        int ud = dn_udigit(d, r->wide);
        if (ud >= 0) n = (u32)ud;
        else if (d >= 'a' && d <= 'z') n = d - 'a' + 10;
        else if (d >= 'A' && d <= 'Z') n = d - 'A' + 10;
        else break;
        if (n >= base) break;
        o.wrapped = o.wrapped * base + n;
        if (o.mag > (~(u64)0 - n) / base) o.mag = ~(u64)0; else o.mag = o.mag * base + n;
        o.any = 1;
    }
    r->i = o.any ? i : 0;                           /* sin una sola cifra no se avanza ni los espacios: endptr = el principio */
    return o;
}
static s32 dn_to_long(dn_num n)
{
    if (!n.neg) return n.mag > 0x7fffffffu ? 0x7fffffff : (s32)n.mag;
    return n.mag > 0x80000000u ? (s32)0x80000000 : (s32)(0u - (u32)n.mag);
}
static u32 dn_to_ulong(dn_num n)
{
    u32 m = n.mag > 0xffffffffu ? 0xffffffffu : (u32)n.mag;
    return n.neg ? 0u - m : m;
}
static s64 dn_wrap64(dn_num n) { return n.neg ? -(s64)n.wrapped : (s64)n.wrapped; }
DN_EXPORT s32 atoi(const char *s)
{ dn_rd r = { s, 0, 0 }; return (s32)dn_wrap64(dn_strtox(&r, 10)); }
DN_EXPORT s32 atol(const char *s)
{ dn_rd r = { s, 0, 0 }; return (s32)dn_wrap64(dn_strtox(&r, 10)); }
DN_EXPORT s64 _atoi64(const char *s)
{ dn_rd r = { s, 0, 0 }; return dn_wrap64(dn_strtox(&r, 10)); }
DN_EXPORT s32 _wtoi(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return (s32)dn_wrap64(dn_strtox(&r, 10)); }
DN_EXPORT s32 _wtol(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return (s32)dn_wrap64(dn_strtox(&r, 10)); }
DN_EXPORT s64 _wtoi64(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return dn_wrap64(dn_strtox(&r, 10)); }

/* strtol / strtoul del CRT de NT: SATURAN (LONG_MAX, LONG_MIN, ULONG_MAX), `-4294967295` en strtoul da 1 (la magnitud saturada, negada), y sin cifras el
 * puntero final es el del principio, no el que quedaria tras los espacios. */
DN_EXPORT s32 wcstol(const u16 *s, u16 **end, s32 base)
{
    dn_rd r = { s, 0, 1 };
    dn_num n = dn_strtox(&r, (u32)base);
    if (end) *end = (u16 *)(s + r.i);
    return dn_to_long(n);
}
DN_EXPORT u32 wcstoul(const u16 *s, u16 **end, s32 base)
{
    dn_rd r = { s, 0, 1 };
    dn_num n = dn_strtox(&r, (u32)base);
    if (end) *end = (u16 *)(s + r.i);
    return dn_to_ulong(n);
}

/* ── ENTERO → CADENA ─────────────────────────────────────────────────────
 *
 * Igual: un motor, dos escritores.  El CRT de Microsoft NO pone `0x` ni
 * signo `+`, y con base distinta de 10 trata el valor como SIN SIGNO — que
 * es la diferencia que hace que `_itoa(-1, b, 16)` de "ffffffff" y no "-1". */
static u32 dn_itoa_core(u64 v, int neg, u32 base, char *out)
{
    char tmp[72];
    u32 n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        u32 d = (u32)(v % base);
        tmp[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v /= base;
    }
    u32 o = 0;
    if (neg) out[o++] = '-';
    while (n) out[o++] = tmp[--n];
    out[o] = 0;
    return o;
}
static void dn_itoa_w(u64 v, int neg, u32 base, u16 *out)
{
    char tmp[72];
    u32 n = dn_itoa_core(v, neg, base, tmp);
    for (u32 i = 0; i <= n; ++i) out[i] = (u16)(u8)tmp[i];
}

DN_EXPORT char *_itoa(s32 v, char *b, s32 base)
{ int neg = (base == 10 && v < 0);
  dn_itoa_core(neg ? (u64)(-(s64)v) : (u64)(u32)v, neg, (u32)base, b); return b; }
DN_EXPORT char *_ltoa(s32 v, char *b, s32 base)
{ return _itoa(v, b, base); }
DN_EXPORT char *_ultoa(u32 v, char *b, s32 base)
{ dn_itoa_core(v, 0, (u32)base, b); return b; }
DN_EXPORT char *_i64toa(s64 v, char *b, s32 base)
{ int neg = (base == 10 && v < 0);
  dn_itoa_core(neg ? (u64)(-v) : (u64)v, neg, (u32)base, b); return b; }
DN_EXPORT char *_ui64toa(u64 v, char *b, s32 base)
{ dn_itoa_core(v, 0, (u32)base, b); return b; }

DN_EXPORT u16 *_itow(s32 v, u16 *b, s32 base)
{ int neg = (base == 10 && v < 0);
  dn_itoa_w(neg ? (u64)(-(s64)v) : (u64)(u32)v, neg, (u32)base, b); return b; }
DN_EXPORT u16 *_ltow(s32 v, u16 *b, s32 base)
{ return _itow(v, b, base); }
DN_EXPORT u16 *_ultow(u32 v, u16 *b, s32 base)
{ dn_itoa_w(v, 0, (u32)base, b); return b; }
DN_EXPORT u16 *_i64tow(s64 v, u16 *b, s32 base)
{ int neg = (base == 10 && v < 0);
  dn_itoa_w(neg ? (u64)(-v) : (u64)v, neg, (u32)base, b); return b; }
DN_EXPORT u16 *_ui64tow(u64 v, u16 *b, s32 base)
{ dn_itoa_w(v, 0, (u32)base, b); return b; }

/* ── CADENAS ─────────────────────────────────────────────────────────────*/
/* Las del CRT de ntdll solo conocen ASCII: `_wcslwr` baja A-Z, `_wcsupr` sube a-z, y `_wcsicmp`/`_wcsnicmp`
 * comparan con A-Z bajadas.  Y devuelven la DIFERENCIA de los caracteres, no -1/0/1: el oraculo (string.c) lo
 * mide para los 0x300 x 0x300 pares, y un programa que ordena por ese valor ve el de Windows. */
static u16 dn_alow(u16 c) { return (c >= 'A' && c <= 'Z') ? (u16)(c + 32) : c; }
DN_EXPORT u16 *_wcslwr(u16 *s)
{ for (u16 *p = s; p && *p; ++p) *p = dn_alow(*p); return s; }
DN_EXPORT u16 *_wcsupr(u16 *s)
{ for (u16 *p = s; p && *p; ++p) if (*p >= 'a' && *p <= 'z') *p = (u16)(*p - 32); return s; }

DN_EXPORT s32 _wcsicmp(const u16 *a, const u16 *b)
{
    for (;; ++a, ++b) {
        s32 d = (s32)dn_alow(*a) - (s32)dn_alow(*b);
        if (d || !*a) return d;
    }
}
DN_EXPORT s32 _wcsnicmp(const u16 *a, const u16 *b, u64 n)
{
    for (; n; --n, ++a, ++b) {
        s32 d = (s32)dn_alow(*a) - (s32)dn_alow(*b);
        if (d || !*a) return d;
    }
    return 0;
}
DN_EXPORT s32 _strnicmp(const char *a, const char *b, u64 n)
{
    for (; n; --n, ++a, ++b) {
        u32 x = (u8)*a, y = (u8)*b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return (s32)x - (s32)y;       /* la DIFERENCIA, como en Windows x64 (-2 para "a" y "C"), no -1/1 */
        if (!x) return 0;
    }
    return 0;
}

/* `wcschr` con `c == 0` devuelve el TERMINADOR, no NULL · es el contrato de
 * `strchr` y el oraculo lo comprueba. */
DN_EXPORT u16 *wcschr(const u16 *s, u16 c)
{ for (; *s; ++s) if (*s == c) return (u16 *)s; return c ? 0 : (u16 *)s; }
DN_EXPORT u16 *wcsrchr(const u16 *s, u16 c)
{
    const u16 *last = 0;
    for (;; ++s) { if (*s == c) last = s; if (!*s) break; }
    return (u16 *)last;
}
DN_EXPORT void *memchr(const void *m, s32 c, u64 n)
{
    const u8 *p = (const u8 *)m;
    for (u64 i = 0; i < n; ++i) if (p[i] == (u8)c) return (void *)(p + i);
    return 0;
}

/* ── ORDENAR Y BUSCAR ────────────────────────────────────────────────────
 *
 * `qsort` es el de Microsoft, no un monticulo: el contrato no promete estabilidad, pero EL ORDEN EN QUE QUEDAN LOS ELEMENTOS QUE COMPARAN IGUAL es observable (un
 * programa que ordena registros por una clave repetida los lista en ese orden, y el oraculo lo mide: `wine, WINE, Wine` tras ordenar sin distinguir
 * mayusculas).  Es el algoritmo clasico del CRT de Microsoft: hasta 8 elementos, un orden por seleccion del maximo («shortsort»); de ahi para arriba,
 * quicksort con mediana de tres que sigue por la parte MAS PEQUEÑA para que la pila de trabajo quede acotada (62 pares).  El peor caso sigue siendo
 * cuadratico con entradas adversarias, y queda dicho. */
static void dn_swap(u8 *a, u8 *b, u64 n)
{ if (a == b) return; for (u64 i = 0; i < n; ++i) { u8 t = a[i]; a[i] = b[i]; b[i] = t; } }

typedef s32 (__attribute__((ms_abi)) *dn_cmp_fn)(const void *, const void *);

static void dn_shortsort(u8 *lo, u8 *hi, u64 w, dn_cmp_fn cmp)
{
    while (hi > lo) {
        u8 *max = lo;
        for (u8 *p = lo + w; p <= hi; p += w) if (cmp(p, max) > 0) max = p;
        dn_swap(max, hi, w);
        hi -= w;
    }
}

DN_EXPORT void qsort(void *base, u64 n, u64 w, dn_cmp_fn cmp)
{
    if (!base || !cmp || w == 0 || n < 2) return;
    enum { CUTOFF = 8, STKSIZ = 62 };
    u8 *lostk[STKSIZ], *histk[STKSIZ];
    int stk = 0;
    u8 *lo = (u8 *)base, *hi = lo + w * (n - 1);
    for (;;) {
        u64 size = (u64)(hi - lo) / w + 1;
        if (size <= CUTOFF) {
            dn_shortsort(lo, hi, w, cmp);
        } else {
            u8 *mid = lo + (size / 2) * w;
            if (cmp(lo, mid) > 0) dn_swap(lo, mid, w);
            if (cmp(lo, hi) > 0) dn_swap(lo, hi, w);
            if (cmp(mid, hi) > 0) dn_swap(mid, hi, w);
            u8 *loguy = lo, *higuy = hi;
            for (;;) {
                if (mid > loguy) { do { loguy += w; } while (loguy < mid && cmp(loguy, mid) <= 0); }
                if (mid <= loguy) { do { loguy += w; } while (loguy <= hi && cmp(loguy, mid) <= 0); }
                do { higuy -= w; } while (higuy > mid && cmp(higuy, mid) > 0);
                if (higuy < loguy) break;
                dn_swap(loguy, higuy, w);
                if (mid == higuy) mid = loguy;
            }
            higuy += w;
            if (mid < higuy) { do { higuy -= w; } while (higuy > mid && cmp(higuy, mid) == 0); }
            if (mid >= higuy) { do { higuy -= w; } while (higuy > lo && cmp(higuy, mid) == 0); }
            if (higuy - lo >= hi - loguy) {
                if (lo < higuy) { lostk[stk] = lo; histk[stk] = higuy; ++stk; }
                if (loguy < hi) { lo = loguy; continue; }
            } else {
                if (loguy < hi) { lostk[stk] = loguy; histk[stk] = hi; ++stk; }
                if (lo < higuy) { hi = higuy; continue; }
            }
        }
        if (--stk < 0) break;
        lo = lostk[stk]; hi = histk[stk];
    }
}

DN_EXPORT void *bsearch(const void *key, const void *base, u64 n, u64 sz,
                        dn_cmp_fn cmp)
{
    if (!key || !base || !cmp || !sz) return 0;
    const u8 *b = (const u8 *)base;
    u64 lo = 0, hi = n;
    while (lo < hi) {
        u64 mid = lo + (hi - lo) / 2;
        s32 r = cmp(key, b + mid * sz);
        if (r == 0) return (void *)(b + mid * sz);
        if (r < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}

/* ── `printf` · UN MOTOR, CUATRO PUERTAS ─────────────────────────────────
 *
 * `_snprintf` y `_snwprintf` difieren solo en el ancho de la SALIDA, y las
 * versiones `_s` en que truncan con cero y devuelven -1 en vez de el largo.
 * Escribirlas por separado serian cuatro copias de las reglas de formato.
 *
 * `_snprintf` NO termina en cero cuando el texto llena el buffer justo · es
 * la diferencia clasica con `snprintf` de C99 y el oraculo la mide. */
typedef struct { void *p; u64 cap, n; int wide; } dn_out;

static void dn_put(dn_out *o, u32 c)
{
    if (o->p && o->n < o->cap) {
        if (o->wide) ((u16 *)o->p)[o->n] = (u16)c;
        else ((char *)o->p)[o->n] = (char)c;
    }
    o->n++;
}

static void dn_pad(dn_out *o, u32 c, s64 k)
{ while (k-- > 0) dn_put(o, c); }

static u64 dn_vfmt(dn_out *o, const void *fmt, int fmt_wide, __builtin_ms_va_list ap)
{
    u64 i = 0;
    for (;;) {
        u32 c = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
        if (!c) break;
        ++i;
        if (c != '%') { dn_put(o, c); continue; }

        int left = 0, zero = 0, plus = 0, space = 0, alt = 0;
        for (;;) {
            u32 f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
            if (f == '-') left = 1; else if (f == '0') zero = 1;
            else if (f == '+') plus = 1; else if (f == ' ') space = 1;
            else if (f == '#') alt = 1; else break;
            ++i;
        }
        s64 width = 0;
        { u32 f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
          if (f == '*') { width = __builtin_va_arg(ap, s32); ++i;
                          if (width < 0) { left = 1; width = -width; } }
          else while (f >= '0' && f <= '9') {
              width = width * 10 + (f - '0'); ++i;
              f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i]; } }
        s64 prec = -1;
        { u32 f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
          if (f == '.') {
              ++i; prec = 0;
              f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
              if (f == '*') { prec = __builtin_va_arg(ap, s32); ++i; }
              else while (f >= '0' && f <= '9') {
                  prec = prec * 10 + (f - '0'); ++i;
                  f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i]; } } }

        /* LOS MODIFICADORES, uno por uno, medidos con la tabla de string.c (el oraculo trae las combinaciones, en las dos anchuras de la cadena de formato):
         *   · enteros: dos `l` SEGUIDAS, `I64`, `z`, `t` o `j` son 64 bits (y ganan a una `h`); si no, una `h` (o varias) son 16 y `I32`, `l`, `w` son 32;
         *   · cadenas y caracteres: `h` y `w` JUNTAS (en cualquier orden y con las `l` que sea) dan el ancho CONTRARIO al de la cadena de formato, sea `s` o `S`;
         *     una `h` sola fuerza estrecha, una `w` sola ancha, y las `l` alternan: un numero IMPAR de `l` es ancho y uno par no cambia nada. */
        int nl = 0, ll = 0, prevl = 0, hasH = 0, hasW = 0, i64 = 0, i32 = 0;
        for (;;) {
            u32 f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
            if (f == 'l') { ++nl; if (prevl) ll = 1; prevl = 1; ++i; continue; }
            prevl = 0;
            if (f == 'h') { hasH = 1; ++i; }
            else if (f == 'w') { hasW = 1; ++i; }
            else if (f == 'L') ++i;                  /* la `L` de un `%Ls` no cuenta */
            else if (f == 'z' || f == 't' || f == 'j') { i64 = 1; ++i; }
            else if (f == 'I') {
                u32 a = fmt_wide ? ((const u16 *)fmt)[i+1] : (u32)((const u8 *)fmt)[i+1];
                u32 b = fmt_wide ? ((const u16 *)fmt)[i+2] : (u32)((const u8 *)fmt)[i+2];
                if (a == '6' && b == '4') { i64 = 1; i += 3; }
                else if (a == '3' && b == '2') { i32 = 1; i += 3; }
                else { i64 = 1; ++i; }               /* `%Ix` · tamaño de puntero */
            } else break;
        }
        int sz64 = (ll || i64) && !i32, sz16 = hasH && !sz64;
        /* ¿de que ancho es el ARGUMENTO de cadena o de caracter? */
        int native_wide = fmt_wide ? 1 : 0;
        u32 cv = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
        int upper = (cv == 'S' || cv == 'C');
        int arg_wide;
        if (hasH && hasW) arg_wide = !native_wide;
        else if (hasH) arg_wide = 0;
        else if (hasW) arg_wide = 1;
        else if (nl & 1) arg_wide = 1;
        else arg_wide = upper ? !native_wide : native_wide;
        if (cv) ++i;

        char num[80];
        u32 nlen = 0;
        const char *pre = "";
        switch (cv) {
        case 'd': case 'i': {
            s64 v = sz64 ? __builtin_va_arg(ap, s64) : (s64)__builtin_va_arg(ap, s32);
            if (sz16) v = (short)v;
            int neg = v < 0;
            nlen = dn_itoa_core(neg ? (u64)(-v) : (u64)v, 0, 10, num);
            pre = neg ? "-" : (plus ? "+" : (space ? " " : ""));
            break; }
        case 'u': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
            if (sz16) v = (u16)v;
            nlen = dn_itoa_core(v, 0, 10, num); break; }
        case 'o': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
            if (sz16) v = (u16)v;
            nlen = dn_itoa_core(v, 0, 8, num); if (alt) pre = "0"; break; }
        case 'x': case 'X': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
            if (sz16) v = (u16)v;
            nlen = dn_itoa_core(v, 0, 16, num);
            if (cv == 'X') for (u32 k = 0; k < nlen; ++k)
                if (num[k] >= 'a' && num[k] <= 'f') num[k] = (char)(num[k] - 32);
            if (alt && v) pre = (cv == 'X') ? "0X" : "0x";
            break; }
        case 'p': {
            u64 v = (u64)__builtin_va_arg(ap, void *);
            nlen = dn_itoa_core(v, 0, 16, num);
            for (u32 k = 0; k < nlen; ++k)
                if (num[k] >= 'a' && num[k] <= 'f') num[k] = (char)(num[k] - 32);
            /* El CRT de Microsoft rellena el puntero a 16 digitos con ceros. */
            while (nlen < 16) { for (u32 k = nlen; k > 0; --k) num[k] = num[k-1];
                                num[0] = '0'; ++nlen; }
            num[nlen] = 0;
            break; }
        case 'c': case 'C': {
            u32 ch = __builtin_va_arg(ap, u32);
            u32 out = arg_wide ? (u32)(u16)ch : (u32)(u8)ch;
            /* de un ancho al otro se pasa por la pagina de codigos: un ancho que la 1252 no tiene sale como `?`, y un byte sube por la 1252 */
            if (arg_wide && !native_wide) out = dn_acp_char((u16)ch);
            else if (!arg_wide && native_wide) out = dn_acp_to_wc((u8)ch);
            s64 k = width - 1;
            if (!left) dn_pad(o, ' ', k);
            dn_put(o, out);
            if (left) dn_pad(o, ' ', k);
            continue; }
        case 's': case 'S': {
            const void *sp = __builtin_va_arg(ap, void *);
            static const u16 NULW[] = { '(','n','u','l','l',')',0 };
            static const char NULA[] = "(null)";
            int sw = arg_wide;
            if (!sp) { sp = sw ? (const void *)NULW : (const void *)NULA; }
            u64 sl = 0;
            while ((sw ? ((const u16 *)sp)[sl] : (u32)((const u8 *)sp)[sl]) &&
                   (prec < 0 || sl < (u64)prec)) ++sl;
            s64 k = width - (s64)sl;
            if (!left) dn_pad(o, ' ', k);
            for (u64 j = 0; j < sl; ++j) {
                u32 ch = sw ? ((const u16 *)sp)[j] : (u32)((const u8 *)sp)[j];
                if (sw && !native_wide) ch = dn_acp_char((u16)ch);
                else if (!sw && native_wide) ch = dn_acp_to_wc((u8)ch);
                dn_put(o, ch);
            }
            if (left) dn_pad(o, ' ', k);
            continue; }
        case '%': dn_put(o, '%'); continue;
        case 0:   continue;
        default:
            /* Un especificador desconocido se escribe como el caracter SOLO (sin el porciento ni argumento): «%qu» da «qu» y «%u% » da «10» y un espacio. */
            dn_put(o, cv); continue;
        }

        u32 plen = 0; while (pre[plen]) ++plen;
        s64 zeros = (prec >= 0) ? prec - (s64)nlen : 0;
        if (zeros < 0) zeros = 0;
        s64 k = width - (s64)nlen - (s64)plen - zeros;
        if (!left && !zero) dn_pad(o, ' ', k);
        for (u32 j = 0; j < plen; ++j) dn_put(o, (u8)pre[j]);
        if (!left && zero && prec < 0) dn_pad(o, '0', k);
        dn_pad(o, '0', zeros);
        for (u32 j = 0; j < nlen; ++j) dn_put(o, (u8)num[j]);
        if (left) dn_pad(o, ' ', k);
    }
    return o->n;
}

/* `_snprintf` / `_snwprintf`: SIN cero cuando el texto llena el buffer justo (es la diferencia con `snprintf` de C99, y el llamador que la ignore lee mas alla),
 * -1 si no entro, y con un buffer NULL de largo 0 devuelve el largo que haria falta («cuanto mide esto») en vez de -1. */
static s32 dn_snprintf_ret(dn_out *o, u64 n, u64 cap, int wide)
{
    if (o->p && n < cap) { if (wide) ((u16 *)o->p)[n] = 0; else ((char *)o->p)[n] = 0; }
    if (!o->p && !cap) return (s32)n;
    return (n > cap) ? -1 : (s32)n;
}
DN_EXPORT s32 _snprintf(char *buf, u64 cap, const char *fmt, ...)
{
    dn_out o = { buf, cap, 0, 0 };
    __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 0, ap);
    __builtin_ms_va_end(ap);
    return dn_snprintf_ret(&o, n, cap, 0);
}

DN_EXPORT s32 _snwprintf(u16 *buf, u64 cap, const u16 *fmt, ...)
{
    dn_out o = { buf, cap, 0, 1 };
    __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 1, ap);
    __builtin_ms_va_end(ap);
    return dn_snprintf_ret(&o, n, cap, 1);
}

/* Las `_s` SIEMPRE terminan en cero · con `count` menor que el buffer, lo que pasa de `count` se corta (con cero) y devuelve -1; si el buffer no da para el
 * texto y el cero, lo deja VACIO (`buf[0] = 0`) y devuelve -1; `_TRUNCATE` (count = -1) corta a `size - 1`.  El cero se come un caracter del buffer, que es
 * justamente el precio de la version «segura». */
static s32 dn_snprintf_s(dn_out *o, u64 n, u64 cap, u64 count, int wide)
{
    if (!o->p || !cap) return -1;
#define DN_S_PUT(i, v) do { if (wide) ((u16 *)o->p)[i] = (u16)(v); else ((char *)o->p)[i] = (char)(v); } while (0)
    if (count == ~(u64)0) {                                      /* _TRUNCATE */
        if (n < cap) { DN_S_PUT(n, 0); return (s32)n; }
        DN_S_PUT(cap - 1, 0);
        return -1;
    }
    if (n > count && count < cap) { DN_S_PUT(count, 0); return -1; }
    if (n >= cap) { DN_S_PUT(0, 0); return -1; }
    DN_S_PUT(n, 0);
    return (s32)n;
#undef DN_S_PUT
}
DN_EXPORT s32 _snprintf_s(char *buf, u64 cap, u64 count, const char *fmt, ...)
{
    u64 lim = (count == ~(u64)0 || count >= cap) ? cap : count;     /* se escribe como mucho `count` caracteres (y el cero lo pone dn_snprintf_s) */
    dn_out o = { buf, lim, 0, 0 };
    __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 0, ap);
    __builtin_ms_va_end(ap);
    return dn_snprintf_s(&o, n, cap, count, 0);
}

DN_EXPORT s32 _snwprintf_s(u16 *buf, u64 cap, u64 count, const u16 *fmt, ...)
{
    u64 lim = (count == ~(u64)0 || count >= cap) ? cap : count;
    dn_out o = { buf, lim, 0, 1 };
    __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 1, ap);
    __builtin_ms_va_end(ap);
    return dn_snprintf_s(&o, n, cap, count, 1);
}

/* ── `sscanf` ────────────────────────────────────────────────────────────
 *
 * Lo que daVE modela: `%d %i %u %x %o %c %s %n %%`, con ancho y con `*`
 * (leer y descartar).  Lo que NO: punto flotante y clases `%[...]`.  Estan
 * dichos, y un especificador que no se modela CORTA la lectura y devuelve lo
 * que llevaba — que es lo que hace el CRT cuando algo no casa. */
DN_EXPORT s32 sscanf(const char *src, const char *fmt, ...)
{
    __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt);
    u64 si = 0, fi = 0;
    s32 got = 0;
    for (;;) {
        char f = fmt[fi];
        if (!f) break;
        ++fi;
        if (dn_ctype((u8)f) & DN_SPACE) {
            while (dn_ctype((u8)src[si]) & DN_SPACE) ++si;
            continue;
        }
        if (f != '%') {
            if (src[si] != f) break;
            ++si; continue;
        }
        int skip = 0;
        if (fmt[fi] == '*') { skip = 1; ++fi; }
        s64 width = 0;
        while (fmt[fi] >= '0' && fmt[fi] <= '9') width = width * 10 + (fmt[fi++] - '0');
        int sz64 = 0;
        for (;;) {
            if (fmt[fi] == 'l' || fmt[fi] == 'h') { if (fmt[fi] == 'l') sz64++; ++fi; }
            else if (fmt[fi] == 'I' && fmt[fi+1] == '6' && fmt[fi+2] == '4') { sz64 = 2; fi += 3; }
            else break;
        }
        char cv = fmt[fi]; if (cv) ++fi;
        if (cv == '%') { if (src[si] != '%') break; ++si; continue; }
        if (cv == 'n') { if (!skip) *__builtin_va_arg(ap, s32 *) = (s32)si; continue; }
        if (cv == 'c') {
            u64 k = width ? (u64)width : 1;
            char *d = skip ? 0 : __builtin_va_arg(ap, char *);
            for (u64 j = 0; j < k; ++j) { if (!src[si]) goto fin; if (d) d[j] = src[si]; ++si; }
            if (!skip) ++got;
            continue;
        }
        while (dn_ctype((u8)src[si]) & DN_SPACE) ++si;
        if (!src[si]) break;
        if (cv == 's') {
            char *d = skip ? 0 : __builtin_va_arg(ap, char *);
            u64 j = 0;
            while (src[si] && !(dn_ctype((u8)src[si]) & DN_SPACE) &&
                   (!width || j < (u64)width)) { if (d) d[j] = src[si]; ++si; ++j; }
            if (d) d[j] = 0;
            if (!skip) ++got;
            continue;
        }
        if (cv == 'd' || cv == 'i' || cv == 'u' || cv == 'x' || cv == 'X' || cv == 'o') {
            u32 base = (cv == 'x' || cv == 'X') ? 16 : (cv == 'o' ? 8 :
                       (cv == 'i' ? 0 : 10));
            dn_rd r = { src + si, 0, 0 };
            dn_num nn = dn_strtox(&r, base);
            s64 v = dn_wrap64(nn);
            if (!nn.any) break;
            si += r.i;
            if (!skip) {
                void *d = __builtin_va_arg(ap, void *);
                if (sz64 >= 2) *(s64 *)d = v; else *(s32 *)d = (s32)v;
                ++got;
            }
            continue;
        }
        break;   /* especificador no modelado · se corta y se dice con el conteo */
    }
fin:
    __builtin_ms_va_end(ap);
    return got;
}

/* ══ LAS `Rtl*` DE CADENA QUE FALTABAN ══════════════════════════════════
 *
 * Son la mitad de ntdll que nunca toca una syscall, y la que mas usa
 * cualquier programa: convertir entre `ANSI_STRING` y `UNICODE_STRING`,
 * parsear numeros, comparar sin distinguir mayusculas, armar y deshacer
 * GUIDs.  `rtlstr.c` del oraculo las resuelve por nombre y llama sin
 * comprobar, asi que faltaba una y el archivo entero saltaba a cero.
 */

DN_EXPORT char RtlUpperChar(char c)
{ return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c; }

/* ── CADENA → ENTERO, LA FORMA DE NT ─────────────────────────────────────
 *
 * `RtlCharToInteger` y `RtlUnicodeStringToInteger` son el mismo parseo con dos lectores.  NO es el de `strtol`:
 *   · se salta TODO caracter de 1 a 32 (no solo los «espacios»), y despues admite UN signo;
 *   · base 0 se deduce SOLO de `0b`, `0o` o `0x` en minuscula —cualquier otra cosa es decimal, y `056789` vale 56789 y
 *     `0d12` vale 0—; con una base explicita el prefijo no existe y `0x10` en base 16 son los digitos «0», «x»: se para en la x;
 *   · se desborda en silencio (modulo 2^32) y no hay error por un numero que no empieza con digito: vale 0 y es EXITO;
 *   · una base que no sea 0, 2, 8, 10 o 16 es INVALID_PARAMETER, y se comprueba ANTES que el puntero de salida (un
 *     puntero NULL con base buena es ACCESS_VIOLATION, con base mala es INVALID_PARAMETER).
 * La version ancha respeta `Length` (que cuenta bytes: uno impar pierde el ultimo medio caracter). */
static NTSTATUS dn_str_to_int(const dn_rd *r, u64 n, u32 base, u32 *out)
{
    u64 i = 0;
    u32 c;
    while (i < n && (c = dn_rd_at(r, i)) != 0 && c <= ' ') ++i;
    int neg = 0;
    c = i < n ? dn_rd_at(r, i) : 0;
    if (c == '+') ++i;
    else if (c == '-') { neg = 1; ++i; }
    if (base == 0) {
        base = 10;
        if (i + 1 < n && dn_rd_at(r, i) == '0') {
            u32 p = dn_rd_at(r, i + 1);
            if (p == 'b') { base = 2; i += 2; }
            else if (p == 'o') { base = 8; i += 2; }
            else if (p == 'x') { base = 16; i += 2; }
        }
    } else if (base != 2 && base != 8 && base != 10 && base != 16) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!out) return STATUS_ACCESS_VIOLATION;
    u32 v = 0;
    for (; i < n; ++i) {
        u32 d = dn_rd_at(r, i), k;
        if (d >= '0' && d <= '9') k = d - '0';
        else if (d >= 'a' && d <= 'f') k = d - 'a' + 10;
        else if (d >= 'A' && d <= 'F') k = d - 'A' + 10;
        else break;
        if (k >= base) break;
        v = v * base + k;
    }
    *out = neg ? 0u - v : v;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlCharToInteger(const char *s, u32 base, u32 *out)
{ if (!s) return STATUS_ACCESS_VIOLATION;
  dn_rd r = { s, 0, 0 }; return dn_str_to_int(&r, ~0ull, base, out); }

DN_EXPORT NTSTATUS RtlUnicodeStringToInteger(const UNICODE_STRING *s, u32 base,
                                             u32 *out)
{ if (!s || !s->Buffer) return STATUS_ACCESS_VIOLATION;
  dn_rd r = { s->Buffer, 0, 1 }; return dn_str_to_int(&r, s->Length / 2, base, out); }

/* ── ENTERO → CADENA, LA FORMA DE NT ─────────────────────────────────────
 *
 * `length` de `RtlIntegerToChar` SI es la capacidad del buffer (el oraculo: 123 con length 11 da «123» y un cero, y el
 * resto del buffer queda como estaba; antes se lo trataba como un ancho minimo y se rellenaba con ceros).  Los digitos tienen
 * que caber; el cero final solo se escribe si sobra sitio, asi que length igual al numero de digitos es EXITO sin
 * terminador.  Los digitos hexadecimales salen en MAYUSCULA, a diferencia de `_itoa`.  El orden de las comprobaciones
 * es el de NT: base, despues si cabe, y recien al final el puntero (NULL con length 0 es BUFFER_OVERFLOW). */
static NTSTATUS dn_int_to_str(u32 v, u32 base, char *tmp, u32 *n)
{
    if (base == 0) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return STATUS_INVALID_PARAMETER;
    u32 k = dn_itoa_core(v, 0, base, tmp);
    for (u32 i = 0; i < k; ++i)
        if (tmp[i] >= 'a' && tmp[i] <= 'f') tmp[i] = (char)(tmp[i] - 32);
    *n = k;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlIntegerToChar(u32 v, u32 base, u32 length, char *out)
{
    char tmp[80]; u32 n = 0;
    NTSTATUS st = dn_int_to_str(v, base, tmp, &n);
    if (st != STATUS_SUCCESS) return st;
    if (n > length) return STATUS_BUFFER_OVERFLOW;
    if (!out) return STATUS_ACCESS_VIOLATION;
    for (u32 i = 0; i < n; ++i) out[i] = tmp[i];
    if (n < length) out[n] = 0;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlIntegerToUnicodeString(u32 v, u32 base,
                                             UNICODE_STRING *out)
{
    char tmp[80]; u32 n = 0;
    NTSTATUS st = dn_int_to_str(v, base, tmp, &n);
    if (st != STATUS_SUCCESS) return st;
    if (!out) return STATUS_ACCESS_VIOLATION;
    /* El cero final CUENTA para la capacidad y NO para `Length` · es la
     * distincion de siempre entre `MaximumLength` y `Length`, y aqui decide
     * si el numero entra o no (a diferencia de RtlIntegerToChar: NT lo hace pasar por
     * RtlAnsiStringToUnicodeString, que exige sitio para el cero). */
    if (out->MaximumLength < (u16)((n + 1) * 2)) return STATUS_BUFFER_OVERFLOW;
    for (u32 i = 0; i <= n; ++i) out->Buffer[i] = (u16)(u8)tmp[i];
    out->Length = (u16)(n * 2);
    return STATUS_SUCCESS;
}

/* ── COPIAR Y AÑADIR ─────────────────────────────────────────────────────*/
DN_EXPORT void RtlCopyString(ANSI_STRING *d, const ANSI_STRING *s)
{
    if (!d) return;
    if (!s) { d->Length = 0; return; }
    u16 n = s->Length;
    if (n > d->MaximumLength) n = d->MaximumLength;
    for (u16 i = 0; i < n; ++i) d->Buffer[i] = s->Buffer[i];
    d->Length = n;
}

/* Añadir FALLA si no entra, y NO recorta · es lo contrario de `RtlCopyString`,
 * que recorta y no falla.  Las dos son de NT y la diferencia es el punto:
 * copiar es «pone lo que puedas» y añadir es «o entra o no pasa nada». */
DN_EXPORT NTSTATUS RtlAppendStringToString(ANSI_STRING *d, const ANSI_STRING *s)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    if (!s->Length) return STATUS_SUCCESS;
    if ((u32)d->Length + s->Length > d->MaximumLength)
        return STATUS_BUFFER_TOO_SMALL;
    for (u16 i = 0; i < s->Length; ++i) d->Buffer[d->Length + i] = s->Buffer[i];
    d->Length = (u16)(d->Length + s->Length);
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlAppendAsciizToString(ANSI_STRING *d, const char *s)
{
    if (!d) return STATUS_INVALID_PARAMETER;
    if (!s) return STATUS_SUCCESS;
    ANSI_STRING t; RtlInitAnsiString(&t, s);
    return RtlAppendStringToString(d, &t);
}

/* ── ANSI ↔ UNICODE ──────────────────────────────────────────────────────
 *
 * `alloc` puesto quiere decir que la funcion RESERVA el destino; si no, usa
 * el buffer que le dan y falla si no entra.  Son dos contratos de memoria
 * distintos en una sola funcion, y el que los confunda o pierde memoria o
 * escribe fuera. */
DN_EXPORT NTSTATUS RtlAnsiStringToUnicodeString(UNICODE_STRING *d,
                                                const ANSI_STRING *s, u8 alloc)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u32 n = s->Length;
    u32 need = (n + 1) * 2;
    if (need > 0xFFFF) return STATUS_INVALID_PARAMETER_2;
    if (alloc) {
        d->Buffer = (u16 *)dn_alloc(need);
        if (!d->Buffer) return STATUS_NO_MEMORY;
        d->MaximumLength = (u16)need;
    } else if (d->MaximumLength < (u16)need) {
        return STATUS_BUFFER_OVERFLOW;
    }
    for (u32 i = 0; i < n; ++i) d->Buffer[i] = dn_acp_to_wc((u8)s->Buffer[i]);
    d->Buffer[n] = 0;
    d->Length = (u16)(n * 2);
    return STATUS_SUCCESS;
}

/* Una pagina OEM que no es la ANSI seria otra tabla · daVE usa la misma y lo
 * dice, en vez de tener dos nombres para el mismo codigo. */
static NTSTATUS dn_oem_to_unicode_string(UNICODE_STRING *d, const ANSI_STRING *s, u8 alloc);
/* La OEM es la 850 (lote 9 · dn_cp850_hi), no la ANSI */
DN_EXPORT NTSTATUS RtlOemStringToUnicodeString(UNICODE_STRING *d,
                                               const ANSI_STRING *s, u8 alloc)
{ return dn_oem_to_unicode_string(d, s, alloc); }

static NTSTATUS dn_case_string(UNICODE_STRING *d, const UNICODE_STRING *s,
                               u8 alloc, int up)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u32 n = s->Length / 2;
    u32 need = (n + 1) * 2;
    if (alloc) {
        d->Buffer = (u16 *)dn_alloc(need);
        if (!d->Buffer) return STATUS_NO_MEMORY;
        d->MaximumLength = (u16)need;
    } else if (d->MaximumLength < (u16)(n * 2)) {
        return STATUS_BUFFER_OVERFLOW;
    }
    for (u32 i = 0; i < n; ++i)
        d->Buffer[i] = up ? RtlUpcaseUnicodeChar(s->Buffer[i])
                          : RtlDowncaseUnicodeChar(s->Buffer[i]);
    d->Length = (u16)(n * 2);
    if (d->MaximumLength >= (u16)need) d->Buffer[n] = 0;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlUpcaseUnicodeString(UNICODE_STRING *d,
                                          const UNICODE_STRING *s, u8 alloc)
{ return dn_case_string(d, s, alloc, 1); }
DN_EXPORT NTSTATUS RtlDowncaseUnicodeString(UNICODE_STRING *d,
                                            const UNICODE_STRING *s, u8 alloc)
{ return dn_case_string(d, s, alloc, 0); }

/* Compara DOS TROZOS sueltos, sin `UNICODE_STRING` · es la forma que usa el
 * propio ntdll por dentro. */
DN_EXPORT s32 RtlCompareUnicodeStrings(const u16 *a, u64 alen,
                                       const u16 *b, u64 blen, u8 ci)
{
    u64 n = alen < blen ? alen : blen;
    for (u64 i = 0; i < n; ++i) {
        u16 x = a[i], y = b[i];
        if (ci) { x = RtlUpcaseUnicodeChar(x); y = RtlUpcaseUnicodeChar(y); }
        if (x != y) return (s32)x - (s32)y;       /* la DIFERENCIA (rtlstr.c la mide), no -1/1 */
    }
    return (s32)alen - (s32)blen;                  /* y si coinciden, la de los largos en caracteres */
}

/* ── BUSCAR UN CARACTER DE UN CONJUNTO ───────────────────────────────────
 *
 * Las banderas son bits y cada una invierte una parte: 1 = de atras hacia
 * adelante, 2 = el que NO este en el conjunto, 4 = devolver el desplazamiento
 * del SIGUIENTE.  Tratarlas como un enumerado —que es la lectura natural—
 * daria la respuesta de otra combinacion. */
/* Banderas: 1 = buscar DESDE EL FINAL, 2 = complemento (el primer caracter que NO esta en el conjunto), 4 = sin distinguir mayusculas.
 * La posicion devuelta es un desplazamiento en BYTES y cae DESPUES del caracter hallado en el sentido en que se buscaba: hacia
 * delante (indice+1)*2, hacia atras indice*2.  Sin hallazgo es STATUS_NOT_FOUND y la posicion 0. */
DN_EXPORT NTSTATUS RtlFindCharInUnicodeString(u32 flags,
                                              const UNICODE_STRING *str,
                                              const UNICODE_STRING *chars,
                                              u16 *pos)
{
    if (!pos) return STATUS_INVALID_PARAMETER;
    *pos = 0;
    if (flags & ~7u) return STATUS_INVALID_PARAMETER;
    if (!str || !chars) return STATUS_INVALID_PARAMETER;
    u32 n = str->Length / 2, m = chars->Length / 2;
    int back = (flags & 1) != 0, inv = (flags & 2) != 0, ci = (flags & 4) != 0;
    for (u32 k = 0; k < n; ++k) {
        u32 i = back ? (n - 1 - k) : k;
        u16 c = str->Buffer[i];
        if (ci) c = dn_upcase(c);
        int in = 0;
        for (u32 j = 0; j < m; ++j) {
            u16 d = chars->Buffer[j];
            if (ci) d = dn_upcase(d);
            if (c == d) { in = 1; break; }
        }
        if (in == !inv) {
            *pos = (u16)((back ? i : i + 1) * 2);
            return STATUS_SUCCESS;
        }
    }
    return (NTSTATUS)0xC0000225u /*STATUS_NOT_FOUND*/;
}

/* El hash de NT · `alg 0` es el unico que existe y es un multiplicador de 65599
 * sobre los caracteres plegados.  Un hash inventado no rompe nada visible
 * hasta que dos cadenas distintas colapsan, asi que se escribe el de verdad. */
DN_EXPORT NTSTATUS RtlHashUnicodeString(const UNICODE_STRING *s, u8 ci,
                                        u32 alg, u32 *out)
{
    if (!s || !out) return STATUS_INVALID_PARAMETER;
    /* DEFAULT (0) y X65599 (1) son el mismo algoritmo; cualquier otro valor —incluido INVALID, 0xFFFFFFFF— es INVALID_PARAMETER. */
    if (alg > 1) return STATUS_INVALID_PARAMETER;
    u32 h = 0, n = s->Length / 2;
    for (u32 i = 0; i < n; ++i) {
        u16 c = ci ? RtlUpcaseUnicodeChar(s->Buffer[i]) : s->Buffer[i];
        h = h * 65599 + c;
    }
    *out = h;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlInitUnicodeStringEx(UNICODE_STRING *d, const u16 *s)
{
    if (!d) return STATUS_INVALID_PARAMETER;
    if (!s) { d->Length = 0; d->MaximumLength = 0; d->Buffer = 0;
              return STATUS_SUCCESS; }
    u64 n = dn_wcslen(s);
    /* La diferencia con `RtlInitUnicodeString` es ESTA · la version sin `Ex`
     * trunca en silencio y esta DICE que no entra. */
    if (n > 0x7FFE) return STATUS_NAME_TOO_LONG;
    d->Length = (u16)(n * 2);
    d->MaximumLength = (u16)(n * 2 + 2);
    d->Buffer = (u16 *)s;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlValidateUnicodeString(u32 flags, const UNICODE_STRING *s)
{
    if (flags) return STATUS_INVALID_PARAMETER;
    if (!s) return STATUS_SUCCESS;              /* NULL es valido */
    if (s->Length & 1) return STATUS_INVALID_PARAMETER;
    if (s->MaximumLength & 1) return STATUS_INVALID_PARAMETER;
    if (s->Length > s->MaximumLength) return STATUS_INVALID_PARAMETER;
    if (!s->Buffer && (s->Length || s->MaximumLength))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

/* ── GUIDs ───────────────────────────────────────────────────────────────
 *
 * La forma de NT lleva LLAVES: `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`, 38
 * caracteres.  Sin las llaves es otra convencion y no la de `RtlStringFromGUID`
 * — y un GUID mal formado que se acepte igual hace que dos COM distintos
 * parezcan el mismo. */
typedef struct { u32 a; u16 b, c; u8 d[8]; } DN_GUID;

DN_EXPORT NTSTATUS RtlStringFromGUID(const DN_GUID *g, UNICODE_STRING *out)
{
    static const char HEX[] = "0123456789ABCDEF";
    if (!g || !out) return STATUS_INVALID_PARAMETER;
    u16 *b = (u16 *)dn_alloc(40 * 2);
    if (!b) return STATUS_NO_MEMORY;
    u32 o = 0;
    b[o++] = '{';
    for (int i = 7; i >= 0; --i) b[o++] = (u16)(u8)HEX[(g->a >> (i * 4)) & 0xF];
    b[o++] = '-';
    for (int i = 3; i >= 0; --i) b[o++] = (u16)(u8)HEX[(g->b >> (i * 4)) & 0xF];
    b[o++] = '-';
    for (int i = 3; i >= 0; --i) b[o++] = (u16)(u8)HEX[(g->c >> (i * 4)) & 0xF];
    b[o++] = '-';
    for (int i = 0; i < 2; ++i) {
        b[o++] = (u16)(u8)HEX[(g->d[i] >> 4) & 0xF];
        b[o++] = (u16)(u8)HEX[g->d[i] & 0xF];
    }
    b[o++] = '-';
    for (int i = 2; i < 8; ++i) {
        b[o++] = (u16)(u8)HEX[(g->d[i] >> 4) & 0xF];
        b[o++] = (u16)(u8)HEX[g->d[i] & 0xF];
    }
    b[o++] = '}';
    b[o] = 0;
    out->Buffer = b;
    out->Length = (u16)(o * 2);
    out->MaximumLength = (u16)((o + 1) * 2);
    return STATUS_SUCCESS;
}

static int dn_hexv(u16 c, u32 *v)
{
    if (c >= '0' && c <= '9') { *v = c - '0'; return 1; }
    if (c >= 'a' && c <= 'f') { *v = c - 'a' + 10; return 1; }
    if (c >= 'A' && c <= 'F') { *v = c - 'A' + 10; return 1; }
    return 0;
}

DN_EXPORT NTSTATUS RtlGUIDFromString(const UNICODE_STRING *s, DN_GUID *g)
{
    if (!s || !g || !s->Buffer) return STATUS_INVALID_PARAMETER;
    if (s->Length != 38 * 2) return STATUS_INVALID_PARAMETER;
    const u16 *p = s->Buffer;
    if (p[0] != '{' || p[37] != '}') return STATUS_INVALID_PARAMETER;
    if (p[9] != '-' || p[14] != '-' || p[19] != '-' || p[24] != '-')
        return STATUS_INVALID_PARAMETER;
    u32 v, acc;
    acc = 0; for (int i = 1; i <= 8; ++i) { if (!dn_hexv(p[i], &v)) return STATUS_INVALID_PARAMETER; acc = acc * 16 + v; }
    g->a = acc;
    acc = 0; for (int i = 10; i <= 13; ++i) { if (!dn_hexv(p[i], &v)) return STATUS_INVALID_PARAMETER; acc = acc * 16 + v; }
    g->b = (u16)acc;
    acc = 0; for (int i = 15; i <= 18; ++i) { if (!dn_hexv(p[i], &v)) return STATUS_INVALID_PARAMETER; acc = acc * 16 + v; }
    g->c = (u16)acc;
    { int k = 0;
      for (int i = 20; i <= 23; i += 2) {
          u32 h, l;
          if (!dn_hexv(p[i], &h) || !dn_hexv(p[i+1], &l)) return STATUS_INVALID_PARAMETER;
          g->d[k++] = (u8)(h * 16 + l);
      }
      for (int i = 25; i <= 36; i += 2) {
          u32 h, l;
          if (!dn_hexv(p[i], &h) || !dn_hexv(p[i+1], &l)) return STATUS_INVALID_PARAMETER;
          g->d[k++] = (u8)(h * 16 + l);
      } }
    return STATUS_SUCCESS;
}

/* ── ¿ESTO ES UTF-16? ────────────────────────────────────────────────────
 *
 * `RtlIsTextUnicode` ADIVINA, y eso es su contrato: devuelve TRUE/FALSE y
 * deja en `flags` cuales de sus pruebas pasaron.  Es de las pocas de NT que
 * no tiene una respuesta correcta — lo que si tiene es un conjunto de
 * pruebas nombradas, y devolver un booleano sin decir por que seria quitarle
 * al llamador lo unico con lo que puede decidir. */
#define DN_IS_UNICODE_ASCII16         0x0001
#define DN_IS_UNICODE_STATISTICS      0x0002
#define DN_IS_UNICODE_CONTROLS        0x0004
#define DN_IS_UNICODE_SIGNATURE       0x0008
#define DN_IS_UNICODE_MASK            0x000F
#define DN_IS_UNICODE_REV_ASCII16     0x0010
#define DN_IS_UNICODE_REV_STATISTICS  0x0020
#define DN_IS_UNICODE_REV_CONTROLS    0x0040
#define DN_IS_UNICODE_REVERSE_SIGNATURE 0x0080
#define DN_IS_UNICODE_REVERSE_MASK    0x00F0
#define DN_IS_UNICODE_ODD_LENGTH      0x0200
#define DN_IS_UNICODE_NOT_UNICODE_MASK 0x0F00
#define DN_IS_UNICODE_NULL_BYTES      0x1000
#define DN_IS_UNICODE_NOT_ASCII_MASK  0xF000

/* Lo que se mira (el oraculo fija TODAS estas salidas; las pruebas que no pasan son las que el llamador no pidio):
 *   · largo impar → ODD_LENGTH; un cero final se descuenta (si no, «A simple string\0» en ASCII parecería tener un caracter con byte nulo) y solo cuentan
 *     los primeros 256 caracteres;
 *   · la marca de orden (0xFEFF / 0xFFFE) en el primer caracter → SIGNATURE / REVERSE_SIGNATURE, y CON marca no se hacen las pruebas estadisticas
 *     (el orden de los bytes ya se sabe, y un solo caracter de la marca estropearia el conteo);
 *   · sin marca: STATISTICS si MAS DE LA MITAD de los caracteres caben en un byte (texto latino en UTF-16LE), REVERSE_STATISTICS si mas de la mitad
 *     tienen el byte BAJO en cero (el mismo texto con los bytes cambiados), y REVERSE_ASCII16 si TODOS lo tienen (ASCII16 hacia delante no lo informa NT);
 *   · CONTROLS si hay un \r, \n, \t, espacio o U+3000; REVERSE_CONTROLS si hay uno de esos con los bytes cambiados;
 *   · NULL_BYTES si algun caracter tiene un byte en cero (no puede ser ASCII).
 * El veredicto: una prueba de «no es Unicode» (reverso o largo impar) lo tira a FALSE; NULL_BYTES lo da por TRUE; si no, TRUE solo si paso alguna prueba de «si es». */
DN_EXPORT u8 RtlIsTextUnicode(const void *buf, s32 len, s32 *flags)
{
    const u16 *s = (const u16 *)buf;
    s32 want = flags ? *flags : ~0;
    s32 got = 0;
    if (!buf || len < (s32)sizeof(u16)) { if (flags) *flags = 0; return 0; }

    if (len & 1) got |= DN_IS_UNICODE_ODD_LENGTH;
    if (((const u8 *)buf)[len - 1] == 0) --len;
    u32 n = (u32)len / 2;
    if (n > 256) n = 256;

    int sig = 0;
    if (s[0] == 0xFEFF) { got |= DN_IS_UNICODE_SIGNATURE; sig = 1; }
    if (s[0] == 0xFFFE) { got |= DN_IS_UNICODE_REVERSE_SIGNATURE; sig = 1; }

    u32 narrow = 0, hibyte = 0;
    int ctl = 0, rctl = 0, nul = 0;
    for (u32 i = 0; i < n; ++i) {
        u16 c = s[i];
        if (c <= 255) ++narrow;
        if ((c & 0xFF) == 0) ++hibyte;
        if (!(c & 0xFF) || !(c >> 8)) nul = 1;
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ' || c == 0x3000) ctl = 1;
        if (c == 0x0d00 || c == 0x0a00 || c == 0x0900 || c == 0x2000) rctl = 1;
    }
    if (!sig && n) {
        if (narrow > n / 2) got |= DN_IS_UNICODE_STATISTICS;
        if (hibyte > n / 2) got |= DN_IS_UNICODE_REV_STATISTICS;
        if (hibyte == n) got |= DN_IS_UNICODE_REV_ASCII16;
    }
    if (ctl) got |= DN_IS_UNICODE_CONTROLS;
    if (rctl) got |= DN_IS_UNICODE_REV_CONTROLS;
    if (nul) got |= DN_IS_UNICODE_NULL_BYTES;

    got &= want;
    if (flags) *flags = got;
    if (got & (DN_IS_UNICODE_REVERSE_MASK | DN_IS_UNICODE_NOT_UNICODE_MASK)) return 0;
    if (got & DN_IS_UNICODE_NOT_ASCII_MASK) return 1;
    return (got & DN_IS_UNICODE_MASK) != 0;
}

/* ── UTF-8 ↔ UTF-16, Y LA PAGINA DE CODIGOS ──────────────────────────────
 *
 * `daVE` trabaja en ASCII, asi que la pagina «multibyte» es la identidad
 * para 0..127 y un `?` para el resto.  Esta dicho y no escondido: una
 * conversion que invente caracteres altos es peor que una que los marque.
 *
 * UTF-8 SI es de verdad, porque es un algoritmo y no una tabla. */
DN_EXPORT NTSTATUS RtlMultiByteToUnicodeN(u16 *dst, u32 dstmax, u32 *reslen,
                                          const char *src, u32 srclen)
{
    u32 n = srclen;
    if (n * 2 > dstmax) n = dstmax / 2;
    if (dst) for (u32 i = 0; i < n; ++i) dst[i] = dn_acp_to_wc((u8)src[i]);
    if (reslen) *reslen = n * 2;
    return (n < srclen) ? (NTSTATUS)0x80000005u /*BUFFER_OVERFLOW*/
                        : STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlUnicodeToMultiByteN(char *dst, u32 dstmax, u32 *reslen,
                                          const u16 *src, u32 srclen)
{
    u32 n = srclen / 2;
    if (n > dstmax) n = dstmax;
    if (dst) for (u32 i = 0; i < n; ++i)
        dst[i] = (char)dn_acp_char(src[i]);
    if (reslen) *reslen = n;
    return (n < srclen / 2) ? (NTSTATUS)0x80000005u : STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlMultiByteToUnicodeSize(u32 *size, const char *src, u32 n)
{ if (!size) return STATUS_INVALID_PARAMETER; (void)src; *size = n * 2;
  return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlUnicodeToMultiByteSize(u32 *size, const u16 *src, u32 n)
{ if (!size) return STATUS_INVALID_PARAMETER; (void)src; *size = n / 2;
  return STATUS_SUCCESS; }

/* ── UTF-8 ↔ UTF-16, COMO LO HACE WINDOWS ───────────────────────────────────
 *
 * Son dos algoritmos con TABLA DE CASOS en el oraculo (rtlstr.c: 21 y 56 filas, mas las pruebas de longitud y de
 * truncado), y lo que mide es lo que Windows hace con la entrada MALA, que es lo que un atacante manda:
 *   · un byte que no puede abrir una secuencia (`80`..`C1`, `F5`..`FF`) vale UN `U+FFFD` por byte;
 *   · una secuencia cuyo ultimo byte no llega (`E0 A0 -`, `F0 90 80 -`, `C2 -`) vale UN `U+FFFD` por toda la parte
 *     que llego;
 *   · una secuencia COMPLETA pero invalida (sobrelarga `E0 80 AD`, sustituto `ED A0 80`, mas alla de U+10FFFF
 *     `F4 90 80 80`) vale un `U+FFFD` por byte MENOS UNO —Windows rechaza ya en el segundo byte—;
 *   · los sustitutos sueltos al revés (UTF-16 → UTF-8) valen `EF BF BD` cada uno;
 *   · cualquiera de esos pone el resultado en STATUS_SOME_NOT_MAPPED, que NO es un error: se escribio todo.
 * Los parametros se validan en este orden: `src` NULL es el parametro 4, `reslen` NULL es INVALID_PARAMETER, y de
 * UTF-16 → UTF-8 un largo IMPAR con destino es el parametro 5.  Sin destino (`dst == NULL`) solo se calcula el
 * tamaño.  Si el destino no alcanza la funcion devuelve STATUS_BUFFER_TOO_SMALL con lo que SI entro: por caracter
 * entero hacia UTF-8, y por unidad de 16 bits hacia UTF-16 —un par sustituto puede quedar partido—. */
#define DN_SOME_NOT_MAPPED   ((NTSTATUS)0x00000107)
#define DN_BUFFER_TOO_SMALL  ((NTSTATUS)0xC0000023u)
#define DN_PARAM_4           ((NTSTATUS)0xC00000F2u)
#define DN_PARAM_5           ((NTSTATUS)0xC00000F3u)

DN_EXPORT NTSTATUS RtlUnicodeToUTF8N(char *dst, u32 dstmax, u32 *reslen,
                                     const u16 *src, u32 srcbytes)
{
    if (!src) return DN_PARAM_4;
    if (!reslen) return STATUS_INVALID_PARAMETER;
    if (dst && (srcbytes & 1)) return DN_PARAM_5;
    u32 n = srcbytes / 2, o = 0;
    NTSTATUS st = STATUS_SUCCESS;
    for (u32 i = 0; i < n; ++i) {
        u32 c = src[i];
        /* los SUSTITUTOS van de a pares; uno suelto no es un caracter */
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
            c = 0x10000 + ((c - 0xD800) << 10) + (src[i + 1] - 0xDC00);
            ++i;
        } else if (c >= 0xD800 && c <= 0xDFFF) {
            c = 0xFFFD; st = DN_SOME_NOT_MAPPED;
        }
        u32 need = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
        if (dst) {
            if (o + need > dstmax) { *reslen = o; return DN_BUFFER_TOO_SMALL; }
            if (need == 1) dst[o] = (char)c;
            else if (need == 2) { dst[o] = (char)(0xC0 | (c >> 6)); dst[o + 1] = (char)(0x80 | (c & 0x3F)); }
            else if (need == 3) { dst[o] = (char)(0xE0 | (c >> 12)); dst[o + 1] = (char)(0x80 | ((c >> 6) & 0x3F)); dst[o + 2] = (char)(0x80 | (c & 0x3F)); }
            else { dst[o] = (char)(0xF0 | (c >> 18)); dst[o + 1] = (char)(0x80 | ((c >> 12) & 0x3F));
                   dst[o + 2] = (char)(0x80 | ((c >> 6) & 0x3F)); dst[o + 3] = (char)(0x80 | (c & 0x3F)); }
        }
        o += need;
    }
    *reslen = o;
    return st;
}

DN_EXPORT NTSTATUS RtlUTF8ToUnicodeN(u16 *dst, u32 dstmax, u32 *reslen,
                                     const char *src, u32 srclen)
{
    if (!src) return DN_PARAM_4;
    if (!reslen) return STATUS_INVALID_PARAMETER;
    u32 o = 0;                                   /* unidades de 16 bits ya contadas */
    NTSTATUS st = STATUS_SUCCESS;
#define DN_EMIT16(w) do { if (dst) { if ((o + 1) * 2 > dstmax) { *reslen = o * 2; return DN_BUFFER_TOO_SMALL; } dst[o] = (u16)(w); } ++o; } while (0)
    for (u32 i = 0; i < srclen; ) {
        u32 b = (u8)src[i];
        if (b < 0x80) { DN_EMIT16(b); ++i; continue; }
        u32 n = (b >= 0xC2 && b <= 0xDF) ? 1 : (b >= 0xE0 && b <= 0xEF) ? 2 : (b >= 0xF0 && b <= 0xF4) ? 3 : 0;
        if (!n) { DN_EMIT16(0xFFFD); st = DN_SOME_NOT_MAPPED; ++i; continue; }     /* un byte que no abre nada */
        u32 k = 0;
        while (k < n && i + 1 + k < srclen && ((u8)src[i + 1 + k] & 0xC0) == 0x80) ++k;
        if (k < n) { DN_EMIT16(0xFFFD); st = DN_SOME_NOT_MAPPED; i += 1 + k; continue; }   /* secuencia incompleta */
        u32 c = (n == 1) ? (b & 0x1F) : (n == 2) ? (b & 0x0F) : (b & 0x07);
        for (u32 q = 0; q < n; ++q) c = (c << 6) | ((u8)src[i + 1 + q] & 0x3F);
        int bad = (n == 2 && c < 0x800) || (n == 3 && c < 0x10000) || (c >= 0xD800 && c <= 0xDFFF) || c > 0x10FFFF;
        if (bad) {                                      /* completa pero invalida: un U+FFFD por byte menos uno */
            for (u32 q = 0; q < n; ++q) DN_EMIT16(0xFFFD);
            st = DN_SOME_NOT_MAPPED;
        } else if (c >= 0x10000) {
            c -= 0x10000;
            DN_EMIT16(0xD800 + (c >> 10));
            DN_EMIT16(0xDC00 + (c & 0x3FF));
        } else {
            DN_EMIT16(c);
        }
        i += n + 1;
    }
#undef DN_EMIT16
    *reslen = o * 2;
    return st;
}

/* ── EL BUFFER QUE CRECE ─────────────────────────────────────────────────
 *
 * `RTL_UNICODE_STRING_BUFFER` es un `UNICODE_STRING` con un buffer estatico
 * detras y la promesa de crecer.  daVE NO crece: usa el estatico y dice que
 * no cuando no entra.  La divergencia es de memoria y esta declarada — lo
 * que NO se hace es escribir mas alla del estatico, que es lo que convierte
 * una falta de memoria en una corrupcion. */
typedef struct {
    UNICODE_STRING String;      /* +0  */
    u8 *Buffer;                 /* +16 */
    u8 *StaticBuffer;           /* +24 */
    u64 Size, StaticSize;       /* +32, +40 */
    u64 ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} DN_USTR_BUF;

DN_EXPORT NTSTATUS RtlMultiAppendUnicodeStringBuffer(DN_USTR_BUF *buf,
                                                     u32 count,
                                                     const UNICODE_STRING *str)
{
    if (!buf || (count && !str)) return STATUS_INVALID_PARAMETER;
    u64 add = 0;
    for (u32 i = 0; i < count; ++i) add += str[i].Length;
    u64 have = buf->String.Length;
    if (have + add + 2 > buf->Size) return STATUS_NO_MEMORY;
    u16 *p = (u16 *)buf->Buffer;
    u64 o = have / 2;
    for (u32 i = 0; i < count; ++i)
        for (u32 j = 0; j < str[i].Length / 2u; ++j) p[o++] = str[i].Buffer[j];
    p[o] = 0;
    buf->String.Length = (u16)(o * 2);
    return STATUS_SUCCESS;
}

/* ══ RtlFormatMessage ═══════════════════════════════════════════════════
 *
 * El motor de FormatMessage: texto con inserciones (`%1`, `%2!s!`, `%3!*.*x!`), saltos (`%n`, `%r`, `%t`), `%0` y `%%`, y un ancho maximo de linea.
 * Tiene su propio lenguaje y mucha rareza heredada, asi que cada decision de abajo esta medida contra el oraculo (rtlstr.c) y contra el ntdll de Wine
 * en una comparacion diferencial, no supuesta:
 *
 *   · SALIDA.  Los literales se escriben de uno en uno hasta llenar el buffer (sin cero final: «testing» en 4 caracteres de sitio da «test»).  Una
 *     insercion se escribe como un snprintf: caben `restante-1` caracteres y un cero, y con un solo sitio libre no se toca nada.  Un salto necesita sitio
 *     para los dos caracteres o no escribe ninguno.  Al llenarse se corta ahi mismo (BUFFER_OVERFLOW, sin tamaño de vuelta) pero el argumento de la
 *     insercion que desbordo YA se consumio.  El cero final es parte del resultado: si no cabe, tambien es BUFFER_OVERFLOW.
 *   · INSERCIONES.  `%n` con n de 1 o 2 cifras; opcionalmente `!formato!`, un formato de printf SIN el `%` inicial y de a lo sumo 30 caracteres (lo que
 *     sobra tras el tipo se escribe literal: `%1!Saa!` es «%S» y «aa»).  Sin formato es `s`.  Una `s` es cadena ancha, o estrecha si `ansi`; `S`
 *     al reves; `h` fuerza estrecha y `l`/`w` ancha.  Un puntero NULL es «(null)».  A lo sumo dos `*` (ancho y precision).
 *   · ARGUMENTOS.  Con `array` son huecos de 8 bytes indexados por n; sin el, un va_list de x64 (huecos de 8 bytes que se van leyendo en orden y se
 *     recuerdan en una tabla, para poder repetir `%1`).  El primer parametro de una insercion con `*` es el hueco n y los demas los que siguen al
 *     mayor ya usado.
 *   · ANCHO.  Con `width` distinto de cero un salto de linea del texto vale por un espacio y, antes de cada caracter (y antes del cero final), si la linea
 *     ya tiene `width` caracteres se rompe en el ultimo espacio —quitando los espacios que lo precedian— o, si no hay, se corta en seco.  Lo insertado
 *     no se corta.  `0xFF` es «sin ancho»: los saltos del texto se vuelven espacios pero nunca se rompe.
 *   · ERRORES.  Un `%` al final, un `!` sin cerrar, un formato de mas de 30 caracteres o mas de dos `*`: INVALID_PARAMETER, con lo ya escrito escrito. */
typedef struct {
    u16 *buf; u32 cap, pos; int ovf;           /* salida: caracteres de sitio, escritos, desbordado            */
    u32 width, line_len; s32 space_at;         /* ancho de linea, largo de la linea actual, indice del ultimo espacio de ella (-1 = ninguno) */
    u8 ansi, is_array; int has_args, quiet;
    const u64 *arr;                            /* modo array                                                      */
    char **cursor;                             /* modo va_list de x64                                             */
    u64 tab[100]; int last, last_idx;          /* huecos ya leidos del va_list, y el ultimo indice pedido        */
} dn_fm;

static u64 dn_fm_arg(dn_fm *f, int nr)         /* nr = -1: el siguiente al mayor ya usado */
{
    if (nr < 0) nr = f->last + 1;
    if (nr > 99) nr = 99;
    f->last_idx = nr;
    if (f->is_array) {
        if (nr > f->last) f->last = nr;
        return f->arr[nr - 1];
    }
    while (f->last < nr) { f->tab[f->last++] = *(const u64 *)*f->cursor; *f->cursor += 8; }
    return f->tab[nr - 1];
}

static void dn_fm_put(dn_fm *o, u16 c) { if (o->pos < o->cap) o->buf[o->pos++] = c; else o->ovf = 1; }

/* Un retorno de carro suelto (`%r`) vuelve al principio de la linea: el ancho se cuenta desde ahi. */
static void dn_fm_cr(dn_fm *o) { dn_fm_put(o, '\r'); o->line_len = 0; o->space_at = -1; }

/* Un salto duro: necesita sitio para los dos o no escribe nada. */
static void dn_fm_crlf(dn_fm *o)
{
    if (o->cap - o->pos >= 2) { o->buf[o->pos++] = '\r'; o->buf[o->pos++] = '\n'; }
    else o->ovf = 1;
    o->line_len = 0; o->space_at = -1;
}

/* Antes de un caracter nuevo (o del cero final): si la linea esta llena, romperla. */
static void dn_fm_wrap(dn_fm *o)
{
    if (!o->width || o->width == 0xFF || o->line_len < o->width) return;
    if (o->space_at >= 0) {
        s32 s = o->space_at, st = s;
        while (st > 0 && (o->buf[st - 1] == ' ' || o->buf[st - 1] == '\t') && (u32)(st - 1) >= o->pos - o->line_len) --st;   /* los espacios y tabuladores que lo preceden se pierden */
        u32 skip = 0;                              /* los tabuladores que abrian la linea nueva se pierden (no los espacios: el candidato es el ultimo) */
        while ((u32)s + 1 + skip < o->pos && o->buf[s + 1 + skip] == '\t') ++skip;
        u32 tail = o->pos - (u32)s - 1 - skip;
        if (o->cap - (u32)st < 2 + tail) { o->ovf = 1; return; }
        if ((u32)st + 2 > (u32)s + 1 + skip) { for (u32 i = tail; i-- > 0; ) o->buf[st + 2 + i] = o->buf[s + 1 + skip + i]; }   /* el destino cae mas adelante: se copia de atras hacia delante */
        else for (u32 i = 0; i < tail; ++i) o->buf[st + 2 + i] = o->buf[s + 1 + skip + i];
        o->buf[st] = '\r'; o->buf[st + 1] = '\n';
        o->pos = st + 2 + tail;
        o->line_len = tail; o->space_at = -1;     /* tras el ultimo espacio no queda ninguno (los de lo insertado no cuentan) */
    } else {
        dn_fm_crlf(o);
    }
}

static void dn_fm_text(dn_fm *o, u16 c)         /* un caracter del texto del mensaje, sujeto al ancho */
{
    dn_fm_wrap(o);
    if (o->ovf) return;
    if (c == ' ') o->space_at = (s32)o->pos;
    dn_fm_put(o, c);
    o->line_len++;
}

/* Un trozo que se escribe ENTERO o no se escribe (los `%n` literales de IGNORE_INSERTS, un `%` y su caracter): una sola comprobacion de ancho, sin cortarse por dentro. */
static void dn_fm_unit(dn_fm *o, const u16 *s, u32 n)
{
    dn_fm_wrap(o);
    if (o->ovf) return;
    if (n > o->cap - o->pos) { o->ovf = 1; return; }
    for (u32 i = 0; i < n; ++i) o->buf[o->pos++] = s[i];
    o->line_len += n;
}

/* Una insercion se escribe como un snprintf: caben `restante-1` caracteres, despues un cero (que NO cuenta y lo pisa lo que siga), y con un solo sitio libre no
 * se toca nada ni se escribe el cero (`quiet`).  Lo insertado no se corta por ancho de linea pero si cuenta para el largo de la linea. */
static void dn_fm_emit(dn_fm *o, u16 c)
{
    if (!o->quiet && o->pos + 1 < o->cap) { o->buf[o->pos++] = c; o->line_len++; }
    else o->ovf = 1;
}
static void dn_fm_emit_n(dn_fm *o, u16 c, u64 n)
{
    for (; n && !o->ovf; --n) dn_fm_emit(o, c);
}

#define DN_FM_MAX_FMT 30
#define DN_FM_HUGE    0x7fffffffLL           /* un ancho o una precision asi no se puede formatear: no sale nada */

/* Formatea UNA insercion directamente en la salida: `fm` son los `flen` caracteres entre los `!`.  0 = bien, -1 = INVALID_PARAMETER. */
static int dn_fm_format(dn_fm *f, const u16 *fm, u32 flen, int nr)
{
    u32 i = 0, stars = 0;
    for (u32 q = 0; q < flen; ++q) if (fm[q] == '*') ++stars;
    if (stars > 2) return -1;
    /* TODOS los argumentos se leen antes de interpretar el formato: los `*` (a lo sumo dos, esten donde esten) y por ultimo el valor, que se lee siempre,
     * aunque el formato no tenga tipo o sea desconocido.  Los parametros son el hueco n (el primer `*`, o el valor si no hay), los que le siguen son «el
     * siguiente al mayor ya usado» y el valor es el ultimo.  En un va_list hay ademas un detalle medido contra el ntdll de Wine (pares y trios de
     * inserciones con `*` en todas las combinaciones): terminada la insercion, un hueco se BORRA de la tabla y los siguientes suben un puesto (es el que
     * precede al del valor), de modo que un `%k` posterior ve «corrido» lo que consumio una insercion con `*`.  Un array es memoria del llamador: no se toca. */
    u64 sv[2] = { 0, 0 }; u32 si = 0;
    if (stars >= 1) sv[0] = dn_fm_arg(f, nr);
    if (stars >= 2) sv[1] = dn_fm_arg(f, -1);
    u64 value = dn_fm_arg(f, stars ? -1 : nr);
    if (stars && !f->is_array) {
        for (int j = f->last_idx - 1; j < f->last; ++j) f->tab[j - 1] = f->tab[j];
        f->last--;
    }
    int left = 0, plus = 0, space = 0, alt = 0, zero = 0;
    for (; i < flen; ++i) {
        u16 c = fm[i];
        if (c == '-') left = 1; else if (c == '+') plus = 1; else if (c == ' ') space = 1;
        else if (c == '#') alt = 1; else if (c == '0') zero = 1; else break;
    }
    s64 width = -1, prec = -1;
    if (i < flen && fm[i] == '*') {
        s32 w = (s32)sv[si++]; ++i;
        if (w < 0) { left = 1; w = (s32)(0u - (u32)w); }   /* -INT_MIN sigue siendo negativo: el ancho se ignora */
        width = w;
    } else {
        for (; i < flen && fm[i] >= '0' && fm[i] <= '9'; ++i) { if (width < 0) width = 0; width = width * 10 + (fm[i] - '0'); if (width > DN_FM_HUGE) width = DN_FM_HUGE; }
    }
    if (i < flen && fm[i] == '.') {
        ++i; prec = 0;
        if (i < flen && fm[i] == '*') { prec = (s32)sv[si++]; ++i; }
        else for (; i < flen && fm[i] >= '0' && fm[i] <= '9'; ++i) { prec = prec * 10 + (fm[i] - '0'); if (prec > DN_FM_HUGE) prec = DN_FM_HUGE; }
    }
    int sz = 0, wide_mod = 0, narrow_mod = 0;     /* sz: 0 = 32 bits, 1 = 64, -1 = 16 */
    for (; i < flen; ++i) {
        u16 c = fm[i];
        if (c == 'h') { sz = -1; narrow_mod = 1; }  /* `hh` vale lo mismo que `h`: el CRT de Microsoft de aquel ntdll no conoce los 8 bits */
        else if (c == 'l') { if (wide_mod) sz = 1; wide_mod = 1; }
        else if (c == 'w') wide_mod = 1;
        else if (c == 'L' || c == 'z' || c == 't' || c == 'j') sz = 1;
        else if (c == 'I') {                       /* I64 / I32, o «I» solo si lo que sigue es un tipo entero: «I16d» no es un modificador */
            if (i + 2 < flen && fm[i + 1] == '6' && fm[i + 2] == '4') { sz = 1; i += 2; }
            else if (i + 2 < flen && fm[i + 1] == '3' && fm[i + 2] == '2') { sz = 0; i += 2; }
            else if (i + 1 < flen && (fm[i + 1] == 'd' || fm[i + 1] == 'i' || fm[i + 1] == 'u' || fm[i + 1] == 'x' || fm[i + 1] == 'X' || fm[i + 1] == 'o')) sz = 1;
            else break;
        } else break;
    }
    f->quiet = (f->cap - f->pos <= 1);
    int huge = width >= DN_FM_HUGE || prec >= DN_FM_HUGE;   /* no se puede formatear: no sale nada del valor (el cero final si) */
    if (i < flen) {
        u16 type = fm[i++];
        switch (type) {
        case 'c': case 'C': case 's': case 'S': {
            if (huge) { f->ovf = 1; break; }
            int native_narrow = f->ansi != 0;      /* `s` y `c` son del ancho del mensaje; `S` y `C`, del otro */
            int narrow = narrow_mod ? 1 : wide_mod ? 0 : ((type == 's' || type == 'c') ? native_narrow : !native_narrow);
            u16 one[1]; const u16 *w = 0; const u8 *nb = 0; u32 slen = 0;
            static const u16 nullw[] = { '(', 'n', 'u', 'l', 'l', ')' };
            if (type == 'c' || type == 'C') { one[0] = narrow ? dn_acp_to_wc((u8)value) : (u16)value; w = one; slen = 1; }
            else if (!value) { w = nullw; slen = 6; }
            else if (narrow) { nb = (const u8 *)value; while (nb[slen] && (prec < 0 || (s64)slen < prec)) ++slen; }
            else { w = (const u16 *)value; while (w[slen] && (prec < 0 || (s64)slen < prec)) ++slen; }
            if (prec >= 0 && slen > (u32)prec && w != one) slen = (u32)prec;
            u64 padn = (width > (s64)slen) ? (u64)width - slen : 0;
            if (!left) dn_fm_emit_n(f, ' ', padn);
            for (u32 j = 0; j < slen && !f->ovf; ++j) dn_fm_emit(f, nb ? dn_acp_to_wc(nb[j]) : w[j]);
            if (left) dn_fm_emit_n(f, ' ', padn);
            break; }
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': case 'p': {
            if (huge) { f->ovf = 1; break; }
            u32 base = (type == 'o') ? 8 : (type == 'd' || type == 'i' || type == 'u') ? 10 : 16;
            u64 v = value;
            char sign = 0;
            if (type == 'p') { sz = 1; prec = 16; alt = 0; }
            if (type == 'd' || type == 'i') {
                s64 sv64 = sz == 1 ? (s64)v : sz == -1 ? (s64)(short)v : (s64)(s32)v;
                int neg = sv64 < 0;
                v = neg ? (u64)0 - (u64)sv64 : (u64)sv64;
                sign = neg ? '-' : plus ? '+' : space ? ' ' : 0;
            } else {
                v = sz == 1 ? v : sz == -1 ? (u16)v : (u32)v;
            }
            int nonzero = v != 0;
            char tmp[72]; u32 nd = 0;
            if (v == 0 && prec == 0) nd = 0;
            else if (v == 0) tmp[nd++] = '0';
            else while (v) { u32 d = (u32)(v % base); tmp[nd++] = (char)(d < 10 ? '0' + d : (type == 'x' ? 'a' : 'A') + d - 10); v /= base; }
            u64 zeros = (prec > (s64)nd) ? (u64)prec - nd : 0;
            if (alt && type == 'o' && nonzero && zeros == 0 && tmp[nd - 1] != '0') tmp[nd++] = '0';   /* a diferencia de C, `%#.0o` de 0 es vacio */
            const char *pre = (alt && nonzero && (type == 'x' || type == 'X')) ? (type == 'x' ? "0x" : "0X") : "";
            u32 plen = 0; while (pre[plen]) ++plen;
            u64 body = (u64)nd + zeros + plen + (sign ? 1 : 0);
            u64 padn = (width > (s64)body) ? (u64)width - body : 0;
            int zpad = zero && !left;              /* el CRT de Microsoft rellena con ceros aunque haya precision */
            if (!left && !zpad) dn_fm_emit_n(f, ' ', padn);
            if (sign) dn_fm_emit(f, (u16)sign);
            for (u32 j = 0; j < plen; ++j) dn_fm_emit(f, (u16)pre[j]);
            if (zpad) dn_fm_emit_n(f, '0', padn);
            dn_fm_emit_n(f, '0', zeros);
            for (u32 j = nd; j-- > 0 && !f->ovf; ) dn_fm_emit(f, (u16)(u8)tmp[j]);
            if (left) dn_fm_emit_n(f, ' ', padn);
            break; }
        case '%': dn_fm_emit(f, '%'); break;
        default:                                  /* tipo desconocido: se escribe el caracter tal cual, sin relleno ni argumento */
            dn_fm_emit(f, type); break;
        }
        /* lo que sigue al tipo, dentro de los `!`, sigue siendo parte del formato de printf: va tal cual, salvo `%%` (un `%`) y un `%` suelto al final (nada) */
        for (; i < flen && !f->ovf; ++i) {
            if (fm[i] != '%') { dn_fm_emit(f, fm[i]); continue; }
            if (i + 1 < flen && fm[i + 1] == '%') { dn_fm_emit(f, '%'); ++i; continue; }
            /* un `%` nuevo abre OTRA conversion de printf: sin argumentos que darle no escribe nada, y se la come entera (hasta su tipo, o hasta el final) */
            for (++i; i < flen && (fm[i] == '-' || fm[i] == '+' || fm[i] == ' ' || fm[i] == '#' || fm[i] == '0' || fm[i] == '.' || fm[i] == '*' || (fm[i] >= '0' && fm[i] <= '9') ||
                                    fm[i] == 'h' || fm[i] == 'l' || fm[i] == 'w' || fm[i] == 'I' || fm[i] == 'L' || fm[i] == 'z' || fm[i] == 't' || fm[i] == 'j'); ++i) {}
        }
    }                                              /* sin tipo («%1!!», «%1!ll!»): no se escribe nada */
    if (!f->quiet && f->pos < f->cap) f->buf[f->pos] = 0;   /* como snprintf: el cero queda detras, sin contar */
    return 0;
}

DN_EXPORT NTSTATUS RtlFormatMessage(const u16 *src, u32 width, u8 ignore,
                                    u8 ansi, u8 array, void *args,
                                    u16 *buf, u32 size, u32 *reslen)
{
    dn_fm f;
    f.buf = buf; f.cap = size / 2; f.pos = 0; f.ovf = 0;
    f.width = width; f.line_len = 0; f.space_at = -1;
    f.ansi = ansi; f.is_array = array; f.has_args = args != 0;
    f.arr = array ? (const u64 *)args : 0;
    f.cursor = array ? 0 : (char **)args;
    f.last = 0;
    int newline_pending_lf = 0;                   /* tras un CR del texto, un LF inmediato es el mismo salto */
    for (const u16 *p = src; ; ) {
        u16 c = *p;
        if (c == 0) break;
        if (c != '%') {
            ++p;
            if (c == '\r' || c == '\n') {
                if (c == '\n' && newline_pending_lf) { newline_pending_lf = 0; continue; }
                newline_pending_lf = (c == '\r');
                if (width) dn_fm_text(&f, ' ');
                else { dn_fm_crlf(&f); }
            } else {
                newline_pending_lf = 0;
                dn_fm_text(&f, c);
            }
            if (f.ovf) return STATUS_BUFFER_OVERFLOW;
            continue;
        }
        newline_pending_lf = 0;
        ++p;                                       /* tras el `%` */
        c = *p;
        if (c == 0) { dn_fm_wrap(&f); return STATUS_INVALID_PARAMETER; }   /* un `%` al final: la comprobacion de ancho ya se hizo (el oraculo lo ve como un salto de mas) */
        if (c == '0') break;                       /* %0: fin del mensaje, sin salto */
        if (c >= '1' && c <= '9') {
            int nr = c - '0'; ++p;
            if (*p >= '0' && *p <= '9') { nr = nr * 10 + (*p - '0'); ++p; }
            const u16 *fm = 0; u32 flen = 0;
            if (*p == '!') {
                const u16 *q = p + 1;
                while (*q && *q != '!') ++q;
                if (*q != '!') {
                    if (!ignore) { dn_fm_wrap(&f); return STATUS_INVALID_PARAMETER; }   /* sin cerrar: error, salvo que se copie todo tal cual */
                } else {
                    fm = p + 1; flen = (u32)(q - fm); p = q + 1;
                    if (flen > DN_FM_MAX_FMT && !ignore) { dn_fm_wrap(&f); return STATUS_INVALID_PARAMETER; }
                }
            }
            if (ignore) {                          /* se copia el texto de la insercion tal cual: `%n` es un trozo, y `!`, el formato y `!` van de a uno */
                u16 head[3]; u32 hn = 0;
                head[hn++] = '%';
                if (nr >= 10) head[hn++] = (u16)('0' + nr / 10);
                head[hn++] = (u16)('0' + nr % 10);
                dn_fm_unit(&f, head, hn);
                if (fm) { dn_fm_text(&f, '!'); for (u32 k = 0; k < flen && !f.ovf; ++k) dn_fm_text(&f, fm[k]); if (!f.ovf) dn_fm_text(&f, '!'); }
                if (f.ovf) return STATUS_BUFFER_OVERFLOW;
                continue;
            }
            if (!f.has_args) { dn_fm_wrap(&f); return STATUS_INVALID_PARAMETER; }
            static const u16 dflt[] = { 's' };
            dn_fm_wrap(&f);                        /* una insercion tambien empieza «como un caracter nuevo» */
            if (f.ovf) return STATUS_BUFFER_OVERFLOW;
            if (dn_fm_format(&f, fm ? fm : dflt, fm ? flen : 1, nr) < 0) return STATUS_INVALID_PARAMETER;
            if (f.ovf) return STATUS_BUFFER_OVERFLOW;
            continue;
        }
        ++p;
        switch (c) {
        case 'n': dn_fm_wrap(&f); if (!f.ovf) dn_fm_crlf(&f); break;
        case 'r': dn_fm_wrap(&f); if (!f.ovf) dn_fm_cr(&f); break;
        case 't': if (width) { dn_fm_wrap(&f); if (!f.ovf) dn_fm_crlf(&f); } else dn_fm_put(&f, '\t'); break;
        default:
            if (ignore) { u16 two[2] = { '%', c }; dn_fm_unit(&f, two, 2); }
            else if (c == ' ') { dn_fm_wrap(&f); if (!f.ovf) { dn_fm_put(&f, ' '); f.line_len++; } }   /* «% » es un espacio que NO se rompe */
            else dn_fm_text(&f, c);
            break;
        }
        if (f.ovf) return STATUS_BUFFER_OVERFLOW;
    }
    dn_fm_wrap(&f);
    if (!f.ovf) dn_fm_put(&f, 0);
    if (f.ovf) return STATUS_BUFFER_OVERFLOW;
    if (reslen) *reslen = (f.pos) * 2;
    return STATUS_SUCCESS;
}

/* ══ RUTAS DOS · LO QUE ntdll SABE DE `C:\` ═════════════════════════════
 *
 * Win32 y NT tienen espacios de nombres distintos y la traduccion la hace
 * ntdll EN USUARIO.  Es la mitad del cargador que decide si una ruta es
 * absoluta, si nombra un dispositivo, y en que se convierte — o sea, es
 * donde se decide QUE archivo se abre.
 *
 * Importa para el analisis: una muestra que escriba en `\\?\C:\Windows\…`
 * esta pidiendo saltarse la normalizacion a proposito, y un sistema que no
 * distinga las siete formas de nombrar una ruta no puede decirlo. */
#define DN_PATH_CAP_ 1040
enum {
    DN_PT_UNKNOWN = 0,          /* solo con un puntero NULL                         */
    DN_PT_UNC,                  /* \\servidor\recurso                               */
    DN_PT_DRIVE_ABS,            /* C:\algo                                          */
    DN_PT_DRIVE_REL,            /* C:algo · relativo al directorio de SU unidad     */
    DN_PT_ROOTED,               /* \algo · la unidad actual                         */
    DN_PT_RELATIVE,             /* algo · y tambien la cadena VACIA                 */
    DN_PT_LOCAL_DEVICE,         /* \\.\algo  y  \\?\algo                            */
    DN_PT_ROOT_LOCAL_DEVICE     /* \\.  y  \\?  a secas                             */
};

#define DN_SEP(c) ((c) == '\\' || (c) == '/')

/* Los ocho tipos de NT.  `\\.\` y `\\?\` son AMBOS «dispositivo local» (6) y `\\.`/`\\?` a secas son el raiz de
 * dispositivos (7): el tipo no distingue el punto de la interrogacion —eso lo mira quien convierte a NT—, y la cadena
 * VACIA es RELATIVA (5), no «desconocida».  Lo dice la tabla de path.c fila por fila; la version anterior los tenia
 * al reves (`\\?\` como «UNC de dispositivo») y daba 7 donde NT da 6. */
DN_EXPORT u32 RtlDetermineDosPathNameType_U(const u16 *p)
{
    if (!p) return DN_PT_UNKNOWN;
    /* La barra NORMAL y la INVERTIDA valen lo mismo en Win32 · tratarlas distinto es como una ruta con `/` se escapa
     * de la clasificacion. */
    if (DN_SEP(p[0])) {
        if (!DN_SEP(p[1])) return DN_PT_ROOTED;
        if (p[2] != '.' && p[2] != '?') return DN_PT_UNC;
        if (DN_SEP(p[3])) return DN_PT_LOCAL_DEVICE;
        if (p[3] == 0) return DN_PT_ROOT_LOCAL_DEVICE;
        return DN_PT_UNC;
    }
    if (p[0] && p[1] == ':')
        return DN_SEP(p[2]) ? DN_PT_DRIVE_ABS : DN_PT_DRIVE_REL;
    return DN_PT_RELATIVE;
}

/* ¿Este nombre ES un dispositivo de DOS? · `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, `CONIN$`,
 * `CONOUT$`.  Devuelve el desplazamiento del nombre (en BYTES) en la mitad alta y su largo (en BYTES) en la baja, o 0.
 *
 * NO es una curiosidad historica: `CreateFile("NUL")` en CUALQUIER carpeta abre el dispositivo y no un archivo.  La
 * regla (la que mide path.c): se mira la ULTIMA componente —sin la `X:` de unidad—; el nombre llega hasta el primer
 * `.` o `:` (lo que sigue, `NUL.txt` o `NUL:foo`, no cambia que es el dispositivo) y se le quitan los espacios del
 * final.  `NUL0` no lo es, ni `\\servidor\nul`, ni lo que cae dentro de `\\.\`. */
DN_EXPORT u32 RtlIsDosDeviceName_U(const u16 *p)
{
    if (!p || !p[0]) return 0;
    u32 t = RtlDetermineDosPathNameType_U(p);
    if (t == DN_PT_UNC || t == DN_PT_LOCAL_DEVICE || t == DN_PT_ROOT_LOCAL_DEVICE) return 0;
    u32 n = (u32)dn_wcslen(p);
    u32 start = (p[1] == ':') ? 2 : 0;
    for (u32 i = start; i < n; ++i) if (DN_SEP(p[i])) start = i + 1;
    u32 end = start;
    while (end < n && p[end] != '.' && p[end] != ':') ++end;
    while (end > start && p[end - 1] == ' ') --end;
    u32 len = end - start;
    if (len < 3 || len > 7) return 0;
    u16 c[7];
    for (u32 i = 0; i < len; ++i) c[i] = dn_upcase(p[start + i]);
    int ok = 0;
    if (len == 3)
        ok = (c[0]=='C'&&c[1]=='O'&&c[2]=='N') || (c[0]=='P'&&c[1]=='R'&&c[2]=='N') ||
             (c[0]=='A'&&c[1]=='U'&&c[2]=='X') || (c[0]=='N'&&c[1]=='U'&&c[2]=='L');
    else if (len == 4)
        ok = ((c[0]=='C'&&c[1]=='O'&&c[2]=='M') || (c[0]=='L'&&c[1]=='P'&&c[2]=='T')) && c[3] >= '1' && c[3] <= '9';
    else if (len == 6)
        ok = c[0]=='C'&&c[1]=='O'&&c[2]=='N'&&c[3]=='I'&&c[4]=='N'&&c[5]=='$';
    else if (len == 7)
        ok = c[0]=='C'&&c[1]=='O'&&c[2]=='N'&&c[3]=='O'&&c[4]=='U'&&c[5]=='T'&&c[6]=='$';
    if (!ok) return 0;
    return ((start * 2) << 16) | (len * 2);
}

/* ── LA NORMALIZACION DE COMPONENTES ──────────────────────────────────────
 *
 * `out[0..*w)` ya lleva el prefijo (`C:\`, `\\`, `\\.\`, o el directorio actual); aca se le agregan las componentes
 * de `src`.  Las reglas son las de NT, y las mide path.c una por una:
 *   · `/` y `\` valen lo mismo y las repetidas se colapsan;
 *   · una componente EXACTA `.` desaparece y una `..` se come la anterior, sin bajar de `floor`;
 *   · en la ULTIMA componente se quitan TODOS los puntos y espacios del final (`test   ` → `test`, `a*b*.` → `a*b*`)
 *     y si no queda nada (`...`, `.. `) la componente se va y la ruta termina en `\`;
 *   · en las del MEDIO se quita UN punto del final (`test./f` → `test\f`, `test../f` → `test.\f`) y los espacios no
 *     se tocan (`test.. /f` queda igual): es una rareza de Windows y esta medida, no inventada;
 *   · una `\` final de la entrada se conserva (es la señal de «esto es un directorio»).
 * Devuelve cuantas componentes quedaron DESPUES de `floor` (para decidir el file_part de una UNC). */
static u32 dn_path_append(u16 *out, u32 *w, u32 floor, const u16 *src, u32 n, u32 cap)
{
    u32 i = 0, comps = 0;
    /* La «ultima componente» es la ultima que NO es un `.` suelto (un `.` se evapora): `con \.` acaba en `con `, y es a ella a quien se le quitan los
     * puntos y espacios finales.  Y si la cadena termina en separador, ninguna es la ultima. */
    int ends_sep = (n > 0 && DN_SEP(src[n - 1]));
    int trail = ends_sep;
    u32 last_start = (u32)-1;
    for (u32 q = 0; q < n; ) {
        if (DN_SEP(src[q])) { ++q; continue; }
        u32 e = q; while (e < n && !DN_SEP(src[e])) ++e;
        if (!(e - q == 1 && src[q] == '.')) last_start = q;
        q = e;
    }
    while (i < n) {
        if (DN_SEP(src[i])) { ++i; continue; }
        u32 j = i;
        while (j < n && !DN_SEP(src[j])) ++j;
        u32 len = j - i;
        int sep_after = !(i == last_start && !ends_sep);
        if (len == 1 && src[i] == '.') { i = j; continue; }
        if (len == 2 && src[i] == '.' && src[i + 1] == '.') {
            u32 k = *w;
            if (k > floor) {
                if (out[k - 1] == '\\') --k;
                while (k > floor && out[k - 1] != '\\') --k;
                if (k > floor && out[k - 1] == '\\') --k;    /* la barra que separaba a la que se comio (la raiz conserva la suya) */
                *w = k;
                if (comps) --comps;
            }
            i = j; continue;
        }
        if (sep_after) {
            int all_dots = 1;
            for (u32 k = 0; k < len; ++k) if (src[i + k] != '.') all_dots = 0;
            if (len > 1 && src[i + len - 1] == '.' && (!all_dots || len > 2)) --len;   /* `...` seguido de algo queda `..`, que ya no se resuelve */
        } else {
            while (len && (src[i + len - 1] == '.' || src[i + len - 1] == ' ')) --len;
            if (!len) { trail = 1; i = j; continue; }
        }
        if (*w && out[*w - 1] != '\\' && *w + 1 < cap) out[(*w)++] = '\\';
        for (u32 k = 0; k < len && *w + 1 < cap; ++k) out[(*w)++] = src[i + k];
        ++comps;
        i = j;
    }
    /* Un `..` puede dejar como ultima una componente que se habia copiado «de en medio» (`a. \\b\\..` deja `a. `): a la que queda al final se le quitan los
     * puntos y espacios, y si se queda vacia desaparece y la ruta acaba en la barra. */
    if (!trail && *w > floor) {
        u32 k = *w;
        while (k > floor && out[k - 1] != '\\') --k;
        u32 e = *w;
        while (e > k && (out[e - 1] == '.' || out[e - 1] == ' ')) --e;
        *w = e;
        if (e == k) trail = 1;
    }
    if (trail && *w && out[*w - 1] != '\\' && *w + 1 < cap) out[(*w)++] = '\\';
    return comps;
}

/* El directorio actual, del PEB (un segundo sitio donde guardarlo seria el defecto de siempre).  Se copia SIN la
 * barra final salvo en la raiz (`C:\`).  Si no hay PEB, `C:\`. */
static u32 dn_cwd(u16 *out, u32 cap)
{
    u8 *teb = dn_teb();
    u8 *peb = teb ? *(u8 **)(teb + 0x60) : 0;
    u8 *par = peb ? *(u8 **)(peb + 0x20) : 0;
    u32 n = 0;
    if (par) {
        u16 cl = *(u16 *)(par + 0x38);
        const u16 *cb = *(const u16 **)(par + 0x38 + 8);
        u32 cn = cb ? cl / 2u : 0;
        if (cn >= 3 && cb[cn - 1] == '\\') --cn;       /* `C:\windows\` → `C:\windows` (la raiz conserva la suya) */
        if (cn == 2 && cb[1] == ':') cn = 3;           /* `C:` → `C:\` */
        for (u32 i = 0; i < cn && n + 1 < cap; ++i) out[n++] = (i == 2 && cb[i] == '/') ? (u16)'\\' : cb[i];
        if (cn == 3 && n == 3 && out[2] != '\\') out[2] = '\\';
    }
    if (n < 3) { out[0] = 'C'; out[1] = ':'; out[2] = '\\'; n = 3; }
    return n;
}

/* `RtlGetFullPathName_U` · la ruta COMPLETA, normalizada.  Devuelve el largo en BYTES sin el NUL; si el buffer no
 * alcanza, el que haria falta CON el NUL.  `file_part` apunta a la ultima componente, o queda NULL si la ruta es una
 * raiz, termina en `\`, o es el servidor de una UNC.
 *
 * Lo que NO hace, dicho: seguir enlaces ni normalizar unidades de red (piden un sistema de archivos que no esta en
 * usuario), ni los directorios actuales POR unidad (`=C:`): daVE lleva UNO, el del proceso. */
DN_EXPORT u32 RtlGetFullPathName_U(const u16 *name, u32 size, u16 *buf,
                                   u16 **file_part)
{
    if (!name || !name[0]) return 0;
    {   /* una ruta de puros espacios no nombra nada (y deja el nombre de archivo en NULL) */
        const u16 *q = name; while (*q == ' ') ++q;
        if (!*q) { if (file_part) *file_part = 0; return 0; }
    }
    u16 out[DN_PATH_CAP_];
    u32 w = 0, floor = 0, unc_comps_min = 0;
    int is_dev = 0;
    u32 t = RtlDetermineDosPathNameType_U(name);

    u32 dv = RtlIsDosDeviceName_U(name);
    if (dv) {                                           /* `NUL` en cualquier carpeta es el DISPOSITIVO */
        u32 pos = (dv >> 16) / 2, len = (dv & 0xFFFF) / 2;
        out[w++] = '\\'; out[w++] = '\\'; out[w++] = '.'; out[w++] = '\\';
        for (u32 i = 0; i < len; ++i) out[w++] = name[pos + i];
        is_dev = 1;
    } else if (t == DN_PT_UNC) {
        out[w++] = '\\'; out[w++] = '\\';
        /* Servidor y recurso se copian TAL CUAL, con TODAS las barras que los rodean (un `.`, un `..`, un espacio al final o una barra doble no son nada que
         * resolver ahi: `\\a\\x\\y` queda como esta, y un recurso vacio es valido); recien lo que sigue se normaliza, sin poder subir por encima.  Medido
         * contra el ntdll de Wine, que no tiene `todo` en esto. */
        u32 i = 2;
        while (name[i] && !DN_SEP(name[i])) out[w++] = name[i++];          /* servidor */
        if (name[i]) {
            while (DN_SEP(name[i])) { out[w++] = '\\'; ++i; }
            while (name[i] && !DN_SEP(name[i])) out[w++] = name[i++];      /* recurso */
            while (DN_SEP(name[i])) { out[w++] = '\\'; ++i; }
        }
        floor = w;
        unc_comps_min = 2;
        dn_path_append(out, &w, floor, name + i, (u32)dn_wcslen(name + i), DN_PATH_CAP_);
    } else if (t == DN_PT_LOCAL_DEVICE || t == DN_PT_ROOT_LOCAL_DEVICE) {
        out[w++] = '\\'; out[w++] = '\\'; out[w++] = (name[2] == '?' && !name[3]) ? (u16)'.' : name[2]; out[w++] = '\\';   /* un `\\?` pelado se normaliza a `\\.\` */
        floor = w;
        if (t == DN_PT_LOCAL_DEVICE) dn_path_append(out, &w, floor, name + 4, (u32)dn_wcslen(name + 4), DN_PATH_CAP_);
        is_dev = 0;
    } else {
        u16 cwd[DN_PATH_CAP_ / 2];
        u32 cn = dn_cwd(cwd, DN_PATH_CAP_ / 2);
        const u16 *rest = name;
        if (t == DN_PT_DRIVE_ABS) {
            out[w++] = name[0]; out[w++] = ':'; out[w++] = '\\';
            rest = name + 2;
        } else if (t == DN_PT_DRIVE_REL) {
            /* `C:algo` · relativo al directorio de ESA unidad.  daVE lleva UN directorio (el del proceso): si la
             * letra coincide se usa, y si no se cae a la raiz de esa unidad (mejor una raiz que una ruta sin
             * resolver). */
            if ((cwd[0] | 0x20) == (name[0] | 0x20)) { for (u32 i = 0; i < cn; ++i) out[w++] = cwd[i]; }
            else { out[w++] = name[0]; out[w++] = ':'; out[w++] = '\\'; }
            rest = name + 2;
        } else if (t == DN_PT_ROOTED) {
            out[w++] = cwd[0]; out[w++] = ':'; out[w++] = '\\';
            rest = name;
        } else {
            for (u32 i = 0; i < cn; ++i) out[w++] = cwd[i];
            rest = name;
        }
        floor = 3;
        dn_path_append(out, &w, floor, rest, (u32)dn_wcslen(rest), DN_PATH_CAP_);
    }
    out[w] = 0;

    u32 need = (w + 1) * 2;
    if (!buf || size < need) return need;
    for (u32 k = 0; k <= w; ++k) buf[k] = out[k];
    if (file_part) {
        u16 *last = 0;
        if (!is_dev && w && buf[w - 1] != '\\') {
            u32 k = w; while (k && buf[k - 1] != '\\') --k;
            last = buf + k;
            /* una raiz (`C:\`, `\\.\`) termina en `\` y ya quedo afuera arriba; el servidor de una UNC no tiene archivo */
            if (unc_comps_min) { u32 comps = 0; for (u32 q = 2; q < w; ++q) if (buf[q] == '\\') ++comps; if (comps < 1) last = 0; }
        }
        *file_part = last;
    }
    return w * 2;
}

DN_EXPORT u8 RtlDosPathNameToNtPathName_U(const u16 *dos, UNICODE_STRING *out,
                                          u16 **file_part, void *reserved);

/* ¿Cabe este nombre en 8.3? · lo que decidia si un archivo tenia nombre corto en FAT, y lo que hoy decide si Windows
 * le genera uno.  Es observable: un nombre largo tiene DOS nombres y una enumeracion los muestra los dos.
 *
 * Las reglas (path.c las mide fila por fila): hasta 12 caracteres; un solo punto y no al principio; base de 1 a 8 y
 * extension de 1 a 3 —un punto SIN extension no vale (`12345678.`)—; los espacios se admiten por dentro pero no al
 * principio de la base ni al final de la base o de la extension; ninguno de `*?<>|"+=,;[]:/\`; `.` y `..` son legales.
 * `spaces` solo se escribe si el nombre ES legal.  Y el nombre OEM —en mayusculas— se entrega SIEMPRE que entre, no
 * solo cuando es legal. */
DN_EXPORT u8 RtlIsNameLegalDOS8Dot3(const UNICODE_STRING *name,
                                    ANSI_STRING *oem, u8 *spaces)
{
    static const char BAD[] = "*?<>|\"+=,;[]:/\\";
    if (!name || !name->Buffer) return 0;
    u32 n = name->Length / 2;
    if (oem && oem->Buffer && n <= oem->MaximumLength) {
        for (u32 i = 0; i < n; ++i) {
            u16 c = dn_upcase(name->Buffer[i]);
            oem->Buffer[i] = (c < 0x100) ? (char)c : '?';
        }
        oem->Length = (u16)n;
    }
    if (!n || n > 12) return 0;
    const u16 *s = name->Buffer;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) {
        if (spaces) *spaces = 0;
        return 1;
    }
    u32 dot = 0xFFFFFFFFu, sp = 0;
    for (u32 i = 0; i < n; ++i) {
        u16 c = s[i];
        if (c > 0x7F || c < 0x20) return 0;
        for (const char *b = BAD; *b; ++b) if (c == (u16)(u8)*b) return 0;
        if (c == '.') { if (dot != 0xFFFFFFFFu) return 0; dot = i; }
        if (c == ' ') sp = 1;
    }
    u32 base = (dot == 0xFFFFFFFFu) ? n : dot;
    if (!base || base > 8 || s[0] == ' ' || s[base - 1] == ' ') return 0;
    if (dot != 0xFFFFFFFFu) {
        u32 ext = n - dot - 1;
        if (!ext || ext > 3 || s[n - 1] == ' ') return 0;
    }
    if (spaces) *spaces = (u8)sp;
    return 1;
}

/* ── LOS PARAMETROS DE PROCESO, DESDE USUARIO ────────────────────────────
 *
 * `RtlCreateProcessParameters` arma el bloque que un proceso nuevo recibe:
 * la imagen, la linea de comandos, el directorio actual y el entorno.  Es
 * exactamente lo que una muestra rellena antes de `NtCreateUserProcess`, o
 * sea la superficie donde se ve QUE va a lanzar y CON QUE.
 *
 * daVE lo arma en la caja para el proceso que corre; esto es la version de
 * usuario, que trabaja sobre memoria propia y no toca el PEB. */
/* RtlCreateProcessParameters · el bloque RTL_USER_PROCESS_PARAMETERS tal como lo mide env.c:404-512.
 *
 * LA DISPOSICION, medida: la estructura (0x410) y detras las cadenas, en ESTE orden y cada una alineada a 8: el directorio actual (con
 * MAX_PATH*2 = 520 bytes reservados, siempre), DllPath, ImagePathName, CommandLine, WindowTitle, Desktop, ShellInfo y RuntimeInfo, con
 * `MaximumLength = Length + 2` (su cero) — y una que no viene se queda con MaximumLength 0 y Buffer NULL.  Despues de la ultima, `Size`
 * (alineado a 4), y en `Size` empieza el ENTORNO, dentro del mismo bloque; el bloque mide exactamente `Size + entorno` redondeado a 8 (es
 * lo que HeapSize devuelve), y `EnvironmentSize` es lo que va de `Environment` al final.
 *
 * `Flags == 0`: un bloque recien creado NO esta normalizado, y por eso los `Buffer` son DESPLAZAMIENTOS desde el principio del bloque y no
 * punteros (`RtlNormalizeProcessParams` los convierte).  Antes se escribian punteros con Flags=NORMALIZED, que es lo que un bloque ya
 * normalizado lleva — coherente consigo mismo, pero no lo que mide la suite.
 *
 * LO QUE FALTA SE TOMA DEL PROCESO: el directorio actual de sus parametros; `CommandLine` NULL es la imagen; titulo, escritorio y
 * ShellInfo NULL son la cadena vacia (MaximumLength 2); DllPath y RuntimeInfo NULL son la cadena nula (MaximumLength 0).  `env == NULL`
 * es el entorno del proceso (la misma convencion que las cuatro Rtl* de entorno). */
static u64 dn_align(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }

DN_EXPORT NTSTATUS RtlCreateProcessParameters(void **out,
                                              const UNICODE_STRING *image,
                                              const UNICODE_STRING *dllpath,
                                              const UNICODE_STRING *curdir,
                                              const UNICODE_STRING *cmdline,
                                              u16 *env,
                                              const UNICODE_STRING *title,
                                              const UNICODE_STRING *desktop,
                                              const UNICODE_STRING *shell,
                                              const UNICODE_STRING *runtime)
{
    if (!out) return STATUS_INVALID_PARAMETER;
    *out = 0;
    static const u16 EMPTY_BUF[1] = { 0 };
    /* NO `static`: el Buffer seria una direccion ABSOLUTA de enlace, y el blob corre en otra base sin reubicar. */
    UNICODE_STRING EMPTY = { 0, 2, (u16 *)EMPTY_BUF };
    static const UNICODE_STRING NUL_STR = { 0, 0, 0 };

    /* El directorio actual del proceso, si no viene uno. */
    const u16 *cd = 0; u32 cdn = 0;
    if (curdir && curdir->Buffer) { cd = curdir->Buffer; cdn = curdir->Length / 2; }
    else {
        u8 *teb = dn_teb();
        u8 *peb = teb ? *(u8 **)(teb + 0x60) : 0;
        u8 *par = peb ? *(u8 **)(peb + 0x20) : 0;
        if (par) { const UNICODE_STRING *c = (const UNICODE_STRING *)(par + 0x38); cd = c->Buffer; cdn = c->Length / 2; }
    }
    if (!cd) { cd = EMPTY_BUF; cdn = 0; }
    if (cdn > 259) cdn = 259;

    const UNICODE_STRING *str[7] = {
        dllpath ? dllpath : &NUL_STR, image, cmdline ? cmdline : image,
        title ? title : &EMPTY, desktop ? desktop : &EMPTY, shell ? shell : &EMPTY, runtime ? runtime : &NUL_STR };
    static const u16 OFF[7] = { 0x50, 0x60, 0x70, 0xB0, 0xC0, 0xD0, 0xE0 };

    /* Primero se mide. */
    u64 pos = 0x410 + 520;
    u64 bufoff[7];
    for (int i = 0; i < 7; ++i) {
        const UNICODE_STRING *u = str[i];
        if (!u || !u->Buffer) { bufoff[i] = 0; continue; }
        pos = dn_align(pos, 8);
        bufoff[i] = pos;
        pos += (u64)(u->Length / 2 + 1) * 2;
    }
    u64 size = dn_align(pos, 4);
    const u16 *src_env = env ? env : dn_env_block();
    u64 env_bytes = dn_env_bytes(src_env);
    if (!env_bytes) env_bytes = 2;
    u64 total = dn_align(size + env_bytes, 8);

    u8 *p = (u8 *)dn_alloc(total);
    if (!p) return STATUS_NO_MEMORY;
    for (u64 i = 0; i < total; ++i) p[i] = 0;
    *(u32 *)(p + 0x00) = (u32)size;      /* MaximumLength (AllocationSize) */
    *(u32 *)(p + 0x04) = (u32)size;      /* Length (Size) */
    *(u32 *)(p + 0x08) = 0;              /* Flags · sin normalizar */

    { UNICODE_STRING *d = (UNICODE_STRING *)(p + 0x38);           /* CurrentDirectory.DosPath · 520 reservados */
      u16 *b = (u16 *)(p + 0x410);
      for (u32 k = 0; k < cdn; ++k) b[k] = cd[k];
      b[cdn] = 0;
      d->Length = (u16)(cdn * 2); d->MaximumLength = 520; d->Buffer = (u16 *)(u64)0x410; }
    for (int i = 0; i < 7; ++i) {
        UNICODE_STRING *d = (UNICODE_STRING *)(p + OFF[i]);
        const UNICODE_STRING *u = str[i];
        if (!u || !u->Buffer) { d->Length = 0; d->MaximumLength = 0; d->Buffer = 0; continue; }
        u32 n = u->Length / 2;
        u16 *b = (u16 *)(p + bufoff[i]);
        for (u32 k = 0; k < n; ++k) b[k] = u->Buffer[k];
        b[n] = 0;
        d->Length = (u16)(n * 2); d->MaximumLength = (u16)((n + 1) * 2); d->Buffer = (u16 *)bufoff[i];
    }
    { u16 *envdst = (u16 *)(p + size);
      if (src_env) for (u64 i = 0; i < env_bytes / 2; ++i) envdst[i] = src_env[i];
      *(void **)(p + 0x80) = envdst;                            /* Environment · un puntero, tambien sin normalizar */
      *(u64 *)(p + 0x3F0) = total - size; }                     /* EnvironmentSize */
    *out = p;
    return STATUS_SUCCESS;
}

/* Los desplazamientos pasan a punteros y el bloque queda NORMALIZED.  Idempotente: un bloque ya normalizado no se toca. */
DN_EXPORT void *RtlNormalizeProcessParams(void *params)
{
    u8 *p = (u8 *)params;
    if (!p || (*(u32 *)(p + 0x08) & 1u)) return params;
    static const u16 OFF[8] = { 0x38, 0x50, 0x60, 0x70, 0xB0, 0xC0, 0xD0, 0xE0 };
    for (int i = 0; i < 8; ++i) {
        UNICODE_STRING *d = (UNICODE_STRING *)(p + OFF[i]);
        if (d->Buffer) d->Buffer = (u16 *)(p + (u64)d->Buffer);
    }
    *(u32 *)(p + 0x08) |= 1u;
    return params;
}

DN_EXPORT void *RtlDeNormalizeProcessParams(void *params)
{
    u8 *p = (u8 *)params;
    if (!p || !(*(u32 *)(p + 0x08) & 1u)) return params;
    static const u16 OFF[8] = { 0x38, 0x50, 0x60, 0x70, 0xB0, 0xC0, 0xD0, 0xE0 };
    for (int i = 0; i < 8; ++i) {
        UNICODE_STRING *d = (UNICODE_STRING *)(p + OFF[i]);
        if (d->Buffer) d->Buffer = (u16 *)(u64)((u8 *)d->Buffer - p);
    }
    *(u32 *)(p + 0x08) &= ~1u;
    return params;
}

DN_EXPORT NTSTATUS RtlDestroyProcessParameters(void *p)
{ (void)dn_free(p); return STATUS_SUCCESS; }

/* La forma SIN `_U` · el buffer es de `valuelen` caracteres, y el contrato es otro (env.c:139-170, medido): si el valor ENTRA (m <= valuelen)
 * se copia, se pone el cero SOLO si queda sitio, y se devuelve m; si no entra, se devuelve m + 1 (lo que hace falta CON el cero) y
 * BUFFER_TOO_SMALL.  Escribir el cero cuando no cabe pisaba el byte siguiente del llamador (env.c:163). */
DN_EXPORT NTSTATUS RtlQueryEnvironmentVariable(u16 *env, const u16 *name,
                                               u64 namelen, u16 *value,
                                               u64 valuelen, u64 *reslen)
{
    if (!name) return STATUS_INVALID_PARAMETER;
    const u16 *e = dn_env_of(env);
    const u16 *ent = dn_env_entry(e, name, (u32)namelen);
    if (!ent) return (NTSTATUS)0xC0000100u /*STATUS_VARIABLE_NOT_FOUND*/;
    const u16 *v = ent + dn_env_namelen(ent) + 1;
    u64 m = 0;
    while (v[m]) ++m;
    if (m > valuelen) { if (reslen) *reslen = m + 1; return (NTSTATUS)0xC0000023u; }
    for (u64 i = 0; i < m; ++i) value[i] = v[i];
    if (m < valuelen) value[m] = 0;
    if (reslen) *reslen = m;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlExpandEnvironmentStrings(u16 *env, const u16 *src,
                                               u64 srclen, u16 *dst,
                                               u64 dstlen, u64 *reslen)
{
    u32 n = dn_expand(env, src, (u32)srclen, dst, (u32)dstlen);
    if (reslen) *reslen = n + 1;           /* CON el cero, es lo que el llamador tiene que reservar (env.c:325) */
    return (n + 1 <= dstlen) ? STATUS_SUCCESS : (NTSTATUS)0xC0000023u /*STATUS_BUFFER_TOO_SMALL*/;
}

/* ── `RtlUserThreadStart` · POR DONDE ENTRA TODO HILO ────────────────────
 *
 * El punto de entrada de un hilo NO ES la rutina del programa.  Es esta, y la
 * diferencia no es de estilo: un hilo arranca con rsp en el TOPE de su pila,
 * y debajo del tope no hay ninguna direccion de retorno — hay ceros.  Una
 * rutina que haga `return` salta a cero, y lo hace DESPUES de terminar su
 * trabajo, o sea en el momento mas lejano posible de la causa.  El sintoma
 * que dejo fue un fault con rip=0 y la pila intacta, que no menciona hilos.
 *
 * Asi que hay un intermedio: llama a la rutina, y con lo que devuelva termina
 * el hilo.  Es exactamente lo que hace NT, y por eso el valor de retorno de
 * un `LPTHREAD_START_ROUTINE` es su CODIGO DE SALIDA y no un numero que se
 * tira.
 *
 * `RtlExitUserThread` sale aparte porque es exportada y se llama sola: es a
 * donde va `ExitThread`. */
typedef u32 (__attribute__((ms_abi)) *dn_threadproc_fn)(void *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_killthr_fn)(void *, NTSTATUS);

#define DN_CURRENT_THREAD ((void *)(long long)-2)

DN_EXPORT void RtlExitUserThread(NTSTATUS status)
{
    dn_killthr_fn k = (dn_killthr_fn)dave_native_imports[DN_IMP_TerminateThread];
    if (k) (void)k(DN_CURRENT_THREAD, status);
    /* SI VUELVE, ALGO ESTA MAL · y hay que hacer RUIDO.
     *
     * La primera version giraba en el sitio (`for(;;)`).  Parecia lo prudente
     * y era lo peor: un hilo girando no hace syscalls, asi que la caja no
     * vuelve a pasar por daVE nunca mas y el resto del programa se queda
     * esperandolo.  El diagnostico llega como un timeout de QEMU, que no
     * menciona ni el hilo ni la caja.
     *
     * Un fault a proposito, en cambio, cae en el bucle de faults con su
     * direccion y sus registros, y la caja muere diciendo donde. */
    *(volatile int *)0 = 0xDEAD;
    for (;;) { }
}

DN_EXPORT void RtlUserThreadStart(void *entry, void *arg)
{
    u32 rc = 0;
    if (entry) rc = ((dn_threadproc_fn)entry)(arg);
    RtlExitUserThread((NTSTATUS)rc);
}

/* ── `LdrInitializeThunk` · POR DONDE ENTRA EL HILO INICIAL ───────────────
 *
 * En NT el primer hilo de un proceso no arranca en el entry del programa:
 * arranca aqui, con un CONTEXT que dice donde esta el entry, ntdll inicializa
 * el proceso y despues `NtContinue` lo lleva a ese contexto.  Lo que se
 * inicializa aqui es lo que env.c:515-544 mide ANTES de que el programa pida
 * nada: `PEB->ProcessParameters` y su entorno tienen que ser bloques del
 * monton ya al entrar (la suite guarda `Environment` en su primera linea y
 * despues le pregunta a HeapSize).  Una segunda llamada no vuelve a adoptar.
 *
 * El rcx del entry (el andamio de la consola, hasta el Hito 2) viaja dentro
 * del CONTEXT, asi que los .exe generados no se enteran del intermedio.
 * No vuelve: si NtContinue devolviera, se hace ruido como en RtlExitUserThread. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_continue_fn)(void *, u8);
static void dn_process_heap_handle(void);
static void dn_peb_tls_bitmaps(void);
static void dn_run_dll_inits(void);

DN_EXPORT void LdrInitializeThunk(void *context, void *arg2, void *arg3)
{
    (void)arg2; (void)arg3;
    if (!__atomic_exchange_n(&dn_adopted, 1, __ATOMIC_ACQ_REL)) {
        dn_params_adopt();
        dn_process_heap_handle();
        dn_peb_tls_bitmaps();
        dn_run_dll_inits();
    }
    dn_continue_fn c = (dn_continue_fn)dave_native_imports[DN_IMP_Continue_];
    if (c && context) (void)c(context, 0);
    *(volatile int *)0 = 0xDEAD;
    for (;;) { }
}

/* ── `RtlCreateUserThread` · EL HILO, NO LA PILA ─────────────────────────
 *
 * Es la forma de NT de crear un hilo, y la que usa `CreateThread` por abajo.
 * Toda la parte dificil —reservar la pila, repartir el TEB, arrancarlo— ya la
 * hace `NtCreateThreadEx`; lo que falta aqui es TRADUCIR, y la traduccion
 * tiene dos trampas que no avisan:
 *
 *   · EL ORDEN ES RESERVA, LUEGO COMPROMISO.  `RtlCreateUserThread` recibe
 *     `stack_reserve` antes que `stack_commit`, y `NtCreateThreadEx` los
 *     recibe al reves (`StackSize` es el COMPROMISO, `MaximumStackSize` la
 *     reserva).  Cruzarlos da un hilo con un megabyte comprometido y ocho
 *     kilobytes reservados, o sea al reves de lo que se pidio, y no falla:
 *     anda peor.
 *   · EL `CLIENT_ID` SE PREGUNTA, NO SE INVENTA.  Quien llama usa el
 *     `UniqueThread` que sale de aqui para volver a abrir el hilo; un numero
 *     plausible abriria OTRO hilo.  Sale de `ThreadBasicInformation`, que es
 *     de donde lo saca NT.
 *
 * `zero_bits` viaja tal cual hasta el modelo de VADs: es un techo para la
 * PILA, y si no entra debajo de el la respuesta correcta es que no hay sitio,
 * no una pila puesta en otro lado. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_mkthr_fn)(
    void **thread, u32 access, void *oa, void *process, void *start,
    void *param, u32 flags, u64 zero_bits, u64 commit, u64 reserve, void *attr);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qthr_fn)(
    void *thread, u32 cls, void *buf, u32 len, u32 *ret);

#define DN_THREAD_ALL_ACCESS 0x1FFFFFu

DN_EXPORT NTSTATUS RtlCreateUserThread(void *process, void *sd,
                                       unsigned char suspended, u32 zero_bits,
                                       u64 stack_reserve, u64 stack_commit,
                                       void *start, void *param,
                                       void **handle, void *client_id)
{
    (void)sd;
    dn_mkthr_fn mk = (dn_mkthr_fn)dave_native_imports[DN_IMP_CreateThread];
    if (!mk || !start) return STATUS_INVALID_PARAMETER;

    void *h = 0;
    NTSTATUS st = mk(&h, DN_THREAD_ALL_ACCESS, 0, process, start, param,
                     suspended ? 1u /*CREATE_SUSPENDED*/ : 0u,
                     zero_bits, stack_commit, stack_reserve, 0);
    if (st != STATUS_SUCCESS) return st;

    if (client_id) {
        /* THREAD_BASIC_INFORMATION · ExitStatus(4)+pad, TebBaseAddress(8),
         * ClientId(16) en +0x10.  Se copian los DOS miembros: el proceso
         * tambien es parte de la identidad del hilo. */
        u8 tbi[48];
        for (u32 i = 0; i < sizeof(tbi); ++i) tbi[i] = 0;
        dn_qthr_fn q = (dn_qthr_fn)dave_native_imports[DN_IMP_QueryThread];
        if (q) (void)q(h, 0 /*ThreadBasicInformation*/, tbi, sizeof(tbi), 0);
        u64 *cid = (u64 *)client_id;
        cid[0] = *(u64 *)(tbi + 16);
        cid[1] = *(u64 *)(tbi + 24);
    }
    if (handle) *handle = h;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlFreeUserStack(void *dealloc)
{
    typedef NTSTATUS (__attribute__((ms_abi)) *free_fn)(void *, void **, u64 *, u32);
    free_fn f = (free_fn)dave_native_imports[DN_IMP_FreeVM];
    if (!f || !dealloc) return STATUS_INVALID_PARAMETER;
    void *b = dealloc; u64 sz = 0;
    return f((void *)(long long)-1, &b, &sz, 0x8000 /*MEM_RELEASE*/);
}

typedef NTSTATUS (__attribute__((ms_abi)) *dn_query_fn)(
    const u16 *name, u32 type, void *data, u32 len, void *ctx, void *entry);

/* La fila · el orden y los huecos son los de RTL_QUERY_REGISTRY_TABLE en
 * x64 (ntddk.h), con los `pad` explicitos para que no dependa de que el
 * compilador elija el mismo relleno. */
typedef struct {
    dn_query_fn QueryRoutine;
    u32         Flags;   u32 _p0;
    u16        *Name;
    void       *EntryContext;
    u32         DefaultType; u32 _p1;
    void       *DefaultData;
    u32         DefaultLength; u32 _p2;
} DN_RQ_ROW;

typedef NTSTATUS (__attribute__((ms_abi)) *queryval_fn)(void *, UNICODE_STRING *,
                                                        u32, void *, u32, u32 *);
typedef NTSTATUS (__attribute__((ms_abi)) *delval_fn)(void *, UNICODE_STRING *);
typedef NTSTATUS (__attribute__((ms_abi)) *close_fn)(void *);

/* KEY_VALUE_FULL_INFORMATION · TitleIndex(4) Type(4) DataOffset(4)
 * DataLength(4) NameLength(4) Name[]. */
#define DN_KVFI_TYPE_OFF    4u
#define DN_KVFI_DATAOFF_OFF 8u
#define DN_KVFI_DATALEN_OFF 12u
#define DN_KVFI_NAMELEN_OFF 16u
#define DN_KVFI_NAME_OFF    20u
#define DN_KeyValueFullInformation 1u

static u8 dn_rq_buf[4096];
static u8 dn_rq_enum_buf[4096];

typedef NTSTATUS (__attribute__((ms_abi)) *enumval_fn)(void *, u32, u32,
                                                       void *, u32, u32 *);
static NTSTATUS dn_rq_deliver(const DN_RQ_ROW *r, void *ctx, const u16 *name,
                              u32 type, u8 *data, u32 len);

/* UNA FILA SIN NOMBRE Y SIN NOVALUE RECORRE LA CLAVE ENTERA.
 *
 * Es la forma en que un driver dice «dame todo lo que haya aca»: la rutina se
 * llama una vez por VALOR, con su nombre.  El oraculo lo mide contando las
 * llamadas (seis, las que tiene la clave de prueba), asi que enumerar de mas
 * o de menos se ve enseguida.
 *
 * El nombre viene en la misma estructura que los datos y NO esta terminado en
 * cero — hay que copiarlo y cerrarlo, porque la rutina lo recibe como una
 * cadena C. */
static NTSTATUS dn_rq_enum_all(const DN_RQ_ROW *r, void *key, void *ctx)
{
    enumval_fn f = (enumval_fn)dave_native_imports[DN_IMP_EnumValueKey];
    if (!f || !r->QueryRoutine) return STATUS_SUCCESS;
    for (u32 i = 0; ; ++i) {
        u32 got = 0;
        NTSTATUS st = f(key, i, DN_KeyValueFullInformation, dn_rq_enum_buf,
                        sizeof(dn_rq_enum_buf), &got);
        if (st != STATUS_SUCCESS) break;     /* NO_MORE_ENTRIES y cualquier
                                              * otro cortan igual · seguir
                                              * pidiendo indices sobre un
                                              * error es como se cuelga */
        u32 type = *(u32 *)(dn_rq_enum_buf + DN_KVFI_TYPE_OFF);
        u32 doff = *(u32 *)(dn_rq_enum_buf + DN_KVFI_DATAOFF_OFF);
        u32 dlen = *(u32 *)(dn_rq_enum_buf + DN_KVFI_DATALEN_OFF);
        u32 nlen = *(u32 *)(dn_rq_enum_buf + DN_KVFI_NAMELEN_OFF);
        static u16 nm[256];
        u32 nc = nlen / 2;
        if (nc > 255) nc = 255;
        RtlMoveMemory(nm, dn_rq_enum_buf + DN_KVFI_NAME_OFF, nc * 2);
        nm[nc] = 0;
        st = dn_rq_deliver(r, ctx, nm, type, dn_rq_enum_buf + doff, dlen);
        if (st != STATUS_SUCCESS) return st;
    }
    return STATUS_SUCCESS;
}

/* Vuelca un valor en `EntryContext` · ver el comentario de arriba. */
/* EXPANDE SI HACE FALTA · `REG_EXPAND_SZ` existe justo para eso, y NOEXPAND
 * es la forma de pedir el dato crudo.  Devuelve el buffer a usar y ajusta
 * `len` y `type`: expandido deja de ser EXPAND_SZ y pasa a ser SZ, que es lo
 * que el llamador recibe — el tipo describe lo que se entrega, no lo que
 * estaba guardado. */
static u16 dn_rq_exp[2048];
static const u8 *dn_rq_maybe_expand(const DN_RQ_ROW *r, u32 *type,
                                    const u8 *data, u32 *len)
{
    if (*type != DN_REG_EXPAND_SZ || (r->Flags & DN_RQ_NOEXPAND)) return data;
    u32 n = *len / 2;
    while (n && ((const u16 *)data)[n - 1] == 0) --n;   /* sin el terminador */
    u32 k = dn_expand(0, (const u16 *)data, n, dn_rq_exp, 2048);
    if (!k && n) return data;            /* no entro · se entrega el crudo */
    *type = DN_REG_SZ;
    *len = (k + 1) * 2;
    return (const u8 *)dn_rq_exp;
}

static void dn_rq_direct(const DN_RQ_ROW *r, u32 type, const u8 *data, u32 len)
{
    if (!r->EntryContext) return;
    data = dn_rq_maybe_expand(r, &type, data, &len);
    if (type == DN_REG_SZ || type == DN_REG_EXPAND_SZ || type == DN_REG_MULTI_SZ) {
        UNICODE_STRING *us = (UNICODE_STRING *)r->EntryContext;
        /* `Length` NO CUENTA EL TERMINADOR · el buffer lo lleva, el largo no.
         *
         * El oraculo lo comprueba sumandoselo: `Length + sizeof(WCHAR) ==
         * esperado` (reg.c:3020).  Guardar ahi el largo del dato del registro
         * —que SI trae su cero— deja al llamador creyendo que la cadena tiene
         * un caracter mas del que tiene, y el que lo recorra leera el cero
         * como si fuera contenido.
         *
         * Y si no entra ENTERA no se copia nada: media cadena es peor que
         * ninguna, porque tiene la forma de una respuesta. */
        u32 term = (len >= 2 && ((const u16 *)data)[len / 2 - 1] == 0) ? 1u : 0u;
        u32 need = term ? len : len + 2u;
        if (!us->Buffer || need > (u32)us->MaximumLength) return;
        RtlMoveMemory(us->Buffer, data, len);
        if (!term) us->Buffer[len / 2] = 0;
        us->Length = (u16)(need - 2u);
        return;
    }
    {
        u32 *sz = (u32 *)r->EntryContext;
        s32 want = (s32)*sz;
        u8 *dst;
        u32 room;
        if (want < 0) { room = (u32)(-want); dst = (u8 *)r->EntryContext + 4; }
        else          { room = (u32)want;    dst = (u8 *)r->EntryContext + 8; }
        if (len > room) return;            /* no entra · no se toca nada */
        RtlMoveMemory(dst, data, len);
        *sz = len;
        if (want >= 0) ((u32 *)r->EntryContext)[1] = type;
    }
}

/* Entrega un valor a la rutina · parte las multi-cadenas en una llamada por
 * cadena salvo con NOEXPAND, que es lo que el oraculo mide con
 * `expected_calls`. */
static NTSTATUS dn_rq_deliver(const DN_RQ_ROW *r, void *ctx, const u16 *name,
                              u32 type, u8 *data, u32 len)
{
    if (!r->QueryRoutine) return STATUS_SUCCESS;
    data = (u8 *)dn_rq_maybe_expand(r, &type, data, &len);
    if (type == DN_REG_MULTI_SZ && !(r->Flags & DN_RQ_NOEXPAND)) {
        /* UNA CADENA SIN SU CERO NO ES UNA CADENA · no se entrega.
         *
         * El ultimo `u16` del bloque es el terminador DE LA LISTA, asi que
         * una cadena solo esta completa si su propio cero cae ANTES.  Con
         * `L"A\0B\0C"` (seis u16) eso deja "A" y "B" y descarta "C", que es
         * lo que cuenta el oraculo (reg.c:2793, dos llamadas y no tres).
         *
         * Entregar la ultima igual seria inventarle un terminador al dato del
         * llamador — y el largo que veria la rutina incluiria un cero que no
         * esta en el buffer. */
        u16 *p = (u16 *)data;
        u32 total = len / 2;
        NTSTATUS st = STATUS_SUCCESS;
        if (total < 2) return STATUS_SUCCESS;
        u16 *end = p + total - 1;
        while (p < end && *p) {
            u32 n = 0;
            while (p + n < end && p[n]) ++n;
            if (p + n >= end) break;          /* incompleta · se corta aca */
            /* Cada cadena se entrega como REG_SZ · es lo que ve la rutina, y
             * por eso `expected_type` de esas filas dice REG_SZ y no
             * REG_MULTI_SZ. */
            st = r->QueryRoutine(name, DN_REG_SZ, p, (n + 1) * 2, ctx,
                                 r->EntryContext);
            if (st != STATUS_SUCCESS) return st;
            p += n + 1;
        }
        return st;
    }
    return r->QueryRoutine(name, type, data, len, ctx, r->EntryContext);
}

/* El largo REAL de un dato por defecto · `DefaultLength` en cero significa
 * «medilo vos», y para las cadenas medir es contar hasta el cero. */
static u32 dn_rq_deflen(const DN_RQ_ROW *r)
{
    if (r->DefaultLength) return r->DefaultLength;
    if (!r->DefaultData) return 0;
    if (r->DefaultType == DN_REG_SZ || r->DefaultType == DN_REG_EXPAND_SZ)
        return (u32)(dn_wcslen((const u16 *)r->DefaultData) + 1) * 2;
    if (r->DefaultType == DN_REG_MULTI_SZ) {
        const u16 *p = (const u16 *)r->DefaultData;
        u32 n = 0;
        while (p[n] || p[n + 1]) ++n;
        return (n + 2) * 2;
    }
    return 0;
}

DN_EXPORT NTSTATUS RtlQueryRegistryValues(u32 rel, const u16 *path,
                                          void *tbl, void *ctx, void *env)
{
    openkey_fn  fopen_  = (openkey_fn)dave_native_imports[DN_IMP_OpenKey];
    queryval_fn fquery  = (queryval_fn)dave_native_imports[DN_IMP_QueryValueKey];
    delval_fn   fdel    = (delval_fn)dave_native_imports[DN_IMP_DeleteValueKey];
    close_fn    fclose_ = (close_fn)dave_native_imports[DN_IMP_Close];
    (void)env;   /* La expansion de %VARIABLE% pide un bloque de entorno, que
                  * daVE todavia no arma · las filas que la miden siguen rojas
                  * A PROPOSITO, y son las unicas.  Ver NOEXPAND abajo. */

    if (!tbl || !fopen_ || !fquery) return STATUS_INVALID_PARAMETER;

    /* `RTL_REGISTRY_HANDLE` (0x40000000) dice que `path` ES un handle. */
    void *top = 0, *cur = 0;
    if (rel & 0x40000000u) {
        top = (void *)path;
    } else {
        static u16 full[512];
        NTSTATUS pst = dn_reg_path(rel, path, full, 512);
        if (pst != STATUS_SUCCESS) return pst;
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, full);
        DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
        oa.Length = sizeof(oa); oa.Name = &name; oa.Attributes = 0x40;
        NTSTATUS st = fopen_(&top, 0x000F003F /*KEY_ALL_ACCESS*/, &oa);
        if (st != STATUS_SUCCESS) {
            /* OPTIONAL convierte «no esta» en exito · sin el, un arbol de
             * configuracion incompleto aborta el arranque entero. */
            if (rel & 0x80000000u) return STATUS_SUCCESS;
            return st;
        }
    }
    cur = top;

    NTSTATUS ret = STATUS_SUCCESS;
    const DN_RQ_ROW *r = (const DN_RQ_ROW *)tbl;
    for (; r->QueryRoutine || r->Name; ++r) {
        if (r->Flags & DN_RQ_TOPKEY) cur = top;

        if ((r->Flags & DN_RQ_SUBKEY) && r->Name) {
            /* SUBKEY cambia la clave actual SOBRE LA MARCHA y no lee ningun
             * valor · la fila describe un movimiento, no una consulta. */
            UNICODE_STRING sn;
            RtlInitUnicodeString(&sn, r->Name);
            DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
            oa.Length = sizeof(oa); oa.Name = &sn; oa.Attributes = 0x40;
            oa.Root = cur;
            void *sub = 0;
            NTSTATUS st = fopen_(&sub, 0x000F003F, &oa);
            if (st != STATUS_SUCCESS) { ret = st; goto out; }
            if (cur != top && fclose_) fclose_(cur);
            cur = sub;
            continue;
        }

        if (!r->Name) {
            /* SIN NOMBRE · con NOVALUE se llama UNA vez con el defecto; sin
             * el, se enumeran todos los valores de la clave.  Son dos cosas
             * distintas y el oraculo cuenta las llamadas de cada una. */
            if (r->Flags & DN_RQ_NOVALUE) {
                if (r->QueryRoutine)
                    r->QueryRoutine(0, r->DefaultType, r->DefaultData,
                                    dn_rq_deflen(r), ctx, r->EntryContext);
                continue;
            }
            ret = dn_rq_enum_all(r, cur, ctx);
            if (ret != STATUS_SUCCESS) goto out;
            continue;
        }

        /* DIRECT con rutina a la vez es una contradiccion · la fila pide dos
         * destinos para el mismo dato.  NT lo rechaza y no elige uno. */
        if ((r->Flags & DN_RQ_DIRECT) && r->QueryRoutine) {
            ret = STATUS_INVALID_PARAMETER; goto out;
        }

        UNICODE_STRING vn;
        RtlInitUnicodeString(&vn, r->Name);
        u32 got = 0;
        NTSTATUS st = fquery(cur, &vn, DN_KeyValueFullInformation, dn_rq_buf,
                             sizeof(dn_rq_buf), &got);
        if (st == STATUS_SUCCESS) {
            u32 type = *(u32 *)(dn_rq_buf + DN_KVFI_TYPE_OFF);
            u32 doff = *(u32 *)(dn_rq_buf + DN_KVFI_DATAOFF_OFF);
            u32 dlen = *(u32 *)(dn_rq_buf + DN_KVFI_DATALEN_OFF);
            u8 *data = dn_rq_buf + doff;
            if (r->Flags & DN_RQ_DIRECT) dn_rq_direct(r, type, data, dlen);
            else {
                st = dn_rq_deliver(r, ctx, r->Name, type, data, dlen);
                if (st != STATUS_SUCCESS) { ret = st; goto out; }
            }
            if ((r->Flags & DN_RQ_DELETE) && fdel) fdel(cur, &vn);
            continue;
        }

        /* NO ESTA · el valor por defecto, si es VALIDO.
         *
         * Valido quiere decir las dos cosas: que haya dato y que el tipo no
         * sea REG_NONE.  Un tipo sin dato es una fila a medio llenar, y NT lo
         * dice con DATA_OVERRUN en vez de inventar un dato vacio. */
        {
            u32 dl = dn_rq_deflen(r);
            /* EL LARGO CERO NO INVALIDA UN DEFECTO.
             *
             * `{ REG_DWORD, (void*)0xdeadbeef, 0 }` es una fila VALIDA: la
             * rutina se llama con largo cero y el puntero NO se toca (el
             * oraculo pone ahi una direccion basura justo para comprobarlo,
             * reg.c:2801).  Lo que invalida un defecto es no tener DATO, o
             * tener tipo REG_NONE. */
            int valido = (r->DefaultType != DN_REG_NONE) && r->DefaultData;
            if (!valido) {
                if (r->DefaultType != DN_REG_NONE && !r->DefaultData) {
                    ret = STATUS_DATA_OVERRUN; goto out;
                }
                if (r->Flags & DN_RQ_REQUIRED) {
                    ret = STATUS_OBJECT_NAME_NOT_FOUND; goto out;
                }
                continue;
            }
            if (r->Flags & DN_RQ_DIRECT)
                dn_rq_direct(r, r->DefaultType, (const u8 *)r->DefaultData, dl);
            else {
                st = dn_rq_deliver(r, ctx, r->Name, r->DefaultType,
                                   (u8 *)r->DefaultData, dl);
                if (st != STATUS_SUCCESS) { ret = st; goto out; }
            }
        }
    }

out:
    if (cur && cur != top && fclose_) fclose_(cur);
    if (top && !(rel & 0x40000000u) && fclose_) fclose_(top);
    return ret;
}

DN_EXPORT NTSTATUS RtlpNtQueryValueKey(void *key, u32 *type, void *data,
                                       u32 *len, void *unused)
{ (void)key; (void)type; (void)data; (void)len; (void)unused; return (NTSTATUS)0xC0000002; }

/* ── NTSTATUS → codigo de error Win32 ─────────────────────────────────────
 *
 * El mapa real tiene miles de entradas y vive en una tabla comprimida dentro
 * de ntdll.  Aqui estan las que un binario se encuentra de verdad, y las
 * demas caen en un DEFECTO que NO es cero.
 *
 * El defecto importa: `RtlNtStatusToDosError` devolviendo 0 significa
 * ERROR_SUCCESS, o sea que un fallo se convierte en un exito.  Un programa
 * que mira GetLastError despues de una llamada fallida seguiria como si nada.
 * Windows usa ERROR_MR_MID_NOT_FOUND (317) para lo que no sabe traducir, y
 * eso es lo que se devuelve: un error, y ademas uno que se reconoce.
 *
 * Los pares estan comprobados contra shared/ntstatus.h y winerror.h de este
 * disco · ver tools/dave-argc-check.py, que ya verifica los NTSTATUS. */
#define ERROR_MR_MID_NOT_FOUND 317

#include "errmap.h"

/* LA TABLA COMPLETA · 3129 pares, no 21.
 *
 * La de antes eran los veintiun NTSTATUS que daVE devuelve.  El oraculo
 * (error.c) pregunta por 1448, y 518 de las aserciones rojas de esa corrida
 * eran una sola cosa: un par que no estaba.
 *
 * DE DONDE SALE, Y POR QUE NO DEL ORACULO
 *
 * El emparejamiento sale de Wine —una implementacion independiente— y los
 * VALORES de las cabeceras de Microsoft de este disco.  Del test NO se copia
 * nada, a proposito: copiarle la respuesta dejaria 518 aserciones que no
 * pueden volver a fallar nunca, y una prueba que no puede fallar no es una
 * prueba.  Ver tools/dave-gen-errmap.py.
 *
 * ANTES DE LA TABLA VAN LAS REGLAS, y son mas que un atajo:
 *
 *   · 0 y los codigos con el bit 0x20000000 (facility de cliente) se
 *     devuelven TAL CUAL;
 *   · 0xD…  es equivalente a 0xC…  · misma severidad, otro bit;
 *   · las facilities 0xc001 (RPC_NT), 0x8007 y 0xc007 (HRESULT envuelto)
 *     devuelven su palabra baja directamente.
 *
 * Sin la tercera, mil y pico de codigos de RPC y de COM caerian en la tabla,
 * no estarian, y darian MID_NOT_FOUND. */
DN_EXPORT u32 RtlNtStatusToDosErrorNoTeb(NTSTATUS st)
{
    u32 s = (u32)st;
    if (!s || (s & 0x20000000u)) return s;
    if ((s & 0xF0000000u) == 0xD0000000u) s &= ~0x10000000u;
    u32 hi = s >> 16;
    if (hi == 0xC001u || hi == 0x8007u || hi == 0xC007u) return s & 0xFFFFu;

    /* Busqueda binaria sobre RANGOS · la tabla son 162 corridas contiguas y
     * no 3129 pares sueltos.  Como pares serian 25 KB dentro de un ntdll
     * sintetizado que entero mide 12. */
    int lo = 0, hi2 = DAVE_ERRMAP_RANGES - 1;
    while (lo <= hi2) {
        int mid = (lo + hi2) / 2;
        if (s < dn_err_ranges[mid].start) hi2 = mid - 1;
        else if (s > dn_err_ranges[mid].end) lo = mid + 1;
        else return dn_err_vals[dn_err_ranges[mid].off + (s - dn_err_ranges[mid].start)];
    }
    return ERROR_MR_MID_NOT_FOUND;
}

/* La que lleva TEB · guarda el status en `LastStatusValue` antes de traducir.
 * No es cosmetica: `RtlGetLastNtStatus` lo lee, y un programa que quiere el
 * NTSTATUS y no el error Win32 pasa por ahi.  Separarlas —como hace NT— es lo
 * que permite que el codigo interno traduzca sin pisar el estado del hilo. */
#define DN_TEB_LAST_STATUS 0x1250
#define DN_TEB_LAST_ERROR  0x68

static u8 *dn_teb(void)
{
    u8 *t;
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(t));
    return t;
}

DN_EXPORT u32 RtlNtStatusToDosError(NTSTATUS st)
{
    u8 *t = dn_teb();
    if (t) *(u32 *)(t + DN_TEB_LAST_STATUS) = (u32)st;
    return RtlNtStatusToDosErrorNoTeb(st);
}

DN_EXPORT NTSTATUS RtlGetLastNtStatus(void)
{
    u8 *t = dn_teb();
    return t ? (NTSTATUS)*(u32 *)(t + DN_TEB_LAST_STATUS) : 0;
}

DN_EXPORT u32 RtlGetLastWin32Error(void)
{
    u8 *t = dn_teb();
    return t ? *(u32 *)(t + DN_TEB_LAST_ERROR) : 0;
}

DN_EXPORT void RtlSetLastWin32Error(u32 err)
{
    u8 *t = dn_teb();
    if (t) *(u32 *)(t + DN_TEB_LAST_ERROR) = err;
}

DN_EXPORT void RtlSetLastWin32ErrorAndNtStatusFromNtStatus(NTSTATUS st)
{
    u8 *t = dn_teb();
    u32 e = RtlNtStatusToDosError(st);
    if (t) *(u32 *)(t + DN_TEB_LAST_ERROR) = e;
}


/* ── ENTEROS GRANDES ──────────────────────────────────────────────────────
 *
 * `RtlLargeIntegerToChar` escribe un s64 en la base pedida.  Dos cosas que
 * parecen detalles y no lo son:
 *
 *   · la base 0 significa 10 · no «base cero», que no existe;
 *   · `len` es el tamaño del buffer INCLUYENDO el NUL, y si no cabe NO se
 *     escribe nada.  Escribir lo que quepa deja un numero TRUNCADO, que es
 *     un numero distinto y perfectamente plausible — el peor error posible
 *     en una conversion. */
/* ── LOS DIGITOS HEXADECIMALES VAN EN MAYUSCULA ──────────────────────────
 *
 * NT escribe `FFFFFFFF`, no `ffffffff`.  Parece cosmetico y no lo es: el
 * resultado se compara como TEXTO —el oraculo lo hace literalmente, y un
 * programa que arme una clave de registro o un nombre de archivo con este
 * numero tambien— asi que la caja termina produciendo cadenas distintas de
 * las que produciria Windows con el mismo valor. */
static u32 dn_u64_to_str(u64 v, u32 base, char *tmp)
{
    static const char D[] = "0123456789ABCDEF";
    u32 n = 0;
    if (!v) { tmp[n++] = '0'; }
    while (v) { tmp[n++] = D[v % base]; v /= base; }
    return n;
}

DN_EXPORT NTSTATUS RtlLargeIntegerToChar(const s64 *val, u32 base,
                                         u32 len, char *out)
{
    /* EL BUFFER NULO NO SE COMPRUEBA AL PRINCIPIO · el tamaño primero.
     *
     * Con `len` demasiado chico se contesta BUFFER_OVERFLOW sin haber tocado
     * el puntero, y con `len` suficiente se escribe — y ahi, si el puntero es
     * nulo, sale ACCESS_VIOLATION.  El oraculo mide las dos con el MISMO
     * puntero nulo y espera codigos distintos (large_int.c:446 y :451), que
     * es la unica forma de ver en que orden se valida. */
    if (!val) return STATUS_INVALID_PARAMETER;
    if (!base) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return STATUS_INVALID_PARAMETER;

    char tmp[80];
    u64 v = (u64)*val;
    /* En base 10 el valor se trata como SIN signo · es lo que hace NT, y
     * tratarlo con signo convierte un valor alto en uno negativo. */
    u32 n = dn_u64_to_str(v, base, tmp);
    if (n > len) return STATUS_BUFFER_OVERFLOW;    /* ver la version Unicode */
    if (!out) return (NTSTATUS)0xC0000005;         /* ACCESS_VIOLATION */
    for (u32 i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    if (n + 1 <= len) out[n] = 0;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlInt64ToUnicodeString(u64 val, u32 base,
                                           UNICODE_STRING *str)
{
    if (!str) return STATUS_INVALID_PARAMETER;
    if (!base) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return STATUS_INVALID_PARAMETER;
    char tmp[80];
    u32 n = dn_u64_to_str(val, base, tmp);
    /* ── EL TERMINADOR SE ESCRIBE SOLO SI CABE ───────────────────────────
     *
     * Lo que tiene que entrar es la CADENA; el cero es un aniadido.  El
     * oraculo lo fija con tres filas seguidas: `MaximumLength` justo para los
     * digitos es EXITO sin terminador, uno mas es exito CON el, y cero es
     * BUFFER_TOO_SMALL (large_int.c:209-215).
     *
     * Exigir sitio para el cero —que es lo que hacia daVE— rechaza llamadas
     * que NT atiende, y el llamador se queda sin su numero por un byte que no
     * pidio. */
    /* NO CABER ES UN AVISO, NO UN ERROR · STATUS_BUFFER_OVERFLOW (0x80000005)
     * tiene el bit alto en 01, o sea que `NT_SUCCESS` lo da por bueno.
     * BUFFER_TOO_SMALL (0xC0000023) es un fallo duro, y un llamador que
     * pregunte `if (!NT_SUCCESS(st))` se comporta distinto con cada uno. */
    if (n * 2 > str->MaximumLength) return STATUS_BUFFER_OVERFLOW;
    for (u32 i = 0; i < n; ++i) str->Buffer[i] = (u8)tmp[n - 1 - i];
    if ((n + 1) * 2 <= str->MaximumLength) str->Buffer[n] = 0;
    str->Length = (u16)(n * 2);
    return STATUS_SUCCESS;
}

/* La division magica de NT · (dividend * magic) >> (64 + shift), con signo.
 *
 * Es la operacion que usa el compilador para dividir por una constante, y
 * ntdll la exporta porque el kernel la necesita.  La parte que hay que hacer
 * bien es la multiplicacion de 128 bits: `__int128` del compilador lo hace,
 * y hacerlo a mano con dos mitades es donde se pierde el acarreo. */
DN_EXPORT s64 RtlExtendedMagicDivide(s64 dividend, s64 magic, u8 shift)
{
    int neg = 0;
    u64 d = (u64)dividend;
    if (dividend < 0) { neg = 1; d = (u64)(-dividend); }
    unsigned __int128 p = (unsigned __int128)d * (unsigned __int128)(u64)magic;
    u64 q = (u64)(p >> (64 + shift));
    return neg ? -(s64)q : (s64)q;
}

/* ── EL DESPACHADOR DE EXCEPCIONES ────────────────────────────────────────
 *
 * Aqui entra el hilo cuando daVE le convierte un fault en una excepcion de
 * NT.  Su trabajo es ofrecerla a los manejadores VECTORIZADOS en orden y, si
 * alguno dice que continue, volver con NtContinue.
 *
 * LA LISTA VIVE AQUI, EN USUARIO, que es donde vive en Windows —
 * `RtlAddVectoredExceptionHandler` no es una syscall.  Pero daVE necesita
 * saber si hay alguno ANTES de despachar (si no hay, no vale la pena pisar la
 * pila del hilo para nada), asi que la cuenta se publica en un entero que el
 * lado del nucleo lee.  Es el mismo hecho en dos sitios, y por eso lo que se
 * comparte es la CUENTA y no la lista: un numero que solo este lado escribe.
 */
#define DN_VEH_MAX 8
__attribute__((section(".dndata"), used))
volatile u64 dave_native_veh[DN_VEH_MAX];
__attribute__((section(".dndata"), used))
volatile u32 dave_native_veh_count;

/* Lo que devuelve un manejador · winnt.h. */
#define EXCEPTION_CONTINUE_EXECUTION  (-1)
#define EXCEPTION_CONTINUE_SEARCH     0

typedef struct { void *rec; void *ctx; } DN_EXC_POINTERS;
typedef int (__attribute__((ms_abi)) *veh_fn)(DN_EXC_POINTERS *);

DN_EXPORT void *RtlAddVectoredExceptionHandler(u32 first, void *handler)
{
    if (!handler || dave_native_veh_count >= DN_VEH_MAX) return 0;
    if (first) {
        for (u32 i = dave_native_veh_count; i > 0; --i)
            dave_native_veh[i] = dave_native_veh[i - 1];
        dave_native_veh[0] = (u64)handler;
    } else {
        dave_native_veh[dave_native_veh_count] = (u64)handler;
    }
    dave_native_veh_count++;
    return handler;
}

DN_EXPORT u32 RtlRemoveVectoredExceptionHandler(void *h)
{
    for (u32 i = 0; i < dave_native_veh_count; ++i) {
        if (dave_native_veh[i] != (u64)h) continue;
        for (u32 j = i; j + 1 < dave_native_veh_count; ++j)
            dave_native_veh[j] = dave_native_veh[j + 1];
        dave_native_veh_count--;
        return 1;
    }
    return 0;
}

typedef NTSTATUS (__attribute__((ms_abi)) *cont_fn)(void *, u8);
typedef NTSTATUS (__attribute__((ms_abi)) *raise_fn)(void *, void *, u8);

/* Los indices son los del enum de arriba · repetirlos aqui como numeros
 * seria el defecto de siempre, asi que se toman de el. */
enum { DN_IMP_Continue = DN_IMP_Continue_,
       DN_IMP_RaiseException = DN_IMP_RaiseException_ };

/* KiUserExceptionDispatcher(record, context).
 *
 * NO es una funcion corriente: el hilo ENTRA aqui, no la llama.  No hay
 * direccion de retorno en la pila y no se puede volver — o se continua con
 * NtContinue, o se levanta la excepcion en segunda oportunidad y el proceso
 * muere.  Que caiga en el `for(;;)` del final seria el peor final posible, y
 * por eso ahi hay una escritura a cero: si se llega, se muere ruidosamente.
 */
static int dn_dispatch_vectored(void *rec, void *ctx)
{
    DN_EXC_POINTERS p;
    p.rec = rec; p.ctx = ctx;
    for (u32 i = 0; i < dave_native_veh_count; ++i) {
        veh_fn h = (veh_fn)(void *)(u64)dave_native_veh[i];
        if (h && h(&p) == EXCEPTION_CONTINUE_EXECUTION) return 1;
    }
    return 0;
}
static int dn_dispatch_frames_fwd(void *rec, void *ctx);

DN_EXPORT void KiUserExceptionDispatcher(void *rec, void *ctx)
{
    /* Primero la VEH y despues los MARCOS (SEH de x64) · el orden de NT. */
    if (dn_dispatch_vectored(rec, ctx) || dn_dispatch_frames_fwd(rec, ctx)) {
        cont_fn c = (cont_fn)dave_native_imports[DN_IMP_Continue];
        if (c) c(ctx, 0);   /* NtContinue no vuelve · si volvio, algo esta mal */
    }

    /* Nadie la quiso · SEGUNDA OPORTUNIDAD, que en NT significa que el
     * proceso muere.  Se pasa FirstChance = 0 justamente para decir «ya se la
     * ofreci a todos». */
    raise_fn r = (raise_fn)dave_native_imports[DN_IMP_RaiseException];
    if (r) r(rec, ctx, 0);

    /* Si se llega aqui, ni continuar ni morir funcionaron.  Morir ruidoso es
     * mejor que girar: una caja que no faultea no se puede desalojar. */
    *(volatile int *)0 = 0xDEAD;
}

/* ── EL DESPACHADOR DE APCs ───────────────────────────────────────────────
 *
 * daVE entra aqui con la rutina en rcx y sus tres argumentos en rdx/r8/r9, y
 * el CONTEXT de vuelta en el quinto hueco de la pila ([rsp+0x28] visto desde
 * la llamada).
 *
 * DIVERGENCIA ANOTADA: en Windows, `KiUserApcDispatcher` recibe el CONTEXT y
 * saca la rutina de ahi.  daVE pasa la rutina en un registro porque los dos
 * lados son suyos y asi el contrato cabe en una linea.  Un binario que
 * DESENSAMBLE este despachador ve algo distinto de Windows — es una huella, y
 * es la misma clase de huella que los stubs de syscall, que tampoco son
 * byte a byte los de 26100.  Queda dicho.
 *
 * Lo que NO diverge es lo que importa: el APC corre con sus argumentos y
 * despues el hilo VUELVE a donde estaba.  Un APC que no vuelve convierte una
 * interrupcion en un secuestro. */
typedef void (__attribute__((ms_abi)) *apc_fn)(u64, u64, u64);

DN_EXPORT void KiUserApcDispatcher(u64 routine, u64 a1, u64 a2, u64 a3,
                                   void *ctx)
{
    if (routine) ((apc_fn)(void *)routine)(a1, a2, a3);
    cont_fn c = (cont_fn)dave_native_imports[DN_IMP_Continue];
    if (c) c(ctx, 0);
    /* NtContinue no vuelve · si volvio, morir ruidoso es mejor que girar. */
    *(volatile int *)0 = 0xDEAD;
}

/* ── RUTAS DOS → NT ───────────────────────────────────────────────────────
 *
 * `C:\foo` en el espacio de nombres de Win32 es `\??\C:\foo` en el de NT.  La conversion la hace ntdll en USUARIO,
 * y por eso vive aqui: ninguna syscall acepta una ruta DOS.
 *
 * Importa para el analisis y no solo para compilar: un programa que pasa una ruta sin convertir recibe
 * OBJECT_PATH_NOT_FOUND, y esa es una de las diferencias que separan «la muestra fallo» de «la muestra nunca
 * intento».  Y los prefijos son una INTENCION: quien escribe `\\?\C:\Windows\…` esta pidiendo saltarse la
 * normalizacion a proposito.
 *
 * Que hace cada forma (path.c las mide todas):
 *   · `\??\algo` (ya es NT, con algo detras) y `\\?\algo` → `\??\algo` VERBATIM: sin convertir barras ni resolver
 *     `.`/`..` ni quitar puntos y espacios;
 *   · `\\.\algo` → normalizada como cualquier ruta y con el prefijo `\??\`;
 *   · `\\servidor\recurso` → `\??\UNC\servidor\recurso`;
 *   · un nombre de dispositivo (`NUL`, `C:NUL.`, `COM1`) → `\??\NUL`, en cualquier carpeta;
 *   · el resto → `\??\` + `RtlGetFullPathName_U` (la una llama a la otra, igual que en NT).
 * `file_part` apunta a la ultima componente DEL NOMBRE NT, o NULL.
 *
 * Una ruta vacia, nula o de puros espacios no nombra nada: STATUS_OBJECT_NAME_INVALID.  Lo que NO hace, y queda
 * dicho: `C:\carpeta\inexistente\nul` es FALSE en Windows porque comprueba que la carpeta exista, y eso pide un
 * sistema de archivos que esta funcion de usuario no tiene; aca da `\??\nul`. */
static NTSTATUS dn_dos_to_nt(const u16 *dos, UNICODE_STRING *out, u16 **file_part)
{
    static const u16 PFX[]     = { '\\','?','?','\\' };
    static const u16 PFX_UNC[] = { '\\','?','?','\\','U','N','C','\\' };
    if (!dos || !dos[0] || !out) return (NTSTATUS)0xC0000033u;
    { const u16 *q = dos; while (*q == ' ') ++q; if (!*q) return (NTSTATUS)0xC0000033u; }
    u64 n = dn_wcslen(dos);
    u16 full[DN_PATH_CAP_];
    const u16 *body; u64 blen, pn; const u16 *pfx = PFX;
    int nt_prefix = (n > 4 && dos[0] == '\\' && dos[1] == '?' && dos[2] == '?' && dos[3] == '\\');
    /* Solo el prefijo EXACTO `\\?\` —las cuatro, invertidas— pide «no me toques»: `//?/foo/bar` (con barras normales) se
     * normaliza como `\\.\` y da `\??\foo\bar`.  Lo mide path.c fila por fila (`\\?\foo. . ` queda igual, `//?/foo. . ` no). */
    int dev_q = (n >= 3 && dos[0] == '\\' && dos[1] == '\\' && dos[2] == '?' && (n == 3 || dos[3] == '\\'));
    if (nt_prefix) {
        pn = 0; body = dos; blen = n;
    } else if (dev_q) {
        pn = 4; body = (n >= 4) ? dos + 4 : dos + n; blen = (n >= 4) ? n - 4 : 0;
    } else {
        u32 flen = RtlGetFullPathName_U(dos, sizeof(full), full, 0);
        if (!flen) return (NTSTATUS)0xC0000033u;
        u32 fl = flen / 2;
        if (fl >= 4 && full[0] == '\\' && full[1] == '\\' && (full[2] == '.' || full[2] == '?') && full[3] == '\\') { body = full + 4; blen = fl - 4; pn = 4; }
        else if (fl >= 2 && full[0] == '\\' && full[1] == '\\') { body = full + 2; blen = fl - 2; pn = 8; pfx = PFX_UNC; }
        else { body = full; blen = fl; pn = 4; }
    }
    u64 total = pn + blen;
    u16 *b = (u16 *)dn_alloc((total + 1) * 2);
    if (!b) return STATUS_NO_MEMORY;
    for (u64 i = 0; i < pn; ++i) b[i] = pfx[i];
    for (u64 i = 0; i < blen; ++i) b[pn + i] = body[i];
    b[total] = 0;
    out->Length = (u16)(total * 2);
    out->MaximumLength = (u16)((total + 1) * 2);
    out->Buffer = b;
    if (file_part) {
        u16 *last = 0;
        /* el archivo es lo que sigue a la ULTIMA `\`; si no hay nada despues (`\??\foo\`), no hay archivo */
        for (u64 i = 0; i < total; ++i) if (b[i] == '\\') last = b + i + 1;
        if (!last || !*last) last = 0;
        /* una UNC con solo el servidor, o una raiz de unidad, tampoco tiene archivo */
        if (last && pfx == PFX_UNC) { u32 bs = 0; for (u64 i = 8; i < total; ++i) if (b[i] == '\\') ++bs; if (!bs) last = 0; }
        if (last && !nt_prefix && !dev_q && RtlIsDosDeviceName_U(dos)) last = 0;
        *file_part = last;
    }
    return STATUS_SUCCESS;
}

DN_EXPORT u8 RtlDosPathNameToNtPathName_U(const u16 *dos, UNICODE_STRING *out,
                                          u16 **file_part, void *reserved)
{
    (void)reserved;
    return dn_dos_to_nt(dos, out, file_part) == STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlDosPathNameToNtPathName_U_WithStatus(const u16 *dos,
                                                           UNICODE_STRING *out,
                                                           u16 **file_part,
                                                           void *reserved)
{
    (void)reserved;
    return dn_dos_to_nt(dos, out, file_part);
}

/* WoW64 · daVE no lo tiene (Hito 7, bloqueado en el sustrato · ver
 * docs/dave-oracle.md).  Se exporta diciendo que NO en vez de faltar: por
 * faltar UNA sola, el archivo entero del oraculo salta a la direccion 0 y no
 * mide nada — es el hallazgo O9, y van cinco veces. */
DN_EXPORT NTSTATUS RtlWow64EnableFsRedirectionEx(void *disable, void *old)
{ (void)disable; (void)old; return (NTSTATUS)0xC0000002; }


/* ═══ K1 · LO QUE UNA DLL DE VERDAD PIDE DE ntdll ════════════════════════════════════════════════════════════════════════════════
 *
 * Hasta aqui ntdll servia a programas que hablan con ntdll.  Con el cargador de DLL (src/orch/dave_dll.c) entran kernelbase, kernel32,
 * msvcrt… —hoy las de Wine— y lo que importan de ntdll es otra superficie: el cargador visto desde adentro (Ldr*), las cabeceras de
 * imagen, sincronizacion (secciones criticas, SRW, variables de condicion, RunOnce), FLS, version, pagina de codigos, el CRT que ntdll
 * exporta y los cuatro __wine_dbg_*.  Lo que sigue es esa superficie, medida primero por "kernelbase arranca y whoami.exe llega al
 * final"; las reglas finas se miden despues contra los tests de kernel32 de Wine. */

/* ── el PEB y la lista de modulos ───────────────────────────────────────────────────────────────────────────────────────────────── */
static u8 *dn_peb(void) { u8 *t = dn_teb(); return t ? *(u8 **)(t + 0x60) : 0; }
static u64 dn_tid(void) { u8 *t = dn_teb(); return t ? *(u64 *)(t + 0x48) : 0; }
#define DN_LDRE_LINK_LOAD 0x00
#define DN_LDRE_LINK_INIT 0x20
#define DN_LDRE_BASE      0x30
#define DN_LDRE_ENTRY     0x38
#define DN_LDRE_SIZE      0x40
#define DN_LDRE_FULLNAME  0x48
#define DN_LDRE_BASENAME  0x58
#define DN_LDRE_FLAGS     0x68
#define STATUS_DLL_NOT_FOUND        0xC0000135
#define STATUS_PROCEDURE_NOT_FOUND  0xC000007A
#define STATUS_NO_MORE_ENTRIES      0x8000001A
#define STATUS_RESOURCE_TYPE_NOT_FOUND 0xC000008A
#define STATUS_RESOURCE_NAME_NOT_FOUND 0xC000008B
#define STATUS_RESOURCE_LANG_NOT_FOUND 0xC0000204
#define STATUS_RESOURCE_DATA_NOT_FOUND 0xC000008C
#define STATUS_INVALID_IMAGE_FORMAT 0xC000007B
#ifndef STATUS_PENDING
#define STATUS_PENDING      0x00000103
#endif
#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL 0xC0000001
#endif

/* Recorre InLoadOrderModuleList · devuelve la entrada i-esima o 0. */
static u8 *dn_ldr_entry(u32 i)
{
    u8 *peb = dn_peb(); if (!peb) return 0;
    u8 *ldr = *(u8 **)(peb + 0x18); if (!ldr) return 0;
    u8 *head = ldr + 0x10, *lk = *(u8 **)head;
    for (u32 k = 0; lk && lk != head && k < 64; ++k, lk = *(u8 **)lk)
        if (k == i) return lk - DN_LDRE_LINK_LOAD;
    return 0;
}

/* El bloque de un modulo por nombre base · «kernel32» y «KERNEL32.DLL» son el mismo. */
static int dn_wcs_ieq_n(const u16 *a, u64 na, const u16 *b, u64 nb)
{
    if (na != nb) return 0;
    for (u64 i = 0; i < na; ++i) if (dn_upcase(a[i]) != dn_upcase(b[i])) return 0;
    return 1;
}
static u8 *dn_module_by_name(const u16 *name, u64 nlen)
{
    /* se compara contra BaseDllName, con y sin «.dll»; una ruta se reduce a su ultimo componente */
    for (u64 i = 0; i < nlen; ++i) if (name[i] == '\\' || name[i] == '/') { name += i + 1; nlen -= i + 1; i = (u64)-1; }
    u64 nl2 = nlen;
    if (nlen >= 4 && dn_upcase(name[nlen-4]) == '.' && dn_upcase(name[nlen-3]) == 'D' && dn_upcase(name[nlen-2]) == 'L' && dn_upcase(name[nlen-1]) == 'L') nl2 = nlen - 4;
    for (u32 i = 0; ; ++i) {
        u8 *e = dn_ldr_entry(i); if (!e) return 0;
        const u16 *bn = *(const u16 **)(e + DN_LDRE_BASENAME + 8);
        u64 bl = *(u16 *)(e + DN_LDRE_BASENAME) / 2;
        if (!bn) continue;
        u64 bl2 = bl;
        if (bl >= 4 && bn[bl-4] == '.' && dn_upcase(bn[bl-3]) == 'D' && dn_upcase(bn[bl-2]) == 'L' && dn_upcase(bn[bl-1]) == 'L') bl2 = bl - 4;
        if (dn_wcs_ieq_n(bn, bl2, name, nl2)) return e;
    }
}
static u8 *dn_module_by_base(const void *base)
{
    for (u32 i = 0; ; ++i) {
        u8 *e = dn_ldr_entry(i); if (!e) return 0;
        if (*(void **)(e + DN_LDRE_BASE) == base) return e;
    }
}
static u8 *dn_module_by_addr(const void *addr)
{
    for (u32 i = 0; ; ++i) {
        u8 *e = dn_ldr_entry(i); if (!e) return 0;
        u8 *b = *(u8 **)(e + DN_LDRE_BASE); u32 sz = *(u32 *)(e + DN_LDRE_SIZE);
        if ((const u8 *)addr >= b && (const u8 *)addr < b + sz) return e;
    }
}

/* ── las cabeceras de una imagen mapeada ─────────────────────────────────────────────────────────────────────────────────────── */
static u8 *dn_nt_header(const void *base)
{
    const u8 *b = base; if (!b || b[0] != 'M' || b[1] != 'Z') return 0;
    u32 off = *(const u32 *)(b + 0x3C); if (off > 0x1000) return 0;
    const u8 *nt = b + off; if (nt[0] != 'P' || nt[1] != 'E' || nt[2] || nt[3]) return 0;
    return (u8 *)nt;
}
DN_EXPORT NTSTATUS RtlImageNtHeaderEx(u32 flags, void *base, u64 size, void **out)
{ (void)flags; (void)size; u8 *h = dn_nt_header(base); if (out) *out = h; return h ? STATUS_SUCCESS : STATUS_INVALID_IMAGE_FORMAT; }
/* `image` 0 es un ARCHIVO (RVA a desplazamiento por secciones): no hace falta aqui; todo lo que se pide es sobre imagenes mapeadas. */
static void *dn_image_dir(const void *base, u16 dir, u32 *size)
{
    u8 *nt = dn_nt_header(base); if (!nt) return 0;
    u16 magic = *(u16 *)(nt + 24);
    u32 ndirs = magic == 0x20B ? *(u32 *)(nt + 24 + 108) : *(u32 *)(nt + 24 + 92);
    if (dir >= ndirs) return 0;
    u8 *dd = nt + 24 + (magic == 0x20B ? 112 : 96) + dir * 8;
    u32 rva = *(u32 *)dd, sz = *(u32 *)(dd + 4);
    if (!rva) return 0;
    if (size) *size = sz;
    return (u8 *)base + rva;
}
DN_EXPORT void *RtlImageDirectoryEntryToData(void *base, u8 image, u16 dir, u32 *size)
{ (void)image; return dn_image_dir(base, dir, size); }
DN_EXPORT void *RtlPcToFileHeader(void *pc, void **base)
{ u8 *e = dn_module_by_addr(pc); void *b = e ? *(void **)(e + DN_LDRE_BASE) : 0; if (base) *base = b; return b; }
DN_EXPORT void *RtlGetCurrentPeb(void) { return dn_peb(); }
static volatile int dn_peb_lock;
DN_EXPORT void RtlAcquirePebLock(void) { while (__atomic_exchange_n(&dn_peb_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause(); }
DN_EXPORT void RtlReleasePebLock(void) { __atomic_store_n(&dn_peb_lock, 0, __ATOMIC_RELEASE); }

/* ── Ldr* · el cargador visto desde adentro ─────────────────────────────────────────────────────────────────────────────────────
 * Lo que esta cargado lo cargo la caja al arrancar (la clausura estatica).  LdrLoadDll de algo que no esta es DLL_NOT_FOUND: la
 * carga dinamica (secciones SEC_IMAGE desde el arbol de archivos) es la siguiente pieza, y hasta entonces se dice que no. */
DN_EXPORT NTSTATUS LdrGetDllHandle(const u16 *path, u32 flags, const UNICODE_STRING *name, void **out)
{
    (void)path; (void)flags;
    if (!name || !name->Buffer || !out) return STATUS_INVALID_PARAMETER;
    u8 *e = dn_module_by_name(name->Buffer, name->Length / 2);
    if (!e) { *out = 0; return STATUS_DLL_NOT_FOUND; }
    *out = *(void **)(e + DN_LDRE_BASE);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS LdrGetDllHandleEx(u32 flags, const u16 *path, u32 *chars, const UNICODE_STRING *name, void **out)
{ (void)chars; return LdrGetDllHandle(path, flags, name, out); }
DN_EXPORT NTSTATUS LdrLoadDll(const u16 *path, u32 *flags, const UNICODE_STRING *name, void **out)
{ (void)flags; return LdrGetDllHandle(path, 0, name, out); }
DN_EXPORT NTSTATUS LdrAddRefDll(u32 flags, void *base) { (void)flags; return dn_module_by_base(base) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER; }
DN_EXPORT NTSTATUS LdrUnloadDll(void *base) { (void)base; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrDisableThreadCalloutsForDll(void *base) { return dn_module_by_base(base) ? STATUS_SUCCESS : STATUS_DLL_NOT_FOUND; }
DN_EXPORT NTSTATUS LdrFindEntryForAddress(const void *addr, void **entry)
{ u8 *e = dn_module_by_addr(addr); if (!e) return STATUS_NO_MORE_ENTRIES; if (entry) *entry = e; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrGetDllFullName(void *base, UNICODE_STRING *name)
{
    u8 *e = base ? dn_module_by_base(base) : dn_ldr_entry(0);
    if (!e || !name) return STATUS_DLL_NOT_FOUND;
    const u16 *src = *(const u16 **)(e + DN_LDRE_FULLNAME + 8); u16 len = *(u16 *)(e + DN_LDRE_FULLNAME);
    u16 n = len < name->MaximumLength ? len : (name->MaximumLength >= 2 ? name->MaximumLength - 2 : 0);
    for (u16 i = 0; i < n / 2; ++i) name->Buffer[i] = src[i];
    if (n < name->MaximumLength) name->Buffer[n / 2] = 0;
    name->Length = n;
    return n == len ? STATUS_SUCCESS : STATUS_BUFFER_TOO_SMALL;
}
DN_EXPORT NTSTATUS LdrGetDllDirectory(UNICODE_STRING *dir) { if (dir) { dir->Length = 0; if (dir->MaximumLength >= 2 && dir->Buffer) dir->Buffer[0] = 0; } return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrSetDllDirectory(const UNICODE_STRING *dir) { (void)dir; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrSetDefaultDllDirectories(u32 flags) { (void)flags; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrAddDllDirectory(const UNICODE_STRING *dir, void **cookie) { (void)dir; if (cookie) *cookie = (void *)1; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS LdrRemoveDllDirectory(void *cookie) { (void)cookie; return STATUS_SUCCESS; }

/* Exportacion por nombre u ordinal, en la imagen mapeada, siguiendo reenvios («KERNELBASE.CreateFileW», «NTDLL.#12»). */
static void *dn_export_lookup(void *base, const char *name, u32 ordinal, int depth)
{
    u32 esz = 0; u8 *ed = dn_image_dir(base, 0, &esz);
    if (!ed || esz < 40 || depth > 8) return 0;
    u32 obase = *(u32 *)(ed + 16), nfun = *(u32 *)(ed + 20), nname = *(u32 *)(ed + 24);
    u32 *afun = (u32 *)((u8 *)base + *(u32 *)(ed + 28));
    u32 *anam = (u32 *)((u8 *)base + *(u32 *)(ed + 32));
    u16 *aord = (u16 *)((u8 *)base + *(u32 *)(ed + 36));
    u32 idx = 0xFFFFFFFFu;
    if (name) {
        u32 lo = 0, hi = nname;
        while (lo < hi) {
            u32 mid = (lo + hi) / 2;
            const char *s = (const char *)base + anam[mid];
            int c = 0; u32 k = 0;
            for (;; ++k) { c = (int)(u8)s[k] - (int)(u8)name[k]; if (c || !s[k]) break; }
            if (c == 0) { idx = aord[mid]; break; }
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        if (idx == 0xFFFFFFFFu) return 0;
    } else { if (ordinal < obase) return 0; idx = ordinal - obase; }
    if (idx >= nfun) return 0;
    u32 rva = afun[idx]; if (!rva) return 0;
    u8 *p = (u8 *)base + rva;
    if (p >= ed && p < ed + esz) {                                    /* reenvio */
        char dll[64]; u32 k = 0;
        while (p[k] && p[k] != '.' && k < 63) { dll[k] = (char)p[k]; ++k; }
        dll[k] = 0; if (p[k] != '.') return 0;
        const char *fn = (const char *)p + k + 1;
        u16 w[64]; u32 j = 0; for (; dll[j] && j < 63; ++j) w[j] = (u8)dll[j]; w[j] = 0;
        u8 *e = dn_module_by_name(w, j); if (!e) return 0;
        void *tb = *(void **)(e + DN_LDRE_BASE);
        if (fn[0] == '#') { u32 o = 0; for (const char *q = fn + 1; *q >= '0' && *q <= '9'; ++q) o = o * 10 + (u32)(*q - '0'); return dn_export_lookup(tb, 0, o, depth + 1); }
        return dn_export_lookup(tb, fn, 0, depth + 1);
    }
    return p;
}
DN_EXPORT NTSTATUS LdrGetProcedureAddress(void *base, const ANSI_STRING *name, u32 ordinal, void **out)
{
    if (!base || !out) return STATUS_INVALID_PARAMETER;
    char nm[256]; const char *q = 0;
    if (name && name->Buffer) { u32 n = name->Length < 255 ? name->Length : 255; for (u32 i = 0; i < n; ++i) nm[i] = (char)name->Buffer[i]; nm[n] = 0; q = nm; }
    void *p = dn_export_lookup(base, q, ordinal, 0);
    if (!p) return STATUS_PROCEDURE_NOT_FOUND;
    *out = p; return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS LdrGetProcedureAddressForCaller(void *base, const ANSI_STRING *name, u32 ordinal, void **out, u32 flags, void **caller)
{ (void)flags; (void)caller; return LdrGetProcedureAddress(base, name, ordinal, out); }

/* Recursos · el arbol de tres niveles (tipo / nombre / idioma).  Un nivel se busca por id o por nombre (cadena UNICODE, sin
 * distinguir mayusculas); el idioma que no esta cae al primero que haya, que es lo que hace el cargador con un unico idioma. */
/* LDR_RESOURCE_INFO · { ULONG_PTR Type; ULONG_PTR Name; ULONG Language; } · el idioma es de 32 BITS.  Declararlo de 64 leia la
 * mitad alta de la pila del llamador: kernelbase escribe solo 4 bytes, quedaba 0x600000000, y como es >= 0x10000 se tomaba por un
 * PUNTERO a nombre (FindResourceA de winedetect.exe se caia dentro de dn_wcslen). */
typedef struct { u64 Type, Name; u32 Language; } LDR_RESOURCE_INFO;
static u8 *dn_res_find(u8 *root, u8 *dir, u64 id, int want_dir_fallback)
{
    u16 nnames = *(u16 *)(dir + 12), nids = *(u16 *)(dir + 14);
    u8 *ent = dir + 16;
    if (id >= 0x10000) {                                      /* por nombre */
        const u16 *want = (const u16 *)id; u64 wl = dn_wcslen(want);
        for (u32 i = 0; i < nnames; ++i, ent += 8) {
            u32 noff = *(u32 *)ent & 0x7FFFFFFFu; u16 *ns = (u16 *)(root + noff);
            if (dn_wcs_ieq_n(ns + 1, ns[0], want, wl)) return root + (*(u32 *)(ent + 4) & 0x7FFFFFFFu);
        }
        return 0;
    }
    ent += 8u * nnames;
    for (u32 i = 0; i < nids; ++i, ent += 8)
        if (*(u32 *)ent == (u32)id) return root + (*(u32 *)(ent + 4) & 0x7FFFFFFFu);
    if (want_dir_fallback) {                                   /* idioma: primario igual, o el primero */
        ent = dir + 16 + 8u * nnames;
        for (u32 i = 0; i < nids; ++i, ent += 8)
            if ((*(u32 *)ent & 0x3FF) == (id & 0x3FF)) return root + (*(u32 *)(ent + 4) & 0x7FFFFFFFu);
        if (nids) return root + (*(u32 *)(dir + 16 + 8u * nnames + 4) & 0x7FFFFFFFu);
        if (nnames) return root + (*(u32 *)(dir + 16 + 4) & 0x7FFFFFFFu);
    }
    return 0;
}
static NTSTATUS dn_find_resource(void *base, const LDR_RESOURCE_INFO *info, u32 level, void **out)
{
    u32 sz = 0; u8 *root = dn_image_dir(base, 2, &sz);
    if (!root) return STATUS_RESOURCE_DATA_NOT_FOUND;
    u8 *d = root;
    if (level >= 1) { d = dn_res_find(root, d, info->Type, 0); if (!d) return STATUS_RESOURCE_TYPE_NOT_FOUND; }
    if (level >= 2) { d = dn_res_find(root, d, info->Name, 0); if (!d) return STATUS_RESOURCE_NAME_NOT_FOUND; }
    if (level >= 3) { d = dn_res_find(root, d, (u64)info->Language, 1); if (!d) return STATUS_RESOURCE_LANG_NOT_FOUND; }
    *out = d; return STATUS_SUCCESS;
}
/* ── MUI · los recursos de un modulo que estan en su .mui ──────────────────────────────────────────────────────────────────────
 * Un .exe/.dll de Windows moderno no trae sus textos: trae un recurso de tipo «MUI» y los textos van en <dir>\<idioma>\<nombre>.mui
 * (whoami.exe: RT_STRING solo en es-ES\whoami.exe.mui).  En NT la redireccion la hace el cargador de recursos de ntdll; aqui igual:
 * si el recurso no esta en el modulo y el modulo tiene recurso MUI, se carga el .mui del primer idioma que exista —el de la persona,
 * es-MX, y despues el fallback MEDIDO en el registro de la instalacion: es-ES, en-US— se mapea por secciones y se busca ahi.  El
 * .mui queda cacheado por modulo.  LdrAccessResource resuelve con la base de la imagen que CONTIENE la entrada (la del .mui). */
static struct { void *mod; u8 *img; u32 size; u8 tried; } dn_mui[16];
typedef NTSTATUS (__attribute__((ms_abi)) *dn_openfile_fn)(void **, u32, void *, void *, u32, u32);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_readfile_fn)(void *, void *, void *, void *, void *, void *, u32, s64 *, u32 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qifile_fn)(void *, void *, void *, u32, u32);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_close_fn)(void *);
static u8 *dn_read_whole(const u16 *ntpath, u32 *len_out)
{
    dn_openfile_fn op = (dn_openfile_fn)dave_native_imports[DN_IMP_OpenFile];
    dn_readfile_fn rd = (dn_readfile_fn)dave_native_imports[DN_IMP_ReadFile];
    dn_qifile_fn qi = (dn_qifile_fn)dave_native_imports[DN_IMP_QueryInfoFile];
    dn_close_fn cl = (dn_close_fn)dave_native_imports[DN_IMP_Close];
    if (!op || !rd || !qi || !cl) return 0;
    UNICODE_STRING us; us.Buffer = (u16 *)ntpath; us.Length = (u16)(dn_wcslen(ntpath) * 2); us.MaximumLength = us.Length + 2;
    struct { u32 len; u32 pad; void *root; UNICODE_STRING *name; u32 attr; u32 pad2; void *sd, *qos; } oa = { 48, 0, 0, &us, 0x40 /*OBJ_CASE_INSENSITIVE*/, 0, 0, 0 };
    u64 iosb[2] = { 0, 0 }; void *h = 0;
    if (op(&h, 0x80100080 /*GENERIC_READ|SYNCHRONIZE|FILE_READ_ATTRIBUTES*/, &oa, iosb, 1 /*SHARE_READ*/, 0x20 /*SYNCHRONOUS_IO_NONALERT*/) != STATUS_SUCCESS) return 0;
    u64 std[3] = { 0, 0, 0 };                                         /* FILE_STANDARD_INFORMATION: Allocation, EndOfFile, … */
    if (qi(h, iosb, std, sizeof(std), 5) != STATUS_SUCCESS || !std[1] || std[1] > (64u << 20)) { cl(h); return 0; }
    u8 *buf = (u8 *)RtlAllocateHeap(0, 0, std[1]);
    s64 off = 0;
    if (!buf || rd(h, 0, 0, 0, iosb, buf, (u32)std[1], &off, 0) != STATUS_SUCCESS) { cl(h); if (buf) RtlFreeHeap(0, 0, buf); return 0; }
    cl(h); *len_out = (u32)std[1];
    return buf;
}
/* Un PE leido de disco → su imagen en memoria (cabeceras y secciones en su RVA).  Solo para LEER recursos: no se reubica ni se ejecuta. */
static u8 *dn_map_datafile(const u8 *f, u32 n, u32 *size_out)
{
    if (n < 0x200 || f[0] != 'M' || f[1] != 'Z') return 0;
    u32 pe = *(const u32 *)(f + 0x3C); if (pe + 0x108 > n || f[pe] != 'P' || f[pe + 1] != 'E') return 0;
    u16 ns = *(const u16 *)(f + pe + 6), so = *(const u16 *)(f + pe + 20);
    const u8 *opt = f + pe + 24; u16 magic = *(const u16 *)opt;
    u32 soi = *(const u32 *)(opt + 56), hdrs = *(const u32 *)(opt + 60);
    (void)magic;
    if (!soi || soi > (64u << 20)) return 0;
    u8 *img = (u8 *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, soi);
    if (!img) return 0;
    for (u32 k = 0; k < hdrs && k < n && k < soi; ++k) img[k] = f[k];
    for (u16 i = 0; i < ns; ++i) {
        const u8 *sh = opt + so + i * 40;
        u32 vs = *(const u32 *)(sh + 8), va = *(const u32 *)(sh + 12), rs = *(const u32 *)(sh + 16), ro = *(const u32 *)(sh + 20);
        u32 cnt = (vs && vs < rs) ? vs : rs;
        for (u32 k = 0; k < cnt && ro + k < n && va + k < soi; ++k) img[va + k] = f[ro + k];
    }
    *size_out = soi;
    return img;
}
static u8 *dn_mui_for(void *base)
{
    int slot = -1;
    for (int i = 0; i < 16; ++i) if (dn_mui[i].tried && dn_mui[i].mod == base) return dn_mui[i].img;
    for (int i = 0; i < 16; ++i) if (!dn_mui[i].tried) { slot = i; break; }
    if (slot < 0) return 0;
    dn_mui[slot].tried = 1; dn_mui[slot].mod = base; dn_mui[slot].img = 0;
    /* ¿tiene recurso «MUI»? (un tipo con NOMBRE en la raiz) */
    u32 sz = 0; u8 *root = dn_image_dir(base, 2, &sz);
    if (!root) return 0;
    static const u16 MUI[] = { 'M', 'U', 'I', 0 };
    if (!dn_res_find(root, root, (u64)MUI, 0)) return 0;
    u8 *e = dn_module_by_base(base); if (!e) return 0;
    const u16 *full = *(const u16 **)(e + DN_LDRE_FULLNAME + 8); u32 fl = *(u16 *)(e + DN_LDRE_FULLNAME) / 2;
    u32 cut = 0; for (u32 k = 0; k < fl; ++k) if (full[k] == '\\') cut = k + 1;
    /* Arreglo 2D y NO de punteros: el blob corre en otra base que la de enlace y sin reubicar, y un `const char *[]` apuntaba a basura
     * (medido: «System32\\�\\whoami.exe.mui»). */
    static const char LANGS[3][6] = { "es-MX", "es-ES", "en-US" };
    for (int L = 0; L < 3; ++L) {
        u16 p[300]; u32 o = 0;
        static const char PFX[] = "\\??\\";
        for (u32 k = 0; PFX[k]; ++k) p[o++] = (u8)PFX[k];
        for (u32 k = 0; k < cut && o < 250; ++k) p[o++] = full[k];
        for (u32 k = 0; LANGS[L][k]; ++k) p[o++] = (u8)LANGS[L][k];
        p[o++] = '\\';
        for (u32 k = cut; k < fl && o < 290; ++k) p[o++] = full[k];
        p[o++] = '.'; p[o++] = 'm'; p[o++] = 'u'; p[o++] = 'i'; p[o] = 0;
        u32 n = 0; u8 *f = dn_read_whole(p, &n);
        if (!f) continue;
        u32 isz = 0; u8 *img = dn_map_datafile(f, n, &isz);
        RtlFreeHeap(0, 0, f);
        if (img) { dn_mui[slot].img = img; dn_mui[slot].size = isz; return img; }
    }
    return 0;
}
DN_EXPORT NTSTATUS LdrFindResource_U(void *base, const LDR_RESOURCE_INFO *info, u32 level, void **entry)
{
    if (!base || !info || !entry) return STATUS_INVALID_PARAMETER;
    NTSTATUS st = dn_find_resource(base, info, level, entry);
    if (st == STATUS_SUCCESS || st == STATUS_INVALID_PARAMETER) return st;
    u8 *mui = dn_mui_for(base);
    if (mui && dn_find_resource(mui, info, level, entry) == STATUS_SUCCESS) return STATUS_SUCCESS;
    return st;
}
DN_EXPORT NTSTATUS LdrFindResourceDirectory_U(void *base, const LDR_RESOURCE_INFO *info, u32 level, void **dir)
{ if (!base || !info || !dir) return STATUS_INVALID_PARAMETER; return dn_find_resource(base, info, level, dir); }
DN_EXPORT NTSTATUS LdrAccessResource(void *base, const void *entry, void **ptr, u32 *size)
{
    if (!base || !entry) return STATUS_INVALID_PARAMETER;
    u32 rva = *(const u32 *)entry, sz = *(const u32 *)((const u8 *)entry + 4);
    for (int i = 0; i < 16; ++i)                                     /* la entrada es de un .mui: su base es la del .mui */
        if (dn_mui[i].img && (const u8 *)entry >= dn_mui[i].img && (const u8 *)entry < dn_mui[i].img + dn_mui[i].size) { base = dn_mui[i].img; break; }
    if (ptr) *ptr = (u8 *)base + rva;
    if (size) *size = sz;
    return STATUS_SUCCESS;
}

/* ── SID · { BYTE Revision; BYTE SubAuthorityCount; BYTE IdentifierAuthority[6]; DWORD SubAuthority[] } ─────────────────────────────
 * GetLengthSid de kernelbase es RtlLengthSid.  Sin ella el stub devolvia 0xC0000002 y whoami.exe lo usaba como tamaño: HeapAlloc de ~3 GiB
 * justo despues de GetTokenInformation(TokenUser) (medido en el serial, pila whoami.exe+0x4091).  Revision 1, hasta 15 subautoridades. */
#define SID_MAX_SUB_AUTHORITIES 15
#define STATUS_INVALID_SID ((NTSTATUS)0xC0000078u)
typedef struct { u8 Revision, SubAuthorityCount, IdentifierAuthority[6]; u32 SubAuthority[1]; } DN_SID;
DN_EXPORT u32 RtlLengthRequiredSid(u32 n) { return 8 + 4 * n; }
DN_EXPORT u32 RtlLengthSid(const DN_SID *s) { return s ? 8 + 4u * s->SubAuthorityCount : 0; }
DN_EXPORT u8 RtlValidSid(const DN_SID *s)
{ return s && s->Revision == 1 && s->SubAuthorityCount <= SID_MAX_SUB_AUTHORITIES; }
DN_EXPORT u8 RtlEqualSid(const DN_SID *a, const DN_SID *b)
{
    if (!RtlValidSid(a) || !RtlValidSid(b)) return 0;
    u32 n = RtlLengthSid(a);
    if (n != RtlLengthSid(b)) return 0;
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    for (u32 i = 0; i < n; ++i) if (x[i] != y[i]) return 0;
    return 1;
}
/* El prefijo es todo menos la ULTIMA subautoridad (misma cuenta, misma autoridad). */
DN_EXPORT u8 RtlEqualPrefixSid(const DN_SID *a, const DN_SID *b)
{
    if (!RtlValidSid(a) || !RtlValidSid(b) || a->SubAuthorityCount != b->SubAuthorityCount) return 0;
    u32 n = a->SubAuthorityCount ? RtlLengthSid(a) - 4 : 8;
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    for (u32 i = 0; i < n; ++i) if (x[i] != y[i]) return 0;
    return 1;
}
/* TRUE/FALSE y no NTSTATUS · el DDK la declara NTSTATUS, pero el CopySid de kernelbase (Wine) hace `movzbl %al` sobre el retorno: con
 * STATUS_SUCCESS (0) whoami.exe leia FALSE y salia con «ERROR:» (medido).  Divergencia ANOTADA: 1 sigue siendo NT_SUCCESS para un
 * llamador NT; solo el fallo (0) se lee distinto. */
DN_EXPORT u8 RtlCopySid(u32 len, DN_SID *d, const DN_SID *s)
{
    if (!s || !RtlValidSid(s) || len < RtlLengthSid(s)) return 0;
    u32 n = RtlLengthSid(s);
    const u8 *x = (const u8 *)s; u8 *y = (u8 *)d;
    for (u32 i = 0; i < n; ++i) y[i] = x[i];
    return 1;
}
DN_EXPORT NTSTATUS RtlInitializeSid(DN_SID *s, const u8 *auth, u8 n)
{
    if (n > SID_MAX_SUB_AUTHORITIES) return STATUS_INVALID_PARAMETER;
    s->Revision = 1; s->SubAuthorityCount = n;
    for (int i = 0; i < 6; ++i) s->IdentifierAuthority[i] = auth ? auth[i] : 0;
    return STATUS_SUCCESS;
}
DN_EXPORT u32 *RtlSubAuthoritySid(DN_SID *s, u32 i) { return &s->SubAuthority[i]; }
DN_EXPORT u8 *RtlSubAuthorityCountSid(DN_SID *s) { return &s->SubAuthorityCount; }
DN_EXPORT u8 *RtlIdentifierAuthoritySid(DN_SID *s) { return s->IdentifierAuthority; }
DN_EXPORT NTSTATUS RtlAllocateAndInitializeSid(const u8 *auth, u8 n, u32 a0, u32 a1, u32 a2, u32 a3,
                                               u32 a4, u32 a5, u32 a6, u32 a7, DN_SID **out)
{
    if (!auth || !out) return STATUS_INVALID_PARAMETER;
    if (n > 8) return STATUS_INVALID_SID;
    DN_SID *s = (DN_SID *)dn_alloc(RtlLengthRequiredSid(n));
    if (!s) return STATUS_NO_MEMORY;
    RtlInitializeSid(s, auth, n);
    const u32 v[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
    for (u32 i = 0; i < n; ++i) s->SubAuthority[i] = v[i];
    *out = s;
    return STATUS_SUCCESS;
}
DN_EXPORT void *RtlFreeSid(DN_SID *s) { if (s) dn_free(s); return 0; }

/* «S-1-5-21-a-b-c-1001».  La autoridad va en decimal si cabe en 32 bits y si no como 0x%012X (asi la escribe NT). */
static u32 dn_sid_put(char *o, u64 v, int hex)
{
    char t[24]; u32 n = 0, k = 0;
    if (hex) { for (int i = 11; i >= 0; --i) t[n++] = "0123456789ABCDEF"[(v >> (i * 4)) & 15]; o[k++] = '0'; o[k++] = 'x'; }
    else { do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v); for (u32 i = 0; i < n / 2; ++i) { char c = t[i]; t[i] = t[n - 1 - i]; t[n - 1 - i] = c; } }
    for (u32 i = 0; i < n; ++i) o[k++] = t[i];
    return k;
}
DN_EXPORT NTSTATUS RtlConvertSidToUnicodeString(UNICODE_STRING *us, const DN_SID *s, u8 alloc)
{
    if (!us || !RtlValidSid(s)) return STATUS_INVALID_SID;
    char b[256]; u32 n = 0;
    u64 auth = 0;
    for (int i = 0; i < 6; ++i) auth = (auth << 8) | s->IdentifierAuthority[i];
    b[n++] = 'S'; b[n++] = '-';
    n += dn_sid_put(b + n, s->Revision, 0); b[n++] = '-';
    n += dn_sid_put(b + n, auth, auth >> 32 != 0);
    for (u32 i = 0; i < s->SubAuthorityCount; ++i) { b[n++] = '-'; n += dn_sid_put(b + n, s->SubAuthority[i], 0); }
    if (alloc) {
        us->Buffer = (u16 *)dn_alloc((n + 1) * 2);
        if (!us->Buffer) return STATUS_NO_MEMORY;
        us->MaximumLength = (u16)((n + 1) * 2);
    } else if (us->MaximumLength < (n + 1) * 2) return STATUS_BUFFER_OVERFLOW;
    for (u32 i = 0; i < n; ++i) us->Buffer[i] = (u16)(u8)b[i];
    us->Buffer[n] = 0;
    us->Length = (u16)(n * 2);
    return STATUS_SUCCESS;
}

/* ── RTL_BITMAP · { ULONG SizeOfBitMap; ULONG *Buffer } · bit i = Buffer[i/32] >> (i%32) ─────────────────────────────────────────
 * Lo pide TlsAlloc de kernelbase sobre PEB->TlsBitmap: sin RtlFindClearBitsAndSet el stub devolvia 0xC0000002, kernelbase lo usaba como
 * indice de ranura y escribia en teb+0x1480+0xC0000002*8 (no canonica → #GP).  Medido en el serial de whoami.exe. */
typedef struct { u32 SizeOfBitMap; u32 *Buffer; } RTL_BITMAP;
static int dn_bit(const RTL_BITMAP *b, u32 i) { return (b->Buffer[i >> 5] >> (i & 31)) & 1; }
static void dn_setbit(RTL_BITMAP *b, u32 i, int v) { if (v) b->Buffer[i >> 5] |= 1u << (i & 31); else b->Buffer[i >> 5] &= ~(1u << (i & 31)); }
DN_EXPORT void RtlInitializeBitMap(RTL_BITMAP *b, u32 *buf, u32 n) { b->SizeOfBitMap = n; b->Buffer = buf; }
DN_EXPORT void RtlSetBits(RTL_BITMAP *b, u32 start, u32 n) { for (u32 i = 0; i < n && start + i < b->SizeOfBitMap; ++i) dn_setbit(b, start + i, 1); }
DN_EXPORT void RtlClearBits(RTL_BITMAP *b, u32 start, u32 n) { for (u32 i = 0; i < n && start + i < b->SizeOfBitMap; ++i) dn_setbit(b, start + i, 0); }
/* Las «todas» trabajan por ULONG ENTEROS: el tamaño se redondea hacia arriba a 32 bits (rtlbitmap.c:112,126 · medido en Windows). */
DN_EXPORT void RtlSetAllBits(RTL_BITMAP *b) { for (u32 i = 0; i < (b->SizeOfBitMap + 31) / 32; ++i) b->Buffer[i] = 0xFFFFFFFFu; }
DN_EXPORT void RtlClearAllBits(RTL_BITMAP *b) { for (u32 i = 0; i < (b->SizeOfBitMap + 31) / 32; ++i) b->Buffer[i] = 0; }
DN_EXPORT u8 RtlAreBitsSet(const RTL_BITMAP *b, u32 start, u32 n)
{ if (!n || start + n > b->SizeOfBitMap || start + n < start) return 0; for (u32 i = 0; i < n; ++i) if (!dn_bit(b, start + i)) return 0; return 1; }
DN_EXPORT u8 RtlAreBitsClear(const RTL_BITMAP *b, u32 start, u32 n)
{ if (!n || start + n > b->SizeOfBitMap || start + n < start) return 0; for (u32 i = 0; i < n; ++i) if (dn_bit(b, start + i)) return 0; return 1; }
DN_EXPORT u8 RtlTestBit(const RTL_BITMAP *b, u32 i) { return i < b->SizeOfBitMap ? (u8)dn_bit(b, i) : 0; }
/* Busca `n` bits del valor `want` seguidos, empezando en `hint` y dando la vuelta; -1 si no hay. */
static u32 dn_find_run(const RTL_BITMAP *b, u32 n, u32 hint, int want)
{
    u32 sz = b->SizeOfBitMap;
    if (!n || n > sz) return 0xFFFFFFFFu;
    if (hint > sz - n) hint = 0;
    for (u32 pass = 0; pass < 2; ++pass) {
        u32 from = pass ? 0 : hint, to = pass ? hint : sz - n + 1;
        for (u32 i = from; i < to; ++i) {
            u32 k = 0;
            while (k < n && dn_bit(b, i + k) == want) ++k;
            if (k == n) return i;
        }
    }
    return 0xFFFFFFFFu;
}
DN_EXPORT u32 RtlFindClearBits(const RTL_BITMAP *b, u32 n, u32 hint) { return dn_find_run(b, n, hint, 0); }
DN_EXPORT u32 RtlFindSetBits(const RTL_BITMAP *b, u32 n, u32 hint) { return dn_find_run(b, n, hint, 1); }
DN_EXPORT u32 RtlFindClearBitsAndSet(RTL_BITMAP *b, u32 n, u32 hint)
{ u32 i = dn_find_run(b, n, hint, 0); if (i != 0xFFFFFFFFu) RtlSetBits(b, i, n); return i; }
DN_EXPORT u32 RtlFindSetBitsAndClear(RTL_BITMAP *b, u32 n, u32 hint)
{ u32 i = dn_find_run(b, n, hint, 1); if (i != 0xFFFFFFFFu) RtlClearBits(b, i, n); return i; }
DN_EXPORT u32 RtlNumberOfSetBits(const RTL_BITMAP *b) { u32 c = 0; for (u32 i = 0; i < b->SizeOfBitMap; ++i) c += (u32)dn_bit(b, i); return c; }
DN_EXPORT u32 RtlNumberOfClearBits(const RTL_BITMAP *b) { return b->SizeOfBitMap - RtlNumberOfSetBits(b); }

/* TlsBitmap y TlsExpansionBitmap del PEB · como los deja LdrpInitializeProcess.  Los bits viven en el propio PEB (TlsBitmapBits[2] en
 * 0x80, TlsExpansionBitmapBits[32] en 0x240) y las estructuras RTL_BITMAP, en una pagina del monton. */
static void dn_peb_tls_bitmaps(void)
{
    u8 *peb = dn_peb(); if (!peb) return;
    if (*(void **)(peb + 0x78)) return;
    RTL_BITMAP *bm = (RTL_BITMAP *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, 2 * sizeof(RTL_BITMAP));
    if (!bm) return;
    RtlInitializeBitMap(&bm[0], (u32 *)(peb + 0x80), 64);
    RtlInitializeBitMap(&bm[1], (u32 *)(peb + 0x240), 1024);
    *(RTL_BITMAP **)(peb + 0x78) = &bm[0];
    *(RTL_BITMAP **)(peb + 0x238) = &bm[1];
}

/* ── el arranque del proceso: el monton y los DllMain ─────────────────────────────────────────────────────────────────────────── */
static void dn_process_heap_handle(void)
{
    u8 *peb = dn_peb(); if (!peb) return;
    void *p = dn_alloc(16); if (!p) return;              /* nace el monton */
    dn_free(p);
    dn_hacq(); void *h = dn_nchunks ? (void *)dn_chunks[0].base : 0; dn_hrel();
    *(void **)(peb + 0x30) = h;                           /* ProcessHeap · su handle ES su base */
    *(u32 *)(peb + 0xE8) = 1;                             /* NumberOfHeaps */
    *(u32 *)(peb + 0xEC) = 16;                            /* MaximumNumberOfHeaps */
}
typedef u8 (__attribute__((ms_abi)) *dn_dllmain_fn)(void *, u32, void *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_killproc_fn)(void *, NTSTATUS);
#define DN_LDRP_PROCESS_ATTACH_CALLED 0x80000u
#define DN_LDRP_PROCESS_ATTACH_FAILED 0x100000u
static void dn_run_dll_inits(void)
{
    u8 *peb = dn_peb(); if (!peb) return;
    u8 *ldr = *(u8 **)(peb + 0x18); if (!ldr) return;
    u8 *head = ldr + 0x30, *lk = *(u8 **)head;
    for (u32 k = 0; lk && lk != head && k < 64; ++k, lk = *(u8 **)lk) {
        u8 *e = lk - DN_LDRE_LINK_INIT;
        u64 entry = *(u64 *)(e + DN_LDRE_ENTRY); u32 fl = *(u32 *)(e + DN_LDRE_FLAGS);
        if (!entry || (fl & DN_LDRP_PROCESS_ATTACH_CALLED)) continue;
        *(u32 *)(e + DN_LDRE_FLAGS) = fl | DN_LDRP_PROCESS_ATTACH_CALLED;
        u8 ok = ((dn_dllmain_fn)entry)(*(void **)(e + DN_LDRE_BASE), 1 /* DLL_PROCESS_ATTACH */, 0);
        /* Un DllMain de carga ESTATICA que devuelve FALSE aborta el arranque · STATUS_DLL_INIT_FAILED, como NT.  Ignorarlo dejaba
         * correr a un programa sobre una DLL a medio deshacer: msvcrt libera sus locks antes de devolver FALSE y el primer _lock()
         * de whoami.exe recursaba hasta quedarse sin pila.  La entrada queda marcada (ProcessAttachFailed) para que se sepa CUAL. */
        if (!ok) {
            *(u32 *)(e + DN_LDRE_FLAGS) |= DN_LDRP_PROCESS_ATTACH_FAILED;
            dn_killproc_fn kp = (dn_killproc_fn)dave_native_imports[DN_IMP_TerminateProcess];
            if (kp) (void)kp((void *)(long long)-1, (NTSTATUS)0xC0000142);
        }
    }
}
DN_EXPORT NTSTATUS RtlGetProcessHeaps(u32 count, void **heaps)
{ u8 *peb = dn_peb(); if (count && heaps && peb) heaps[0] = *(void **)(peb + 0x30); return 1; }
/* LdrShutdownProcess · DLL_PROCESS_DETACH a cada DLL que se inicializo, en orden INVERSO de inicializacion (lpReserved = 1: el
 * proceso termina).  Es lo que hace NT antes del NtTerminateProcess final, y no es cortesia: msvcrt vacia sus buffers de stdio ahi.
 * Sin esto la ultima linea de un printf que no termino en un vaciado se perdia (k1hello.exe: «FIN» nunca salio). */
static void dn_process_detach(void)
{
    u8 *peb = dn_peb(); if (!peb) return;
    u8 *ldr = *(u8 **)(peb + 0x18); if (!ldr) return;
    u8 *head = ldr + 0x30, *lk = *(u8 **)(head + 8);           /* Blink: de la ultima a la primera */
    for (u32 k = 0; lk && lk != head && k < 64; ++k, lk = *(u8 **)(lk + 8)) {
        u8 *e = lk - DN_LDRE_LINK_INIT;
        u64 entry = *(u64 *)(e + DN_LDRE_ENTRY); u32 fl = *(u32 *)(e + DN_LDRE_FLAGS);
        if (!entry || !(fl & DN_LDRP_PROCESS_ATTACH_CALLED) || (fl & DN_LDRP_PROCESS_ATTACH_FAILED)) continue;
        *(u32 *)(e + DN_LDRE_FLAGS) = fl & ~DN_LDRP_PROCESS_ATTACH_CALLED;
        ((dn_dllmain_fn)entry)(*(void **)(e + DN_LDRE_BASE), 0 /* DLL_PROCESS_DETACH */, (void *)1);
    }
}
DN_EXPORT void LdrShutdownProcess(void) { dn_process_detach(); }

DN_EXPORT void RtlExitUserProcess(u32 status)
{
    dn_process_detach();
    dn_killproc_fn k = (dn_killproc_fn)dave_native_imports[DN_IMP_TerminateProcess];
    if (k) (void)k((void *)(long long)-1, (NTSTATUS)status);
    *(volatile int *)0 = 0xDEAD; for (;;) { }
}

/* ── version ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────── */
typedef struct { u32 dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; u16 szCSDVersion[128];
                 u16 wServicePackMajor, wServicePackMinor, wSuiteMask; u8 wProductType, wReserved; } RTL_OSVERSIONINFOEXW;
DN_EXPORT NTSTATUS RtlGetVersion(RTL_OSVERSIONINFOEXW *v)
{
    if (!v) return STATUS_INVALID_PARAMETER;
    u8 *peb = dn_peb();
    u32 major = peb ? *(u32 *)(peb + 0x118) : 0, minor = peb ? *(u32 *)(peb + 0x11C) : 0, build = peb ? *(u32 *)(peb + 0x120) : 0;
    if (!major) { major = 10; minor = 0; build = 26100; }
    v->dwMajorVersion = major; v->dwMinorVersion = minor; v->dwBuildNumber = build; v->dwPlatformId = 2;
    v->szCSDVersion[0] = 0;
    if (v->dwOSVersionInfoSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
        v->wServicePackMajor = 0; v->wServicePackMinor = 0; v->wSuiteMask = 0x100; v->wProductType = 1; v->wReserved = 0; }
    return STATUS_SUCCESS;
}
DN_EXPORT void RtlGetNtVersionNumbers(u32 *major, u32 *minor, u32 *build)
{ RTL_OSVERSIONINFOEXW v; v.dwOSVersionInfoSize = sizeof(v); RtlGetVersion(&v);
  if (major) *major = v.dwMajorVersion; if (minor) *minor = v.dwMinorVersion; if (build) *build = v.dwBuildNumber | 0xF0000000u; }
DN_EXPORT u64 VerSetConditionMask(u64 mask, u32 type, u8 cond)
{
    if (type >= 32 || cond == 0 || cond > 7) return mask;
    u64 sh = (u64)type * 3;
    mask &= ~(7ull << sh);
    return mask | ((u64)cond << sh);
}
#define VER_EQUAL 1
#define VER_GREATER 2
#define VER_GREATER_EQUAL 3
#define VER_LESS 4
#define VER_LESS_EQUAL 5
#define VER_AND 6
#define VER_OR 7
static int dn_ver_cmp(u32 cond, u64 have, u64 want)
{
    switch (cond) {
    case VER_EQUAL: return have == want; case VER_GREATER: return have > want; case VER_GREATER_EQUAL: return have >= want;
    case VER_LESS: return have < want;   case VER_LESS_EQUAL: return have <= want; default: return 0; }
}
#define STATUS_REVISION_MISMATCH 0xC0000059
DN_EXPORT NTSTATUS RtlVerifyVersionInfo(const RTL_OSVERSIONINFOEXW *info, u32 type_mask, u64 cond_mask)
{
    if (!info || (info->dwOSVersionInfoSize != sizeof(RTL_OSVERSIONINFOEXW) && info->dwOSVersionInfoSize != 148)) return STATUS_INVALID_PARAMETER;
    RTL_OSVERSIONINFOEXW v; v.dwOSVersionInfoSize = sizeof(v); RtlGetVersion(&v);
#define COND(t) ((u32)((cond_mask >> ((t) * 3)) & 7))
    if (type_mask & 0x80 /* VER_PRODUCT_TYPE */) { if (!dn_ver_cmp(COND(7), v.wProductType, info->wProductType)) return STATUS_REVISION_MISMATCH; }
    if (type_mask & 0x40 /* VER_SUITENAME */) {
        u32 c = COND(6);
        if (c == VER_AND) { if ((v.wSuiteMask & info->wSuiteMask) != info->wSuiteMask) return STATUS_REVISION_MISMATCH; }
        else if (c == VER_OR) { if (!(v.wSuiteMask & info->wSuiteMask)) return STATUS_REVISION_MISMATCH; }
        else return STATUS_INVALID_PARAMETER;
    }
    if (type_mask & 0x8 /* VER_PLATFORMID */) { if (!dn_ver_cmp(COND(3), v.dwPlatformId, info->dwPlatformId)) return STATUS_REVISION_MISMATCH; }
    if (type_mask & 0x4 /* VER_BUILDNUMBER */) { if (!dn_ver_cmp(COND(2), v.dwBuildNumber, info->dwBuildNumber)) return STATUS_REVISION_MISMATCH; }
    if (type_mask & (0x1 | 0x2 | 0x20 | 0x10)) {                /* major, minor, SP major, SP minor: como un numero compuesto */
        u32 c = COND(0); if (!c) c = COND(1); if (!c) c = COND(5); if (!c) c = COND(4);
        u64 have = 0, want = 0;
        if (type_mask & 0x2) { have = (have << 8) | v.dwMajorVersion; want = (want << 8) | info->dwMajorVersion; }
        if (type_mask & 0x1) { have = (have << 8) | v.dwMinorVersion; want = (want << 8) | info->dwMinorVersion; }
        if (type_mask & 0x20) { have = (have << 8) | v.wServicePackMajor; want = (want << 8) | info->wServicePackMajor; }
        if (type_mask & 0x10) { have = (have << 8) | v.wServicePackMinor; want = (want << 8) | info->wServicePackMinor; }
        if (!dn_ver_cmp(c, have, want)) return STATUS_REVISION_MISMATCH;
    }
#undef COND
    return STATUS_SUCCESS;
}
DN_EXPORT u8 RtlIsProcessorFeaturePresent(u32 f) { return f < 64 ? *(volatile u8 *)(DN_KUSER + 0x274 + f) : 0; }
static u32 dn_thread_error_mode;
/* El modo de error del HILO vive en TEB->HardErrorMode (+0x16B0 en x64), que es donde lo lee un programa (y rtl.c) · y solo admite los
 * bits 0x70 (SEM_FAILCRITICALERRORS<<4 y compañia): otro bit es STATUS_INVALID_PARAMETER_1 y no cambia nada. */
DN_EXPORT u32 RtlGetThreadErrorMode(void) { u8 *t = dn_teb(); return t ? *(u32 *)(t + 0x16B0) : dn_thread_error_mode; }
DN_EXPORT NTSTATUS RtlSetThreadErrorMode(u32 mode, u32 *old)
{
    if (mode & ~0x70u) return (NTSTATUS)0xC00000EFu;
    u8 *t = dn_teb();
    if (old) *old = RtlGetThreadErrorMode();
    if (t) *(u32 *)(t + 0x16B0) = mode; else dn_thread_error_mode = mode;
    return STATUS_SUCCESS;
}
static void *dn_unhandled_filter;
DN_EXPORT void RtlSetUnhandledExceptionFilter(void *f) { dn_unhandled_filter = f; }
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qpc_fn)(s64 *, s64 *);
DN_EXPORT u8 RtlQueryPerformanceCounter(s64 *counter)
{ dn_qpc_fn q = (dn_qpc_fn)dave_native_imports[DN_IMP_QueryPerf]; if (!q || !counter) return 0; return q(counter, 0) == STATUS_SUCCESS; }
DN_EXPORT u8 RtlQueryPerformanceFrequency(s64 *freq)
{ dn_qpc_fn q = (dn_qpc_fn)dave_native_imports[DN_IMP_QueryPerf]; s64 c; if (!q || !freq) return 0; return q(&c, freq) == STATUS_SUCCESS; }
DN_EXPORT void RtlGetSystemTimePrecise(s64 *t) { if (t) *t = *(volatile s64 *)(DN_KUSER + DN_KUSER_TIME); }
DN_EXPORT u64 RtlGetSystemTimePreciseAsFileTime(void) { return *(volatile u64 *)(DN_KUSER + DN_KUSER_TIME); }
DN_EXPORT NTSTATUS RtlQueryUnbiasedInterruptTime(u64 *t) { if (!t) return STATUS_INVALID_PARAMETER; *t = *(volatile u64 *)(DN_KUSER + 0x08); return STATUS_SUCCESS; }

/* ── RtlGetLocaleFileMappingAddress · locale.nls ya mapeado, y el LCID del sistema ───────────────────────────────────────────────
 * kernelbase la llama en su DllMain (init_locale → load_locale_nls) y desreferencia el puntero SIN mirar el estado: si esto falla,
 * kernelbase muere en su primera instruccion util.  Se pide una vez al nucleo (NtInitializeNlsFiles: la caja ya mapeo el archivo) y se
 * guarda, como en NT. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_initnls_fn)(void **, u32 *, s64 *);
static void *dn_locale_ptr; static u32 dn_locale_lcid; static s64 dn_locale_size;
DN_EXPORT NTSTATUS RtlGetLocaleFileMappingAddress(void **ptr, u32 *lcid, s64 *size)
{
    if (!dn_locale_ptr) {
        dn_initnls_fn f = (dn_initnls_fn)dave_native_imports[DN_IMP_InitNls];
        if (!f) return 0xC0000002; /* STATUS_NOT_IMPLEMENTED */
        NTSTATUS st = f(&dn_locale_ptr, &dn_locale_lcid, &dn_locale_size);
        if (st != STATUS_SUCCESS) { dn_locale_ptr = 0; return st; }
    }
    if (ptr) *ptr = dn_locale_ptr;
    if (lcid) *lcid = dn_locale_lcid;
    if (size) *size = dn_locale_size;
    return STATUS_SUCCESS;
}

/* ── la pagina de codigos · CPTABLEINFO desde una tabla c_xxx.nls ─────────────────────────────────────────────────────────────── */
typedef struct { u16 CodePage, MaximumCharacterSize, DefaultChar, UniDefaultChar, TransDefaultChar, TransUniDefaultChar, DBCSCodePage;
                 u8 LeadByte[12]; u16 *MultiByteTable; void *WideCharTable; u16 *DBCSRanges; u16 *DBCSOffsets; } CPTABLEINFO;
DN_EXPORT void RtlInitCodePageTable(u16 *ptr, CPTABLEINFO *info)
{
    if (!ptr || !info) return;
    if (ptr[1] == 65001) {                                  /* UTF-8: no hay tabla */
        info->CodePage = 65001; info->MaximumCharacterSize = 4; info->DefaultChar = '?'; info->UniDefaultChar = 0xFFFD;
        info->TransDefaultChar = '?'; info->TransUniDefaultChar = '?'; info->DBCSCodePage = 0;
        for (int i = 0; i < 12; ++i) info->LeadByte[i] = 0;
        info->MultiByteTable = 0; info->WideCharTable = 0; info->DBCSRanges = 0; info->DBCSOffsets = 0; return; }
    u16 *hdr = ptr;
    info->CodePage = hdr[1]; info->MaximumCharacterSize = hdr[2]; info->DefaultChar = hdr[3]; info->UniDefaultChar = hdr[4];
    info->TransDefaultChar = hdr[5]; info->TransUniDefaultChar = hdr[6];
    for (int i = 0; i < 12; ++i) info->LeadByte[i] = ((u8 *)(hdr + 7))[i];
    ptr = hdr + hdr[0];                                     /* el largo de la cabecera, en u16 */
    info->WideCharTable = ptr + ptr[0] + 1;                 /* detras de la tabla multibyte */
    info->MultiByteTable = ++ptr;
    ptr += 256;
    if (*ptr++) ptr += 256;                                 /* tabla de glifos */
    info->DBCSRanges = ptr;
    if (*ptr) { ptr++; info->DBCSOffsets = ptr; info->DBCSCodePage = 1; }
    else { info->DBCSOffsets = 0; info->DBCSCodePage = 0; }
}

/* ── secciones criticas ───────────────────────────────────────────────────────────────────────────────────────────────────────
 * RTL_CRITICAL_SECTION: DebugInfo 0 · LockCount 8 (s32, -1 libre) · RecursionCount 0xC · OwningThread 0x10 · LockSemaphore 0x18 ·
 * SpinCount 0x20.  Se toma con un intercambio atomico sobre LockCount y se espera cediendo el procesador (NtDelayExecution 0): no hay
 * semaforo del nucleo detras, y con pocos hilos no se nota. */
typedef struct { void *DebugInfo; s32 LockCount; s32 RecursionCount; u64 OwningThread; void *LockSemaphore; u64 SpinCount; } RTL_CRITICAL_SECTION;
static void dn_yield(void)
{
    typedef NTSTATUS (__attribute__((ms_abi)) *delay_fn)(u8, const s64 *);
    delay_fn d = (delay_fn)dave_native_imports[DN_IMP_Delay]; s64 z = 0;
    if (d) d(0, &z); else __builtin_ia32_pause();
}
/* DebugInfo · desde Windows 8 una seccion critica NO lleva estructura de depuracion (DebugInfo = -1) salvo que se pida con
 * RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO (0x10000000).  msvcrt de Wine la pide para cada lock y escribe el nombre del lock en
 * DebugInfo->Spare[0] (+0x28): con -1 escribia en 0x27 (medido en el serial de whoami.exe).  RTL_CRITICAL_SECTION_DEBUG: Type 0,
 * CreatorBackTraceIndex 2, CriticalSection 8, ProcessLocksList 0x10, EntryCount 0x20, ContentionCount 0x24, Flags 0x28 / Spare 0x28. */
#define DN_CS_FORCE_DEBUG_INFO 0x10000000u
DN_EXPORT NTSTATUS RtlInitializeCriticalSectionEx(RTL_CRITICAL_SECTION *cs, u32 spin, u32 flags)
{
    if (!cs) return STATUS_INVALID_PARAMETER;
    cs->DebugInfo = (void *)(u64)-1;
    if (flags & DN_CS_FORCE_DEBUG_INFO) {
        u8 *d = (u8 *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, 0x40);
        if (d) { *(RTL_CRITICAL_SECTION **)(d + 8) = cs; *(void **)(d + 0x10) = d + 0x10; *(void **)(d + 0x18) = d + 0x10; cs->DebugInfo = d; }
    }
    cs->LockCount = -1; cs->RecursionCount = 0; cs->OwningThread = 0; cs->LockSemaphore = 0; cs->SpinCount = spin & 0xFFFFFF;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlInitializeCriticalSectionAndSpinCount(RTL_CRITICAL_SECTION *cs, u32 spin) { return RtlInitializeCriticalSectionEx(cs, spin, 0); }
DN_EXPORT NTSTATUS RtlInitializeCriticalSection(RTL_CRITICAL_SECTION *cs) { return RtlInitializeCriticalSectionEx(cs, 0, 0); }
DN_EXPORT u32 RtlSetCriticalSectionSpinCount(RTL_CRITICAL_SECTION *cs, u32 spin) { u32 old = (u32)cs->SpinCount; cs->SpinCount = spin; return old; }
DN_EXPORT NTSTATUS RtlDeleteCriticalSection(RTL_CRITICAL_SECTION *cs)
{
    if (!cs) return STATUS_INVALID_PARAMETER;
    if (cs->DebugInfo && cs->DebugInfo != (void *)(u64)-1) RtlFreeHeap(0, 0, cs->DebugInfo);
    cs->LockCount = -1; cs->RecursionCount = 0; cs->OwningThread = 0; cs->DebugInfo = 0;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlEnterCriticalSection(RTL_CRITICAL_SECTION *cs)
{
    u64 me = dn_tid();
    for (;;) {
        s32 expect = -1;
        /* -1 libre, -2 tomada sin esperas: la codificacion de Vista en adelante (rtl.c:3036 la mide) */
        if (__atomic_compare_exchange_n(&cs->LockCount, &expect, -2, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { cs->OwningThread = me; cs->RecursionCount = 1; return STATUS_SUCCESS; }
        if (cs->OwningThread == me) { cs->RecursionCount++; return STATUS_SUCCESS; }
        dn_yield();
    }
}
DN_EXPORT u8 RtlTryEnterCriticalSection(RTL_CRITICAL_SECTION *cs)
{
    u64 me = dn_tid(); s32 expect = -1;
    if (__atomic_compare_exchange_n(&cs->LockCount, &expect, -2, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) { cs->OwningThread = me; cs->RecursionCount = 1; return 1; }
    if (cs->OwningThread == me) { cs->RecursionCount++; return 1; }
    return 0;
}
DN_EXPORT NTSTATUS RtlLeaveCriticalSection(RTL_CRITICAL_SECTION *cs)
{
    /* Soltar una seccion que este hilo NO tiene · NT solo baja RecursionCount (queda negativo) y no toca LockCount, asi que la proxima
     * entrada funciona y lo corrige (rtl.c:3040-3070). */
    if (cs->OwningThread != dn_tid()) { cs->RecursionCount--; return STATUS_SUCCESS; }
    if (--cs->RecursionCount > 0) return STATUS_SUCCESS;
    cs->OwningThread = 0; cs->RecursionCount = 0;
    __atomic_store_n(&cs->LockCount, -1, __ATOMIC_RELEASE);
    return STATUS_SUCCESS;
}
DN_EXPORT u8 RtlIsCriticalSectionLocked(RTL_CRITICAL_SECTION *cs) { return cs->RecursionCount != 0; }
DN_EXPORT u8 RtlIsCriticalSectionLockedByThread(RTL_CRITICAL_SECTION *cs) { return cs->OwningThread == dn_tid() && cs->RecursionCount != 0; }

/* ── SRW y variables de condicion · una palabra cada una, como en Windows ──────────────────────────────────────────────────────
 * bit 0 exclusivo · bits 4.. cuenta de lectores.  Variable de condicion: un contador de generacion; dormir es esperar a que cambie
 * cediendo el procesador, con el timeout en 100 ns que pide el llamador. */
DN_EXPORT void RtlInitializeSRWLock(u64 *l) { *l = 0; }
DN_EXPORT u8 RtlTryAcquireSRWLockExclusive(u64 *l) { u64 e = 0; return __atomic_compare_exchange_n(l, &e, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED); }
DN_EXPORT void RtlAcquireSRWLockExclusive(u64 *l) { while (!RtlTryAcquireSRWLockExclusive(l)) dn_yield(); }
DN_EXPORT void RtlReleaseSRWLockExclusive(u64 *l) { __atomic_store_n(l, 0, __ATOMIC_RELEASE); }
DN_EXPORT u8 RtlTryAcquireSRWLockShared(u64 *l)
{ u64 v = __atomic_load_n(l, __ATOMIC_ACQUIRE); if (v & 1) return 0; return __atomic_compare_exchange_n(l, &v, v + 16, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED); }
DN_EXPORT void RtlAcquireSRWLockShared(u64 *l) { while (!RtlTryAcquireSRWLockShared(l)) dn_yield(); }
DN_EXPORT void RtlReleaseSRWLockShared(u64 *l) { __atomic_fetch_sub(l, 16, __ATOMIC_RELEASE); }
DN_EXPORT void RtlInitializeConditionVariable(u64 *cv) { *cv = 0; }
DN_EXPORT void RtlWakeConditionVariable(u64 *cv) { __atomic_fetch_add(cv, 1, __ATOMIC_RELEASE); }
DN_EXPORT void RtlWakeAllConditionVariable(u64 *cv) { __atomic_fetch_add(cv, 1, __ATOMIC_RELEASE); }
static NTSTATUS dn_cv_wait(u64 *cv, u64 gen, const s64 *timeout)
{
    s64 left = timeout ? *timeout : 0;      /* relativo (negativo) en 100 ns · 0 = infinito */
    for (;;) {
        if (__atomic_load_n(cv, __ATOMIC_ACQUIRE) != gen) return STATUS_SUCCESS;
        if (timeout && left >= 0) return STATUS_TIMEOUT;
        dn_yield();
        if (timeout) { left += 10000; if (left > 0) left = 0; }   /* cada vuelta vale ~1 ms */
    }
}
DN_EXPORT NTSTATUS RtlSleepConditionVariableCS(u64 *cv, RTL_CRITICAL_SECTION *cs, const s64 *timeout)
{ u64 gen = __atomic_load_n(cv, __ATOMIC_ACQUIRE); RtlLeaveCriticalSection(cs); NTSTATUS st = dn_cv_wait(cv, gen, timeout); RtlEnterCriticalSection(cs); return st; }
DN_EXPORT NTSTATUS RtlSleepConditionVariableSRW(u64 *cv, u64 *l, const s64 *timeout, u32 flags)
{
    u64 gen = __atomic_load_n(cv, __ATOMIC_ACQUIRE);
    if (flags & 1) RtlReleaseSRWLockShared(l); else RtlReleaseSRWLockExclusive(l);
    NTSTATUS st = dn_cv_wait(cv, gen, timeout);
    if (flags & 1) RtlAcquireSRWLockShared(l); else RtlAcquireSRWLockExclusive(l);
    return st;
}

/* ── RunOnce · la palabra: 0 sin empezar · 1 en curso · 2 hecho, con el contexto en los bits altos ───────────────────────────── */
typedef u32 (__attribute__((ms_abi)) *dn_runonce_fn)(void *, void *, void **);
DN_EXPORT void RtlRunOnceInitialize(u64 *once) { *once = 0; }
DN_EXPORT NTSTATUS RtlRunOnceBeginInitialize(u64 *once, u32 flags, void **ctx)
{
    for (;;) {
        u64 v = __atomic_load_n(once, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2) { if (ctx) *ctx = (void *)(v & ~3ull); return STATUS_SUCCESS; }
        if ((v & 3) == 0) { u64 e = v; if (__atomic_compare_exchange_n(once, &e, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return STATUS_PENDING; continue; }
        if (flags & 1 /* RTL_RUN_ONCE_CHECK_ONLY */) return STATUS_UNSUCCESSFUL;
        dn_yield();
    }
}
DN_EXPORT NTSTATUS RtlRunOnceComplete(u64 *once, u32 flags, void *ctx)
{
    if ((u64)ctx & 3) return STATUS_INVALID_PARAMETER;
    __atomic_store_n(once, (flags & 2 /* INIT_FAILED */) ? 0 : ((u64)ctx | 2), __ATOMIC_RELEASE);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlRunOnceExecuteOnce(u64 *once, dn_runonce_fn fn, void *param, void **ctx)
{
    NTSTATUS st = RtlRunOnceBeginInitialize(once, 0, ctx);
    if (st != STATUS_PENDING) return st;
    void *c = 0;
    if (!fn(once, param, &c)) { RtlRunOnceComplete(once, 2, 0); return STATUS_UNSUCCESSFUL; }
    RtlRunOnceComplete(once, 0, c);
    if (ctx) *ctx = c;
    return STATUS_SUCCESS;
}

/* ── FLS · 128 ranuras por proceso, un vector por hilo colgado de TEB->FlsData (0x17C8) ───────────────────────────────────────── */
#define DN_FLS_MAX 128
static u64 dn_fls_used[2];
static void *dn_fls_cb[DN_FLS_MAX];
static void **dn_fls_vec(int create)
{
    u8 *teb = dn_teb(); if (!teb) return 0;
    void **v = *(void ***)(teb + 0x17C8);
    if (!v && create) { v = (void **)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, DN_FLS_MAX * sizeof(void *)); *(void ***)(teb + 0x17C8) = v; }
    return v;
}
DN_EXPORT NTSTATUS RtlFlsAlloc(void *callback, u32 *index)
{
    if (!index) return STATUS_INVALID_PARAMETER;
    for (u32 i = 0; i < DN_FLS_MAX; ++i)
        if (!(dn_fls_used[i / 64] & (1ull << (i % 64)))) { dn_fls_used[i / 64] |= 1ull << (i % 64); dn_fls_cb[i] = callback; *index = i; return STATUS_SUCCESS; }
    return STATUS_NO_MEMORY;
}
DN_EXPORT NTSTATUS RtlFlsFree(u32 index)
{
    if (index >= DN_FLS_MAX || !(dn_fls_used[index / 64] & (1ull << (index % 64)))) return STATUS_INVALID_PARAMETER;
    dn_fls_used[index / 64] &= ~(1ull << (index % 64)); dn_fls_cb[index] = 0;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlFlsGetValue(u32 index, void **out)
{ if (index >= DN_FLS_MAX || !out) return STATUS_INVALID_PARAMETER; void **v = dn_fls_vec(0); *out = v ? v[index] : 0; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlFlsSetValue(u32 index, void *val)
{ if (index >= DN_FLS_MAX) return STATUS_INVALID_PARAMETER; void **v = dn_fls_vec(1); if (!v) return STATUS_NO_MEMORY; v[index] = val; return STATUS_SUCCESS; }
DN_EXPORT void RtlProcessFlsData(void *data, u32 flags) { (void)data; (void)flags; }

/* ── el CRT que ntdll exporta · sobre lo que el blob ya tenia adentro ─────────────────────────────────────────────────────────
 * Los simbolos se llaman dn_crt_* y se EXPORTAN con el nombre de C (alias, solo en el build de mingw): asi el objeto compilado para
 * el host —los unit— no le pisa a la libc su memcpy/strlen con una version ms_abi, que es exactamente lo que paso la primera vez
 * (dave_env_unit murio dentro de strlen() con los argumentos en los registros equivocados). */
#ifdef _WIN32
#define DN_CRT_ALIAS(name) extern __typeof(dn_crt_##name) name __attribute__((alias("dn_crt_" #name), used));
#else
#define DN_CRT_ALIAS(name)
#endif
static __attribute__((ms_abi, used)) void *dn_crt_memcpy(void *d, const void *s, u64 n) { u8 *a = d; const u8 *b = s; for (u64 i = 0; i < n; ++i) a[i] = b[i]; return d; }
static __attribute__((ms_abi, used)) void *dn_crt_memmove(void *d, const void *s, u64 n)
{ u8 *a = d; const u8 *b = s; if (a < b) { for (u64 i = 0; i < n; ++i) a[i] = b[i]; } else { for (u64 i = n; i-- > 0;) a[i] = b[i]; } return d; }
static __attribute__((ms_abi, used)) void *dn_crt_memset(void *d, int c, u64 n) { u8 *a = d; for (u64 i = 0; i < n; ++i) a[i] = (u8)c; return d; }
static __attribute__((ms_abi, used)) int dn_crt_memcmp(const void *x, const void *y, u64 n) { const u8 *a = x, *b = y; for (u64 i = 0; i < n; ++i) if (a[i] != b[i]) return a[i] - b[i]; return 0; }
static __attribute__((ms_abi, used)) u64 dn_crt_strlen(const char *s) { return dn_strlen(s); }
static __attribute__((ms_abi, used)) int dn_crt_strcmp(const char *a, const char *b) { while (*a && *a == *b) { ++a; ++b; } return (u8)*a - (u8)*b; }
static __attribute__((ms_abi, used)) int dn_crt_strncmp(const char *a, const char *b, u64 n) { while (n && *a && *a == *b) { ++a; ++b; --n; } return n ? (u8)*a - (u8)*b : 0; }
static __attribute__((ms_abi, used)) char *dn_crt_strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)) { } return r; }
static __attribute__((ms_abi, used)) char *dn_crt_strncpy(char *d, const char *s, u64 n) { u64 i = 0; for (; i < n && s[i]; ++i) d[i] = s[i]; for (; i < n; ++i) d[i] = 0; return d; }
static __attribute__((ms_abi, used)) char *dn_crt_strcat(char *d, const char *s) { char *r = d; while (*d) ++d; while ((*d++ = *s++)) { } return r; }
static __attribute__((ms_abi, used)) char *dn_crt_strchr(const char *s, int c) { for (; *s; ++s) if (*s == (char)c) return (char *)s; return c ? 0 : (char *)s; }
static __attribute__((ms_abi, used)) char *dn_crt_strrchr(const char *s, int c) { const char *r = 0; for (; *s; ++s) if (*s == (char)c) r = s; return c ? (char *)r : (char *)s; }
static __attribute__((ms_abi, used)) char *dn_crt_strstr(const char *h, const char *n) { u64 nl = dn_strlen(n); if (!nl) return (char *)h; for (; *h; ++h) if (!dn_crt_strncmp(h, n, nl)) return (char *)h; return 0; }
static __attribute__((ms_abi, used)) char *dn_crt_strpbrk(const char *s, const char *set) { for (; *s; ++s) for (const char *q = set; *q; ++q) if (*s == *q) return (char *)s; return 0; }
static __attribute__((ms_abi, used)) u64 dn_crt_strspn(const char *s, const char *set) { u64 n = 0; for (; s[n]; ++n) { int ok = 0; for (const char *q = set; *q; ++q) if (s[n] == *q) ok = 1; if (!ok) break; } return n; }
static __attribute__((ms_abi, used)) u64 dn_crt_strcspn(const char *s, const char *set) { u64 n = 0; for (; s[n]; ++n) for (const char *q = set; *q; ++q) if (s[n] == *q) return n; return n; }
static __attribute__((ms_abi, used)) long dn_crt_strtol(const char *s, char **end, int base)
{
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
    int neg = 0; if (*s == '-') { neg = 1; ++s; } else if (*s == '+') ++s;
    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (base == 0) base = (s[0] == '0') ? 8 : 10;
    long v = 0;
    for (;; ++s) { int d; if (*s >= '0' && *s <= '9') d = *s - '0'; else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10; else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10; else break; if (d >= base) break; v = v * base + d; }
    if (end) *end = (char *)s;
    return neg ? -v : v;
}
static __attribute__((ms_abi, used)) unsigned long dn_crt_strtoul(const char *s, char **end, int base) { return (unsigned long)dn_crt_strtol(s, end, base); }
static __attribute__((ms_abi, used)) u64 dn_crt_wcslen(const u16 *s) { return dn_wcslen(s); }
static __attribute__((ms_abi, used)) u64 dn_crt_wcsnlen(const u16 *s, u64 n) { u64 i = 0; while (i < n && s[i]) ++i; return i; }
static __attribute__((ms_abi, used)) int dn_crt_wcscmp(const u16 *a, const u16 *b) { while (*a && *a == *b) { ++a; ++b; } return (int)*a - (int)*b; }
static __attribute__((ms_abi, used)) int dn_crt_wcsncmp(const u16 *a, const u16 *b, u64 n) { while (n && *a && *a == *b) { ++a; ++b; --n; } return n ? (int)*a - (int)*b : 0; }
static __attribute__((ms_abi, used)) u16 *dn_crt_wcscpy(u16 *d, const u16 *s) { u16 *r = d; while ((*d++ = *s++)) { } return r; }
static __attribute__((ms_abi, used)) u16 *dn_crt_wcsncpy(u16 *d, const u16 *s, u64 n) { u64 i = 0; for (; i < n && s[i]; ++i) d[i] = s[i]; for (; i < n; ++i) d[i] = 0; return d; }
static __attribute__((ms_abi, used)) u16 *dn_crt_wcscat(u16 *d, const u16 *s) { u16 *r = d; while (*d) ++d; while ((*d++ = *s++)) { } return r; }
static __attribute__((ms_abi, used)) u16 *dn_crt_wcsstr(const u16 *h, const u16 *n) { u64 nl = dn_wcslen(n); if (!nl) return (u16 *)h; for (; *h; ++h) if (!dn_crt_wcsncmp(h, n, nl)) return (u16 *)h; return 0; }
static __attribute__((ms_abi, used)) u16 *dn_crt_wcspbrk(const u16 *s, const u16 *set) { for (; *s; ++s) for (const u16 *q = set; *q; ++q) if (*s == *q) return (u16 *)s; return 0; }
static __attribute__((ms_abi, used)) u64 dn_crt_wcsspn(const u16 *s, const u16 *set) { u64 n = 0; for (; s[n]; ++n) { int ok = 0; for (const u16 *q = set; *q; ++q) if (s[n] == *q) ok = 1; if (!ok) break; } return n; }
static __attribute__((ms_abi, used)) u64 dn_crt_wcscspn(const u16 *s, const u16 *set) { u64 n = 0; for (; s[n]; ++n) for (const u16 *q = set; *q; ++q) if (s[n] == *q) return n; return n; }
static __attribute__((ms_abi, used)) int dn_crt_iswalnum(u16 c) { return (c >= '0' && c <= '9') || dn_upcase(c) != c || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static __attribute__((ms_abi, used)) s32 dn_crt__vsnprintf(char *buf, u64 cap, const char *fmt, __builtin_ms_va_list ap)
{ dn_out o = { buf, cap, 0, 0 }; u64 n = dn_vfmt(&o, fmt, 0, ap); return dn_snprintf_ret(&o, n, cap, 0); }
static __attribute__((ms_abi, used)) s32 dn_crt__vsnwprintf(u16 *buf, u64 cap, const u16 *fmt, __builtin_ms_va_list ap)
{ dn_out o = { buf, cap, 0, 0 }; u64 n = dn_vfmt(&o, fmt, 1, ap); return dn_snprintf_ret(&o, n, cap, 1); }
static __attribute__((ms_abi, used)) s32 dn_crt_vsprintf(char *buf, const char *fmt, __builtin_ms_va_list ap) { return dn_crt__vsnprintf(buf, (u64)-1, fmt, ap); }
static __attribute__((ms_abi, used)) s32 dn_crt_sprintf(char *buf, const char *fmt, ...)
{ __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt); s32 n = dn_crt__vsnprintf(buf, (u64)-1, fmt, ap); __builtin_ms_va_end(ap); return n; }
static __attribute__((ms_abi, used)) s32 dn_crt_swprintf(u16 *buf, const u16 *fmt, ...)
{ __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt); s32 n = dn_crt__vsnwprintf(buf, (u64)-1, fmt, ap); __builtin_ms_va_end(ap); return n; }

DN_CRT_ALIAS(memcpy)
DN_CRT_ALIAS(memmove)
DN_CRT_ALIAS(memset)
DN_CRT_ALIAS(memcmp)
DN_CRT_ALIAS(strlen)
DN_CRT_ALIAS(strcmp)
DN_CRT_ALIAS(strncmp)
DN_CRT_ALIAS(strcpy)
DN_CRT_ALIAS(strncpy)
DN_CRT_ALIAS(strcat)
DN_CRT_ALIAS(strchr)
DN_CRT_ALIAS(strrchr)
DN_CRT_ALIAS(strstr)
DN_CRT_ALIAS(strpbrk)
DN_CRT_ALIAS(strspn)
DN_CRT_ALIAS(strcspn)
DN_CRT_ALIAS(strtol)
DN_CRT_ALIAS(strtoul)
DN_CRT_ALIAS(wcslen)
DN_CRT_ALIAS(wcsnlen)
DN_CRT_ALIAS(wcscmp)
DN_CRT_ALIAS(wcsncmp)
DN_CRT_ALIAS(wcscpy)
DN_CRT_ALIAS(wcsncpy)
DN_CRT_ALIAS(wcscat)
DN_CRT_ALIAS(wcsstr)
DN_CRT_ALIAS(wcspbrk)
DN_CRT_ALIAS(wcsspn)
DN_CRT_ALIAS(wcscspn)
DN_CRT_ALIAS(iswalnum)
DN_CRT_ALIAS(_vsnprintf)
DN_CRT_ALIAS(_vsnwprintf)
DN_CRT_ALIAS(vsprintf)
DN_CRT_ALIAS(sprintf)
DN_CRT_ALIAS(swprintf)
/* ── EtwEventEnabled · sin consumidores ETW, ningun evento esta habilitado (FALSE) ─────────────────────────────────────────────
 * Lo importan las DLL de Wine despues de K2: tools/dave-dewine.py reescribe el `__wine_dbg_get_channel_flags` de su tabla de
 * importaciones a este nombre (que es de ntdll de verdad), y como ademas apaga sus canales, ni siquiera se llama.  Las cuatro
 * __wine_dbg_* que exportaba este blob se fueron: GetProcAddress(ntdll, "__wine_dbg_output") distinto de NULL era una marca. */
DN_EXPORT u8 EtwEventEnabled(u64 reg_handle, const void *descriptor) { (void)reg_handle; (void)descriptor; return 0; }
DN_EXPORT u8 EtwEventProviderEnabled(u64 reg_handle, u8 level, u64 keyword) { (void)reg_handle; (void)level; (void)keyword; return 0; }

/* ═══ SEH DE x64 (1) · EL UNWINDER Y LAS TABLAS DE FUNCIONES ═════════════════════════════════════════════════════════════════════
 *
 * En x64 no hay cadena de marcos en la pila: cada funcion que no es hoja describe su prologo en .pdata (RUNTIME_FUNCTION) y .xdata
 * (UNWIND_INFO), y deshacer un marco es INTERPRETAR esos codigos.  Es la base de todo lo demas: el despacho de excepciones por
 * marcos, RtlUnwindEx, las excepciones de C++ de mingw (que van por SEH) y cualquier depurador.  Se sigue a Wine
 * (dlls/ntdll/unwind.c), incluida la regla que importa: si el pc esta DENTRO de un epilogo, no se aplican los codigos sino que se
 * SIMULAN las instrucciones que quedan (add/lea rsp, pop, ret, jmp).  Lo mide unwind.c del oraculo (test_virtual_unwind_x86 y
 * test_dynamic_unwind).
 *
 * CONTEXT x64: Rax en 0x78 … R15 en 0xF0 (16 enteros seguidos), Rip 0xF8, Xmm0 en 0x1A0.
 * KNONVOLATILE_CONTEXT_POINTERS: FloatingContext[16] y despues IntegerContext[16]. */
typedef struct { u32 BeginAddress, EndAddress, UnwindData; } RUNTIME_FUNCTION;
#define DN_CTX_RAX   0x78
#define DN_CTX_RSP   0x98
#define DN_CTX_RIP   0xF8
#define DN_CTX_XMM0  0x1A0
#define UNW_FLAG_EHANDLER  1
#define UNW_FLAG_UHANDLER  2
#define UNW_FLAG_CHAININFO 4
#define STATUS_BAD_FUNCTION_TABLE 0xC00000FF
#define UWOP_PUSH_NONVOL     0
#define UWOP_ALLOC_LARGE     1
#define UWOP_ALLOC_SMALL     2
#define UWOP_SET_FPREG       3
#define UWOP_SAVE_NONVOL     4
#define UWOP_SAVE_NONVOL_FAR 5
#define UWOP_EPILOG          6
#define UWOP_SAVE_XMM128     8
#define UWOP_SAVE_XMM128_FAR 9
#define UWOP_PUSH_MACHFRAME  10

static u64 *dn_ctx_reg(u8 *ctx, int r) { return (u64 *)(ctx + DN_CTX_RAX + r * 8); }
static void dn_set_int(u8 *ctx, void **ptrs, int r, u64 *val)
{ *dn_ctx_reg(ctx, r) = *val; if (ptrs) ptrs[16 + r] = val; }
static void dn_set_xmm(u8 *ctx, void **ptrs, int r, u8 *val)
{ for (int i = 0; i < 16; ++i) ctx[DN_CTX_XMM0 + r * 16 + i] = val[i]; if (ptrs) ptrs[r] = val; }
static int dn_op_size(u8 code, u8 info)
{
    switch (code) {
    case UWOP_ALLOC_LARGE: return 2 + (info != 0);
    case UWOP_SAVE_NONVOL: case UWOP_SAVE_XMM128: case UWOP_EPILOG: return 2;
    case UWOP_SAVE_NONVOL_FAR: case UWOP_SAVE_XMM128_FAR: return 3;
    default: return 1;
    }
}

static int dn_inside_epilog(const u8 *pc, u64 base, const RUNTIME_FUNCTION *f)
{
    if ((pc[0] & 0xF8) == 0x48) {
        switch (pc[1]) {
        case 0x81: if (pc[0] == 0x48 && pc[2] == 0xC4) { pc += 7; break; } return 0;
        case 0x83: if (pc[0] == 0x48 && pc[2] == 0xC4) { pc += 4; break; } return 0;
        case 0x8D:
            if (pc[0] & 0x06) return 0;
            if (((pc[2] >> 3) & 7) != 4) return 0;
            if ((pc[2] & 7) == 4) return 0;
            if ((pc[2] >> 6) == 1) { pc += 4; break; }
            if ((pc[2] >> 6) == 2) { pc += 7; break; }
            return 0;
        }
    }
    for (;;) {
        if ((*pc & 0xF0) == 0x40) pc++;
        switch (*pc) {
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: pc++; continue;
        case 0xC2: case 0xC3: return 1;
        case 0xE9: pc += 5 + *(const s32 *)(pc + 1);
            if ((u64)(pc - (const u8 *)base) >= f->BeginAddress && (u64)(pc - (const u8 *)base) < f->EndAddress) continue;
            break;
        case 0xEB: pc += 2 + (s8)pc[1];
            if ((u64)(pc - (const u8 *)base) >= f->BeginAddress && (u64)(pc - (const u8 *)base) < f->EndAddress) continue;
            break;
        case 0xF3: return pc[1] == 0xC3;
        }
        return 0;
    }
}

static void dn_interpret_epilog(const u8 *pc, u8 *ctx, void **ptrs)
{
    for (;;) {
        u8 rex = 0;
        if ((*pc & 0xF0) == 0x40) rex = *pc++ & 0x0F;
        switch (*pc) {
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            dn_set_int(ctx, ptrs, *pc - 0x58 + (rex & 1) * 8, (u64 *)*dn_ctx_reg(ctx, 4));
            *dn_ctx_reg(ctx, 4) += 8; pc++; continue;
        case 0x81: *dn_ctx_reg(ctx, 4) += *(const s32 *)(pc + 2); pc += 6; continue;
        case 0x83: *dn_ctx_reg(ctx, 4) += (s8)pc[2]; pc += 3; continue;
        case 0x8D:
            if ((pc[1] >> 6) == 1) { *dn_ctx_reg(ctx, 4) = *dn_ctx_reg(ctx, (pc[1] & 7) + (rex & 1) * 8) + (s8)pc[2]; pc += 3; }
            else { *dn_ctx_reg(ctx, 4) = *dn_ctx_reg(ctx, (pc[1] & 7) + (rex & 1) * 8) + *(const s32 *)(pc + 2); pc += 6; }
            continue;
        case 0xC2: *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(ctx, 4); *dn_ctx_reg(ctx, 4) += 8 + *(const u16 *)(pc + 1); return;
        case 0xC3: case 0xF3: *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(ctx, 4); *dn_ctx_reg(ctx, 4) += 8; return;
        case 0xE9: pc += 5 + *(const s32 *)(pc + 1); continue;
        case 0xEB: pc += 2 + (s8)pc[1]; continue;
        }
        return;
    }
}

DN_EXPORT NTSTATUS RtlVirtualUnwind2(u32 type, u64 base, u64 pc, RUNTIME_FUNCTION *func, u8 *ctx, u8 *mach_unwound,
                                     void **data, u64 *frame_ret, void **ptrs, u64 *lo, u64 *hi, void **handler_ret, u32 flags)
{
    (void)lo; (void)hi; (void)flags;
    u64 frame = *frame_ret = *dn_ctx_reg(ctx, 4);
    int mach = 0; u32 prolog_off = 0xFFFFFFFFu;
    const u8 *info = 0; const u8 *hdata = 0;
    if (mach_unwound) *mach_unwound = 0;
    if (!func) {                                              /* hoja: la direccion de retorno esta en [rsp] */
        *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(ctx, 4);
        *dn_ctx_reg(ctx, 4) += 8;
        *data = 0; *handler_ret = 0;
        return STATUS_SUCCESS;
    }
    for (;;) {
        info = (const u8 *)(base + func->UnwindData);
        u8 ver = info[0] & 7, uflags = info[0] >> 3, prolog = info[1], count = info[2];
        u8 freg = info[3] & 0xF, foff = info[3] >> 4;
        const u8 *ops = info + 4;
        hdata = ops + ((count + 1) & ~1) * 2;
        if (ver != 1 && ver != 2) return STATUS_BAD_FUNCTION_TABLE;
        if (freg) frame = *dn_ctx_reg(ctx, freg) - (u64)foff * 16;
        if (pc >= base + func->BeginAddress && pc < base + func->BeginAddress + prolog)
            prolog_off = (u32)(pc - base - func->BeginAddress);
        else {
            prolog_off = 0xFFFFFFFFu;
            if (count && dn_inside_epilog((const u8 *)pc, base, func)) {
                dn_interpret_epilog((const u8 *)pc, ctx, ptrs);
                *frame_ret = frame; *handler_ret = 0;
                return STATUS_SUCCESS;
            }
        }
        for (u32 i = 0; i < count; i += dn_op_size(ops[i * 2 + 1] & 0xF, ops[i * 2 + 1] >> 4)) {
            u8 off = ops[i * 2], code = ops[i * 2 + 1] & 0xF, oi = ops[i * 2 + 1] >> 4;
            if (prolog_off < off) continue;
            u64 o;
            switch (code) {
            case UWOP_PUSH_NONVOL: dn_set_int(ctx, ptrs, oi, (u64 *)*dn_ctx_reg(ctx, 4)); *dn_ctx_reg(ctx, 4) += 8; break;
            case UWOP_ALLOC_LARGE:
                if (oi) *dn_ctx_reg(ctx, 4) += *(const u32 *)(ops + (i + 1) * 2);
                else *dn_ctx_reg(ctx, 4) += (u64)*(const u16 *)(ops + (i + 1) * 2) * 8;
                break;
            case UWOP_ALLOC_SMALL: *dn_ctx_reg(ctx, 4) += (u64)(oi + 1) * 8; break;
            case UWOP_SET_FPREG: *dn_ctx_reg(ctx, 4) = *frame_ret = frame; break;
            case UWOP_SAVE_NONVOL: o = frame + (u64)*(const u16 *)(ops + (i + 1) * 2) * 8; dn_set_int(ctx, ptrs, oi, (u64 *)o); break;
            case UWOP_SAVE_NONVOL_FAR: o = frame + *(const u32 *)(ops + (i + 1) * 2); dn_set_int(ctx, ptrs, oi, (u64 *)o); break;
            case UWOP_SAVE_XMM128: o = frame + (u64)*(const u16 *)(ops + (i + 1) * 2) * 16; dn_set_xmm(ctx, ptrs, oi, (u8 *)o); break;
            case UWOP_SAVE_XMM128_FAR: o = frame + *(const u32 *)(ops + (i + 1) * 2); dn_set_xmm(ctx, ptrs, oi, (u8 *)o); break;
            case UWOP_PUSH_MACHFRAME:
                if (uflags & UNW_FLAG_CHAININFO) break;
                if (i + dn_op_size(code, oi) < count) break;
                if (oi) *dn_ctx_reg(ctx, 4) += 8;
                *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(ctx, 4);
                *dn_ctx_reg(ctx, 4) = *(u64 *)(*dn_ctx_reg(ctx, 4) + 24);
                mach = 1;
                break;
            default: break;                                    /* UWOP_EPILOG (v2) y desconocidos: nada que hacer */
            }
        }
        if (!(uflags & UNW_FLAG_CHAININFO)) break;
        func = (RUNTIME_FUNCTION *)hdata;
    }
    if (!mach) { *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(ctx, 4); *dn_ctx_reg(ctx, 4) += 8; }
    if (mach_unwound) *mach_unwound = (u8)mach;
    *handler_ret = 0;
    if (!((info[0] >> 3) & type)) return STATUS_SUCCESS;
    if (prolog_off != 0xFFFFFFFFu) return STATUS_SUCCESS;
    *handler_ret = (void *)(base + *(const u32 *)hdata);
    *data = (void *)(hdata + 4);
    return STATUS_SUCCESS;
}

DN_EXPORT void *RtlVirtualUnwind(u32 type, u64 base, u64 pc, RUNTIME_FUNCTION *func, u8 *ctx,
                                 void **data, u64 *frame_ret, void **ptrs)
{
    void *h = 0;
    if (!RtlVirtualUnwind2(type, base, pc, func, ctx, 0, data, frame_ret, ptrs, 0, 0, &h, 0)) return h;
    *(u64 *)(ctx + DN_CTX_RIP) = 0;
    return 0;
}

/* ── las tablas de funciones dinamicas (JIT) · RtlAddFunctionTable, callbacks y growables ─────────────────────────────────── */
#define DN_DYN_MAX 64
typedef struct {
    u64 id;                       /* el puntero a la tabla, o el identificador del callback (con los dos bits bajos en 1) */
    u64 base, lo, hi;             /* rango de direcciones que cubre */
    RUNTIME_FUNCTION *table; u32 count, max;
    void *callback, *cbctx;
    u8 used, growable;
} dn_dyn_t;
static dn_dyn_t dn_dyn[DN_DYN_MAX];
static volatile int dn_dyn_lock;
static void dn_dacq(void) { while (__atomic_exchange_n(&dn_dyn_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause(); }
static void dn_drel(void) { __atomic_store_n(&dn_dyn_lock, 0, __ATOMIC_RELEASE); }
static dn_dyn_t *dn_dyn_new(void)
{ for (int i = 0; i < DN_DYN_MAX; ++i) if (!dn_dyn[i].used) { dn_dyn_t *d = &dn_dyn[i]; u8 *p = (u8 *)d; for (u64 k = 0; k < sizeof(*d); ++k) p[k] = 0; d->used = 1; return d; } return 0; }

DN_EXPORT u8 RtlAddFunctionTable(RUNTIME_FUNCTION *table, u32 count, u64 base)
{
    dn_dacq(); dn_dyn_t *d = dn_dyn_new(); if (!d) { dn_drel(); return 0; }
    d->id = (u64)table; d->table = table; d->count = d->max = count; d->base = base;
    d->lo = count ? base + table[0].BeginAddress : 0; d->hi = count ? base + table[count - 1].EndAddress : 0;
    for (u32 i = 0; i < count; ++i) {
        if (base + table[i].BeginAddress < d->lo) d->lo = base + table[i].BeginAddress;
        if (base + table[i].EndAddress > d->hi) d->hi = base + table[i].EndAddress;
    }
    dn_drel(); return 1;
}
DN_EXPORT u8 RtlInstallFunctionTableCallback(u64 id, u64 base, u32 len, void *callback, void *context, const u16 *dll)
{
    (void)dll;
    if ((id & 3) != 3) return 0;
    dn_dacq(); dn_dyn_t *d = dn_dyn_new(); if (!d) { dn_drel(); return 0; }
    d->id = id; d->base = base; d->lo = base; d->hi = base + len; d->callback = callback; d->cbctx = context;
    dn_drel(); return 1;
}
DN_EXPORT u8 RtlDeleteFunctionTable(RUNTIME_FUNCTION *table)
{
    dn_dacq();
    for (int i = 0; i < DN_DYN_MAX; ++i)
        if (dn_dyn[i].used && !dn_dyn[i].growable && dn_dyn[i].id == (u64)table) { dn_dyn[i].used = 0; dn_drel(); return 1; }
    dn_drel(); return 0;
}
DN_EXPORT u32 RtlAddGrowableFunctionTable(void **handle, RUNTIME_FUNCTION *table, u32 count, u32 max, u64 lo, u64 hi)
{
    if (!handle) return STATUS_INVALID_PARAMETER;
    dn_dacq(); dn_dyn_t *d = dn_dyn_new(); if (!d) { dn_drel(); return STATUS_NO_MEMORY; }
    d->id = (u64)table; d->table = table; d->count = count; d->max = max; d->base = lo; d->lo = lo; d->hi = hi; d->growable = 1;
    dn_drel(); *handle = d; return STATUS_SUCCESS;
}
DN_EXPORT void RtlGrowFunctionTable(void *handle, u32 count)
{ dn_dyn_t *d = handle; if (d && d->used && d->growable && count >= d->count && count <= d->max) d->count = count; }
DN_EXPORT void RtlDeleteGrowableFunctionTable(void *handle) { dn_dyn_t *d = handle; if (d && d->growable) d->used = 0; }

/* Busca `rva` en una tabla ordenada; las entradas con el bit 0 de UnwindData en 1 son INDIRECTAS (apuntan a otra entrada). */
static RUNTIME_FUNCTION *dn_find_rf(RUNTIME_FUNCTION *t, u32 n, u64 base, u64 rva)
{
    u32 lo = 0, hi = n;
    while (lo < hi) {
        u32 mid = (lo + hi) / 2;
        if (rva < t[mid].BeginAddress) hi = mid;
        else if (rva >= t[mid].EndAddress) lo = mid + 1;
        else { RUNTIME_FUNCTION *f = &t[mid]; if (f->UnwindData & 1) f = (RUNTIME_FUNCTION *)(base + (f->UnwindData & ~1u)); return f; }
    }
    return 0;
}
typedef RUNTIME_FUNCTION *(__attribute__((ms_abi)) *dn_rf_cb)(u64, void *);

DN_EXPORT RUNTIME_FUNCTION *RtlLookupFunctionTable(u64 pc, u64 *base, u32 *len)
{
    u8 *e = dn_module_by_addr((void *)pc);
    if (!e) return 0;
    void *b = *(void **)(e + DN_LDRE_BASE); u32 sz = 0;
    RUNTIME_FUNCTION *t = (RUNTIME_FUNCTION *)dn_image_dir(b, 3, &sz);
    if (base) *base = (u64)b;
    if (len) *len = t ? sz : 0;
    return t;
}

DN_EXPORT RUNTIME_FUNCTION *RtlLookupFunctionEntry(u64 pc, u64 *base, void *history)
{
    (void)history;
    u8 *e = dn_module_by_addr((void *)pc);
    if (e) {                                                   /* un modulo: su directorio de excepciones */
        u64 b = *(u64 *)(e + DN_LDRE_BASE); u32 sz = 0;
        RUNTIME_FUNCTION *t = (RUNTIME_FUNCTION *)dn_image_dir((void *)b, 3, &sz);
        *base = b;
        return t ? dn_find_rf(t, sz / sizeof(RUNTIME_FUNCTION), b, pc - b) : 0;
    }
    dn_dacq();
    for (int i = 0; i < DN_DYN_MAX; ++i) {
        dn_dyn_t *d = &dn_dyn[i];
        if (!d->used || pc < d->lo || pc >= d->hi) continue;
        u64 b = d->base; dn_rf_cb cb = (dn_rf_cb)d->callback; void *cx = d->cbctx;
        RUNTIME_FUNCTION *t = d->table; u32 n = d->count;
        dn_drel();
        if (cb) { RUNTIME_FUNCTION *f = cb(pc, cx); if (f) *base = b; return f; }
        RUNTIME_FUNCTION *f = dn_find_rf(t, n, b, pc - b);
        if (f) *base = b;                                     /* en el rango pero sin entrada: base NO se toca (unwind.c) */
        return f;
    }
    dn_drel();
    *base = 0;
    return 0;
}

/* ── mas RTL_BITMAP · lo que pide rtlbitmap.c del oraculo ──────────────────────────────────────────────────────────────── */
typedef struct { u32 StartingIndex, NumberOfBits; } RTL_BITMAP_RUN;
DN_EXPORT s8 RtlFindMostSignificantBit(u64 v) { if (!v) return -1; s8 i = 63; while (!(v >> i)) --i; return i; }
DN_EXPORT s8 RtlFindLeastSignificantBit(u64 v) { if (!v) return -1; s8 i = 0; while (!((v >> i) & 1)) ++i; return i; }
static u32 dn_next_run(const RTL_BITMAP *b, u32 from, int want, u32 *start)
{
    u32 n = b->SizeOfBitMap, i = from;
    while (i < n && dn_bit(b, i) != want) ++i;
    if (i >= n) { *start = n; return 0; }
    u32 s = i; while (i < n && dn_bit(b, i) == want) ++i;
    *start = s; return i - s;
}
DN_EXPORT u32 RtlFindNextForwardRunClear(const RTL_BITMAP *b, u32 from, u32 *start) { return b && start ? dn_next_run(b, from, 0, start) : 0; }
DN_EXPORT u32 RtlFindNextForwardRunSet(const RTL_BITMAP *b, u32 from, u32 *start) { return b && start ? dn_next_run(b, from, 1, start) : 0; }
static u32 dn_longest(const RTL_BITMAP *b, int want, u32 *start)
{
    u32 best = 0, bs = 0, s, len, i = 0;
    while (i < b->SizeOfBitMap && (len = dn_next_run(b, i, want, &s))) { if (len > best) { best = len; bs = s; } i = s + len; }
    if (start) *start = bs;
    return best;
}
DN_EXPORT u32 RtlFindLongestRunClear(const RTL_BITMAP *b, u32 *start) { return b ? dn_longest(b, 0, start) : 0; }
DN_EXPORT u32 RtlFindLongestRunSet(const RTL_BITMAP *b, u32 *start) { return b ? dn_longest(b, 1, start) : 0; }
/* Hasta `count` corridas.  Con `longest`, las MAS LARGAS (de mayor a menor); sin, las primeras en orden. */
static u32 dn_runs(const RTL_BITMAP *b, RTL_BITMAP_RUN *runs, u32 count, u8 longest, int want)
{
    if (!b || !runs || !count) return 0;
    u32 got = 0, i = 0, s, len;
    while (i < b->SizeOfBitMap && (len = dn_next_run(b, i, want, &s))) {
        i = s + len;
        if (!longest) { runs[got].StartingIndex = s; runs[got].NumberOfBits = len; if (++got == count) break; continue; }
        if (got < count) { runs[got].StartingIndex = s; runs[got].NumberOfBits = len; ++got; }
        else { u32 m = 0; for (u32 k = 1; k < got; ++k) if (runs[k].NumberOfBits < runs[m].NumberOfBits) m = k;
               if (len > runs[m].NumberOfBits) { runs[m].StartingIndex = s; runs[m].NumberOfBits = len; } }
    }
    if (longest)                                              /* de mayor a menor */
        for (u32 x = 1; x < got; ++x) { RTL_BITMAP_RUN t = runs[x]; s32 y = (s32)x - 1;
            while (y >= 0 && runs[y].NumberOfBits < t.NumberOfBits) { runs[y + 1] = runs[y]; --y; } runs[y + 1] = t; }
    return got;
}
DN_EXPORT u32 RtlFindClearRuns(const RTL_BITMAP *b, RTL_BITMAP_RUN *runs, u32 count, u8 longest) { return dn_runs(b, runs, count, longest, 0); }
DN_EXPORT u32 RtlFindSetRuns(const RTL_BITMAP *b, RTL_BITMAP_RUN *runs, u32 count, u8 longest) { return dn_runs(b, runs, count, longest, 1); }

/* ═══ SEH DE x64 (2) · DESPACHO POR MARCOS, RtlUnwindEx, __C_specific_handler ════════════════════════════════════════════════════
 *
 * Despues de la VEH, el despachador recorre la pila con el unwinder y llama al manejador de lenguaje de cada marco
 * (UNW_FLAG_EHANDLER) con su DISPATCHER_CONTEXT.  Un manejador que acepta la excepcion (un __except cuyo filtro dice EXECUTE, el
 * personality de C++ de mingw que encontro su catch) llama a RtlUnwindEx: segunda pasada, que llama a los manejadores de terminacion
 * (UNW_FLAG_UHANDLER) de cada marco hasta el destino, y retoma en TargetIp con el Rsp de ese marco.
 *
 * LO QUE DIFIERE DE NT Y POR QUE: este ntdll se compila sin .pdata, asi que sus propios marcos no se pueden deshacer.  RtlUnwindEx y
 * RtlRaiseException entran por un thunk en ensamblador que captura el contexto DEL LLAMADOR (codigo de usuario, con .pdata); y
 * cuando una pasada llega a un marco de ntdll mientras hay un despacho en curso en ese hilo, salta al contexto de la excepcion y
 * sigue desde el marco que fallo.  En NT esos marcos intermedios son los del despachador, que no tienen manejadores de terminacion:
 * el efecto es el mismo.  Lo que no esta: unwinds que colisionan (ExceptionCollidedUnwind) y excepciones anidadas en el
 * despachador, que terminan el proceso en vez de resolverse. */
#define DN_CTX_SIZE 0x4D0
#define EXC_NONCONTINUABLE 0x01
#define EXC_UNWINDING      0x02
#define EXC_EXIT_UNWIND    0x04
#define EXC_STACK_INVALID  0x08
#define EXC_NESTED_CALL    0x10
#define EXC_TARGET_UNWIND  0x20
#define EXC_COLLIDED_UNWIND 0x40
#define STATUS_UNWIND              0xC0000027
#define STATUS_INVALID_DISPOSITION 0xC0000026
#define STATUS_NONCONTINUABLE_EXCEPTION 0xC0000025
#define STATUS_BAD_STACK           0xC0000028
#define STATUS_INVALID_UNWIND_TARGET 0xC0000029
#define STATUS_UNWIND_CONSOLIDATE  0x80000029
#define STATUS_LONGJUMP            0x80000026
typedef struct { u32 code, flags; void *nested; void *address; u32 nparams, pad; u64 info[15]; } DN_EXC_REC;
typedef struct { u64 ControlPc, ImageBase; RUNTIME_FUNCTION *FunctionEntry; u64 EstablisherFrame, TargetIp; u8 *ContextRecord;
                 void *LanguageHandler, *HandlerData, *HistoryTable; u32 ScopeIndex, Fill0; } DN_DISP_CTX;
typedef u32 (__attribute__((ms_abi)) *dn_lang_fn)(DN_EXC_REC *, u64, u8 *, DN_DISP_CTX *);

/* ── el contexto de la excepcion en curso, por hilo · ver arriba ── */
#define DN_DISP_SLOTS 32
static struct { u64 tid; u8 *ctx[4]; u32 depth; } dn_disp[DN_DISP_SLOTS];
static volatile int dn_disp_lock;
static void dn_disp_push(u8 *ctx)
{
    u64 me = dn_tid();
    while (__atomic_exchange_n(&dn_disp_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
    int k = -1;
    for (int i = 0; i < DN_DISP_SLOTS; ++i) if (dn_disp[i].tid == me && dn_disp[i].depth) { k = i; break; }
    if (k < 0) for (int i = 0; i < DN_DISP_SLOTS; ++i) if (!dn_disp[i].depth) { k = i; dn_disp[i].tid = me; break; }
    if (k >= 0 && dn_disp[k].depth < 4) dn_disp[k].ctx[dn_disp[k].depth++] = ctx;
    __atomic_store_n(&dn_disp_lock, 0, __ATOMIC_RELEASE);
}
static void dn_disp_pop(void)
{
    u64 me = dn_tid();
    while (__atomic_exchange_n(&dn_disp_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
    for (int i = 0; i < DN_DISP_SLOTS; ++i) if (dn_disp[i].tid == me && dn_disp[i].depth) { dn_disp[i].depth--; break; }
    __atomic_store_n(&dn_disp_lock, 0, __ATOMIC_RELEASE);
}
static u8 *dn_disp_top(void)
{
    u64 me = dn_tid(); u8 *r = 0;
    while (__atomic_exchange_n(&dn_disp_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
    for (int i = 0; i < DN_DISP_SLOTS; ++i) if (dn_disp[i].tid == me && dn_disp[i].depth) { r = dn_disp[i].ctx[dn_disp[i].depth - 1]; break; }
    __atomic_store_n(&dn_disp_lock, 0, __ATOMIC_RELEASE);
    return r;
}
static int dn_pc_in_ntdll(u64 pc)
{
    u8 *e = dn_ldr_entry(1);                      /* la segunda entrada del orden de carga es ntdll */
    if (!e) return 0;
    u64 b = *(u64 *)(e + DN_LDRE_BASE); u32 sz = *(u32 *)(e + DN_LDRE_SIZE);
    return pc >= b && pc < b + sz;
}
static void dn_ctx_copy(u8 *d, const u8 *s) { for (u32 i = 0; i < DN_CTX_SIZE; ++i) d[i] = s[i]; }
static int dn_frame_ok(u64 frame)
{
    u8 *t = dn_teb(); if (!t) return 1;
    u64 base = *(u64 *)(t + 0x08), lim = *(u64 *)(t + 0x10);
    return !base || (frame >= lim && frame <= base);
}
/* Deshace UN marco en `c`.  Devuelve el manejador del tipo pedido (o 0) y deja frame/data/func/base. */
static void *dn_unwind_one(u32 type, u8 *c, u64 *frame, void **data, RUNTIME_FUNCTION **fn, u64 *base)
{
    u64 pc = *(u64 *)(c + DN_CTX_RIP);
    *base = 0; *data = 0;
    RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(pc, base, 0);
    *fn = f;
    if (!f) {                                      /* hoja o sin informacion: la direccion de retorno esta en [rsp] */
        *frame = *dn_ctx_reg(c, 4);
        *(u64 *)(c + DN_CTX_RIP) = *(u64 *)*dn_ctx_reg(c, 4);
        *dn_ctx_reg(c, 4) += 8;
        return 0;
    }
    return RtlVirtualUnwind(type, *base, pc, f, c, data, frame, 0);
}

typedef NTSTATUS (__attribute__((ms_abi)) *dn_cont_fn)(void *, u8);
DN_EXPORT void RtlRaiseStatus(NTSTATUS st);
__attribute__((ms_abi)) void RtlRaiseException(DN_EXC_REC *rec);
__attribute__((ms_abi)) void RtlUnwindEx(u64, u64, DN_EXC_REC *, u64, u8 *, void *);
#define dn_unwind_ex_call RtlUnwindEx
DN_EXPORT NTSTATUS RtlRestoreContext(u8 *ctx, DN_EXC_REC *rec)
{
    if (rec && rec->code == STATUS_UNWIND_CONSOLIDATE && rec->nparams >= 1) {
        typedef u64 (__attribute__((ms_abi)) *cons_fn)(DN_EXC_REC *);
        *(u64 *)(ctx + DN_CTX_RIP) = ((cons_fn)rec->info[0])(rec);
    } else if (rec && rec->code == STATUS_LONGJUMP && rec->nparams >= 1) {
        /* _JUMP_BUFFER x64: Frame Rbx Rsp Rbp Rsi Rdi R12 R13 R14 R15 Rip MxCsr FpCsr Spare Xmm6..Xmm15 */
        u64 *jb = (u64 *)rec->info[0];
        *dn_ctx_reg(ctx, 3) = jb[1]; *dn_ctx_reg(ctx, 4) = jb[2]; *dn_ctx_reg(ctx, 5) = jb[3];
        *dn_ctx_reg(ctx, 6) = jb[4]; *dn_ctx_reg(ctx, 7) = jb[5];
        for (int r = 0; r < 4; ++r) *dn_ctx_reg(ctx, 12 + r) = jb[6 + r];
        *(u64 *)(ctx + DN_CTX_RIP) = jb[10];
        for (int x = 0; x < 10; ++x) for (int k = 0; k < 16; ++k) ctx[DN_CTX_XMM0 + (6 + x) * 16 + k] = ((u8 *)(jb + 12))[x * 16 + k];
    }
    dn_cont_fn c = (dn_cont_fn)dave_native_imports[DN_IMP_Continue_];
    if (c) c(ctx, 0);
    *(volatile int *)0 = 0xDEAD; for (;;) { }
}

/* El despacho por marcos.  1 = alguien la acepto con CONTINUE_EXECUTION (el llamador hace NtContinue). */
static int dn_dispatch_frames(DN_EXC_REC *rec, u8 *ctx)
{
    u8 c[DN_CTX_SIZE] __attribute__((aligned(16)));
    dn_ctx_copy(c, ctx);
    dn_disp_push(ctx);
    int ret = 0;
    for (u32 depth = 0; depth < 256; ++depth) {
        u64 pc = *(u64 *)(c + DN_CTX_RIP);
        if (!pc || dn_pc_in_ntdll(pc)) break;          /* el borde de lo que se puede deshacer */
        u64 frame = 0, base = 0; void *data = 0; RUNTIME_FUNCTION *fn = 0;
        void *h = dn_unwind_one(UNW_FLAG_EHANDLER, c, &frame, &data, &fn, &base);
        if (!dn_frame_ok(frame)) { rec->flags |= EXC_STACK_INVALID; break; }
        if (!h) continue;
        DN_DISP_CTX dc = { pc, base, fn, frame, 0, c, h, data, 0, 0, 0 };
        u32 r = ((dn_lang_fn)h)(rec, frame, ctx, &dc);
        if (r == 0) {                                  /* ExceptionContinueExecution */
            if (rec->flags & EXC_NONCONTINUABLE) break;
            ret = 1; break;
        }
        if (r == 1) continue;                          /* ExceptionContinueSearch */
        if (r == 2) { rec->flags |= EXC_NESTED_CALL; continue; }
        break;                                         /* disposicion invalida: no se despacha mas */
    }
    dn_disp_pop();
    return ret;
}

/* RtlUnwindEx · el trabajo.  `cap` es el contexto del LLAMADOR (lo arma el thunk). */
__attribute__((ms_abi, used)) void dn_unwind_ex_worker(u64 target, u64 target_ip, DN_EXC_REC *rec, u64 retval,
                                                        u8 *orig, void *history, u8 *cap)
{
    (void)orig;
    DN_EXC_REC local;
    if (!rec) {
        u8 *p = (u8 *)&local; for (u64 i = 0; i < sizeof(local); ++i) p[i] = 0;
        local.code = STATUS_UNWIND; local.address = (void *)*(u64 *)(cap + DN_CTX_RIP);
        rec = &local;
    }
    rec->flags |= EXC_UNWINDING;
    if (!target) rec->flags |= EXC_EXIT_UNWIND;
    u8 ctx[DN_CTX_SIZE] __attribute__((aligned(16))), nw[DN_CTX_SIZE] __attribute__((aligned(16)));
    dn_ctx_copy(ctx, cap);
    for (u32 depth = 0; depth < 512; ++depth) {
        u64 pc = *(u64 *)(ctx + DN_CTX_RIP);
        if (!pc) break;
        if (dn_pc_in_ntdll(pc)) {                      /* marcos del despachador · se salta al de la excepcion */
            u8 *x = dn_disp_top();
            if (!x) break;
            dn_ctx_copy(ctx, x);
            continue;
        }
        dn_ctx_copy(nw, ctx);
        u64 frame = 0, base = 0; void *data = 0; RUNTIME_FUNCTION *fn = 0;
        void *h = dn_unwind_one(UNW_FLAG_UHANDLER, nw, &frame, &data, &fn, &base);
        if (!dn_frame_ok(frame)) { RtlRaiseStatus(STATUS_BAD_STACK); }
        if (target && frame > target) { RtlRaiseStatus(STATUS_INVALID_UNWIND_TARGET); }
        if (h) {
            DN_DISP_CTX dc = { pc, base, fn, frame, target_ip, ctx, h, data, history, 0, 0 };
            if (frame == target) rec->flags |= EXC_TARGET_UNWIND;
            u32 r = ((dn_lang_fn)h)(rec, frame, ctx, &dc);
            rec->flags &= ~(u32)(EXC_TARGET_UNWIND | EXC_COLLIDED_UNWIND);
            if (r != 1) RtlRaiseStatus(STATUS_INVALID_DISPOSITION);
        }
        if (frame == target) break;
        dn_ctx_copy(ctx, nw);
    }
    *dn_ctx_reg(ctx, 0) = retval;
    if (rec->code != STATUS_UNWIND_CONSOLIDATE) *(u64 *)(ctx + DN_CTX_RIP) = target_ip;
    RtlRestoreContext(ctx, rec);
}
__attribute__((ms_abi, used)) void dn_unwind_worker(u64 target, u64 target_ip, DN_EXC_REC *rec, u64 retval, u8 *cap)
{ u8 o[DN_CTX_SIZE] __attribute__((aligned(16))); dn_unwind_ex_worker(target, target_ip, rec, retval, o, 0, cap); }

/* RtlRaiseException · el trabajo.  ExceptionAddress es el Rip del llamador (la vuelta del call), como en NT. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_raise_fn)(void *, void *, u8);
__attribute__((ms_abi, used)) void dn_raise_worker(DN_EXC_REC *rec, u8 *cap)
{
    rec->address = (void *)*(u64 *)(cap + DN_CTX_RIP);
    if (dn_dispatch_vectored(rec, cap) || dn_dispatch_frames(rec, cap)) RtlRestoreContext(cap, 0);
    dn_raise_fn r = (dn_raise_fn)dave_native_imports[DN_IMP_RaiseException_];
    if (r) r(rec, cap, 0);                             /* segunda oportunidad: el proceso termina con el codigo */
    *(volatile int *)0 = 0xDEAD; for (;;) { }
}

DN_EXPORT void RtlRaiseStatus(NTSTATUS st)
{
    DN_EXC_REC r; u8 *p = (u8 *)&r; for (u64 i = 0; i < sizeof(r); ++i) p[i] = 0;
    r.code = st; r.flags = EXC_NONCONTINUABLE;
    RtlRaiseException(&r);
}

/* Los thunks · capturan el contexto del llamador (Rip = la vuelta, Rsp = el de antes del call) y llaman al trabajo con un
 * argumento mas.  RtlCaptureContext es el mismo armado, y vuelve. */
#define DN_CAPTURE_REGS(R) \
    "mov %rbx,0x90(" R "); mov %rbp,0xa0(" R "); mov %rsi,0xa8(" R "); mov %rdi,0xb0(" R ")\n" \
    "mov %r12,0xd8(" R "); mov %r13,0xe0(" R "); mov %r14,0xe8(" R "); mov %r15,0xf0(" R ")\n" \
    "mov %rcx,0x80(" R "); mov %rdx,0x88(" R "); mov %r8,0xb8(" R "); mov %r9,0xc0(" R ")\n" \
    "mov %r10,0xc8(" R "); mov %r11,0xd0(" R ")\n" \
    "fxsave 0x100(" R "); stmxcsr 0x34(" R ")\n" \
    "movw $0x33,0x38(" R "); movw $0x2b,0x3a(" R "); movw $0x2b,0x3c(" R "); movw $0x53,0x3e(" R "); movw $0x2b,0x40(" R "); movw $0x2b,0x42(" R ")\n" \
    "movl $0x10000f,0x30(" R ")\n"
#ifdef _WIN32
__asm__(
    ".text\n"
    ".globl RtlCaptureContext\n.def RtlCaptureContext; .scl 2; .type 32; .endef\n"
    "RtlCaptureContext:\n"
    "pushfq\n"
    "mov %rax,0x78(%rcx)\n"
    DN_CAPTURE_REGS("%rcx")
    "pop %rax\nmov %eax,0x44(%rcx)\n"
    "lea 8(%rsp),%rax\nmov %rax,0x98(%rcx)\n"
    "mov (%rsp),%rax\nmov %rax,0xf8(%rcx)\n"
    "mov 0x78(%rcx),%rax\n"
    "ret\n"

    ".globl RtlUnwindEx\n.def RtlUnwindEx; .scl 2; .type 32; .endef\n"
    "RtlUnwindEx:\n"
    "mov %rsp,%rax\n"
    "sub $0x538,%rsp\n"
    "lea 0x60(%rsp),%r10\n"
    "mov %r11,0xd0(%r10)\n"
    DN_CAPTURE_REGS("%r10")
    "mov %rax,%r11\npushfq\npop %rax\nmov %eax,0x44(%r10)\nmov %r11,%rax\n"
    "mov (%rax),%r11\nmov %r11,0xf8(%r10)\n"
    "lea 8(%rax),%r11\nmov %r11,0x98(%r10)\n"
    "mov 0x28(%rax),%r11\nmov %r11,0x20(%rsp)\n"
    "mov 0x30(%rax),%r11\nmov %r11,0x28(%rsp)\n"
    "mov %r10,0x30(%rsp)\n"
    "call dn_unwind_ex_worker\n"
    "int3\n"

    ".globl RtlUnwind\n.def RtlUnwind; .scl 2; .type 32; .endef\n"
    "RtlUnwind:\n"
    "mov %rsp,%rax\n"
    "sub $0x538,%rsp\n"
    "lea 0x60(%rsp),%r10\n"
    DN_CAPTURE_REGS("%r10")
    "mov %rax,%r11\npushfq\npop %rax\nmov %eax,0x44(%r10)\nmov %r11,%rax\n"
    "mov (%rax),%r11\nmov %r11,0xf8(%r10)\n"
    "lea 8(%rax),%r11\nmov %r11,0x98(%r10)\n"
    "mov %r10,0x20(%rsp)\n"
    "call dn_unwind_worker\n"
    "int3\n"

    ".globl RtlRaiseException\n.def RtlRaiseException; .scl 2; .type 32; .endef\n"
    "RtlRaiseException:\n"
    "mov %rsp,%rax\n"
    "sub $0x538,%rsp\n"
    "lea 0x60(%rsp),%r10\n"
    DN_CAPTURE_REGS("%r10")
    "mov %rax,%r11\npushfq\npop %rax\nmov %eax,0x44(%r10)\nmov %r11,%rax\n"
    "mov (%rax),%r11\nmov %r11,0xf8(%r10)\n"
    "lea 8(%rax),%r11\nmov %r11,0x98(%r10)\n"
    "mov %r10,%rdx\n"
    "call dn_raise_worker\n"
    "int3\n"
);
#else
/* En el HOST (los unit compilan este archivo para Linux) no hay COFF ni contexto de Windows que capturar: los unit no llaman a
 * estas, pero el resto del archivo las referencia y tienen que existir para enlazar. */
__attribute__((ms_abi)) void RtlCaptureContext(u8 *ctx) { (void)ctx; __builtin_trap(); }
__attribute__((ms_abi)) void RtlUnwindEx(u64 a, u64 b, DN_EXC_REC *c, u64 d, u8 *e, void *f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; __builtin_trap(); }
__attribute__((ms_abi)) void RtlUnwind(u64 a, u64 b, DN_EXC_REC *c, u64 d) { (void)a; (void)b; (void)c; (void)d; __builtin_trap(); }
__attribute__((ms_abi)) void RtlRaiseException(DN_EXC_REC *r) { (void)r; __builtin_trap(); }
#endif

/* __C_specific_handler · __try/__except/__finally de C.  HandlerData es la SCOPE_TABLE: Count y despues {Begin, End, Handler,
 * JumpTarget} (RVAs).  JumpTarget 0 = __finally (Handler es el bloque de terminacion); Handler 1 = filtro EXECUTE_HANDLER. */
typedef s32 (__attribute__((ms_abi)) *dn_filter_fn)(DN_EXC_POINTERS *, u64);
typedef void (__attribute__((ms_abi)) *dn_finally_fn)(u8, u64);
DN_EXPORT u32 __C_specific_handler(DN_EXC_REC *rec, u64 frame, u8 *ctx, DN_DISP_CTX *dc)
{
    const u32 *tab = (const u32 *)dc->HandlerData;
    u32 count = tab[0];
    u64 base = dc->ImageBase, pc = dc->ControlPc - base;
    if (rec->flags & (EXC_UNWINDING | EXC_EXIT_UNWIND)) {
        u64 tip = dc->TargetIp ? dc->TargetIp - base : 0;
        for (u32 i = dc->ScopeIndex; i < count; ++i) {
            const u32 *s = tab + 1 + i * 4;
            if (pc < s[0] || pc >= s[1]) continue;
            if (dc->TargetIp && tip >= s[0] && tip < s[1]) break;
            if (!s[3]) {
                dc->ScopeIndex = i + 1;
                ((dn_finally_fn)(base + s[2]))(1, frame);
            }
        }
        return 1;
    }
    for (u32 i = dc->ScopeIndex; i < count; ++i) {
        const u32 *s = tab + 1 + i * 4;
        if (pc < s[0] || pc >= s[1] || !s[3]) continue;
        s32 f;
        if (s[2] == 1) f = 1;
        else { DN_EXC_POINTERS ptrs = { rec, ctx }; f = ((dn_filter_fn)(base + s[2]))(&ptrs, frame); }
        if (f < 0) return 0;                           /* EXCEPTION_CONTINUE_EXECUTION */
        if (f > 0) dn_unwind_ex_call(frame, base + s[3], rec, rec->code, dc->ContextRecord, dc->HistoryTable);
    }
    return 1;
}

static int dn_dispatch_frames_fwd(void *rec, void *ctx) { return dn_dispatch_frames((DN_EXC_REC *)rec, (u8 *)ctx); }

/* ── LOS IDIOMAS PREFERIDOS DE LA INTERFAZ · los de la persona (es-MX) y el fallback MEDIDO en el registro (es-ES, en-US) ─────────
 * kernelbase arma con esta lista las rutas de los .mui (<dir>\<idioma>\<nombre>.mui); sin estas funciones la lista salia vacia y
 * la ruta era «System32\;\whoami.exe.mui» (medido en el eco de syscalls).  Multi-cadena por NOMBRE (MUI_LANGUAGE_NAME 0x8) o por
 * ID en hexadecimal (MUI_LANGUAGE_ID 0x4); el largo va en WCHAR con el cero final. */
#define STATUS_BUFFER_TOO_SMALL_ 0xC0000023
static NTSTATUS dn_ui_langs(u32 flags, int base_list, u32 *count, u16 *buf, u32 *size)
{
    /* Arreglos 2D: un `const char *[]` guarda direcciones ABSOLUTAS de enlace y el blob corre en otra base sin reubicar. */
    static const char NAMES[3][6] = { "es-MX", "es-ES", "en-US" };
    static const char IDS[3][6] = { "080A", "0C0A", "0409" };
    if (!count || !size) return STATUS_INVALID_PARAMETER;
    u32 n = base_list ? 1 : 0;
    if (flags & 0x30) n = 3;                                   /* MUI_MERGE_SYSTEM_FALLBACK | MUI_MERGE_USER_FALLBACK */
    const char (*L)[6] = (flags & 0x4) ? IDS : NAMES;
    u32 need = 0;
    for (u32 i = 0; i < n; ++i) need += (u32)dn_strlen(L[i]) + 1;
    need += 1;
    if (buf && *size < need) { *size = need; return STATUS_BUFFER_TOO_SMALL_; }
    if (buf) {
        u32 o = 0;
        for (u32 i = 0; i < n; ++i) { for (const char *p = L[i]; *p; ++p) buf[o++] = (u8)*p; buf[o++] = 0; }
        buf[o] = 0;
    }
    *size = need; *count = n;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlGetUserPreferredUILanguages(u32 flags, u32 unk, u32 *count, u16 *buf, u32 *size) { (void)unk; return dn_ui_langs(flags, 1, count, buf, size); }
DN_EXPORT NTSTATUS RtlGetSystemPreferredUILanguages(u32 flags, u32 unk, u32 *count, u16 *buf, u32 *size) { (void)unk; return dn_ui_langs(flags, 1, count, buf, size); }
/* Hilo y proceso: sin MUI_THREAD_LANGUAGES (0x40) Windows devuelve la cadena ENTERA (hilo → proceso → usuario → sistema), que aca es la
 * del usuario porque ni el hilo ni el proceso fijaron idiomas propios; con 0x40, solo los del hilo/proceso: ninguno. */
DN_EXPORT NTSTATUS RtlGetThreadPreferredUILanguages(u32 flags, u32 *count, u16 *buf, u32 *size) { return dn_ui_langs(flags, !(flags & 0x40), count, buf, size); }
DN_EXPORT NTSTATUS RtlGetProcessPreferredUILanguages(u32 flags, u32 *count, u16 *buf, u32 *size) { return dn_ui_langs(flags, !(flags & 0x40), count, buf, size); }
DN_EXPORT NTSTATUS RtlSetThreadPreferredUILanguages(u32 flags, const u16 *buf, u32 *count) { (void)flags; (void)buf; if (count) *count = 0; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlSetProcessPreferredUILanguages(u32 flags, const u16 *buf, u32 *count) { (void)flags; (void)buf; if (count) *count = 0; return STATUS_SUCCESS; }

/* ══ LA SUPERFICIE QUE IMPORTA kernelbase · lote 1 · lo basico de rtl.c ═══════════════════════════════════════════════════════════
 * Medido con el oraculo rtl.c (tools/dave-gate.sh).  Cada una era un stub NOT_IMPLEMENTED que kernelbase o el programa recibia como
 * VALOR: RtlCreateQueryDebugBuffer devolvia 0xC0000002 como puntero y la suite moria saltando a 0xC0000042. */
DN_EXPORT u64 RtlCompareMemory(const void *a, const void *b, u64 n)
{ const u8 *x = (const u8 *)a, *y = (const u8 *)b; u64 i = 0; while (i < n && x[i] == y[i]) ++i; return i; }
/* Cuantos BYTES iguales a `v`, de a ULONG enteros (el largo se trunca a multiplo de 4) */
DN_EXPORT u64 RtlCompareMemoryUlong(const void *p, u64 n, u32 v)
{ const u32 *x = (const u32 *)p; u64 i = 0; n &= ~(u64)3; while (i < n && x[i / 4] == v) i += 4; return i; }
DN_EXPORT void RtlFillMemoryUlong(void *p, u64 n, u32 v) { u32 *x = (u32 *)p; for (u64 i = 0; i < n / 4; ++i) x[i] = v; }
DN_EXPORT u16 RtlUshortByteSwap(u16 v) { return (u16)((v >> 8) | (v << 8)); }
DN_EXPORT u32 RtlUlongByteSwap(u32 v) { return __builtin_bswap32(v); }
DN_EXPORT u64 RtlUlonglongByteSwap(u64 v) { return __builtin_bswap64(v); }

/* Los generadores · RtlUniform es una congruencia lineal (64 bits en el producto); RtlRandom la corre dos veces en 32 bits y baraja
 * con una tabla de 128 cuyo contenido INICIAL es el de Windows (medido por los tests de Wine: el primer valor que devuelve depende
 * de ella).  La tabla es un dato, sin punteros: entra en el blob. */
DN_EXPORT u32 RtlUniform(u32 *seed) { return *seed = (u32)(((u64)*seed * 0x7fffffedu + 0x7fffffc3u) % 0x7fffffffu); }
static u32 dn_rand_saved[128] = {
    0x4c8bc0aa, 0x4c022957, 0x2232827a, 0x2f1e7626, 0x7f8bdafb, 0x5c37d02a, 0x0ab48f72, 0x2f0c4ffa,
    0x290e1954, 0x6b635f23, 0x5d3885c0, 0x74b49ff8, 0x5155fa54, 0x6214ad3f, 0x111e9c29, 0x242a3a09,
    0x75932ae1, 0x40ac432e, 0x54f7ba7a, 0x585ccbd5, 0x6df5c727, 0x0374dad1, 0x7112b3f1, 0x735fc311,
    0x404331a9, 0x74d97781, 0x64495118, 0x323e04be, 0x5974b425, 0x4862e393, 0x62389c1d, 0x28a68b82,
    0x0f95da37, 0x7a50bbc6, 0x09b0091c, 0x22cdb7b4, 0x4faaed26, 0x66417ccd, 0x189e4bfa, 0x1ce4e8dd,
    0x5274c742, 0x3bdcf4dc, 0x2d94e907, 0x32eac016, 0x26d33ca3, 0x60415a8a, 0x31f57880, 0x68c8aa52,
    0x23eb16da, 0x6204f4a1, 0x373927c1, 0x0d24eb7c, 0x06dd7379, 0x2b3be507, 0x0f9c55b1, 0x2c7925eb,
    0x36d67c9a, 0x42f831d9, 0x5e3961cb, 0x65d637a8, 0x24bb3820, 0x4d08e33d, 0x2188754f, 0x147e409e,
    0x6a9620a0, 0x62e26657, 0x7bd8ce81, 0x11da0abb, 0x5f9e7b50, 0x23e444b6, 0x25920c78, 0x5fc894f0,
    0x5e338cbb, 0x404237fd, 0x1d60f80f, 0x320a1743, 0x76013d2b, 0x070294ee, 0x695e243b, 0x56b177fd,
    0x752492e1, 0x6decd52f, 0x125f5219, 0x139d2e78, 0x1898d11e, 0x2f7ee785, 0x4db405d8, 0x1a028a35,
    0x63f6f323, 0x1f6d0078, 0x307cfd67, 0x3f32a78a, 0x6980796c, 0x462b3d83, 0x34b639f2, 0x53fce379,
    0x74ba50f4, 0x1abc2c4b, 0x5eeaeb8d, 0x335a7a0d, 0x3973dd20, 0x0462d66b, 0x159813ff, 0x1e4643fd,
    0x06bc5c62, 0x3115e3fc, 0x09101613, 0x47af2515, 0x4f11ec54, 0x78b99911, 0x3db8dd44, 0x1ec10b9b,
    0x5b5506ca, 0x773ce092, 0x567be81a, 0x5475b975, 0x7a2cde1a, 0x494536f5, 0x34737bb4, 0x76d9750b,
    0x2a1f6232, 0x2e49644d, 0x7dddcbe7, 0x500cebdb, 0x619dab9e, 0x48c626fe, 0x1cda3193, 0x52dabe9d
};
DN_EXPORT u32 RtlRandom(u32 *seed)
{
    u32 r = (*seed * 0x7fffffedu + 0x7fffffc3u) % 0x7fffffffu;
    *seed = (r * 0x7fffffedu + 0x7fffffc3u) % 0x7fffffffu;
    u32 pos = *seed & 0x7f, out = dn_rand_saved[pos];
    dn_rand_saved[pos] = r;
    return out;
}
DN_EXPORT u32 RtlRandomEx(u32 *seed) { return RtlRandom(seed); }

/* CRC-32 (el de zip, polinomio reflejado 0xEDB88320) · sin tabla: de a bit, el resultado es el mismo. */
DN_EXPORT u32 RtlComputeCrc32(u32 init, const u8 *p, s32 n)
{
    u32 crc = ~init;
    for (s32 i = 0; i < n; ++i) { crc ^= p[i]; for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1))); }
    return ~crc;
}

/* Los accesos · GENERIC_MAPPING { Read, Write, Execute, All } */
DN_EXPORT u8 RtlAreAllAccessesGranted(u32 granted, u32 desired) { return (granted & desired) == desired; }
DN_EXPORT u8 RtlAreAnyAccessesGranted(u32 granted, u32 desired) { return (granted & desired) != 0; }
DN_EXPORT void RtlMapGenericMask(u32 *mask, const u32 *map)
{
    if (*mask & 0x80000000u) *mask |= map[0];   /* GENERIC_READ */
    if (*mask & 0x40000000u) *mask |= map[1];   /* GENERIC_WRITE */
    if (*mask & 0x20000000u) *mask |= map[2];   /* GENERIC_EXECUTE */
    if (*mask & 0x10000000u) *mask |= map[3];   /* GENERIC_ALL */
    *mask &= 0x0FFFFFFFu;
}

/* ── EL BUFFER DE DEPURACION · RtlCreateQueryDebugBuffer / RtlQueryProcessDebugInformation ─────────────────────────────────────
 * DEBUG_BUFFER (x64): InfoClassMask +64, ModuleInformation +96, HeapInformation +112 · 192 bytes.  Solo el proceso PROPIO: otro id
 * (o el de un hilo) es STATUS_INVALID_CID, como en Windows.  Modulos: RTL_PROCESS_MODULES {ULONG n; RTL_PROCESS_MODULE_INFORMATION[]}
 * (0x128 c/u) desde la lista del cargador.  Montones: RTL_PROCESS_HEAPS con el UNO que tiene daVE. */
#define DN_DBGBUF_SIZE 192
DN_EXPORT void *RtlCreateQueryDebugBuffer(u32 size, u8 eventpair)
{
    (void)size; (void)eventpair;
    u8 *b = (u8 *)dn_alloc(DN_DBGBUF_SIZE);
    if (b) for (int i = 0; i < DN_DBGBUF_SIZE; ++i) b[i] = 0;
    return b;
}
DN_EXPORT NTSTATUS RtlDestroyQueryDebugBuffer(void *buf)
{
    u8 *b = (u8 *)buf; if (!b) return STATUS_SUCCESS;
    if (*(void **)(b + 96)) dn_free(*(void **)(b + 96));
    if (*(void **)(b + 112)) dn_free(*(void **)(b + 112));
    dn_free(b);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlQueryProcessDebugInformation(u64 pid, u32 flags, void *buf)
{
    u8 *b = (u8 *)buf, *teb = dn_teb();
    if (!b) return STATUS_INVALID_PARAMETER;
    if (!teb || pid != *(u64 *)(teb + 0x40)) return (NTSTATUS)0xC000000Bu;   /* STATUS_INVALID_CID */
    *(u32 *)(b + 64) = flags;
    if (flags & 0x01) {                                          /* PDI_MODULES */
        u32 n = 0; while (dn_ldr_entry(n)) ++n;
        u8 *m = (u8 *)dn_alloc(8 + (u64)n * 0x128);
        if (!m) return STATUS_NO_MEMORY;
        for (u64 i = 0; i < 8 + (u64)n * 0x128; ++i) m[i] = 0;
        *(u32 *)m = n;
        for (u32 i = 0; i < n; ++i) {
            u8 *e = dn_ldr_entry(i), *r = m + 8 + (u64)i * 0x128;
            *(void **)(r + 0x10) = *(void **)(e + DN_LDRE_BASE);    /* ImageBase */
            *(u32 *)(r + 0x18) = *(u32 *)(e + DN_LDRE_SIZE);        /* ImageSize */
            *(u16 *)(r + 0x20) = (u16)i;                            /* LoadOrderIndex */
            *(u16 *)(r + 0x22) = (u16)i;                            /* InitOrderIndex */
            const u16 *fn = *(const u16 **)(e + DN_LDRE_FULLNAME + 8); u32 fl = *(u16 *)(e + DN_LDRE_FULLNAME) / 2, cut = 0;
            for (u32 k = 0; k < fl && k < 255; ++k) { r[0x28 + k] = (u8)fn[k]; if (fn[k] == '\\') cut = k + 1; }
            *(u16 *)(r + 0x26) = (u16)cut;                          /* OffsetToFileName */
        }
        *(void **)(b + 96) = m;
    }
    if (flags & 0x04) {                                          /* PDI_HEAPS */
        u8 *h = (u8 *)dn_alloc(8 + 0x38);
        if (!h) return STATUS_NO_MEMORY;
        for (int i = 0; i < 8 + 0x38; ++i) h[i] = 0;
        *(u32 *)h = 1;
        u8 *peb = dn_peb();
        *(void **)(h + 8) = peb ? *(void **)(peb + 0x30) : 0;   /* BaseAddress = el monton del proceso */
        *(u32 *)(h + 16) = 2;                                     /* Flags · HEAP_GROWABLE */
        *(void **)(b + 112) = h;
    }
    return STATUS_SUCCESS;
}

/* ══ lote 2 · el cargador, las tablas de handles y la seguridad (SD y ACL) ═══════════════════════════════════════════════════════
 * Semantica y codigos de error de rtl.c del oraculo; donde la suite no mide, la de Wine (dlls/ntdll/sec.c), que es la misma que
 * kernelbase espera porque ES el kernelbase de Wine el que las llama. */
#define STATUS_INVALID_PARAMETER_1_ ((NTSTATUS)0xC00000EFu)
#define STATUS_INVALID_PARAMETER_2_ ((NTSTATUS)0xC00000F0u)
#define STATUS_INVALID_PARAMETER_3_ ((NTSTATUS)0xC00000F1u)
#define STATUS_UNKNOWN_REVISION_    ((NTSTATUS)0xC0000058u)
#define STATUS_INVALID_ACL_         ((NTSTATUS)0xC0000077u)
#define STATUS_REVISION_MISMATCH_   ((NTSTATUS)0xC0000059u)
#define STATUS_ALLOTTED_SPACE_EXCEEDED_ ((NTSTATUS)0xC0000099u)
#define STATUS_INVALID_SECURITY_DESCR_  ((NTSTATUS)0xC0000079u)
#define STATUS_BAD_DESCRIPTOR_FORMAT_   ((NTSTATUS)0xC00000E7u)
#define STATUS_DLL_NOT_FOUND_       ((NTSTATUS)0xC0000135u)

/* ── EL LOCK DEL CARGADOR · LdrLockLoaderLock(Flags, *Result, *Magic) ── flags: 1 = lanzar excepcion, 2 = no bloquear.  Result: 1 tomado,
 * 2 ocupado.  La cookie identifica la toma (no puede ser 0). */
static RTL_CRITICAL_SECTION dn_loader_cs;
static u8 dn_loader_cs_init;
static u64 dn_loader_cookie;
static RTL_CRITICAL_SECTION *dn_loader_lock(void)
{
    if (!dn_loader_cs_init) { RtlInitializeCriticalSection(&dn_loader_cs); dn_loader_cs_init = 1; }
    return &dn_loader_cs;
}
DN_EXPORT NTSTATUS LdrLockLoaderLock(u32 flags, u32 *result, u64 *magic)
{
    if (result) *result = 0;
    if (magic) *magic = 0;
    if (flags & ~3u) return STATUS_INVALID_PARAMETER_1_;
    if ((flags & 2) && !result) return STATUS_INVALID_PARAMETER_2_;
    if (!magic) return STATUS_INVALID_PARAMETER_3_;
    if (flags & 2) {
        if (!RtlTryEnterCriticalSection(dn_loader_lock())) { *result = 2; return STATUS_SUCCESS; }
        *result = 1;
    } else {
        RtlEnterCriticalSection(dn_loader_lock());
        if (result) *result = 1;
    }
    *magic = (dn_tid() << 16) | (++dn_loader_cookie & 0xFFFF) | 1;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS LdrUnlockLoaderLock(u32 flags, u64 magic)
{
    if (flags & ~1u) return STATUS_INVALID_PARAMETER_1_;
    if (magic) RtlLeaveCriticalSection(dn_loader_lock());
    return STATUS_SUCCESS;
}

/* LdrEnumerateLoadedModules(Reserved, Callback(entry, ctx, *stop), ctx) · el primer argumento tiene que ser NULL */
typedef void (__attribute__((ms_abi)) *dn_ldr_enum_fn)(void *, void *, u8 *);
DN_EXPORT NTSTATUS LdrEnumerateLoadedModules(void *unk, dn_ldr_enum_fn cb, void *ctx)
{
    if (unk || !cb) return STATUS_INVALID_PARAMETER;
    u8 stop = 0;
    for (u32 i = 0; !stop; ++i) { u8 *e = dn_ldr_entry(i); if (!e) break; cb(e, ctx, &stop); }
    return STATUS_SUCCESS;
}

/* Las notificaciones de carga de DLL · se registran (y se pueden quitar) aunque daVE no cargue DLL despues del arranque: el registro y la
 * baja son lo que un programa comprueba. */
static struct { void *cb, *ctx; u8 used; } dn_dllnotif[16];
DN_EXPORT NTSTATUS LdrRegisterDllNotification(u32 flags, void *cb, void *ctx, void **cookie)
{
    if (flags || !cb || !cookie) return STATUS_INVALID_PARAMETER;
    for (int i = 0; i < 16; ++i) if (!dn_dllnotif[i].used) {
        dn_dllnotif[i].used = 1; dn_dllnotif[i].cb = cb; dn_dllnotif[i].ctx = ctx; *cookie = &dn_dllnotif[i]; return STATUS_SUCCESS; }
    return STATUS_NO_MEMORY;
}
DN_EXPORT NTSTATUS LdrUnregisterDllNotification(void *cookie)
{
    for (int i = 0; i < 16; ++i) if (cookie == (void *)&dn_dllnotif[i] && dn_dllnotif[i].used) { dn_dllnotif[i].used = 0; return STATUS_SUCCESS; }
    return STATUS_DLL_NOT_FOUND_;
}

/* LdrProcessRelocationBlock(Page, Count, Relocs, Delta) · aplica un bloque de .reloc y devuelve el puntero DETRAS del bloque. */
DN_EXPORT u16 *LdrProcessRelocationBlock(void *page, u32 count, u16 *relocs, s64 delta)
{
    u8 *p = (u8 *)page;
    for (u32 i = 0; i < count; ++i) {
        u16 r = relocs[i]; u32 off = r & 0xFFF;
        switch (r >> 12) {
        case 0: break;                                                             /* ABSOLUTE */
        case 1: *(short *)(p + off) += (short)(delta >> 16); break;                   /* HIGH */
        case 2: *(short *)(p + off) += (short)delta; break;                           /* LOW */
        case 3: *(s32 *)(p + off) += (s32)delta; break;                           /* HIGHLOW */
        case 10: *(s64 *)(p + off) += delta; break;                               /* DIR64 */
        default: return 0;
        }
    }
    return relocs + count;
}

/* RtlDeleteTimer(Queue, Timer, Event) · la implementa el pool de hilos (lote 10): sin cola es el primer parametro el que esta mal. */
static NTSTATUS dn_delete_timer(void **q, void *o, void *event);
DN_EXPORT NTSTATUS RtlDeleteTimer(void *queue, void *timer, void *event) { return dn_delete_timer((void **)queue, timer, event); }

/* ── LAS TABLAS DE HANDLES · RTL_HANDLE_TABLE { ULONG Max, Size, Unused[2]; NextFree; FirstHandle; ReservedMemory; MaxHandle } ──
 * RTL_HANDLE { Next }: el bit 0 de Next marca «en uso».  Se reserva la tabla entera de una vez (Windows la compromete por paginas: lo
 * que ve el programa es lo mismo). */
typedef struct { u32 MaxHandleCount, HandleSize, Unused[2]; void *NextFree, *FirstHandle, *ReservedMemory, *MaxHandle; } DN_HTAB;
DN_EXPORT void RtlInitializeHandleTable(u32 max, u32 size, DN_HTAB *t)
{
    u8 *b = (u8 *)t; for (u32 i = 0; i < sizeof(*t); ++i) b[i] = 0;
    t->MaxHandleCount = max; t->HandleSize = size;
}
DN_EXPORT void *RtlAllocateHandle(DN_HTAB *t, u32 *index)
{
    if (!t->FirstHandle) {
        u64 n = (u64)t->MaxHandleCount * t->HandleSize;
        u8 *m = (u8 *)dn_alloc(n ? n : 1);
        if (!m) return 0;
        for (u64 i = 0; i < n; ++i) m[i] = 0;
        for (u64 o = 0; o + t->HandleSize < n; o += t->HandleSize) *(void **)(m + o) = m + o + t->HandleSize;
        t->FirstHandle = t->NextFree = t->ReservedMemory = m; t->MaxHandle = m + n;
        t->ReservedMemory = t->MaxHandle;
    }
    if (!t->NextFree) return 0;
    void **h = (void **)t->NextFree;
    t->NextFree = *h;
    if (index) *index = (u32)(((u8 *)h - (u8 *)t->FirstHandle) / t->HandleSize);
    return h;
}
DN_EXPORT u8 RtlFreeHandle(DN_HTAB *t, void *h)
{
    u8 *b = (u8 *)h; for (u32 i = 0; i < t->HandleSize; ++i) b[i] = 0;
    *(void **)h = t->NextFree; t->NextFree = h;
    return 1;
}
DN_EXPORT u8 RtlIsValidHandle(const DN_HTAB *t, const void *h)
{
    return (const u8 *)h >= (const u8 *)t->FirstHandle && (const u8 *)h < (const u8 *)t->ReservedMemory &&
           !(((u64)h - (u64)t->FirstHandle) % t->HandleSize) && ((u64)*(void *const *)h & 1);
}
DN_EXPORT u8 RtlIsValidIndexHandle(const DN_HTAB *t, u32 index, void **out)
{
    void *h = (u8 *)t->FirstHandle + (u64)index * t->HandleSize;
    if (!t->FirstHandle || !RtlIsValidHandle(t, h)) return 0;
    *out = h; return 1;
}
DN_EXPORT NTSTATUS RtlDestroyHandleTable(DN_HTAB *t)
{ if (t->FirstHandle) dn_free(t->FirstHandle); t->FirstHandle = t->NextFree = t->ReservedMemory = t->MaxHandle = 0; return STATUS_SUCCESS; }

/* ── LOS DESCRIPTORES DE SEGURIDAD ──────────────────────────────────────────────────────────────────────────────────────────────
 * Absoluto (x64, 40 B): Revision, Sbz1, Control (WORD), Owner/Group/Sacl/Dacl punteros en +8 +16 +24 +32.
 * Autorrelativo (20 B): los cuatro como DWORD de desplazamiento en +4 +8 +12 +16 (0 = ausente).  SE_SELF_RELATIVE = 0x8000. */
#define SE_DACL_PRESENT_ 0x0004
#define SE_SACL_PRESENT_ 0x0010
#define SE_SELF_RELATIVE_ 0x8000
typedef struct { u8 AclRevision, Sbz1; u16 AclSize, AceCount, Sbz2; } DN_ACL;
typedef struct { u8 AceType, AceFlags; u16 AceSize; } DN_ACE_HDR;
static u8 *dn_sd_field(const u8 *sd, int which)           /* 0 owner, 1 group, 2 sacl, 3 dacl */
{
    u16 ctl = *(const u16 *)(sd + 2);
    if (ctl & SE_SELF_RELATIVE_) { u32 off = *(const u32 *)(sd + 4 + 4 * which); return off ? (u8 *)sd + off : 0; }
    return *(u8 *const *)(sd + 8 + 8 * which);
}
DN_EXPORT NTSTATUS RtlCreateSecurityDescriptor(void *sd, u32 rev)
{
    if (rev != 1) return STATUS_UNKNOWN_REVISION_;
    u8 *b = (u8 *)sd; for (int i = 0; i < 40; ++i) b[i] = 0;
    b[0] = 1;
    return STATUS_SUCCESS;
}
DN_EXPORT u8 RtlValidSecurityDescriptor(const void *sd) { return sd && *(const u8 *)sd == 1; }
DN_EXPORT u32 RtlLengthSecurityDescriptor(const void *sdv)
{
    const u8 *sd = (const u8 *)sdv; if (!sd) return 0;
    u16 ctl = *(const u16 *)(sd + 2);
    u32 n = (ctl & SE_SELF_RELATIVE_) ? 20 : 40;
    const u8 *o = dn_sd_field(sd, 0), *g = dn_sd_field(sd, 1), *s = dn_sd_field(sd, 2), *d = dn_sd_field(sd, 3);
    if (o) n += RtlLengthSid((const DN_SID *)o);
    if (g) n += RtlLengthSid((const DN_SID *)g);
    if ((ctl & SE_SACL_PRESENT_) && s) n += ((const DN_ACL *)s)->AclSize;
    if ((ctl & SE_DACL_PRESENT_) && d) n += ((const DN_ACL *)d)->AclSize;
    return n;
}
DN_EXPORT NTSTATUS RtlMakeSelfRelativeSD(const void *absv, void *relv, u32 *len)
{
    const u8 *abs = (const u8 *)absv; u8 *rel = (u8 *)relv;
    if (!len || !abs) return STATUS_INVALID_PARAMETER;
    u16 ctl = *(const u16 *)(abs + 2);
    u32 need = RtlLengthSecurityDescriptor(abs);
    if (!(ctl & SE_SELF_RELATIVE_)) need -= 20;
    if (*len < need) { *len = need; return STATUS_BUFFER_TOO_SMALL; }
    if (!rel) return STATUS_INVALID_PARAMETER;
    if (ctl & SE_SELF_RELATIVE_) { for (u32 i = 0; i < need; ++i) rel[i] = abs[i]; return STATUS_SUCCESS; }
    rel[0] = abs[0]; rel[1] = abs[1]; *(u16 *)(rel + 2) = (u16)(ctl | SE_SELF_RELATIVE_);
    u32 off = 20;
    for (int w = 0; w < 4; ++w) {
        const u8 *f = *(u8 *const *)(abs + 8 + 8 * w);
        u32 fl = !f ? 0 : (w < 2 ? RtlLengthSid((const DN_SID *)f) : ((const DN_ACL *)f)->AclSize);
        *(u32 *)(rel + 4 + 4 * w) = f ? off : 0;
        for (u32 i = 0; i < fl; ++i) rel[off + i] = f[i];
        off += fl;
    }
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlAbsoluteToSelfRelativeSD(const void *absv, void *rel, u32 *len)
{
    if (*(const u16 *)((const u8 *)absv + 2) & SE_SELF_RELATIVE_) return STATUS_BAD_DESCRIPTOR_FORMAT_;
    return RtlMakeSelfRelativeSD(absv, rel, len);
}
/* RtlSelfRelativeToAbsoluteSD · las cuatro partes van a buffers del llamador; si alguno no alcanza se informan TODOS los tamaños. */
DN_EXPORT NTSTATUS RtlSelfRelativeToAbsoluteSD(const void *relv, void *absv, u32 *abslen, void *dacl, u32 *dacllen,
                                               void *sacl, u32 *sacllen, void *owner, u32 *ownerlen, void *group, u32 *grouplen)
{
    const u8 *rel = (const u8 *)relv; u8 *abs = (u8 *)absv;
    if (!rel || !(*(const u16 *)(rel + 2) & SE_SELF_RELATIVE_)) return STATUS_BAD_DESCRIPTOR_FORMAT_;
    const u8 *o = dn_sd_field(rel, 0), *g = dn_sd_field(rel, 1), *s = dn_sd_field(rel, 2), *d = dn_sd_field(rel, 3);
    u32 no = o ? RtlLengthSid((const DN_SID *)o) : 0, ng = g ? RtlLengthSid((const DN_SID *)g) : 0;
    u32 ns = s ? ((const DN_ACL *)s)->AclSize : 0, nd = d ? ((const DN_ACL *)d)->AclSize : 0;
    int small = (*abslen < 40) || (*dacllen < nd) || (*sacllen < ns) || (*ownerlen < no) || (*grouplen < ng);
    if (small) { *abslen = 40; *dacllen = nd; *sacllen = ns; *ownerlen = no; *grouplen = ng; return STATUS_BUFFER_TOO_SMALL; }
    abs[0] = rel[0]; abs[1] = rel[1]; *(u16 *)(abs + 2) = (u16)(*(const u16 *)(rel + 2) & ~SE_SELF_RELATIVE_);
    void *dst[4] = { owner, group, sacl, dacl }; const u8 *src[4] = { o, g, s, d }; u32 n[4] = { no, ng, ns, nd };
    for (int w = 0; w < 4; ++w) {
        *(void **)(abs + 8 + 8 * w) = src[w] ? dst[w] : 0;
        for (u32 i = 0; src[w] && i < n[w]; ++i) ((u8 *)dst[w])[i] = src[w][i];
    }
    return STATUS_SUCCESS;
}
static NTSTATUS dn_sd_get(const void *sdv, int which, u8 *present, void **out, u8 *defaulted, u16 present_bit, u16 def_bit)
{
    const u8 *sd = (const u8 *)sdv;
    if (sd[0] != 1) return STATUS_UNKNOWN_REVISION_;
    u16 ctl = *(const u16 *)(sd + 2);
    if (present) { *present = present_bit ? !!(ctl & present_bit) : 1; if (!*present) return STATUS_SUCCESS; }
    *out = dn_sd_field(sd, which);
    if (defaulted) *defaulted = !!(ctl & def_bit);
    return STATUS_SUCCESS;
}
static NTSTATUS dn_sd_set(void *sdv, int which, u8 present, void *val, u8 defaulted, u16 present_bit, u16 def_bit)
{
    u8 *sd = (u8 *)sdv;
    if (sd[0] != 1) return STATUS_UNKNOWN_REVISION_;
    u16 *ctl = (u16 *)(sd + 2);
    if (*ctl & SE_SELF_RELATIVE_) return STATUS_INVALID_SECURITY_DESCR_;
    if (present_bit && !present) { *ctl &= (u16)~present_bit; return STATUS_SUCCESS; }
    if (present_bit) *ctl |= present_bit;
    *(void **)(sd + 8 + 8 * which) = val;
    if (defaulted) *ctl |= def_bit; else *ctl &= (u16)~def_bit;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlGetOwnerSecurityDescriptor(const void *sd, void **o, u8 *def) { return dn_sd_get(sd, 0, 0, o, def, 0, 0x0001); }
DN_EXPORT NTSTATUS RtlGetGroupSecurityDescriptor(const void *sd, void **g, u8 *def) { return dn_sd_get(sd, 1, 0, g, def, 0, 0x0002); }
DN_EXPORT NTSTATUS RtlGetSaclSecurityDescriptor(const void *sd, u8 *p, void **a, u8 *def) { return dn_sd_get(sd, 2, p, a, def, SE_SACL_PRESENT_, 0x0020); }
DN_EXPORT NTSTATUS RtlGetDaclSecurityDescriptor(const void *sd, u8 *p, void **a, u8 *def) { return dn_sd_get(sd, 3, p, a, def, SE_DACL_PRESENT_, 0x0008); }
DN_EXPORT NTSTATUS RtlSetOwnerSecurityDescriptor(void *sd, void *o, u8 def) { return dn_sd_set(sd, 0, 1, o, def, 0, 0x0001); }
DN_EXPORT NTSTATUS RtlSetGroupSecurityDescriptor(void *sd, void *g, u8 def) { return dn_sd_set(sd, 1, 1, g, def, 0, 0x0002); }
DN_EXPORT NTSTATUS RtlSetSaclSecurityDescriptor(void *sd, u8 p, void *a, u8 def) { return dn_sd_set(sd, 2, p, a, def, SE_SACL_PRESENT_, 0x0020); }
DN_EXPORT NTSTATUS RtlSetDaclSecurityDescriptor(void *sd, u8 p, void *a, u8 def) { return dn_sd_set(sd, 3, p, a, def, SE_DACL_PRESENT_, 0x0008); }
DN_EXPORT NTSTATUS RtlGetControlSecurityDescriptor(const void *sd, u16 *ctl, u32 *rev)
{ *rev = *(const u8 *)sd; *ctl = *(const u16 *)((const u8 *)sd + 2); return STATUS_SUCCESS; }
/* Solo los bits de herencia y RM_CONTROL_VALID se pueden fijar asi (los demas los dan las Set* de arriba) */
DN_EXPORT NTSTATUS RtlSetControlSecurityDescriptor(void *sd, u16 mask, u16 bits)
{
    const u16 settable = 0x0100 | 0x0200 | 0x0400 | 0x0800 | 0x1000 | 0x2000 | 0x4000;
    if ((mask | bits) & ~settable) return STATUS_INVALID_PARAMETER;
    u16 *ctl = (u16 *)((u8 *)sd + 2); *ctl = (u16)((*ctl & ~mask) | (bits & mask));
    return STATUS_SUCCESS;
}

/* ── LAS ACL ──── ACL { Revision, Sbz1, AclSize, AceCount, Sbz2 } (8 B) · ACE_HEADER { Type, Flags, Size } + Mask + SID */
DN_EXPORT NTSTATUS RtlCreateAcl(DN_ACL *acl, u32 size, u32 rev)
{
    if (rev < 2 || rev > 4) return STATUS_INVALID_PARAMETER;
    if (size < sizeof(DN_ACL)) return STATUS_BUFFER_TOO_SMALL;
    if (size > 0xFFFF) return STATUS_INVALID_PARAMETER;
    acl->AclRevision = (u8)rev; acl->Sbz1 = 0; acl->AclSize = (u16)size; acl->AceCount = 0; acl->Sbz2 = 0;
    return STATUS_SUCCESS;
}
DN_EXPORT u8 RtlValidAcl(const DN_ACL *acl)
{
    if (!acl || acl->AclRevision < 2 || acl->AclRevision > 4) return 0;
    const u8 *ace = (const u8 *)(acl + 1);
    for (u32 i = 0; i <= acl->AceCount; ++i) {
        if (ace > (const u8 *)acl + acl->AclSize) return 0;
        if (i != acl->AceCount) ace += ((const DN_ACE_HDR *)ace)->AceSize;
    }
    return 1;
}
DN_EXPORT u8 RtlFirstFreeAce(const DN_ACL *acl, DN_ACE_HDR **x)
{
    *x = 0;
    const u8 *ace = (const u8 *)(acl + 1);
    for (u32 i = 0; i < acl->AceCount; ++i) {
        if (ace >= (const u8 *)acl + acl->AclSize) return 0;
        ace += ((const DN_ACE_HDR *)ace)->AceSize;
    }
    if (ace <= (const u8 *)acl + acl->AclSize) *x = (DN_ACE_HDR *)ace;
    return 1;
}
DN_EXPORT NTSTATUS RtlGetAce(const DN_ACL *acl, u32 idx, void **out)
{
    if (idx >= acl->AceCount) return STATUS_INVALID_PARAMETER;
    const u8 *ace = (const u8 *)(acl + 1);
    while (idx--) ace += ((const DN_ACE_HDR *)ace)->AceSize;
    *out = (void *)ace;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlAddAce(DN_ACL *acl, u32 rev, u32 start, const u8 *aces, u32 len)
{
    (void)start;
    DN_ACE_HDR *t;
    if (!RtlValidAcl(acl) || !RtlFirstFreeAce(acl, &t)) return STATUS_INVALID_PARAMETER;
    if (!t) return STATUS_ALLOTTED_SPACE_EXCEEDED_;
    u32 n = 0; for (u32 o = 0; o < len; o += ((const DN_ACE_HDR *)(aces + o))->AceSize) { ++n; if (!((const DN_ACE_HDR *)(aces + o))->AceSize) break; }
    if ((u8 *)t + len > (u8 *)acl + acl->AclSize) return STATUS_INVALID_PARAMETER;
    for (u32 i = 0; i < len; ++i) ((u8 *)t)[i] = aces[i];
    acl->AceCount = (u16)(acl->AceCount + n);
    if (rev > acl->AclRevision) acl->AclRevision = (u8)rev;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlDeleteAce(DN_ACL *acl, u32 idx)
{
    void *p; NTSTATUS st = RtlGetAce(acl, idx, &p); if (st) return st;
    u8 *ace = (u8 *)p; u32 sz = ((DN_ACE_HDR *)ace)->AceSize;
    u8 *end = (u8 *)acl + acl->AclSize;
    for (u8 *q = ace; q + sz < end; ++q) *q = q[sz];
    acl->AceCount--;
    return STATUS_SUCCESS;
}
static NTSTATUS dn_add_ace(DN_ACL *acl, u32 rev, u32 flags, u32 mask, const DN_SID *sid, u8 type)
{
    if (!RtlValidSid(sid)) return STATUS_INVALID_SID;
    if (acl->AclRevision > 4 || rev > 4) return STATUS_REVISION_MISMATCH_;
    DN_ACE_HDR *h;
    if (!RtlValidAcl(acl) || !RtlFirstFreeAce(acl, &h)) return STATUS_INVALID_ACL_;
    if (!h) return STATUS_ALLOTTED_SPACE_EXCEEDED_;
    u32 sl = RtlLengthSid(sid), sz = 4 + 4 + sl;
    if ((u8 *)h + sz > (u8 *)acl + acl->AclSize) return STATUS_ALLOTTED_SPACE_EXCEEDED_;
    h->AceType = type; h->AceFlags = (u8)flags; h->AceSize = (u16)sz;
    *(u32 *)(h + 1) = mask;
    RtlCopySid(sl, (DN_SID *)((u8 *)(h + 1) + 4), sid);
    if (rev > acl->AclRevision) acl->AclRevision = (u8)rev;
    acl->AceCount++;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlAddAccessAllowedAce(DN_ACL *a, u32 rev, u32 mask, const DN_SID *s) { return dn_add_ace(a, rev, 0, mask, s, 0); }
DN_EXPORT NTSTATUS RtlAddAccessAllowedAceEx(DN_ACL *a, u32 rev, u32 fl, u32 mask, const DN_SID *s) { return dn_add_ace(a, rev, fl, mask, s, 0); }
DN_EXPORT NTSTATUS RtlAddAccessDeniedAce(DN_ACL *a, u32 rev, u32 mask, const DN_SID *s) { return dn_add_ace(a, rev, 0, mask, s, 1); }
DN_EXPORT NTSTATUS RtlAddAccessDeniedAceEx(DN_ACL *a, u32 rev, u32 fl, u32 mask, const DN_SID *s) { return dn_add_ace(a, rev, fl, mask, s, 1); }
DN_EXPORT NTSTATUS RtlAddAuditAccessAce(DN_ACL *a, u32 rev, u32 mask, const DN_SID *s, u8 ok, u8 bad)
{ return dn_add_ace(a, rev, (ok ? 0x40u : 0) | (bad ? 0x80u : 0), mask, s, 2); }
DN_EXPORT NTSTATUS RtlAddAuditAccessAceEx(DN_ACL *a, u32 rev, u32 fl, u32 mask, const DN_SID *s, u8 ok, u8 bad)
{ return dn_add_ace(a, rev, fl | (ok ? 0x40u : 0) | (bad ? 0x80u : 0), mask, s, 2); }
/* La etiqueta de integridad · SYSTEM_MANDATORY_LABEL_ACE_TYPE (0x11), la mascara es la politica (no-write-up, etc.) */
DN_EXPORT NTSTATUS RtlAddMandatoryAce(DN_ACL *a, u32 rev, u32 fl, u32 policy, u32 type, const DN_SID *s)
{ if (type != 0x11) return STATUS_INVALID_PARAMETER; return dn_add_ace(a, rev, fl, policy, s, 0x11); }
DN_EXPORT NTSTATUS RtlQueryInformationAcl(const DN_ACL *acl, void *info, u32 len, u32 cls)
{
    if (cls == 1) { if (len < 4) return STATUS_INVALID_PARAMETER; *(u32 *)info = acl->AclRevision; return STATUS_SUCCESS; }
    if (cls == 2) {
        if (len < 12) return STATUS_INVALID_PARAMETER;
        u32 used = sizeof(DN_ACL); const u8 *ace = (const u8 *)(acl + 1);
        for (u32 i = 0; i < acl->AceCount; ++i) { used += ((const DN_ACE_HDR *)ace)->AceSize; ace += ((const DN_ACE_HDR *)ace)->AceSize; }
        u32 *o = (u32 *)info; o[0] = acl->AceCount;
        if (acl->AclSize < used) { o[1] = acl->AclSize; o[2] = 0; } else { o[1] = used; o[2] = acl->AclSize - used; }
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

/* ══ lote 3 · el tiempo y los atomos ═══════════════════════════════════════════════════════════════════════════════════════════
 * Medido con time.c y atom.c del oraculo. */

/* TIME_FIELDS { Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday } (CSHORT) · el tiempo de NT cuenta 100 ns desde el
 * 1 de enero de 1601, que fue LUNES (Weekday 1). */
typedef short s16;
typedef struct { s16 Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } DN_TIME_FIELDS;
static int dn_leap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
static const u8 dn_mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
DN_EXPORT void RtlTimeToTimeFields(const s64 *t, DN_TIME_FIELDS *tf)
{
    s64 ticks = *t;
    s64 ms = ticks / 10000, days = ms / 86400000LL, rem = ms % 86400000LL;
    tf->Milliseconds = (s16)(rem % 1000); rem /= 1000;
    tf->Second = (s16)(rem % 60); rem /= 60;
    tf->Minute = (s16)(rem % 60);
    tf->Hour = (s16)(rem / 60);
    tf->Weekday = (s16)((days + 1) % 7);
    int y = 1601;
    for (;;) { int dy = dn_leap(y) ? 366 : 365; if (days < dy) break; days -= dy; ++y; }
    int m = 0;
    for (;; ++m) { int dm = dn_mdays[m] + (m == 1 && dn_leap(y)); if (days < dm) break; days -= dm; }
    tf->Year = (s16)y; tf->Month = (s16)(m + 1); tf->Day = (s16)(days + 1);
}
/* FALSE si algun campo esta fuera de rango (el dia segun el mes y el año) */
DN_EXPORT u8 RtlTimeFieldsToTime(const DN_TIME_FIELDS *tf, s64 *t)
{
    if (tf->Milliseconds < 0 || tf->Milliseconds > 999 || tf->Second < 0 || tf->Second > 59 || tf->Minute < 0 || tf->Minute > 59 ||
        tf->Hour < 0 || tf->Hour > 23 || tf->Month < 1 || tf->Month > 12 || tf->Day < 1 || tf->Year < 1601) return 0;
    if (tf->Day > dn_mdays[tf->Month - 1] + (tf->Month == 2 && dn_leap(tf->Year))) return 0;
    s64 days = 0;
    for (int y = 1601; y < tf->Year; ++y) days += dn_leap(y) ? 366 : 365;
    for (int m = 0; m < tf->Month - 1; ++m) days += dn_mdays[m] + (m == 1 && dn_leap(tf->Year));
    days += tf->Day - 1;
    *t = ((((days * 24 + tf->Hour) * 60 + tf->Minute) * 60 + tf->Second) * 1000 + tf->Milliseconds) * 10000LL;
    return 1;
}
#define DN_TICKS_1970 116444736000000000LL
DN_EXPORT u8 RtlTimeToSecondsSince1970(const s64 *t, u32 *secs)
{
    s64 s = (*t - DN_TICKS_1970) / 10000000LL;
    if (*t < DN_TICKS_1970 || s > 0xFFFFFFFFLL) return 0;
    *secs = (u32)s; return 1;
}
DN_EXPORT u8 RtlTimeToSecondsSince1980(const s64 *t, u32 *secs)
{
    const s64 t1980 = 119600064000000000LL;
    s64 s = (*t - t1980) / 10000000LL;
    if (*t < t1980 || s > 0xFFFFFFFFLL) return 0;
    *secs = (u32)s; return 1;
}
/* LA ZONA HORARIA · sale de KUSER_SHARED_DATA.TimeZoneBias (0x7FFE0020, en 100 ns), la MISMA que leen los relojes de la pagina.
 * Hoy daVE dice UTC (sesgo 0) en todas sus puertas, y aca tambien: una zona inventada solo en Rtl seria la contradiccion. */
static s64 dn_tz_bias_100ns(void)
{
    volatile u32 *kb = (volatile u32 *)0x7FFE0020ull;   /* KSYSTEM_TIME { Low, High1, High2 } */
    u32 hi, lo;
    do { hi = kb[1]; lo = kb[0]; } while (hi != kb[2]);
    return (s64)(((u64)hi << 32) | lo);
}
DN_EXPORT NTSTATUS RtlSystemTimeToLocalTime(const s64 *sys, s64 *local) { *local = *sys - dn_tz_bias_100ns(); return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlLocalTimeToSystemTime(const s64 *local, s64 *sys) { *sys = *local + dn_tz_bias_100ns(); return STATUS_SUCCESS; }
/* RTL_TIME_ZONE_INFORMATION (172 B) y RTL_DYNAMIC_TIME_ZONE_INFORMATION (432 B) · NO se arman aca: se piden a
 * NtQuerySystemInformation (SystemCurrentTimeZoneInformation 44, SystemDynamicTimeZoneInformation 102), que contesta dave/nt/info.c.
 * time.c compara las dos puertas byte a byte; armarlas en dos sitios es como empiezan a no coincidir. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qsi_fn)(u32, void *, u32, u32 *);
static NTSTATUS dn_qsi(u32 cls, void *buf, u32 len)
{
    dn_qsi_fn f = (dn_qsi_fn)dave_native_imports[DN_IMP_QuerySysInfo];
    u32 rl = 0;
    return f ? f(cls, buf, len, &rl) : (NTSTATUS)0xC0000002u;
}
DN_EXPORT NTSTATUS RtlQueryTimeZoneInformation(void *tzi) { return dn_qsi(44, tzi, 172); }
DN_EXPORT NTSTATUS RtlQueryDynamicTimeZoneInformation(void *dtzi) { return dn_qsi(102, dtzi, 432); }
/* Cambiar la zona del SISTEMA pide SeTimeZonePrivilege, que el usuario estandar tiene DESHABILITADO (TokenPrivileges): NT contesta
 * STATUS_PRIVILEGE_NOT_HELD.  (NtSetSystemTime es una syscall: dave/nt/atom.c.) */
DN_EXPORT NTSTATUS RtlSetTimeZoneInformation(const void *tzi) { (void)tzi; return (NTSTATUS)0xC0000061u; }

/* ── LAS TABLAS DE ATOMOS ── un atomo ENTERO es < 0xC000 (MAXINTATOM) y se escribe «#n»; los de nombre se cuentan desde 0xC000, sin
 * distinguir mayusculas, con cuenta de referencias, y un atomo «clavado» (pin) no se borra.  Lista simple: lo observable (valores,
 * cuentas, errores, truncado del nombre) es el de NT; la tabla hash interna de Windows no se ve desde afuera. */
#define DN_MAXINTATOM 0xC000u
#define DN_MAX_ATOM_LEN 255u
#define DN_ATOM_SIG 0x6D6F7441u   /* «Atom» */
#define STATUS_WAS_LOCKED_ ((NTSTATUS)0x40000019u)
#define STATUS_OBJECT_NAME_INVALID_ ((NTSTATUS)0xC0000033u)
#define STATUS_OBJECT_NAME_NOT_FOUND_ ((NTSTATUS)0xC0000034u)
#define STATUS_INVALID_HANDLE_ ((NTSTATUS)0xC0000008u)
typedef struct dn_atom { struct dn_atom *next; u16 atom, refs; u8 pinned; u16 len; u16 name[DN_MAX_ATOM_LEN + 1]; } DN_ATOM;
typedef struct { u32 sig; RTL_CRITICAL_SECTION cs; DN_ATOM *head; u8 used[0x4000 / 8]; } DN_ATOMTAB;
static int dn_atom_eq(const DN_ATOM *a, const u16 *n, u32 len)
{
    if (a->len != len) return 0;
    for (u32 i = 0; i < len; ++i) if (dn_upcase(a->name[i]) != dn_upcase(n[i])) return 0;
    return 1;
}
/* STATUS_MORE_ENTRIES = no es entero (seguir con el nombre) */
static NTSTATUS dn_atom_integral(const u16 *name, u32 len, u16 *atom)
{
    u32 v;
    if ((u64)name >> 16) {
        if (!len) return STATUS_OBJECT_NAME_INVALID_;
        if (name[0] == '#') {
            u32 i = 1; v = 0;
            while (i < len && name[i] >= '0' && name[i] <= '9') v = v * 10 + (u32)(name[i++] - '0');
            if (i > 1 && i == len) goto done;
        }
        if (len > DN_MAX_ATOM_LEN) return STATUS_INVALID_PARAMETER;
        return (NTSTATUS)0x00000105u;
    }
    v = (u32)(u64)name;
done:
    if (!v || v >= DN_MAXINTATOM) return STATUS_INVALID_PARAMETER;
    *atom = (u16)v;
    return STATUS_SUCCESS;
}
static DN_ATOM *dn_atom_find(DN_ATOMTAB *t, u16 atom) { for (DN_ATOM *a = t->head; a; a = a->next) if (a->atom == atom) return a; return 0; }
static NTSTATUS dn_atom_add(DN_ATOMTAB *t, const u16 *name, u32 len, u16 *atom)
{
    NTSTATUS st = dn_atom_integral(name, len, atom);
    if (st != (NTSTATUS)0x00000105u) return st;
    for (DN_ATOM *a = t->head; a; a = a->next) if (dn_atom_eq(a, name, len)) { a->refs++; *atom = a->atom; return STATUS_SUCCESS; }
    u32 idx = 0; while (idx < 0x4000 && (t->used[idx / 8] & (1u << (idx % 8)))) ++idx;
    if (idx >= 0x4000) return STATUS_NO_MEMORY;
    DN_ATOM *a = (DN_ATOM *)dn_alloc(sizeof(DN_ATOM)); if (!a) return STATUS_NO_MEMORY;
    t->used[idx / 8] |= (u8)(1u << (idx % 8));
    a->atom = (u16)(DN_MAXINTATOM + idx); a->refs = 1; a->pinned = 0; a->len = (u16)len;
    for (u32 i = 0; i < len; ++i) a->name[i] = name[i];
    a->name[len] = 0;
    a->next = t->head; t->head = a;
    *atom = a->atom;
    return STATUS_SUCCESS;
}
static NTSTATUS dn_atom_delete(DN_ATOMTAB *t, u16 atom)
{
    DN_ATOM **pp = &t->head;
    while (*pp && (*pp)->atom != atom) pp = &(*pp)->next;
    if (atom < DN_MAXINTATOM || !*pp) return STATUS_INVALID_HANDLE_;
    DN_ATOM *a = *pp;
    if (a->pinned) return STATUS_WAS_LOCKED_;
    if (--a->refs) return STATUS_SUCCESS;
    *pp = a->next;
    u32 idx = a->atom - DN_MAXINTATOM; t->used[idx / 8] &= (u8)~(1u << (idx % 8));
    dn_free(a);
    return STATUS_SUCCESS;
}
/* El nombre «#n» de un atomo entero, truncado como NT: con `len` en WCHAR del buffer (0 = solo medir) */
static u32 dn_atom_intname(u16 *buf, u32 len, u16 atom)
{
    u16 tmp[8]; u32 n = 0; char d[6]; u32 k = 0, v = atom;
    do { d[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    tmp[n++] = '#'; while (k) tmp[n++] = (u16)d[--k];
    if (!len) return n * 2;
    if (len <= n) n = len - 1;
    for (u32 i = 0; i < n; ++i) buf[i] = tmp[i];
    buf[n] = 0;
    return n * 2;
}
static NTSTATUS dn_atom_lock(DN_ATOMTAB *t)
{ if (!t || t->sig != DN_ATOM_SIG) return STATUS_INVALID_PARAMETER; RtlEnterCriticalSection(&t->cs); return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlCreateAtomTable(u32 size, DN_ATOMTAB **out)
{
    if (*out) return size ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
    DN_ATOMTAB *t = (DN_ATOMTAB *)dn_alloc(sizeof(DN_ATOMTAB)); if (!t) return STATUS_NO_MEMORY;
    u8 *b = (u8 *)t; for (u64 i = 0; i < sizeof(*t); ++i) b[i] = 0;
    t->sig = DN_ATOM_SIG; RtlInitializeCriticalSection(&t->cs);
    *out = t;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlDestroyAtomTable(DN_ATOMTAB *t)
{
    if (!t || t->sig != DN_ATOM_SIG) return STATUS_INVALID_PARAMETER;
    for (DN_ATOM *a = t->head, *n; a; a = n) { n = a->next; dn_free(a); }
    t->sig = 0; dn_free(t);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlAddAtomToAtomTable(DN_ATOMTAB *t, const u16 *name, u16 *atom)
{
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    st = dn_atom_add(t, name, ((u64)name >> 16) ? (u32)dn_wcslen(name) : 0, atom);
    RtlLeaveCriticalSection(&t->cs);
    return st;
}
DN_EXPORT NTSTATUS RtlLookupAtomInAtomTable(DN_ATOMTAB *t, const u16 *name, u16 *atom)
{
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    u32 len = ((u64)name >> 16) ? (u32)dn_wcslen(name) : 0;
    st = dn_atom_integral(name, len, atom);
    if (st == (NTSTATUS)0x00000105u) {
        st = STATUS_OBJECT_NAME_NOT_FOUND_;
        for (DN_ATOM *a = t->head; a; a = a->next) if (dn_atom_eq(a, name, len)) { *atom = a->atom; st = STATUS_SUCCESS; break; }
    }
    RtlLeaveCriticalSection(&t->cs);
    return st;
}
DN_EXPORT NTSTATUS RtlDeleteAtomFromAtomTable(DN_ATOMTAB *t, u16 atom)
{
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    st = dn_atom_delete(t, atom);
    RtlLeaveCriticalSection(&t->cs);
    return st;
}
DN_EXPORT NTSTATUS RtlPinAtomInAtomTable(DN_ATOMTAB *t, u16 atom)
{
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    DN_ATOM *a = atom >= DN_MAXINTATOM ? dn_atom_find(t, atom) : 0;
    if (a) a->pinned = 1;
    RtlLeaveCriticalSection(&t->cs);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlEmptyAtomTable(DN_ATOMTAB *t, u8 delete_pinned)
{
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    DN_ATOM **pp = &t->head;
    while (*pp) {
        DN_ATOM *a = *pp;
        if (!delete_pinned && a->pinned) { pp = &a->next; continue; }
        *pp = a->next;
        u32 idx = a->atom - DN_MAXINTATOM; t->used[idx / 8] &= (u8)~(1u << (idx % 8));
        dn_free(a);
    }
    RtlLeaveCriticalSection(&t->cs);
    return STATUS_SUCCESS;
}
/* RtlQueryAtomInAtomTable(t, atom, *ref, *pin, name, *len) · *len en BYTES; con *len = 0 mide y contesta BUFFER_TOO_SMALL */
DN_EXPORT NTSTATUS RtlQueryAtomInAtomTable(DN_ATOMTAB *t, u16 atom, u32 *ref, u32 *pin, u16 *name, u32 *len)
{
    if (!atom) return STATUS_INVALID_PARAMETER;
    NTSTATUS st = dn_atom_lock(t); if (st) return st;
    u32 wlen = 0;
    if (atom < DN_MAXINTATOM) {
        if (len) wlen = dn_atom_intname(name, *len / 2 ? *len / 2 : 0, atom);
        if (ref) *ref = 1;
        if (pin) *pin = 1;
    } else {
        DN_ATOM *a = dn_atom_find(t, atom);
        if (!a) st = STATUS_INVALID_HANDLE_;
        else {
            wlen = (u32)a->len * 2;
            if (ref) *ref = a->refs;
            if (pin) *pin = a->pinned;
            if (len && *len) {
                if (wlen > *len - 2) wlen = *len - 2;
                if (name) { for (u32 i = 0; i < wlen / 2; ++i) name[i] = a->name[i]; name[wlen / 2] = 0; }
            }
        }
    }
    RtlLeaveCriticalSection(&t->cs);
    if (st == STATUS_SUCCESS && len) { if (!*len) st = STATUS_BUFFER_TOO_SMALL; *len = wlen; }
    return st;
}

/* Los atomos GLOBALES (NtAddAtom y compania) son syscalls y viven del lado de daVE: dave/nt/atom.c (compartidos entre procesos). */

/* ══ lote 4 · direcciones IP en texto · RtlIpv4/Ipv6 StringToAddress y AddressToString ═══════════════════════════════════════════
 * Implementacion PROPIA (no copiada) de la conducta que mide rtl.c del oraculo, que es la de Windows con sus rarezas:
 *   IPv4 · de 1 a 4 componentes (el ultimo absorbe los bytes que faltan: «1.2.3» es 1.2.0.3), octal con 0 y hex con 0x SOLO si no es
 *          estricto, y en estricto exactamente cuatro; «:puerto» al final (1..65535); el terminador apunta a donde se dejo de leer.
 *   IPv6 · grupos hex de hasta 4 digitos, «::» una vez, un IPv4 al final, «0x» en el ULTIMO grupo (Windows lo acepta: el terminador es
 *          la x), y en la forma Ex «[...]», «%scope» y «]:puerto». */
static int dn_hexval(u16 c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* Un componente IPv4 · 1 si leyo algun digito (avanza *s), 0 si no.  El desborde de 32 bits es fallo. */
static int dn_ip4_part(const u16 **s, int strict, u32 *out)
{
    const u16 *p = *s; int base = 10, any = 0; u32 v = 0;
    if (*p == '.') { *s = p + 1; return 0; }
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { p += 2; if (strict) { *s = p; return 0; } base = 16; }
    else if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') { p += 1; if (strict) { *s = p; return 0; } base = 8; }
    for (;; ++p) {
        int d = dn_hexval(*p);
        if (d < 0 || d >= base) break;
        u32 nv = v * (u32)base + (u32)d;
        if (nv < v) { *s = p; return 0; }
        v = nv; any = 1;
    }
    *s = p;
    if (any) *out = v;
    return any;
}
static NTSTATUS dn_ip4_parse(const u16 *s, int strict, const u16 **term, u8 *addr, u16 *port)
{
    u32 f[4]; int n = 0;
    for (;;) {
        if (!dn_ip4_part(&s, strict, &f[n])) goto bad;
        n++;
        if (*s != '.') break;
        if (n == 4) goto bad;
        s++;
    }
    if (strict && n < 4) goto bad;
    {
        u32 lim_last = n == 4 ? 0xFF : n == 3 ? 0xFFFF : n == 2 ? 0xFFFFFF : 0xFFFFFFFFu;
        for (int i = 0; i < n - 1; ++i) if (f[i] > 0xFF) goto bad;
        if (f[n - 1] > lim_last) goto bad;
        u32 tail = f[n - 1];
        for (int i = 0; i < n - 1; ++i) addr[i] = (u8)f[i];
        for (int i = 3; i >= n - 1; --i) { addr[i] = (u8)tail; tail >>= 8; }
    }
    if (term) *term = s;
    if (*s == ':') {
        u32 pv; s++;
        if (!dn_ip4_part(&s, 0, &pv) || !pv || pv > 0xFFFF || *s) goto bad;
        if (port) { *port = (u16)((pv >> 8) | (pv << 8)); if (term) *term = s; }
    }
    if (!term && *s) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
bad:
    if (term) *term = s;
    return STATUS_INVALID_PARAMETER;
}
DN_EXPORT NTSTATUS RtlIpv4StringToAddressW(const u16 *s, u8 strict, const u16 **term, void *addr)
{ return dn_ip4_parse(s, strict, term, (u8 *)addr, 0); }
DN_EXPORT NTSTATUS RtlIpv4StringToAddressExW(const u16 *s, u8 strict, void *addr, u16 *port)
{ if (!s || !addr || !port) return STATUS_INVALID_PARAMETER; return dn_ip4_parse(s, strict, 0, (u8 *)addr, port); }
/* Las A pasan por un buffer ancho de tamaño FIJO (32 para IPv4, 128 para IPv6), como Windows: una cadena mas larga se corta ahi. */
static void dn_a2w(const char *a, u16 *w, u32 cap) { u32 i = 0; for (; i + 1 < cap && a[i]; ++i) w[i] = (u8)a[i]; w[i] = 0; }
DN_EXPORT NTSTATUS RtlIpv4StringToAddressA(const char *s, u8 strict, const char **term, void *addr)
{
    u16 w[32]; const u16 *wt = w; dn_a2w(s, w, 32);
    NTSTATUS st = RtlIpv4StringToAddressW(w, strict, &wt, addr);
    if (term) *term = s + (wt - w);
    return st;
}
DN_EXPORT NTSTATUS RtlIpv4StringToAddressExA(const char *s, u8 strict, void *addr, u16 *port)
{ u16 w[32]; if (!s) return STATUS_INVALID_PARAMETER; dn_a2w(s, w, 32); return RtlIpv4StringToAddressExW(w, strict, addr, port); }

/* Un grupo IPv6 como lo lee strtoul: el primer caracter tiene que ser un digito hex; en base 16 admite «0x»; satura en 0x7FFFFFFF. */
static int dn_ip6_part(const u16 **s, int base, u32 *out)
{
    const u16 *p = *s;
    if (dn_hexval(*p) < 0) return 0;
    if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        if (dn_hexval(p[2]) < 0) { *out = 0; *s = p + 1; return 1; }   /* «0x» sin nada valido: se queda en el 0 */
        p += 2;
    }
    u64 v = 0; const u16 *q = p;
    for (;; ++q) { int d = dn_hexval(*q); if (d < 0 || d >= base) break; if (v < 0x100000000ull) v = v * (u64)base + (u64)d; }
    if (q == p) return 0;
    *out = v > 0x7FFFFFFF ? 0x7FFFFFFF : (u32)v;
    *s = q;
    return 1;
}
static NTSTATUS dn_ip6_parse(const u16 *s, int ex, const u16 **term, u8 *a, u32 *scope, u16 *port)
{
    int bracket = 0, has0x = 0, big = 0, nb = 0, n4 = 0, gap = -1;
    u32 v = 0, sc = 0, pt = 0; const u16 *prev;
    if (s[0] == '[') { if (!ex) goto bad; bracket = 1; s++; }
    if (s[0] == ':') { if (s[1] != ':') goto bad; s++; a[0] = a[1] = 0; }
    for (;;) {
        if (!n4 && *s == ':') {                                   /* el «::» */
            if (gap != -1) goto bad;
            s++; prev = s; gap = nb;
            if (nb == 14 || !dn_ip6_part(&s, 16, &v)) break;
            s = prev;
        } else prev = s;
        if (!n4 && nb <= (gap != -1 ? 10 : 12)) {                 /* ¿empieza un IPv4? */
            if (dn_ip6_part(&s, 10, &v) && *s == '.') n4 = 1;
            s = prev;
        }
        if (n4) {
            if (!dn_ip6_part(&s, 10, &v)) goto bad;
            if (s - prev > 3 || v > 255) big = 1;
            else {
                if (*s != '.' && (n4 < 4 || (nb < 15 && gap == -1))) goto bad;
                a[nb++] = (u8)v;
            }
            if (n4 == 4 || *s != '.') break;
            n4++;
        } else {
            if (!dn_ip6_part(&s, 16, &v)) goto bad;
            if (prev[0] == '0' && (prev[1] == 'x' || prev[1] == 'X')) {
                if (term) *term = prev + 1;                       /* Windows dice que la «x» es el terminador */
                if (nb < 14 && gap == -1) return STATUS_INVALID_PARAMETER;
                a[nb] = (u8)(v >> 8); a[nb + 1] = (u8)v; nb += 2; has0x = 1;
                goto fill;
            }
            if (*s != ':' && nb < 14 && gap == -1) goto bad;
            if (s - prev > 4) big = 1; else { a[nb] = (u8)(v >> 8); a[nb + 1] = (u8)v; }
            nb += 2;
            if (*s != ':' || (gap != -1 && s[1] == ':')) break;
        }
        if (nb == (gap != -1 ? 14 : 16)) break;
        if (big) return STATUS_INVALID_PARAMETER;
        s++;
    }
    if (term) *term = s;
    if (big) return STATUS_INVALID_PARAMETER;
fill:
    if (gap == -1) { if (nb < 16) goto bad; }
    else {
        int tail = nb - gap;
        for (int i = tail - 1; i >= 0; --i) a[16 - tail + i] = a[gap + i];
        for (int i = gap; i < 16 - tail; ++i) a[i] = 0;
    }
    if (ex) {
        if (has0x) goto bad;
        if (*s == '%') { s++; if (!dn_ip4_part(&s, 1, &sc)) goto bad; }
        if (bracket) {
            if (*s != ']') goto bad;
            s++;
            if (*s == ':') {
                s++;
                if (!dn_ip4_part(&s, 0, &pt) || !pt || pt > 0xFFFF || *s) goto bad;
                pt = ((pt >> 8) | (pt << 8)) & 0xFFFF;
            }
        }
    }
    if (!term && *s) return STATUS_INVALID_PARAMETER;
    if (scope) *scope = sc;
    if (port) *port = (u16)pt;
    return STATUS_SUCCESS;
bad:
    if (term) *term = s;
    return STATUS_INVALID_PARAMETER;
}
DN_EXPORT NTSTATUS RtlIpv6StringToAddressW(const u16 *s, const u16 **term, void *addr)
{ return dn_ip6_parse(s, 0, term, (u8 *)addr, 0, 0); }
DN_EXPORT NTSTATUS RtlIpv6StringToAddressExW(const u16 *s, void *addr, u32 *scope, u16 *port)
{ if (!s || !addr || !scope || !port) return STATUS_INVALID_PARAMETER; return dn_ip6_parse(s, 1, 0, (u8 *)addr, scope, port); }
DN_EXPORT NTSTATUS RtlIpv6StringToAddressA(const char *s, const char **term, void *addr)
{
    u16 w[128]; const u16 *wt = 0; dn_a2w(s, w, 128);
    NTSTATUS st = RtlIpv6StringToAddressW(w, &wt, addr);
    if (term && wt) *term = s + (wt - w);
    return st;
}
DN_EXPORT NTSTATUS RtlIpv6StringToAddressExA(const char *s, void *addr, u32 *scope, u16 *port)
{ u16 w[128]; if (!s) return STATUS_INVALID_PARAMETER; dn_a2w(s, w, 128); return RtlIpv6StringToAddressExW(w, addr, scope, port); }

/* ── DE DIRECCION A TEXTO ── *size es la capacidad en caracteres CON el NUL; si no alcanza: INVALID_PARAMETER y el tamaño necesario. */
static u32 dn_put_u(char *o, u32 v, int hex)
{
    char t[12]; u32 n = 0, k = 0;
    do { u32 d = hex ? v & 15 : v % 10; t[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v = hex ? v >> 4 : v / 10; } while (v);
    while (n) o[k++] = t[--n];
    return k;
}
static u32 dn_ip4_text(const u8 *a, u16 port, char *o)
{
    u32 n = 0;
    for (int i = 0; i < 4; ++i) { if (i) o[n++] = '.'; n += dn_put_u(o + n, a[i], 0); }
    if (port) { o[n++] = ':'; n += dn_put_u(o + n, (u32)((port >> 8) | ((port & 0xFF) << 8)), 0); }
    o[n] = 0;
    return n;
}
DN_EXPORT NTSTATUS RtlIpv4AddressToStringExA(const void *a, u16 port, char *buf, u32 *size)
{
    char t[32]; if (!a || !buf || !size) return STATUS_INVALID_PARAMETER;
    u32 n = dn_ip4_text((const u8 *)a, port, t);
    if (*size > n) { *size = n + 1; for (u32 i = 0; i <= n; ++i) buf[i] = t[i]; return STATUS_SUCCESS; }
    *size = n + 1; return STATUS_INVALID_PARAMETER;
}
DN_EXPORT NTSTATUS RtlIpv4AddressToStringExW(const void *a, u16 port, u16 *buf, u32 *size)
{
    char t[32]; if (!a || !buf || !size) return STATUS_INVALID_PARAMETER;
    u32 n = dn_ip4_text((const u8 *)a, port, t);
    if (*size > n) { *size = n + 1; for (u32 i = 0; i <= n; ++i) buf[i] = (u8)t[i]; return STATUS_SUCCESS; }
    *size = n + 1; return STATUS_INVALID_PARAMETER;
}
DN_EXPORT char *RtlIpv4AddressToStringA(const void *a, char *buf) { u32 sz = 16; if (RtlIpv4AddressToStringExA(a, 0, buf, &sz)) sz = 0; return buf + sz - 1; }
DN_EXPORT u16 *RtlIpv4AddressToStringW(const void *a, u16 *buf) { u32 sz = 16; if (RtlIpv4AddressToStringExW(a, 0, buf, &sz)) sz = 0; return buf + sz - 1; }
/* ¿Se escribe con un IPv4 al final?  Los mapeados (::ffff:a.b.c.d), los compatibles (::a.b.c.d salvo los dos ultimos bytes solos),
 * los traducidos (::ffff:0:a.b.c.d) e ISATAP (…:0:5efe:a.b.c.d / …:200:5efe:…). */
static int dn_ip6_has_v4(const u8 *a)
{
    u16 w[8]; for (int i = 0; i < 8; ++i) w[i] = (u16)(a[2 * i] << 8 | a[2 * i + 1]);
    if (w[5] == 0x5efe && (w[4] & ~0x0200) == 0) return 1;
    if (w[0] || w[1] || w[2] || w[3]) return 0;
    if (w[4] != 0 && w[4] != 0xffff) return 0;
    if (w[4] == 0 && w[5] != 0 && w[5] != 0xffff) return 0;
    if (w[4] == 0xffff && w[5] != 0) return 0;
    if (w[6] == 0) return 0;
    return 1;
}
static u32 dn_ip6_text(const u8 *a, u32 scope, u16 port, char *o)
{
    u16 w[8]; for (int i = 0; i < 8; ++i) w[i] = (u16)(a[2 * i] << 8 | a[2 * i + 1]);
    int end = dn_ip6_has_v4(a) ? 6 : 8, gap = -1, glen = 1;
    for (int i = 0; i < end; ++i) {                               /* la corrida de ceros MAS LARGA (de 2 o mas), la primera si empatan */
        int len = 0; while (i < end && !w[i]) { ++i; ++len; }
        if (len > glen) { gap = i - len; glen = len; }
    }
    u32 n = 0;
    if (port) o[n++] = '[';
    for (int i = 0; i < end; ) {
        if (i == gap) { o[n++] = ':'; i += glen; if (i == end) o[n++] = ':'; continue; }
        if (i > 0) o[n++] = ':';
        n += dn_put_u(o + n, w[i], 1);
        i++;
    }
    if (end == 6) { if (o[n - 1] != ':') o[n++] = ':'; n += dn_ip4_text(a + 12, 0, o + n); }
    if (scope) { o[n++] = '%'; n += dn_put_u(o + n, scope, 0); }
    if (port) { o[n++] = ']'; o[n++] = ':'; n += dn_put_u(o + n, (u32)((port >> 8) | ((port & 0xFF) << 8)), 0); }
    o[n] = 0;
    return n;
}
DN_EXPORT NTSTATUS RtlIpv6AddressToStringExA(const void *a, u32 scope, u16 port, char *buf, u32 *size)
{
    char t[72]; if (!a || !buf || !size) return STATUS_INVALID_PARAMETER;
    u32 need = dn_ip6_text((const u8 *)a, scope, port, t) + 1;
    NTSTATUS st = STATUS_INVALID_PARAMETER;
    if (*size >= need) { for (u32 i = 0; i < need; ++i) buf[i] = t[i]; st = STATUS_SUCCESS; }
    *size = need;
    return st;
}
DN_EXPORT NTSTATUS RtlIpv6AddressToStringExW(const void *a, u32 scope, u16 port, u16 *buf, u32 *size)
{
    char t[72]; if (!a || !buf || !size) return STATUS_INVALID_PARAMETER;
    u32 need = dn_ip6_text((const u8 *)a, scope, port, t) + 1;
    NTSTATUS st = STATUS_INVALID_PARAMETER;
    if (*size >= need) { for (u32 i = 0; i < need; ++i) buf[i] = (u8)t[i]; st = STATUS_SUCCESS; }
    *size = need;
    return st;
}
DN_EXPORT char *RtlIpv6AddressToStringA(const void *a, char *buf)
{ u32 sz = 46; if (!a || !buf) return buf - 1; buf[45] = 0; RtlIpv6AddressToStringExA(a, 0, 0, buf, &sz); return buf + sz - 1; }
DN_EXPORT u16 *RtlIpv6AddressToStringW(const void *a, u16 *buf)
{ u32 sz = 46; if (!a || !buf) return buf; buf[45] = 0; if (RtlIpv6AddressToStringExW(a, 0, 0, buf, &sz)) return buf; return buf + sz - 1; }

/* ══ lote 5 · LZNT1 · RtlCompressBuffer, RtlDecompressBuffer/Fragment, RtlGetCompressionWorkSpaceSize ══════════════════════════════
 * El formato de NTFS: fragmentos de hasta 4 KiB con cabecera de 16 bits (bit 15 = comprimido, bits 12-14 = firma 3, bits 0-11 = largo
 * de los datos - 1).  Dentro de un fragmento comprimido, grupos de 8 fichas con un byte de banderas: 0 = un literal, 1 = una
 * referencia hacia atras de 16 bits cuyo reparto desplazamiento/largo depende de CUANTO va escrito del fragmento (12/4 al principio,
 * hasta 4/12).  Implementacion propia: el compresor busca la coincidencia mas larga (codicioso) y, si comprimir no achica, guarda el
 * fragmento crudo — que es lo que hace NT. */
#define DN_LZ_FMT_MASK 0x00FF
#define STATUS_UNSUPPORTED_COMPRESSION_ ((NTSTATUS)0xC000025Fu)
#define STATUS_BAD_COMPRESSION_BUFFER_  ((NTSTATUS)0xC0000242u)
static NTSTATUS dn_lz_format(u16 fmt)
{
    switch (fmt & DN_LZ_FMT_MASK) {
    case 2: return STATUS_SUCCESS;                                 /* COMPRESSION_FORMAT_LZNT1 */
    case 0: case 1: return STATUS_INVALID_PARAMETER;               /* NONE, DEFAULT */
    default: return STATUS_UNSUPPORTED_COMPRESSION_;
    }
}
DN_EXPORT NTSTATUS RtlGetCompressionWorkSpaceSize(u16 fmt, u32 *cws, u32 *dws)
{
    NTSTATUS st = dn_lz_format(fmt); if (st) return st;
    if (cws) *cws = 0x1000 * 2;                                    /* la tabla del buscador de NT; aca alcanza con que no sea 0 */
    if (dws) *dws = 0x1000;
    return STATUS_SUCCESS;
}
static u32 dn_lz_dispbits(u32 pos) { u32 db = 12; while (db > 4 && !((1u << (db - 1)) < pos)) --db; return db; }
/* Comprime UN fragmento (n <= 4096) en `out`; devuelve el largo de los datos o 0 si no achica (o no entra). */
static u32 dn_lz_chunk(const u8 *src, u32 n, u8 *out, u32 cap, int force)
{
    u32 pos = 0, o = 0;
    while (pos < n) {
        if (o + 1 > cap) return 0;
        u32 fo = o++; u8 flags = 0;
        for (int bit = 0; bit < 8 && pos < n; ++bit) {
            u32 db = dn_lz_dispbits(pos), lb = 16 - db, maxlen = (1u << lb) + 2, maxdisp = 1u << db;
            u32 best = 0, bestd = 0, from = pos > maxdisp ? pos - maxdisp : 0;
            for (u32 j = from; j < pos; ++j) {
                u32 l = 0; while (l < maxlen && pos + l < n && src[j + l] == src[pos + l]) ++l;
                if (l > best) { best = l; bestd = pos - j; if (l == maxlen) break; }
            }
            if (best >= 3) {
                if (o + 2 > cap) return 0;
                u16 code = (u16)(((bestd - 1) << lb) | (best - 3));
                out[o++] = (u8)code; out[o++] = (u8)(code >> 8);
                flags |= (u8)(1u << bit); pos += best;
            } else {
                if (o + 1 > cap) return 0;
                out[o++] = src[pos++];
            }
        }
        out[fo] = flags;
    }
    return (o < n || force) ? o : 0;
}
DN_EXPORT NTSTATUS RtlCompressBuffer(u16 fmt, const u8 *src, u32 n, u8 *dst, u32 cap, u32 chunk, u32 *final, void *ws)
{
    (void)chunk; (void)ws;
    NTSTATUS st = dn_lz_format(fmt); if (st) return st;
    u32 si = 0, di = 0;
    while (si < n) {
        u32 b = n - si < 0x1000 ? n - si : 0x1000;
        if (di + 2 > cap) return STATUS_BUFFER_TOO_SMALL;
        /* un fragmento crudo tiene que medir 4 KiB (RtlDecompressFragment rechaza uno corto): el corto va comprimido aunque crezca */
        u32 c = dn_lz_chunk(src + si, b, dst + di + 2, cap - di - 2, b < 0x1000);
        if (c) { u16 h = (u16)(0xB000 | (c - 1)); dst[di] = (u8)h; dst[di + 1] = (u8)(h >> 8); di += 2 + c; }
        else {
            if (di + 2 + b > cap) return STATUS_BUFFER_TOO_SMALL;
            u16 h = (u16)(0x3000 | (b - 1)); dst[di] = (u8)h; dst[di + 1] = (u8)(h >> 8);
            for (u32 i = 0; i < b; ++i) dst[di + 2 + i] = src[si + i];
            di += 2 + b;
        }
        si += b;
    }
    if (final) *final = di;
    return STATUS_SUCCESS;
}
/* Descomprime UN fragmento comprimido · 0 si los datos estan rotos (una referencia antes del principio, un codigo cortado). */
static u8 *dn_lz_unchunk(u8 *dst, u32 dcap, const u8 *src, u32 n)
{
    const u8 *s = src, *se = src + n; u8 *d = dst, *de = dst + dcap;
    while (s < se && d < de) {
        u16 flags = (u16)(0x8000 | *s++);
        while ((flags & 0xFF00) && s < se) {
            if (flags & 1) {
                if (s + 2 > se) return 0;
                u16 code = (u16)(s[0] | (s[1] << 8)); s += 2;
                u32 db = dn_lz_dispbits((u32)(d - dst)), lb = 16 - db;
                u32 len = (code & ((1u << lb) - 1)) + 3, disp = (u32)(code >> lb) + 1;
                if ((u64)(d - dst) < disp) return 0;
                while (len--) { if (d >= de) return d; *d = *(d - disp); d++; }
            } else {
                if (d >= de) return d;
                *d++ = *s++;
            }
            flags >>= 1;
        }
    }
    return d;
}
static u16 dn_lz_hdr(const u8 *p) { return (u16)(p[0] | (p[1] << 8)); }
/* `frag` = la llamada es RtlDecompressFragment.  Dos conductas de Windows que el oraculo marca (y Wine no tiene):
 *   · en modo fragmento, un fragmento SIN comprimir mas corto que 4 KiB es un buffer roto;
 *   · el fragmento que el desplazamiento corta se ve RELLENO con ceros hasta 4 KiB: si el desplazamiento cae en el relleno, lo que sale
 *     son ceros (offset 4095 → 1 cero; un fragmento vacio con offset 1 → 4095 ceros). */
static NTSTATUS dn_lz_decompress(u16 fmt, u8 *dst, u32 dcap, const u8 *src, u32 n, u32 offset, u32 *final, u8 *ws, int frag)
{
    NTSTATUS st = dn_lz_format(fmt); if (st) return st;
    const u8 *s = src, *se = src + n; u8 *d = dst, *de = dst + dcap;
    if (s + 2 > se) return STATUS_BAD_COMPRESSION_BUFFER_;
    while (offset >= 0x1000 && s + 2 <= se) {                     /* los fragmentos enteros que quedan antes del desplazamiento */
        u16 h = dn_lz_hdr(s); s += 2;
        if (!h) goto out;
        u32 cs = (h & 0xFFFu) + 1;
        if (s + cs > se) return STATUS_BAD_COMPRESSION_BUFFER_;
        s += cs; offset -= 0x1000;
    }
    if (offset && s + 2 <= se) {                                   /* el fragmento que el desplazamiento corta por la mitad */
        u16 h = dn_lz_hdr(s); s += 2;
        if (!h) goto out;
        u32 cs = (h & 0xFFFu) + 1;
        if (s + cs > se) return STATUS_BAD_COMPRESSION_BUFFER_;
        if (d >= de) goto out;
        if (h & 0x8000) {
            if (!ws) return STATUS_ACCESS_VIOLATION;
            u8 *e = dn_lz_unchunk(ws, 0x1000, s, cs);
            if (!e) return STATUS_BAD_COMPRESSION_BUFFER_;
            u32 got = (u32)(e - ws);
            if (got > offset) { u32 b = got - offset; if (b > (u32)(de - d)) b = (u32)(de - d); for (u32 i = 0; i < b; ++i) d[i] = ws[offset + i]; d += b; }
            else if (frag && got < offset) { u32 b = 0x1000 - offset;   /* justo al final: nada; MAS ALLA: el relleno */ if (b > (u32)(de - d)) b = (u32)(de - d); for (u32 i = 0; i < b; ++i) d[i] = 0; d += b; }
        } else if (frag && cs != 0x1000) {
            return STATUS_BAD_COMPRESSION_BUFFER_;
        } else if (cs > offset) {
            u32 b = cs - offset; if (b > (u32)(de - d)) b = (u32)(de - d);
            for (u32 i = 0; i < b; ++i) d[i] = s[offset + i];
            d += b;
        }
        s += cs;
    }
    while (s + 2 <= se) {
        u16 h = dn_lz_hdr(s); s += 2;
        if (!h) goto out;
        u32 cs = (h & 0xFFFu) + 1;
        if (s + cs > se) return STATUS_BAD_COMPRESSION_BUFFER_;
        u32 pad = (u32)((d - dst) + offset) & 0xFFF;               /* un fragmento anterior corto se completa con ceros hasta 4 KiB */
        if (pad) { pad = 0x1000 - pad; if (d + pad >= de) goto out; for (u32 i = 0; i < pad; ++i) d[i] = 0; d += pad; }
        if (d >= de) goto out;
        if (h & 0x8000) { d = dn_lz_unchunk(d, (u32)(de - d), s, cs); if (!d) return STATUS_BAD_COMPRESSION_BUFFER_; }
        else if (frag && cs != 0x1000) return STATUS_BAD_COMPRESSION_BUFFER_;
        else { u32 b = cs < (u32)(de - d) ? cs : (u32)(de - d); for (u32 i = 0; i < b; ++i) d[i] = s[i]; d += b; }
        s += cs;
    }
out:
    if (final) *final = (u32)(d - dst);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlDecompressFragment(u16 fmt, u8 *dst, u32 dcap, const u8 *src, u32 n, u32 offset, u32 *final, u8 *ws)
{ return dn_lz_decompress(fmt, dst, dcap, src, n, offset, final, ws, 1); }
DN_EXPORT NTSTATUS RtlDecompressBuffer(u16 fmt, u8 *dst, u32 dcap, const u8 *src, u32 n, u32 *final)
{ return dn_lz_decompress(fmt, dst, dcap, src, n, 0, final, 0, 0); }

/* ══ lote 6 · DbgPrint ══════════════════════════════════════════════════════════════════════════
 * DbgPrint: en Windows envuelve un RaiseException(DBG_PRINTEXCEPTION_C, {largo+1, texto}) en su PROPIO __try/__except, y solo si hay
 * un depurador (PEB->BeingDebugged).  Por eso los unicos que la ven son los manejadores VECTORIALES —corren antes que cualquier marco—
 * y la excepcion nunca llega a los marcos del programa: el __except de DbgPrint esta mas cerca.  Aca se despacha SOLO por la cadena
 * VEH, que es exactamente eso.  DbgPrintEx filtra por nivel: un nivel <= 31 es 1<<nivel, si no ya es una mascara; el filtro por
 * defecto deja pasar solo ERROR (bit 0) (rtl.c:3466-3536). */
#define DN_DBG_PRINTEXCEPTION_C 0x40010006u
__attribute__((ms_abi)) void RtlCaptureContext(u8 *ctx);
static NTSTATUS dn_dbg_emit(const char *prefix, u32 level, const char *fmt, __builtin_ms_va_list ap)
{
    u32 mask = level <= 31 ? (1u << level) : level;
    if (!(mask & 1)) return STATUS_SUCCESS;
    char buf[512]; u64 n = 0;
    if (prefix) while (prefix[n] && n < sizeof(buf) - 1) { buf[n] = prefix[n]; ++n; }
    dn_out o = { buf + n, sizeof(buf) - n, 0, 0 };
    u64 m = dn_vfmt(&o, fmt, 0, ap);
    n += m < sizeof(buf) - n - 1 ? m : sizeof(buf) - n - 1;
    buf[n] = 0;
    u8 *peb = dn_peb();
    if (!peb || !peb[2]) return STATUS_SUCCESS;                   /* sin depurador: nadie lo ve */
    DN_EXC_REC rec; u8 *rb = (u8 *)&rec; for (u64 i = 0; i < sizeof(rec); ++i) rb[i] = 0;
    rec.code = DN_DBG_PRINTEXCEPTION_C; rec.nparams = 2; rec.info[0] = n + 1; rec.info[1] = (u64)buf;
    rec.address = (void *)&dn_dbg_emit;
    static __attribute__((aligned(16))) u8 ctx[1232];
    RtlCaptureContext(ctx);
    (void)dn_dispatch_vectored(&rec, ctx);                        /* lo que devuelvan, el __except de DbgPrint lo termina */
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS DbgPrint(const char *fmt, ...)
{ __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt); NTSTATUS s = dn_dbg_emit(0, 0, fmt, ap); __builtin_ms_va_end(ap); return s; }
DN_EXPORT NTSTATUS DbgPrintEx(u32 id, u32 level, const char *fmt, ...)
{ (void)id; __builtin_ms_va_list ap; __builtin_ms_va_start(ap, fmt); NTSTATUS s = dn_dbg_emit(0, level, fmt, ap); __builtin_ms_va_end(ap); return s; }
DN_EXPORT NTSTATUS vDbgPrintEx(u32 id, u32 level, const char *fmt, __builtin_ms_va_list ap) { (void)id; return dn_dbg_emit(0, level, fmt, ap); }
DN_EXPORT NTSTATUS vDbgPrintExWithPrefix(const char *prefix, u32 id, u32 level, const char *fmt, __builtin_ms_va_list ap)
{ (void)id; return dn_dbg_emit(prefix, level, fmt, ap); }


/* ══ lote 7 · lo que kernel32 REENVIA a ntdll ══════════════════════════════════════════════════════════════════════════════════
 * No aparecian como importaciones faltantes porque kernel32 no las importa: las reenvia (EncodePointer → ntdll.RtlEncodePointer,
 * InitializeSListHead, SetLastError → RtlRestoreLastWin32Error, MD5Init…).  Un programa que llama a kernel32 terminaba en el stub. */

/* ── PUNTEROS CODIFICADOS ── XOR con una galleta del proceso y rotacion por sus 6 bits bajos (la forma de NT).  La galleta sale una vez
 * del contador de ciclos: impredecible para el programa, constante durante el proceso. */
static u64 dn_ptr_cookie;
static u64 dn_cookie(void)
{
    if (!dn_ptr_cookie) { u32 lo, hi; __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi)); dn_ptr_cookie = (((u64)hi << 32) | lo) * 0x9E3779B97F4A7C15ull | 1; }
    return dn_ptr_cookie;
}
static u64 dn_ror(u64 v, u32 n) { n &= 63; return n ? (v >> n) | (v << (64 - n)) : v; }
DN_EXPORT void *RtlEncodePointer(void *p) { u64 c = dn_cookie(); return (void *)dn_ror((u64)p ^ c, (u32)(c & 63)); }
DN_EXPORT void *RtlDecodePointer(void *p) { u64 c = dn_cookie(); return (void *)(dn_ror((u64)p, 64 - (u32)(c & 63)) ^ c); }
static const u64 dn_sys_cookie = 0x5A3C96E1D2B4F087ull;
DN_EXPORT void *RtlEncodeSystemPointer(void *p) { return (void *)((u64)p ^ dn_sys_cookie); }
DN_EXPORT void *RtlDecodeSystemPointer(void *p) { return (void *)((u64)p ^ dn_sys_cookie); }

/* ── LAS LISTAS ENLAZADAS ATOMICAS (SList) · SLIST_HEADER de x64 (16 B): Depth (16 bits) y Sequence (48) en la primera palabra, el
 * siguiente puntero (>> 4) en la segunda.  Un candado propio en vez de cmpxchg16b: lo observable (profundidad, orden LIFO, el
 * puntero que devuelve cada operacion) es el mismo. */
typedef struct { u64 align, region; } DN_SLIST;
static volatile u32 dn_slist_lock;
static void dn_sl_lock(void) { while (__atomic_exchange_n(&dn_slist_lock, 1, __ATOMIC_ACQUIRE)) dn_yield(); }
static void dn_sl_unlock(void) { __atomic_store_n(&dn_slist_lock, 0, __ATOMIC_RELEASE); }
static void dn_sl_set(DN_SLIST *h, void *first, u64 depth)
{ u64 seq = (h->align >> 16) + 1; h->align = (seq << 16) | (depth & 0xFFFF); h->region = (u64)first & ~0xFull; }
DN_EXPORT void RtlInitializeSListHead(DN_SLIST *h) { h->align = 0; h->region = 0; }
DN_EXPORT u16 RtlQueryDepthSList(DN_SLIST *h) { return (u16)h->align; }
DN_EXPORT void *RtlInterlockedPushEntrySList(DN_SLIST *h, void **e)
{
    dn_sl_lock();
    void *old = (void *)(h->region & ~0xFull);
    *e = old; dn_sl_set(h, e, (h->align & 0xFFFF) + 1);
    dn_sl_unlock();
    return old;
}
DN_EXPORT void *RtlInterlockedPopEntrySList(DN_SLIST *h)
{
    dn_sl_lock();
    void **e = (void **)(h->region & ~0xFull);
    if (e) dn_sl_set(h, *e, (h->align & 0xFFFF) - 1);
    dn_sl_unlock();
    return e;
}
DN_EXPORT void *RtlInterlockedFlushSList(DN_SLIST *h)
{
    dn_sl_lock();
    void *e = (void *)(h->region & ~0xFull);
    if (e) dn_sl_set(h, 0, 0);
    dn_sl_unlock();
    return e;
}
DN_EXPORT void *RtlInterlockedPushListSListEx(DN_SLIST *h, void **first, void **last, u32 count)
{
    dn_sl_lock();
    void *old = (void *)(h->region & ~0xFull);
    *last = old; dn_sl_set(h, first, (h->align & 0xFFFF) + count);
    dn_sl_unlock();
    return old;
}
DN_EXPORT void *RtlInterlockedPushListSList(DN_SLIST *h, void **first, void **last, u32 count)
{ return RtlInterlockedPushListSListEx(h, first, last, count); }

/* SetLastError de kernel32 ES este reenvio (Windows 10 en adelante) */
DN_EXPORT void RtlRestoreLastWin32Error(u32 err) { RtlSetLastWin32Error(err); }
/* PROCESSOR_NUMBER { WORD Group; BYTE Number; BYTE Reserved } · un grupo; el procesador que corre (daVE: el 0) */
DN_EXPORT void RtlGetCurrentProcessorNumberEx(u8 *pn) { pn[0] = pn[1] = pn[2] = pn[3] = 0; }
DN_EXPORT u32 RtlGetCurrentProcessorNumber(void) { return 0; }
DN_EXPORT void RtlCopyMemoryNonTemporal(void *d, const void *s, u64 n) { u8 *x = (u8 *)d; const u8 *y = (const u8 *)s; if (x < y) for (u64 i = 0; i < n; ++i) x[i] = y[i]; else for (u64 i = n; i; --i) x[i - 1] = y[i - 1]; }
/* Los manejadores de CONTINUACION (corren despues de los marcos, cuando alguien decidio seguir) · se registran y se quitan; el
 * despachador de daVE todavia no los llama — DIVERGENCIA ANOTADA. */
static void *dn_vch[16]; static u32 dn_vch_n;
DN_EXPORT void *RtlAddVectoredContinueHandler(u32 first, void *h)
{ (void)first; if (!h || dn_vch_n >= 16) return 0; dn_vch[dn_vch_n++] = h; return h; }
DN_EXPORT u32 RtlRemoveVectoredContinueHandler(void *h)
{ for (u32 i = 0; i < dn_vch_n; ++i) if (dn_vch[i] == h) { dn_vch[i] = dn_vch[--dn_vch_n]; return 1; } return 0; }

/* ── ETW · nadie escucha: registrar da un handle y EXITO, escribir no hace nada y devuelve ERROR_SUCCESS — que es lo que ve un programa
 * en una maquina sin sesion de trazado activa para su proveedor.  (EventWrite fallando haria que el programa crea que algo se rompio.) */
static u64 dn_etw_next = 0x10000;
DN_EXPORT u32 EtwEventRegister(const void *guid, void *cb, void *ctx, u64 *handle) { (void)guid; (void)cb; (void)ctx; if (handle) *handle = ++dn_etw_next; return 0; }
DN_EXPORT u32 EtwEventUnregister(u64 h) { (void)h; return 0; }
DN_EXPORT u32 EtwEventWrite(u64 h, const void *d, u32 n, void *data) { (void)h; (void)d; (void)n; (void)data; return 0; }
DN_EXPORT u32 EtwEventWriteTransfer(u64 h, const void *d, const void *a, const void *r, u32 n, void *data) { (void)h; (void)d; (void)a; (void)r; (void)n; (void)data; return 0; }
DN_EXPORT u32 EtwEventWriteString(u64 h, u8 level, u64 kw, const u16 *s) { (void)h; (void)level; (void)kw; (void)s; return 0; }
DN_EXPORT u32 EtwEventSetInformation(u64 h, u32 cls, void *info, u32 len) { (void)h; (void)cls; (void)info; (void)len; return 0; }
DN_EXPORT u32 EtwEventActivityIdControl(u32 code, void *guid) { if (guid && code == 3) { u8 *g = (u8 *)guid; for (int i = 0; i < 16; ++i) g[i] = (u8)(dn_cookie() >> (i % 8 * 8)); } return 0; }
DN_EXPORT u32 EtwRegisterTraceGuidsW(void *cb, void *ctx, const void *g, u32 n, void *reg, const u16 *mof, const u16 *res, u64 *handle)
{ (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)mof; (void)res; if (handle) *handle = ++dn_etw_next; return 0; }
DN_EXPORT u32 EtwRegisterTraceGuidsA(void *cb, void *ctx, const void *g, u32 n, void *reg, const char *mof, const char *res, u64 *handle)
{ (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)mof; (void)res; if (handle) *handle = ++dn_etw_next; return 0; }
DN_EXPORT u32 EtwUnregisterTraceGuids(u64 h) { (void)h; return 0; }
DN_EXPORT u64 EtwGetTraceLoggerHandle(void *p) { (void)p; RtlSetLastWin32Error(87); return (u64)-1; }   /* sin sesion: INVALID_HANDLE */
DN_EXPORT u32 EtwGetTraceEnableFlags(u64 h) { (void)h; return 0; }
DN_EXPORT u8 EtwGetTraceEnableLevel(u64 h) { (void)h; return 0; }
DN_EXPORT u32 EtwLogTraceEvent(u64 h, void *ev) { (void)h; (void)ev; return 6; }   /* ERROR_INVALID_HANDLE: no hay sesion */
DN_EXPORT u32 EtwTraceMessage(u64 h, u32 flags, const void *g, u16 n, ...) { (void)h; (void)flags; (void)g; (void)n; return 0; }
DN_EXPORT u32 EtwTraceMessageVa(u64 h, u32 flags, const void *g, u16 n, void *ap) { (void)h; (void)flags; (void)g; (void)n; (void)ap; return 0; }

/* ── LOS HASH DE ntdll · MD4, MD5 y SHA-1, con los contextos que el llamador aloja (y lee):
 *   MD4_CTX { buf[4]; i[2]; in[64]; digest[16] } · MD5_CTX { i[2]; buf[4]; in[64]; digest[16] } (al reves que MD4)
 *   SHA_CTX { Unknown[6]; State[5]; Count[2] (alto, bajo · en bytes); Buffer[64] } y A_SHAFinal deja 5 DWORD big-endian. */
static u32 dn_rol(u32 v, int n) { return (v << n) | (v >> (32 - n)); }
static void dn_md4_block(u32 *st, const u8 *b)
{
    u32 x[16]; for (int i = 0; i < 16; ++i) x[i] = (u32)b[4*i] | (u32)b[4*i+1] << 8 | (u32)b[4*i+2] << 16 | (u32)b[4*i+3] << 24;
    u32 a = st[0], bb = st[1], c = st[2], d = st[3];
    static const u8 r1[4] = { 3, 7, 11, 19 }, r2[4] = { 3, 5, 9, 13 }, r3[4] = { 3, 9, 11, 15 }, o3[16] = { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };
    for (int i = 0; i < 16; ++i) { u32 f = (bb & c) | (~bb & d); u32 t = dn_rol(a + f + x[i], r1[i & 3]); a = d; d = c; c = bb; bb = t; }
    for (int i = 0; i < 16; ++i) { int k = (i % 4) * 4 + i / 4; u32 g = (bb & c) | (bb & d) | (c & d); u32 t = dn_rol(a + g + x[k] + 0x5A827999u, r2[i & 3]); a = d; d = c; c = bb; bb = t; }
    for (int i = 0; i < 16; ++i) { u32 h = bb ^ c ^ d; u32 t = dn_rol(a + h + x[o3[i]] + 0x6ED9EBA1u, r3[i & 3]); a = d; d = c; c = bb; bb = t; }
    st[0] += a; st[1] += bb; st[2] += c; st[3] += d;
}
static const u32 dn_md5_k[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
    0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
    0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
    0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
static const u8 dn_md5_r[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
static void dn_md5_block(u32 *st, const u8 *b)
{
    u32 x[16]; for (int i = 0; i < 16; ++i) x[i] = (u32)b[4*i] | (u32)b[4*i+1] << 8 | (u32)b[4*i+2] << 16 | (u32)b[4*i+3] << 24;
    u32 a = st[0], bb = st[1], c = st[2], d = st[3];
    for (int i = 0; i < 64; ++i) {
        u32 f; int g;
        if (i < 16) { f = (bb & c) | (~bb & d); g = i; } else if (i < 32) { f = (d & bb) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = bb ^ c ^ d; g = (3 * i + 5) % 16; } else { f = c ^ (bb | ~d); g = (7 * i) % 16; }
        u32 t = d; d = c; c = bb; bb = bb + dn_rol(a + f + dn_md5_k[i] + x[g], dn_md5_r[(i / 16) * 4 + i % 4]); a = t;
    }
    st[0] += a; st[1] += bb; st[2] += c; st[3] += d;
}
typedef struct { u32 buf[4], i[2]; u8 in[64], digest[16]; } DN_MD4_CTX;
typedef struct { u32 i[2], buf[4]; u8 in[64], digest[16]; } DN_MD5_CTX;
static void dn_md_init(u32 *buf, u32 *cnt) { buf[0] = 0x67452301; buf[1] = 0xefcdab89; buf[2] = 0x98badcfe; buf[3] = 0x10325476; cnt[0] = cnt[1] = 0; }
static void dn_md_update(u32 *buf, u32 *cnt, u8 *in, const u8 *p, u32 n, void (*blk)(u32 *, const u8 *))
{
    u32 have = (cnt[0] >> 3) & 63;
    u32 lo = cnt[0] + (n << 3); if (lo < cnt[0]) cnt[1]++; cnt[0] = lo; cnt[1] += n >> 29;
    while (n) { u32 k = 64 - have < n ? 64 - have : n; for (u32 i = 0; i < k; ++i) in[have + i] = p[i]; have += k; p += k; n -= k; if (have == 64) { blk(buf, in); have = 0; } }
}
static void dn_md_final(u32 *buf, u32 *cnt, u8 *in, u8 *digest, void (*blk)(u32 *, const u8 *))
{
    u8 len[8]; for (int i = 0; i < 4; ++i) { len[i] = (u8)(cnt[0] >> (8 * i)); len[4 + i] = (u8)(cnt[1] >> (8 * i)); }
    static const u8 pad[64] = { 0x80 };
    u32 have = (cnt[0] >> 3) & 63, padn = have < 56 ? 56 - have : 120 - have;
    dn_md_update(buf, cnt, in, pad, padn, blk);
    dn_md_update(buf, cnt, in, len, 8, blk);
    for (int i = 0; i < 16; ++i) digest[i] = (u8)(buf[i / 4] >> (8 * (i % 4)));
}
DN_EXPORT void MD4Init(DN_MD4_CTX *c) { dn_md_init(c->buf, c->i); }
DN_EXPORT void MD4Update(DN_MD4_CTX *c, const u8 *p, u32 n) { dn_md_update(c->buf, c->i, c->in, p, n, dn_md4_block); }
DN_EXPORT void MD4Final(DN_MD4_CTX *c) { dn_md_final(c->buf, c->i, c->in, c->digest, dn_md4_block); }
DN_EXPORT void MD5Init(DN_MD5_CTX *c) { dn_md_init(c->buf, c->i); }
DN_EXPORT void MD5Update(DN_MD5_CTX *c, const u8 *p, u32 n) { dn_md_update(c->buf, c->i, c->in, p, n, dn_md5_block); }
DN_EXPORT void MD5Final(DN_MD5_CTX *c) { dn_md_final(c->buf, c->i, c->in, c->digest, dn_md5_block); }
typedef struct { u32 Unknown[6], State[5], Count[2]; u8 Buffer[64]; } DN_SHA_CTX;
static void dn_sha1_block(u32 *h, const u8 *b)
{
    u32 w[80]; for (int i = 0; i < 16; ++i) w[i] = (u32)b[4*i] << 24 | (u32)b[4*i+1] << 16 | (u32)b[4*i+2] << 8 | b[4*i+3];
    for (int i = 16; i < 80; ++i) w[i] = dn_rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    u32 a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
        u32 f, k;
        if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; } else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; } else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
        u32 t = dn_rol(a, 5) + f + e + k + w[i]; e = d; d = c; c = dn_rol(bb, 30); bb = a; a = t;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
}
DN_EXPORT void A_SHAInit(DN_SHA_CTX *c)
{ c->State[0] = 0x67452301; c->State[1] = 0xEFCDAB89; c->State[2] = 0x98BADCFE; c->State[3] = 0x10325476; c->State[4] = 0xC3D2E1F0; c->Count[0] = c->Count[1] = 0; }
DN_EXPORT void A_SHAUpdate(DN_SHA_CTX *c, const u8 *p, u32 n)
{
    u32 have = c->Count[1] & 63;
    u32 lo = c->Count[1] + n; if (lo < c->Count[1]) c->Count[0]++; c->Count[1] = lo;
    while (n) { u32 k = 64 - have < n ? 64 - have : n; for (u32 i = 0; i < k; ++i) c->Buffer[have + i] = p[i]; have += k; p += k; n -= k; if (have == 64) { dn_sha1_block(c->State, c->Buffer); have = 0; } }
}
DN_EXPORT void A_SHAFinal(DN_SHA_CTX *c, u32 *out)
{
    u32 hi = (c->Count[0] << 3) | (c->Count[1] >> 29), lo = c->Count[1] << 3;
    u32 have = c->Count[1] & 63, padn = have < 56 ? 56 - have : 120 - have;
    static const u8 pad[64] = { 0x80 };
    u8 len[8] = { (u8)(hi >> 24), (u8)(hi >> 16), (u8)(hi >> 8), (u8)hi, (u8)(lo >> 24), (u8)(lo >> 16), (u8)(lo >> 8), (u8)lo };
    A_SHAUpdate(c, pad, padn); A_SHAUpdate(c, len, 8);
    for (int i = 0; i < 5; ++i) out[i] = __builtin_bswap32(c->State[i]);
    A_SHAInit(c);
}

/* ── LA MAQUINA · WoW64 y el producto ── un proceso de 64 bits nativo: «no es WoW64» (IMAGE_FILE_MACHINE_UNKNOWN) sobre AMD64.
 * El producto MEDIDO en la instalacion de la persona (SOFTWARE\...\CurrentVersion\EditionID = Professional) → PRODUCT_PROFESSIONAL. */
DN_EXPORT NTSTATUS RtlWow64GetProcessMachines(void *proc, u16 *current, u16 *native)
{ (void)proc; if (current) *current = 0; if (native) *native = 0x8664; return STATUS_SUCCESS; }
DN_EXPORT u8 RtlGetProductInfo(u32 major, u32 minor, u32 spmaj, u32 spmin, u32 *type)
{ (void)major; (void)minor; (void)spmaj; (void)spmin; if (!type) return 0; *type = 0x30; return 1; }

/* ══ lote 8 · setjmp/longjmp, __chkstk, DbgBreakPoint (ensamblador) y _local_unwind ════════════════════════════════════════════
 * msvcrt importa _setjmp/_setjmpex/longjmp de ntdll: un programa C que los usara caia en el stub (setjmp devolvia 0xC0000002, que el
 * programa lee como «volvi de un longjmp»).  _JUMP_BUFFER de x64: Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12..R15, Rip (+0x00..+0x50),
 * MxCsr (+0x58), FpCsr (+0x5C), Xmm6..Xmm15 (+0x60, 16 c/u).  longjmp(buf, 0) devuelve 1.
 * DIVERGENCIA ANOTADA: con Frame != 0 (_setjmpex) Windows DESENROLLA los marcos de por medio (corre sus __finally); aca se restaura y
 * se salta, sin desenrollar. */
#ifdef _WIN32
#define DN_XMM_SAVE(R) \
    "movdqu %xmm6,0x60(" R ")\nmovdqu %xmm7,0x70(" R ")\nmovdqu %xmm8,0x80(" R ")\nmovdqu %xmm9,0x90(" R ")\nmovdqu %xmm10,0xa0(" R ")\n" \
    "movdqu %xmm11,0xb0(" R ")\nmovdqu %xmm12,0xc0(" R ")\nmovdqu %xmm13,0xd0(" R ")\nmovdqu %xmm14,0xe0(" R ")\nmovdqu %xmm15,0xf0(" R ")\n"
#define DN_XMM_LOAD(R) \
    "movdqu 0x60(" R "),%xmm6\nmovdqu 0x70(" R "),%xmm7\nmovdqu 0x80(" R "),%xmm8\nmovdqu 0x90(" R "),%xmm9\nmovdqu 0xa0(" R "),%xmm10\n" \
    "movdqu 0xb0(" R "),%xmm11\nmovdqu 0xc0(" R "),%xmm12\nmovdqu 0xd0(" R "),%xmm13\nmovdqu 0xe0(" R "),%xmm14\nmovdqu 0xf0(" R "),%xmm15\n"
__asm__(
    ".text\n"
    ".globl _setjmp\n.def _setjmp; .scl 2; .type 32; .endef\n"
    "_setjmp:\n"
    "xor %rdx,%rdx\n"
    ".globl _setjmpex\n.def _setjmpex; .scl 2; .type 32; .endef\n"
    "_setjmpex:\n"
    "mov %rdx,0x00(%rcx)\nmov %rbx,0x08(%rcx)\nlea 8(%rsp),%rax\nmov %rax,0x10(%rcx)\nmov %rbp,0x18(%rcx)\n"
    "mov %rsi,0x20(%rcx)\nmov %rdi,0x28(%rcx)\nmov %r12,0x30(%rcx)\nmov %r13,0x38(%rcx)\nmov %r14,0x40(%rcx)\nmov %r15,0x48(%rcx)\n"
    "mov (%rsp),%rax\nmov %rax,0x50(%rcx)\nstmxcsr 0x58(%rcx)\nfnstcw 0x5c(%rcx)\n"
    DN_XMM_SAVE("%rcx")
    "xor %eax,%eax\nret\n"
    ".globl longjmp\n.def longjmp; .scl 2; .type 32; .endef\n"
    "longjmp:\n"
    "mov %edx,%eax\ntest %eax,%eax\njnz 1f\nmov $1,%eax\n1:\n"
    "mov 0x08(%rcx),%rbx\nmov 0x18(%rcx),%rbp\nmov 0x20(%rcx),%rsi\nmov 0x28(%rcx),%rdi\n"
    "mov 0x30(%rcx),%r12\nmov 0x38(%rcx),%r13\nmov 0x40(%rcx),%r14\nmov 0x48(%rcx),%r15\n"
    "ldmxcsr 0x58(%rcx)\nfnclex\nfldcw 0x5c(%rcx)\n"
    DN_XMM_LOAD("%rcx")
    "mov 0x10(%rcx),%rsp\njmp *0x50(%rcx)\n"
    /* __chkstk · rax = bytes que el llamador va a bajar la pila; se tocan las paginas de a 4 KiB (la pagina guarda de la pila) */
    ".globl __chkstk\n.def __chkstk; .scl 2; .type 32; .endef\n"
    "__chkstk:\n"
    "push %rcx\npush %rax\nlea 24(%rsp),%rcx\n"
    "2:\ncmp $0x1000,%rax\njb 3f\nsub $0x1000,%rcx\ntest %rcx,(%rcx)\nsub $0x1000,%rax\njmp 2b\n"
    "3:\nsub %rax,%rcx\ntest %rcx,(%rcx)\npop %rax\npop %rcx\nret\n"
    ".globl DbgBreakPoint\n.def DbgBreakPoint; .scl 2; .type 32; .endef\n"
    "DbgBreakPoint:\nint3\nret\n"
);
#endif
/* _local_unwind(Frame, Target) · desenrolla hasta Frame con destino Target (lo pide el codigo de __try/__finally de MSVC) */
DN_EXPORT void _local_unwind(void *frame, void *target)
{ static __attribute__((aligned(16))) u8 ctx[1232]; RtlUnwindEx((u64)frame, (u64)target, 0, 0, ctx, 0); }

/* ══ lote 9 · RtlFindMessage, el directorio actual y la busqueda de rutas, y las cadenas OEM ═════════════════════════════════════ */

/* RtlFindMessage(Base, Type, Language, Id, *Entry) · la tabla de mensajes (RT_MESSAGETABLE, nombre 1) de un modulo — o de su .mui
 * (LdrFindResource_U ya cae ahi) —: MESSAGE_RESOURCE_DATA { NumberOfBlocks; { LowId, HighId, OffsetToEntries }[] } y cada entrada
 * { USHORT Length; USHORT Flags; texto }.  Es de donde FormatMessage saca el texto de un error de sistema: sin ella el «ERROR: …» de
 * whoami.exe salia vacio.  El idioma cae como en NT: el pedido, la persona (es-MX), es-ES, en-US, neutro y el primero que haya. */
DN_EXPORT NTSTATUS RtlFindMessage(void *base, u32 type, u32 lang, u32 id, void **out)
{
    static const u16 langs[] = { 0, 0x080A, 0x0C0A, 0x0409, 0x0000 };
    void *ent = 0; NTSTATUS st = (NTSTATUS)0xC000008Au;          /* STATUS_RESOURCE_TYPE_NOT_FOUND */
    for (u32 k = 0; k < 5 && !ent; ++k) {
        LDR_RESOURCE_INFO info = { type, 1, k == 0 ? lang : langs[k] };
        if (k == 0 && !lang) continue;
        st = LdrFindResource_U(base, &info, 3, &ent);
        if (st) ent = 0;
    }
    if (!ent) {                                                  /* el primer idioma que tenga */
        LDR_RESOURCE_INFO info = { type, 1, 0 }; void *dir = 0;
        if (LdrFindResource_U(base, &info, 2, &dir) == STATUS_SUCCESS && dir) {
            const u8 *d = (const u8 *)dir; u32 n = (u32)*(const u16 *)(d + 12) + *(const u16 *)(d + 14);
            if (n) {
                u32 sz = 0; u8 *root = dn_image_dir(base, 2, &sz);
                u8 *mui = root ? 0 : dn_mui_for(base);
                u32 off = *(const u32 *)(d + 16 + 4) & 0x7FFFFFFFu;
                if (root && (u64)d >= (u64)root && (u64)d < (u64)root + sz) ent = root + off;
                else if ((mui = dn_mui_for(base)) != 0) { u32 ms = 0; u8 *mr = dn_image_dir(mui, 2, &ms); if (mr) ent = mr + off; }
            }
        }
        if (!ent) return st ? st : (NTSTATUS)0xC000008Au;
    }
    void *data = 0; u32 len = 0;
    st = LdrAccessResource(base, ent, &data, &len);
    if (st) return st;
    const u8 *m = (const u8 *)data; u32 nb = *(const u32 *)m;
    for (u32 b = 0; b < nb; ++b) {
        u32 lo = *(const u32 *)(m + 4 + 12 * b), hi = *(const u32 *)(m + 8 + 12 * b), off = *(const u32 *)(m + 12 + 12 * b);
        if (id < lo || id > hi) continue;
        const u8 *e = m + off;
        for (u32 i = lo; i < id; ++i) e += *(const u16 *)e;
        *out = (void *)e;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0xC0000109u;                                /* STATUS_MESSAGE_NOT_FOUND */
}

/* ── EL DIRECTORIO ACTUAL · ProcessParameters->CurrentDirectory: DosPath (UNICODE_STRING, CON barra final, 520 B reservados) en +0x38
 * y su handle en +0x48. ── */
static u8 *dn_params(void) { u8 *p = dn_peb(); return p ? *(u8 **)(p + 0x20) : 0; }
/* Devuelve el largo en BYTES sin el cero; si no entra, el tamaño que haria falta (con el cero).  Sin la barra final salvo en una raiz. */
DN_EXPORT u32 RtlGetCurrentDirectory_U(u32 buflen, u16 *buf)
{
    u8 *par = dn_params(); if (!par) return 0;
    const UNICODE_STRING *cd = (const UNICODE_STRING *)(par + 0x38);
    u32 n = cd->Length / 2;
    if (n && cd->Buffer[n - 1] == '\\' && !(n == 3 && cd->Buffer[1] == ':')) --n;
    if (buflen < (n + 1) * 2) return (n + 1) * 2;
    for (u32 i = 0; i < n; ++i) buf[i] = cd->Buffer[i];
    buf[n] = 0;
    return n * 2;
}
static NTSTATUS dn_open_dir(const u16 *nt, u16 ntlen, void **h)
{
    dn_openfile_fn op = (dn_openfile_fn)dave_native_imports[DN_IMP_OpenFile];
    if (!op) return (NTSTATUS)0xC0000002u;
    UNICODE_STRING us; us.Buffer = (u16 *)nt; us.Length = ntlen; us.MaximumLength = ntlen;
    struct { u32 len; u32 pad; void *root; UNICODE_STRING *name; u32 attr; u32 pad2; void *sd, *qos; } oa = { 48, 0, 0, &us, 0x40, 0, 0, 0 };
    u64 iosb[2] = { 0, 0 };
    /* FILE_TRAVERSE | SYNCHRONIZE · compartido de lectura y escritura · DIRECTORY_FILE | SYNCHRONOUS_IO_NONALERT | OPEN_FOR_BACKUP_INTENT */
    return op(h, 0x00100020, &oa, iosb, 3, 0x4021);
}
DN_EXPORT NTSTATUS RtlSetCurrentDirectory_U(const UNICODE_STRING *dir)
{
    u8 *par = dn_params(); if (!par || !dir) return STATUS_INVALID_PARAMETER;
    u16 in[262], full[262]; u32 n = dir->Length / 2;
    if (n > 260) return (NTSTATUS)0xC0000106u;                    /* STATUS_NAME_TOO_LONG */
    for (u32 i = 0; i < n; ++i) in[i] = dir->Buffer[i];
    in[n] = 0;
    u32 fl = RtlGetFullPathName_U(in, sizeof(full), full, 0);
    if (!fl || fl >= sizeof(full) - 4) return (NTSTATUS)0xC0000033u;  /* STATUS_OBJECT_NAME_INVALID */
    u32 fn = fl / 2;
    if (full[fn - 1] != '\\') { full[fn++] = '\\'; full[fn] = 0; }
    UNICODE_STRING nt;
    if (!RtlDosPathNameToNtPathName_U(full, &nt, 0, 0)) return (NTSTATUS)0xC0000033u;
    void *h = 0;
    NTSTATUS st = dn_open_dir(nt.Buffer, nt.Length, &h);
    RtlFreeUnicodeString(&nt);
    if (st) return st;
    UNICODE_STRING *cd = (UNICODE_STRING *)(par + 0x38);
    void **ch = (void **)(par + 0x48);
    dn_close_fn cl = (dn_close_fn)dave_native_imports[DN_IMP_Close];
    if (*ch && cl) cl(*ch);
    *ch = h;
    if (cd->MaximumLength < (fn + 1) * 2) return STATUS_BUFFER_TOO_SMALL;
    for (u32 i = 0; i <= fn; ++i) cd->Buffer[i] = full[i];
    cd->Length = (u16)(fn * 2);
    return STATUS_SUCCESS;
}
/* ¿Existe?  NtQueryAttributesFile sobre la ruta NT (sin abrir nada). */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qattr_fn)(void *, void *);
DN_EXPORT u8 RtlDoesFileExists_U(const u16 *path)
{
    if (!path || !path[0]) return 0;
    dn_qattr_fn q = (dn_qattr_fn)dave_native_imports[DN_IMP_QueryAttr];
    UNICODE_STRING nt;
    if (!q || !RtlDosPathNameToNtPathName_U(path, &nt, 0, 0)) return 0;
    struct { u32 len; u32 pad; void *root; UNICODE_STRING *name; u32 attr; u32 pad2; void *sd, *qos; } oa = { 48, 0, 0, &nt, 0x40, 0, 0, 0 };
    u8 info[40];
    NTSTATUS st = q(&oa, info);
    RtlFreeUnicodeString(&nt);
    return st == STATUS_SUCCESS;
}
/* RtlDosSearchPath_U(Path «a;b;c», Name, Ext, BufLen (bytes), Buf, *FilePart) · el primer «dir\nombre[ext]» que exista, con su ruta
 * completa; 0 si ninguno.  Un nombre que ya trae ruta (\, /, X:) se mira directo.  La extension solo se agrega si el nombre no tiene. */
DN_EXPORT u32 RtlDosSearchPath_U(const u16 *path, const u16 *name, const u16 *ext, u32 buflen, u16 *buf, u16 **filepart)
{
    if (!name || !name[0]) return 0;
    u16 cand[600]; u32 nl = (u32)dn_wcslen(name), el = 0;
    int has_dot = 0; for (u32 i = 0; i < nl; ++i) { if (name[i] == '.') has_dot = 1; if (name[i] == '\\' || name[i] == '/') has_dot = 0; }
    if (ext && !has_dot) el = (u32)dn_wcslen(ext);
    u32 t = RtlDetermineDosPathNameType_U(name);
    if (t != 5 /* RtlPathTypeRelative */) {
        if (nl + el >= 600) return 0;
        for (u32 i = 0; i < nl; ++i) cand[i] = name[i];
        for (u32 i = 0; i < el; ++i) cand[nl + i] = ext[i];
        cand[nl + el] = 0;
        return RtlDoesFileExists_U(cand) ? RtlGetFullPathName_U(cand, buflen, buf, filepart) : 0;
    }
    const u16 *p = path;
    while (p && *p) {
        const u16 *e = p; while (*e && *e != ';') ++e;
        u32 dl = (u32)(e - p), k = 0;
        if (dl && dl + 1 + nl + el < 600) {
            for (u32 i = 0; i < dl; ++i) cand[k++] = p[i];
            if (cand[k - 1] != '\\' && cand[k - 1] != '/') cand[k++] = '\\';
            for (u32 i = 0; i < nl; ++i) cand[k++] = name[i];
            for (u32 i = 0; i < el; ++i) cand[k++] = ext[i];
            cand[k] = 0;
            if (RtlDoesFileExists_U(cand)) return RtlGetFullPathName_U(cand, buflen, buf, filepart);
        }
        p = *e ? e + 1 : e;
    }
    return 0;
}
/* LA RUTA DE BUSQUEDA · el directorio de la imagen, System32, System, Windows, el actual, y %PATH% · en el monton (RtlReleasePath). */
static u32 dn_search_safe = 1;
static u16 *dn_make_path(int exe)
{
    u16 *o = (u16 *)dn_alloc(4096 * 2); if (!o) return 0;
    u32 k = 0;
    static const char *const fixed[] = { 0 };
    (void)fixed;
    if (!exe) {
        u8 *par = dn_params();
        if (par) {                                                 /* el directorio de la imagen */
            const UNICODE_STRING *img = (const UNICODE_STRING *)(par + 0x60);
            u32 n = img->Length / 2, cut = 0;
            for (u32 i = 0; i < n; ++i) if (img->Buffer[i] == '\\') cut = i;
            for (u32 i = 0; i < cut && k < 4000; ++i) o[k++] = img->Buffer[i];
            if (k) o[k++] = ';';
        }
        static const char sys[] = "C:\\Windows\\system32;C:\\Windows\\system;C:\\Windows;";
        for (u32 i = 0; sys[i]; ++i) o[k++] = (u8)sys[i];
    }
    o[k++] = '.'; o[k++] = ';';
    u16 pathname[] = { 'P', 'a', 't', 'h', 0 }; UNICODE_STRING nm = { 8, 10, pathname }, val = { 0, (u16)((4096 - k - 1) * 2), o + k };
    if (RtlQueryEnvironmentVariable_U(0, &nm, &val) == STATUS_SUCCESS) k += val.Length / 2;
    else if (k) --k;                                               /* sin %PATH%: sin el «;» final */
    o[k] = 0;
    return o;
}
DN_EXPORT NTSTATUS RtlGetSearchPath(u16 **path) { if (!path) return STATUS_INVALID_PARAMETER; *path = dn_make_path(0); return *path ? STATUS_SUCCESS : STATUS_NO_MEMORY; }
DN_EXPORT NTSTATUS RtlGetExePath(const u16 *name, u16 **path) { (void)name; if (!path) return STATUS_INVALID_PARAMETER; *path = dn_make_path(1); return *path ? STATUS_SUCCESS : STATUS_NO_MEMORY; }
DN_EXPORT void RtlReleasePath(u16 *path) { if (path) dn_free(path); }
DN_EXPORT NTSTATUS LdrGetDllPath(const u16 *module, u32 flags, u16 **path, u16 **unknown)
{ (void)module; (void)flags; if (unknown) *unknown = 0; return RtlGetSearchPath(path); }
/* BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE 1 · DISABLE 0x10000 · PERMANENT 0x8000 (despues de fijarla permanente, cambiarla es error) */
static u8 dn_search_perm;
DN_EXPORT NTSTATUS RtlSetSearchPathMode(u32 flags)
{
    u32 en = flags & 1, dis = flags & 0x10000;
    if ((en && dis) || (!en && !dis) || (flags & ~0x18001u)) return STATUS_INVALID_PARAMETER;
    if (dn_search_perm) return (NTSTATUS)0xC0000022u;              /* STATUS_ACCESS_DENIED */
    dn_search_safe = en ? 1 : 0;
    if (flags & 0x8000) dn_search_perm = 1;
    return STATUS_SUCCESS;
}

/* ── LA PAGINA OEM · la 850 de la persona (Control\Nls\CodePage OEMCP, medido).  Hasta aca las OEM eran la 1252, y una consola que
 * escribe «á» en OEM da otro byte que una que la escribe en ANSI. ── */
static const u16 dn_cp850_hi[128] = {
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5,
    0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, 0x00ff, 0x00d6, 0x00dc, 0x00f8, 0x00a3, 0x00d8, 0x00d7, 0x0192,
    0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba, 0x00bf, 0x00ae, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00c1, 0x00c2, 0x00c0, 0x00a9, 0x2563, 0x2551, 0x2557, 0x255d, 0x00a2, 0x00a5, 0x2510,
    0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x00e3, 0x00c3, 0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x00a4,
    0x00f0, 0x00d0, 0x00ca, 0x00cb, 0x00c8, 0x0131, 0x00cd, 0x00ce, 0x00cf, 0x2518, 0x250c, 0x2588, 0x2584, 0x00a6, 0x00cc, 0x2580,
    0x00d3, 0x00df, 0x00d4, 0x00d2, 0x00f5, 0x00d5, 0x00b5, 0x00fe, 0x00de, 0x00da, 0x00db, 0x00d9, 0x00fd, 0x00dd, 0x00af, 0x00b4,
    0x00ad, 0x00b1, 0x2017, 0x00be, 0x00b6, 0x00a7, 0x00f7, 0x00b8, 0x00b0, 0x00a8, 0x00b7, 0x00b9, 0x00b3, 0x00b2, 0x25a0, 0x00a0,
};
static int dn_wc_to_oem(u16 wc, u8 *out)
{
    if (wc < 0x80) { *out = (u8)wc; return 1; }
    for (u32 i = 0; i < 128; ++i) if (dn_cp850_hi[i] == wc) { *out = (u8)(0x80 + i); return 1; }
    return 0;
}
DN_EXPORT NTSTATUS RtlUnicodeToOemN(char *dst, u32 dstmax, u32 *reslen, const u16 *src, u32 srclen)
{
    u32 n = srclen / 2; if (n > dstmax) n = dstmax;
    for (u32 i = 0; i < n; ++i) { u8 b; dst[i] = (char)(dn_wc_to_oem(src[i], &b) ? b : '?'); }
    if (reslen) *reslen = n;
    return (n < srclen / 2) ? (NTSTATUS)0x80000005u : STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlOemToUnicodeN(u16 *dst, u32 dstmax, u32 *reslen, const char *src, u32 srclen)
{
    u32 n = srclen; if (n > dstmax / 2) n = dstmax / 2;
    for (u32 i = 0; i < n; ++i) { u8 b = (u8)src[i]; dst[i] = b < 0x80 ? b : dn_cp850_hi[b - 0x80]; }
    if (reslen) *reslen = n * 2;
    return (n < srclen) ? (NTSTATUS)0x80000005u : STATUS_SUCCESS;
}
DN_EXPORT u32 RtlUnicodeStringToOemSize(const UNICODE_STRING *s) { return s->Length / 2 + 1; }
DN_EXPORT u32 RtlUnicodeStringToAnsiSize(const UNICODE_STRING *s) { return s->Length / 2 + 1; }
DN_EXPORT NTSTATUS RtlUnicodeStringToOemString(ANSI_STRING *d, const UNICODE_STRING *s, u8 alloc)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u32 n = s->Length / 2;
    if (n > 0xFFFE) return STATUS_INVALID_PARAMETER;
    if (alloc) { d->Buffer = (u8 *)dn_alloc(n + 1); if (!d->Buffer) return STATUS_NO_MEMORY; d->MaximumLength = (u16)(n + 1); }
    else if (d->MaximumLength <= n) {                              /* lo que entre, y BUFFER_OVERFLOW */
        u32 k = d->MaximumLength ? d->MaximumLength - 1u : 0; u32 r = 0;
        RtlUnicodeToOemN((char *)d->Buffer, k, &r, s->Buffer, k * 2);
        if (d->MaximumLength) d->Buffer[r] = 0;
        d->Length = (u16)r;
        return (NTSTATUS)0x80000005u;
    }
    u32 r = 0; RtlUnicodeToOemN((char *)d->Buffer, n, &r, s->Buffer, n * 2);
    d->Buffer[r] = 0; d->Length = (u16)r;
    return STATUS_SUCCESS;
}

static NTSTATUS dn_oem_to_unicode_string(UNICODE_STRING *d, const ANSI_STRING *s, u8 alloc)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u32 n = s->Length, need = (n + 1) * 2;
    if (need > 0xFFFF) return STATUS_INVALID_PARAMETER_2;
    if (alloc) { d->Buffer = (u16 *)dn_alloc(need); if (!d->Buffer) return STATUS_NO_MEMORY; d->MaximumLength = (u16)need; }
    else if (d->MaximumLength < n * 2) return STATUS_BUFFER_OVERFLOW;
    u32 r = 0; RtlOemToUnicodeN(d->Buffer, n * 2, &r, (const char *)s->Buffer, n);
    d->Length = (u16)r;
    if (d->MaximumLength >= r + 2) d->Buffer[r / 2] = 0;
    return STATUS_SUCCESS;
}

/* ══ lote 10 · EL POOL DE HILOS · Tp*, RtlQueueWorkItem, RtlRegisterWait y las colas de timers ══════════════════════════════════
 * SubmitThreadpoolWork, CreateThreadpoolTimer/Wait, QueueUserWorkItem, RegisterWaitForSingleObject y CreateTimerQueueTimer de kernel32
 * son, por reenvio o por llamada, estas funciones; antes eran el stub.  Una caja daVE tiene a lo sumo 8 hilos, asi que el pool es
 * frugal: DOS hilos de trabajo que se bloquean en un semaforo y corren lo encolado, y UN hilo de servicio que se bloquea en un evento
 * de control y en los handles de las esperas registradas (NtWaitForMultipleObjects), con el tiempo hasta el proximo vencimiento: lo
 * que vence o se señala se encola para los de trabajo.  Bloquearse de verdad (no girar) es lo que ve un perfilador del proceso.
 * DIVERGENCIAS ANOTADAS: los TP_POOL propios comparten estos hilos (min/max se guardan pero no cambian nada); TP_IO no entrega
 * terminaciones de E/S (se asigna y se cancela, nada mas); una cola de timers es un grupo de timers del mismo servicio. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_csem_fn)(void **, u32, void *, s32, s32);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_rsem_fn)(void *, u32, u32 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_cev_fn)(void **, u32, void *, u32, u8);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_sev_fn)(void *, s32 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_w1_fn)(void *, u8, const s64 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_wn_fn)(u32, void **, u32, u8, const s64 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_rmut_fn)(void *, s32 *);
#define DN_IMP(t, i) ((t)dave_native_imports[i])

enum { TPO_WORK = 1, TPO_TIMER, TPO_WAIT, TPO_SIMPLE, TPO_IO, TPO_LEGACY_WORK, TPO_LEGACY_WAIT, TPO_LEGACY_TIMER };
typedef struct dn_tpo {
    u32 type; void *cb, *ctx; void *group; struct dn_tpo *gnext;
    volatile u32 pending, running; u8 released, cancel;
    /* timer */ u8 tset; s64 due; s32 period;
    /* espera */ u8 wset; void *handle; s64 deadline;    /* deadline 0 = infinito */
    u32 flags;                                            /* las legacy: WT_EXECUTEONLYONCE (8) */
    void *done_event;                                     /* RtlDeregisterWaitEx / RtlDeleteTimer con evento */
} DN_TPO;
typedef struct { DN_TPO *obj; u32 result; } DN_TPQ;
typedef struct { DN_TPO *obj; void *event, *sem, *mutex; u32 semcount; RTL_CRITICAL_SECTION *cs; } DN_TPINST;
#define DN_TPQ_N 256
#define DN_TPOBJ_N 128
static DN_TPQ dn_tpq[DN_TPQ_N]; static u32 dn_tpq_head, dn_tpq_tail;
static DN_TPO *dn_tpobj[DN_TPOBJ_N];                       /* los que tienen timer o espera (el servicio los recorre) */
static RTL_CRITICAL_SECTION dn_tp_cs; static u8 dn_tp_init;
static void *dn_tp_sem, *dn_tp_ctl;
static u32 dn_tp_workers; static u8 dn_tp_service;

static s64 dn_now100(void)                                  /* la hora del sistema (KUSER_SHARED_DATA.SystemTime) */
{
    volatile u32 *k = (volatile u32 *)0x7FFE0014ull; u32 hi, lo;
    do { hi = k[1]; lo = k[0]; } while (hi != k[2]);
    return (s64)(((u64)hi << 32) | lo);
}
static void dn_tp_lock(void) { RtlEnterCriticalSection(&dn_tp_cs); }
static void dn_tp_unlock(void) { RtlLeaveCriticalSection(&dn_tp_cs); }
static NTSTATUS dn_tp_start(void);
static void dn_tp_ctl_kick(void) { if (dn_tp_ctl) DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(dn_tp_ctl, 0); }

static void dn_tp_enqueue(DN_TPO *o, u32 result)
{
    dn_tp_lock();
    if (dn_tpq_tail - dn_tpq_head < DN_TPQ_N) { dn_tpq[dn_tpq_tail % DN_TPQ_N].obj = o; dn_tpq[dn_tpq_tail % DN_TPQ_N].result = result; dn_tpq_tail++; o->pending++; }
    dn_tp_unlock();
    DN_IMP(dn_rsem_fn, DN_IMP_ReleaseSem)(dn_tp_sem, 1, 0);
}
static void dn_tp_run(DN_TPO *o, u32 result)
{
    DN_TPINST in; u8 *ib = (u8 *)&in; for (u64 i = 0; i < sizeof(in); ++i) ib[i] = 0;
    in.obj = o;
    switch (o->type) {
    case TPO_WORK:  ((void (__attribute__((ms_abi)) *)(void *, void *, void *))o->cb)(&in, o->ctx, o); break;
    case TPO_TIMER: ((void (__attribute__((ms_abi)) *)(void *, void *, void *))o->cb)(&in, o->ctx, o); break;
    case TPO_WAIT:  ((void (__attribute__((ms_abi)) *)(void *, void *, void *, u32))o->cb)(&in, o->ctx, o, result); break;
    case TPO_SIMPLE: ((void (__attribute__((ms_abi)) *)(void *, void *))o->cb)(&in, o->ctx); break;
    case TPO_LEGACY_WORK: ((void (__attribute__((ms_abi)) *)(void *))o->cb)(o->ctx); break;
    case TPO_LEGACY_WAIT: case TPO_LEGACY_TIMER: ((void (__attribute__((ms_abi)) *)(void *, u8))o->cb)(o->ctx, (u8)(result == 0x102)); break;
    }
    /* lo que el callback pidio hacer al terminar (TpCallback*OnCompletion) */
    if (in.cs) RtlLeaveCriticalSection(in.cs);
    if (in.mutex) DN_IMP(dn_rmut_fn, DN_IMP_ReleaseMutant)(in.mutex, 0);
    if (in.sem) DN_IMP(dn_rsem_fn, DN_IMP_ReleaseSem)(in.sem, in.semcount, 0);
    if (in.event) DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(in.event, 0);
}
static void __attribute__((ms_abi)) dn_tp_worker(void *unused)
{
    (void)unused;
    for (;;) {
        DN_IMP(dn_w1_fn, DN_IMP_Wait1)(dn_tp_sem, 0, 0);
        dn_tp_lock();
        DN_TPO *o = 0; u32 r = 0;
        while (dn_tpq_head != dn_tpq_tail && !o) { DN_TPQ *q = &dn_tpq[dn_tpq_head % DN_TPQ_N]; dn_tpq_head++; o = q->obj; r = q->result; if (o) o->pending--; }
        if (o) o->running++;
        dn_tp_unlock();
        if (!o) continue;
        dn_tp_run(o, r);
        dn_tp_lock();
        o->running--;
        int one_shot = (o->type == TPO_SIMPLE || o->type == TPO_LEGACY_WORK);
        int done = !o->pending && !o->running;
        if (done && o->done_event) { DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(o->done_event, 0); o->done_event = 0; }
        if (done && (one_shot || o->released)) { dn_tp_unlock(); dn_free(o); continue; }
        dn_tp_unlock();
    }
}
/* EL SERVICIO · espera en [control, handles de las esperas puestas] hasta el proximo vencimiento */
static void __attribute__((ms_abi)) dn_tp_svc(void *unused)
{
    (void)unused;
    for (;;) {
        void *h[64]; DN_TPO *ho[64]; u32 n = 0; s64 next = 0;
        dn_tp_lock();
        h[n] = dn_tp_ctl; ho[n++] = 0;
        for (u32 i = 0; i < DN_TPOBJ_N; ++i) {
            DN_TPO *o = dn_tpobj[i]; if (!o) continue;
            if (o->tset && (!next || o->due < next)) next = o->due;
            if (o->wset) {
                if (o->handle && n < 64) { h[n] = o->handle; ho[n++] = o; }
                if (o->deadline && (!next || o->deadline < next)) next = o->deadline;
            }
        }
        dn_tp_unlock();
        s64 rel = 0; const s64 *pto = 0;
        if (next) { rel = next - dn_now100(); if (rel < 0) rel = 0; rel = -rel; pto = &rel; }
        NTSTATUS st = DN_IMP(dn_wn_fn, DN_IMP_WaitN)(n, h, 1 /*WaitAny*/, 0, pto);
        s64 now = dn_now100();
        dn_tp_lock();
        if (st >= 1 && st < n) { DN_TPO *o = ho[st]; if (o && o->wset) { o->wset = 0; dn_tp_unlock(); dn_tp_enqueue(o, 0); dn_tp_lock();
                                  if ((o->type == TPO_LEGACY_WAIT) && !(o->flags & 8)) o->wset = 1; } }
        for (u32 i = 0; i < DN_TPOBJ_N; ++i) {
            DN_TPO *o = dn_tpobj[i]; if (!o) continue;
            if (o->wset && o->deadline && o->deadline <= now) {
                o->wset = 0; dn_tp_unlock(); dn_tp_enqueue(o, 0x102 /*WAIT_TIMEOUT*/); dn_tp_lock();
                if (o->type == TPO_LEGACY_WAIT && !(o->flags & 8) && o->period > 0) { o->deadline = now + (s64)o->period * 10000; o->wset = 1; }
            }
            if (o->tset && o->due <= now) {
                if (o->period > 0) o->due = now + (s64)o->period * 10000; else o->tset = 0;
                dn_tp_unlock(); dn_tp_enqueue(o, 0); dn_tp_lock();
            }
        }
        dn_tp_unlock();
    }
}
static NTSTATUS dn_tp_spawn(void (__attribute__((ms_abi)) *fn)(void *))
{ void *th = 0; return RtlCreateUserThread((void *)-1, 0, 0, 0, 0, 0, (void *)fn, 0, &th, 0); }
static NTSTATUS dn_tp_start(void)
{
    if (!dn_tp_init) {
        RtlInitializeCriticalSection(&dn_tp_cs);
        NTSTATUS st = DN_IMP(dn_csem_fn, DN_IMP_CreateSem)(&dn_tp_sem, 0x1F0003, 0, 0, 0x7FFFFFFF);
        if (st) return st;
        st = DN_IMP(dn_cev_fn, DN_IMP_CreateEvent)(&dn_tp_ctl, 0x1F0003, 0, 1 /*SynchronizationEvent*/, 0);
        if (st) return st;
        dn_tp_init = 1;
    }
    while (dn_tp_workers < 2) { if (dn_tp_spawn(dn_tp_worker)) break; dn_tp_workers++; }
    return dn_tp_workers ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}
static NTSTATUS dn_tp_need_service(void)
{
    NTSTATUS st = dn_tp_start(); if (st) return st;
    if (!dn_tp_service) { st = dn_tp_spawn(dn_tp_svc); if (st) return st; dn_tp_service = 1; }
    return STATUS_SUCCESS;
}
static DN_TPO *dn_tpo_new(u32 type, void *cb, void *ctx, const u8 *env)
{
    if (dn_tp_start()) return 0;
    DN_TPO *o = (DN_TPO *)dn_alloc(sizeof(DN_TPO)); if (!o) return 0;
    u8 *b = (u8 *)o; for (u64 i = 0; i < sizeof(*o); ++i) b[i] = 0;
    o->type = type; o->cb = cb; o->ctx = ctx;
    if (env) {                                                 /* TP_CALLBACK_ENVIRON_V3: CleanupGroup en +16 */
        void **grp = *(void ***)(env + 16);
        if (grp) { dn_tp_lock(); o->group = grp; o->gnext = (DN_TPO *)grp[0]; grp[0] = o; dn_tp_unlock(); }
    }
    if (type == TPO_TIMER || type == TPO_WAIT || type == TPO_LEGACY_WAIT || type == TPO_LEGACY_TIMER) {
        dn_tp_lock();
        for (u32 i = 0; i < DN_TPOBJ_N; ++i) if (!dn_tpobj[i]) { dn_tpobj[i] = o; break; }
        dn_tp_unlock();
    }
    return o;
}
static void dn_tpo_wait_idle(DN_TPO *o, u8 cancel)
{
    if (cancel) {                                              /* lo encolado y no empezado se descarta */
        dn_tp_lock();
        for (u32 i = dn_tpq_head; i != dn_tpq_tail; ++i) if (dn_tpq[i % DN_TPQ_N].obj == o) { dn_tpq[i % DN_TPQ_N].obj = 0; o->pending--; }
        dn_tp_unlock();
    }
    while (o->pending || o->running) { s64 d = -10000; DN_IMP(NTSTATUS (__attribute__((ms_abi)) *)(u8, const s64 *), DN_IMP_Delay)(0, &d); }
}
static void dn_tpo_release(DN_TPO *o)
{
    dn_tp_lock();
    o->tset = 0; o->wset = 0; o->released = 1;
    for (u32 i = 0; i < DN_TPOBJ_N; ++i) if (dn_tpobj[i] == o) dn_tpobj[i] = 0;
    int idle = !o->pending && !o->running;
    dn_tp_unlock();
    dn_tp_ctl_kick();
    if (idle) dn_free(o);
}
/* ── la API ── */
DN_EXPORT NTSTATUS TpAllocWork(DN_TPO **out, void *cb, void *ctx, const u8 *env) { DN_TPO *o = dn_tpo_new(TPO_WORK, cb, ctx, env); if (!o) return STATUS_NO_MEMORY; *out = o; return STATUS_SUCCESS; }
DN_EXPORT void TpPostWork(DN_TPO *o) { if (o) dn_tp_enqueue(o, 0); }
DN_EXPORT void TpWaitForWork(DN_TPO *o, u8 cancel) { if (o) dn_tpo_wait_idle(o, cancel); }
DN_EXPORT void TpReleaseWork(DN_TPO *o) { if (o) dn_tpo_release(o); }
DN_EXPORT NTSTATUS TpSimpleTryPost(void *cb, void *ctx, const u8 *env)
{ DN_TPO *o = dn_tpo_new(TPO_SIMPLE, cb, ctx, env); if (!o) return STATUS_NO_MEMORY; dn_tp_enqueue(o, 0); return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS TpAllocTimer(DN_TPO **out, void *cb, void *ctx, const u8 *env)
{ if (dn_tp_need_service()) return STATUS_NO_MEMORY; DN_TPO *o = dn_tpo_new(TPO_TIMER, cb, ctx, env); if (!o) return STATUS_NO_MEMORY; *out = o; return STATUS_SUCCESS; }
/* due: NULL = cancelar · negativo = relativo (100 ns) · positivo = absoluto · 0 = ya */
DN_EXPORT void TpSetTimer(DN_TPO *o, const s64 *due, s32 period, s32 window)
{
    (void)window; if (!o) return;
    dn_tp_lock();
    if (!due) o->tset = 0;
    else { s64 now = dn_now100(); o->due = *due < 0 ? now - *due : (*due ? *due : now); o->period = period; o->tset = 1; }
    dn_tp_unlock();
    dn_tp_ctl_kick();
}
DN_EXPORT u8 TpIsTimerSet(DN_TPO *o) { return o && o->tset; }
DN_EXPORT void TpWaitForTimer(DN_TPO *o, u8 cancel) { if (o) { if (cancel) { dn_tp_lock(); o->tset = 0; dn_tp_unlock(); } dn_tpo_wait_idle(o, cancel); } }
DN_EXPORT void TpReleaseTimer(DN_TPO *o) { if (o) dn_tpo_release(o); }
DN_EXPORT NTSTATUS TpAllocWait(DN_TPO **out, void *cb, void *ctx, const u8 *env)
{ if (dn_tp_need_service()) return STATUS_NO_MEMORY; DN_TPO *o = dn_tpo_new(TPO_WAIT, cb, ctx, env); if (!o) return STATUS_NO_MEMORY; *out = o; return STATUS_SUCCESS; }
DN_EXPORT void TpSetWait(DN_TPO *o, void *handle, const s64 *timeout)
{
    if (!o) return;
    dn_tp_lock();
    if (!handle) o->wset = 0;
    else { s64 now = dn_now100(); o->handle = handle; o->deadline = !timeout ? 0 : (*timeout < 0 ? now - *timeout : (*timeout ? *timeout : now)); o->wset = 1; }
    dn_tp_unlock();
    dn_tp_ctl_kick();
}
DN_EXPORT void TpWaitForWait(DN_TPO *o, u8 cancel) { if (o) { if (cancel) { dn_tp_lock(); o->wset = 0; dn_tp_unlock(); dn_tp_ctl_kick(); } dn_tpo_wait_idle(o, cancel); } }
DN_EXPORT void TpReleaseWait(DN_TPO *o) { if (o) dn_tpo_release(o); }
/* TP_IO · se asigna y se cancela; las terminaciones de E/S no se entregan (anotado arriba) */
DN_EXPORT NTSTATUS TpAllocIoCompletion(DN_TPO **out, void *file, void *cb, void *ctx, const u8 *env)
{ (void)file; DN_TPO *o = dn_tpo_new(TPO_IO, cb, ctx, env); if (!o) return STATUS_NO_MEMORY; *out = o; return STATUS_SUCCESS; }
DN_EXPORT void TpStartAsyncIoOperation(DN_TPO *o) { (void)o; }
DN_EXPORT void TpCancelAsyncIoOperation(DN_TPO *o) { (void)o; }
DN_EXPORT void TpWaitForIoCompletion(DN_TPO *o, u8 cancel) { if (o) dn_tpo_wait_idle(o, cancel); }
DN_EXPORT void TpReleaseIoCompletion(DN_TPO *o) { if (o) dn_tpo_release(o); }
/* los pools propios comparten los hilos del de siempre (anotado arriba) */
DN_EXPORT NTSTATUS TpAllocPool(void **out, void *reserved) { (void)reserved; u32 *p = (u32 *)dn_alloc(32); if (!p) return STATUS_NO_MEMORY; p[0] = 1; p[1] = 500; *out = p; return dn_tp_start(); }
DN_EXPORT void TpReleasePool(void *p) { if (p) dn_free(p); }
DN_EXPORT void TpSetPoolMaxThreads(void *p, u32 n) { if (p) ((u32 *)p)[1] = n; }
DN_EXPORT NTSTATUS TpSetPoolMinThreads(void *p, u32 n) { if (p) ((u32 *)p)[0] = n; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS TpQueryPoolStackInformation(void *p, u64 *info) { (void)p; if (!info) return STATUS_INVALID_PARAMETER; info[0] = 0x100000; info[1] = 0x1000; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS TpSetPoolStackInformation(void *p, const u64 *info) { (void)p; return info ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER; }
/* los grupos de limpieza · la lista enlazada de sus miembros vive en el propio grupo */
DN_EXPORT NTSTATUS TpAllocCleanupGroup(void ***out) { void **g = (void **)dn_alloc(16); if (!g) return STATUS_NO_MEMORY; g[0] = g[1] = 0; *out = g; return STATUS_SUCCESS; }
DN_EXPORT void TpReleaseCleanupGroupMembers(void **g, u8 cancel, void *userdata)
{
    (void)userdata; if (!g) return;
    dn_tp_lock(); DN_TPO *o = (DN_TPO *)g[0]; g[0] = 0; dn_tp_unlock();
    while (o) {
        DN_TPO *nx = o->gnext;
        dn_tp_lock(); o->tset = 0; o->wset = 0; dn_tp_unlock();
        dn_tpo_wait_idle(o, cancel);
        dn_tpo_release(o);
        o = nx;
    }
}
DN_EXPORT void TpReleaseCleanupGroup(void **g) { if (g) dn_free(g); }
/* lo que un callback pide hacer al terminar · se guarda en la instancia y lo hace dn_tp_run */
DN_EXPORT void TpCallbackSetEventOnCompletion(DN_TPINST *i, void *ev) { if (i) i->event = ev; }
DN_EXPORT void TpCallbackReleaseSemaphoreOnCompletion(DN_TPINST *i, void *s, u32 n) { if (i) { i->sem = s; i->semcount = n; } }
DN_EXPORT void TpCallbackReleaseMutexOnCompletion(DN_TPINST *i, void *m) { if (i) i->mutex = m; }
DN_EXPORT void TpCallbackLeaveCriticalSectionOnCompletion(DN_TPINST *i, RTL_CRITICAL_SECTION *cs) { if (i) i->cs = cs; }
DN_EXPORT void TpCallbackUnloadDllOnCompletion(DN_TPINST *i, void *mod) { (void)i; (void)mod; }
DN_EXPORT NTSTATUS TpCallbackMayRunLong(DN_TPINST *i) { (void)i; return STATUS_SUCCESS; }
DN_EXPORT void TpDisassociateCallback(DN_TPINST *i) { (void)i; }

/* ── la API vieja (Windows 2000) sobre el mismo pool ── */
DN_EXPORT NTSTATUS RtlQueueWorkItem(void *fn, void *ctx, u32 flags)
{ (void)flags; DN_TPO *o = dn_tpo_new(TPO_LEGACY_WORK, fn, ctx, 0); if (!o) return STATUS_NO_MEMORY; dn_tp_enqueue(o, 0); return STATUS_SUCCESS; }
/* RtlRegisterWait(*out, Object, Callback(ctx, TimedOut), ctx, Milliseconds (INFINITE = 0xFFFFFFFF), Flags) · WT_EXECUTEONLYONCE = 8 */
DN_EXPORT NTSTATUS RtlRegisterWait(DN_TPO **out, void *obj, void *cb, void *ctx, u32 ms, u32 flags)
{
    if (!out || !obj || !cb) return STATUS_INVALID_PARAMETER;
    if (dn_tp_need_service()) return STATUS_NO_MEMORY;
    DN_TPO *o = dn_tpo_new(TPO_LEGACY_WAIT, cb, ctx, 0); if (!o) return STATUS_NO_MEMORY;
    dn_tp_lock();
    o->flags = flags; o->handle = obj; o->period = ms == 0xFFFFFFFFu ? 0 : (s32)ms;
    o->deadline = ms == 0xFFFFFFFFu ? 0 : dn_now100() + (s64)ms * 10000; o->wset = 1;
    dn_tp_unlock();
    dn_tp_ctl_kick();
    *out = o;
    return STATUS_SUCCESS;
}
/* event: NULL = no esperar · INVALID_HANDLE_VALUE (-1) = esperar aca a que termine · otro = señalarlo cuando termine */
DN_EXPORT NTSTATUS RtlDeregisterWaitEx(DN_TPO *o, void *event)
{
    if (!o) return STATUS_INVALID_HANDLE_;
    dn_tp_lock(); o->wset = 0; int busy = o->pending || o->running; dn_tp_unlock();
    dn_tp_ctl_kick();
    if (event == (void *)-1) { dn_tpo_wait_idle(o, 1); dn_tpo_release(o); return STATUS_SUCCESS; }
    if (busy && event) { o->done_event = event; dn_tpo_release(o); return (NTSTATUS)0x00000103u; }   /* STATUS_PENDING */
    dn_tpo_release(o);
    if (event) DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(event, 0);
    return busy ? (NTSTATUS)0x00000103u : STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlDeregisterWait(DN_TPO *o) { return RtlDeregisterWaitEx(o, 0); }
/* Colas de timers · la cola es la cabeza de una lista de sus timers */
DN_EXPORT NTSTATUS RtlCreateTimerQueue(void ***q) { if (!q) return STATUS_INVALID_PARAMETER; if (dn_tp_need_service()) return STATUS_NO_MEMORY; void **h = (void **)dn_alloc(16); if (!h) return STATUS_NO_MEMORY; h[0] = h[1] = 0; *q = h; return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlCreateTimer(void **q, DN_TPO **out, void *cb, void *ctx, u32 due_ms, u32 period_ms, u32 flags)
{
    if (!q || !out || !cb) return STATUS_INVALID_PARAMETER;
    DN_TPO *o = dn_tpo_new(TPO_LEGACY_TIMER, cb, ctx, 0); if (!o) return STATUS_NO_MEMORY;
    dn_tp_lock();
    o->flags = flags; o->group = q; o->gnext = (DN_TPO *)q[0]; q[0] = o;
    o->due = dn_now100() + (s64)due_ms * 10000; o->period = (s32)period_ms; o->tset = 1;
    dn_tp_unlock();
    dn_tp_ctl_kick();
    *out = o;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlUpdateTimer(void **q, DN_TPO *o, u32 due_ms, u32 period_ms)
{
    if (!q || !o) return STATUS_INVALID_PARAMETER;
    dn_tp_lock(); o->due = dn_now100() + (s64)due_ms * 10000; o->period = (s32)period_ms; o->tset = 1; dn_tp_unlock();
    dn_tp_ctl_kick();
    return STATUS_SUCCESS;
}
static void dn_timerq_unlink(void **q, DN_TPO *o)
{ dn_tp_lock(); DN_TPO **pp = (DN_TPO **)&q[0]; while (*pp && *pp != o) pp = &(*pp)->gnext; if (*pp) *pp = o->gnext; dn_tp_unlock(); }
/* RtlDeleteTimer(Queue, Timer, Event) · reemplaza la version que solo validaba (lote 2) */
static NTSTATUS dn_delete_timer(void **q, void *ov, void *event)
{
    DN_TPO *o = (DN_TPO *)ov;
    if (!q) return STATUS_INVALID_PARAMETER_1_;
    if (!o) return STATUS_INVALID_PARAMETER_2_;
    dn_timerq_unlink(q, o);
    dn_tp_lock(); o->tset = 0; int busy = o->pending || o->running; dn_tp_unlock();
    if (event == (void *)-1) { dn_tpo_wait_idle(o, 1); dn_tpo_release(o); return STATUS_SUCCESS; }
    if (busy && event) { o->done_event = event; dn_tpo_release(o); return (NTSTATUS)0x00000103u; }
    dn_tpo_release(o);
    if (event) DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(event, 0);
    return busy ? (NTSTATUS)0x00000103u : STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlDeleteTimerQueueEx(void **q, void *event)
{
    if (!q) return STATUS_INVALID_PARAMETER;
    while (q[0]) dn_delete_timer(q, (DN_TPO *)q[0], (void *)-1);
    dn_free(q);
    if (event && event != (void *)-1) DN_IMP(dn_sev_fn, DN_IMP_SetEvent)(event, 0);
    return STATUS_SUCCESS;
}


/* ══ lote 11 · las ultimas importaciones de kernelbase y kernel32 que caian al stub ═══════════════════════════════════════════════
 * Medido contra las tablas de importacion de las DLL escenificadas: 54 nombres de ntdll que kernelbase importa (y kernel32 importa o
 * reenvia) no estaban en el ntdll sintetizado.  Cada uno sigue el comportamiento OBSERVABLE de Wine 10.0 —el oraculo de este arbol—
 * y donde Wine es un stub (objetos de seguridad, ACE de objeto) el de Windows.  Codigo propio, no copiado. */

/* ── EL CONTEXTO EXTENDIDO (InitializeContext, CopyContext, LocateXStateFeature de kernelbase) ──
 * CONTEXT seguido de CONTEXT_EX { All, Legacy, XState: { LONG Offset; DWORD Length } } y, con CONTEXT_XSTATE (0x40), el area XSAVE.
 * daVE no habilita ninguna caracteristica XState (RtlGetEnabledExtendedFeatures da 0), asi que todo pedido con 0x40 es
 * STATUS_NOT_SUPPORTED —lo mismo que Windows en una CPU sin AVX— y sin el es el contexto legado con las medidas de Wine (exception.c). */
typedef struct { s32 off; u32 len; } DN_CXCHUNK;
typedef struct { DN_CXCHUNK all, legacy, xstate; } DN_CONTEXT_EX;
typedef struct { u32 arch, supported, size, legacy, exsize, align, talign, flagoff; u16 nr; u16 r[12][2]; } DN_CXP;
static const DN_CXP DN_CXPARAMS[2] = {
    { 0x00100000u, 0xD810005Fu, 0x4D0, 0x4D0, 0x20, 7, 15, 0x30, 12,
      { {0x38,1}, {0x3a,4}, {0x42,1}, {0x48,0x10}, {0x78,2}, {0x98,1}, {0xa0,2}, {0xf8,1}, {0x100,8}, {0x2a0,0}, {0x4b0,0x10}, {0x4d0,0} } },
    { 0x00010000u, 0xD801007Fu, 0x2CC, 0xCC, 0x18, 3, 3, 0, 8,
      { {0x4,0x10}, {0x1c,8}, {0x8c,4}, {0x9c,2}, {0xb4,1}, {0xcc,0x20}, {0x1ec,0}, {0x2cc,0} } },
};
static const DN_CXP *dn_cxp(u32 fl)
{
    for (u32 i = 0; i < 2; ++i)
        if (fl & DN_CXPARAMS[i].arch) return (fl & ~DN_CXPARAMS[i].supported) ? 0 : &DN_CXPARAMS[i];
    return 0;
}
#define STATUS_NOT_SUPPORTED_ ((NTSTATUS)0xC00000BBu)
DN_EXPORT NTSTATUS RtlGetExtendedContextLength2(u32 fl, u32 *len, u64 mask)
{
    (void)mask;
    const DN_CXP *p = dn_cxp(fl);
    if (!p) return STATUS_INVALID_PARAMETER;
    if (fl & 0x40) return STATUS_NOT_SUPPORTED_;
    *len = p->size + p->exsize + p->align;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlGetExtendedContextLength(u32 fl, u32 *len) { return RtlGetExtendedContextLength2(fl, len, ~(u64)0); }
DN_EXPORT NTSTATUS RtlInitializeExtendedContext2(void *ctx, u32 fl, DN_CONTEXT_EX **out, u64 mask)
{
    (void)mask;
    const DN_CXP *p = dn_cxp(fl);
    if (!p) return STATUS_INVALID_PARAMETER;
    if (fl & 0x40) return STATUS_NOT_SUPPORTED_;
    u8 *c = (u8 *)(((u64)ctx + p->talign) & ~(u64)p->talign);
    *(u32 *)(c + p->flagoff) = fl;
    DN_CONTEXT_EX *x = (DN_CONTEXT_EX *)(c + p->size);
    *out = x;
    x->legacy.off = x->all.off = -(s32)p->size;
    x->legacy.len = (fl & 0x20) ? p->size : p->legacy;
    x->xstate.off = 25; x->xstate.len = 0;                      /* lo que Windows deja sin CONTEXT_XSTATE (medido por Wine) */
    x->all.len = p->size + 24;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlInitializeExtendedContext(void *ctx, u32 fl, DN_CONTEXT_EX **out) { return RtlInitializeExtendedContext2(ctx, fl, out, ~(u64)0); }
#define DN_KUSER_XSTATE ((void *)(u64)0x7FFE03D8u)
DN_EXPORT void *RtlLocateExtendedFeature2(DN_CONTEXT_EX *x, u32 id, void *cfg, u32 *len)
{
    (void)x;
    if (!cfg || cfg != DN_KUSER_XSTATE || id < 2 || id >= 64) return 0;
    if (len) *len = 0;                                          /* Features[id].Size: ninguna habilitada */
    return 0;
}
DN_EXPORT void *RtlLocateExtendedFeature(DN_CONTEXT_EX *x, u32 id, u32 *len) { return RtlLocateExtendedFeature2(x, id, DN_KUSER_XSTATE, len); }
DN_EXPORT void *RtlLocateLegacyContext(DN_CONTEXT_EX *x, u32 *len) { if (len) *len = x->legacy.len; return (u8 *)x + x->legacy.off; }
DN_EXPORT void RtlSetExtendedFeaturesMask(DN_CONTEXT_EX *x, u64 mask) { *(u64 *)((u8 *)x + x->xstate.off) = RtlGetEnabledExtendedFeatures(mask) & ~(u64)3; }
DN_EXPORT u64 RtlGetExtendedFeaturesMask(DN_CONTEXT_EX *x) { return *(u64 *)((u8 *)x + x->xstate.off) & ~(u64)3; }
/* Copia por tramos · cada tramo pertenece a una bandera (CONTROL, INTEGER, SEGMENTS, FLOATING_POINT, DEBUG); se copian los que la
 * mascara pide y las banderas del destino ganan las copiadas. */
static void dn_cx_ranges(u8 *d, u32 fl, const u8 *s, const DN_CXP *p)
{
    *(u32 *)(d + p->flagoff) |= fl;
    u32 start = 0;
    for (u32 i = 0; i < p->nr; ++i) {
        if (p->r[i][1] & fl) { if (!start) start = p->r[i][0]; }
        else if (start) { for (u32 k = start; k < p->r[i][0]; ++k) d[k] = s[k]; start = 0; }
    }
}
DN_EXPORT NTSTATUS RtlCopyExtendedContext(DN_CONTEXT_EX *dst, u32 fl, DN_CONTEXT_EX *src)
{
    const DN_CXP *p = dn_cxp(fl);
    if (!p) return STATUS_INVALID_PARAMETER;
    if (fl & 0x40) return STATUS_NOT_SUPPORTED_;
    dn_cx_ranges((u8 *)RtlLocateLegacyContext(dst, 0), fl, (const u8 *)RtlLocateLegacyContext(src, 0), p);
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlCopyContext(void *dst, u32 fl, void *src)
{
    if (fl & 0x40) return STATUS_NOT_SUPPORTED_;
    u32 arch = fl & (0x00010000u | 0x00100000u), size, foff;
    if (arch == 0x00100000u) { size = 0x4D0; foff = 0x30; }
    else if (arch == 0x00010000u) { size = 0x2CC; foff = 0; }
    else return STATUS_INVALID_PARAMETER;
    u8 *d = (u8 *)dst; const u8 *s = (const u8 *)src;
    u32 df = *(u32 *)(d + foff), sf = *(const u32 *)(s + foff);
    if ((df & 0x00110000u) != arch || (sf & 0x00110000u) != arch) return STATUS_INVALID_PARAMETER;
    fl &= sf;
    (void)size;
    const DN_CXP *p = dn_cxp(fl);
    if (!p) return STATUS_INVALID_PARAMETER;
    dn_cx_ranges(d, fl, s, p);
    return STATUS_SUCCESS;
}

/* ── LOS CONTEXTOS DE ACTIVACION (CreateActCtx, ActivateActCtx, FindActCtxSection*, QueryActCtx) ──
 * Un contexto es una tabla de redirecciones que sale de un MANIFIESTO (SxS).  daVE no lee manifiestos: un contexto creado es valido,
 * se cuenta, se activa y se consulta, pero no redirige nada —toda busqueda de seccion da STATUS_SXS_KEY_NOT_FOUND, que es lo que
 * Windows contesta para un nombre que el manifiesto no declara—.  DIVERGENCIA ANOTADA: un programa que dependa de comctl32 v6 o de
 * una COM sin registro por manifiesto no la ve.  La pila de activacion es la del TEB (+0x2C8, ACTIVATION_CONTEXT_STACK) y cada marco
 * es { Previous, ActivationContext, Flags }, con la galleta = el marco, como en Wine y en NT. */
#define DN_ACTX_MAGIC 0xC07E3E11u
#define STATUS_SXS_KEY_NOT_FOUND_ ((NTSTATUS)0xC0150008u)
typedef struct { u32 magic; s32 ref; u32 flags; u32 _pad; } DN_ACTX;
typedef struct DN_ACTFRAME { struct DN_ACTFRAME *prev; void *ctx; u32 flags; } DN_ACTFRAME;
typedef struct { DN_ACTFRAME *active; void *cache_f, *cache_b; u32 flags, next_cookie, stack_id; } DN_ACTSTACK;
static DN_ACTX dn_actx_process = { DN_ACTX_MAGIC, 1, 0, 0 };     /* el del proceso: sin manifiesto, nunca se libera */
static void *dn_actx_live[64];
static volatile int dn_actx_lock;
static void dn_actx_acq(void) { while (__atomic_exchange_n(&dn_actx_lock, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause(); }
static void dn_actx_rel(void) { __atomic_store_n(&dn_actx_lock, 0, __ATOMIC_RELEASE); }
/* ¿Es un contexto nuestro? · por registro, sin leer un puntero cualquiera (Wine lo hace bajo __TRY). */
static DN_ACTX *dn_actx_check(void *h)
{
    if (!h || h == (void *)-1) return 0;
    if (h == &dn_actx_process) return &dn_actx_process;
    DN_ACTX *r = 0;
    dn_actx_acq();
    for (u32 i = 0; i < 64; ++i) if (dn_actx_live[i] == h) { r = (DN_ACTX *)h; break; }
    dn_actx_rel();
    return r;
}
static DN_ACTSTACK *dn_actstack(void)
{
    u8 *t = dn_teb();
    if (!t) return 0;
    DN_ACTSTACK *s = *(DN_ACTSTACK **)(t + 0x2C8);
    if (!s) {
        s = (DN_ACTSTACK *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, sizeof(*s));
        if (s) { s->cache_f = s->cache_b = &s->cache_f; *(DN_ACTSTACK **)(t + 0x2C8) = s; }
    }
    return s;
}
DN_EXPORT void RtlAddRefActivationContext(void *h)
{ DN_ACTX *a = dn_actx_check(h); if (a) __atomic_add_fetch(&a->ref, 1, __ATOMIC_ACQ_REL); }
DN_EXPORT void RtlReleaseActivationContext(void *h)
{
    DN_ACTX *a = dn_actx_check(h);
    if (!a || a == &dn_actx_process) return;
    if (__atomic_sub_fetch(&a->ref, 1, __ATOMIC_ACQ_REL)) return;
    dn_actx_acq();
    for (u32 i = 0; i < 64; ++i) if (dn_actx_live[i] == a) dn_actx_live[i] = 0;
    dn_actx_rel();
    a->magic = 0;
    dn_free(a);
}
/* ACTCTXW x64: cbSize(0) dwFlags(4) lpSource(8) wProcessorArchitecture(16) wLangId(18) lpAssemblyDirectory(24) lpResourceName(32)
 * lpApplicationName(40) hModule(48).  Cada bandera exige que cbSize llegue a su campo (RTL_SIZEOF_THROUGH_FIELD). */
DN_EXPORT NTSTATUS RtlCreateActivationContext(void **out, const void *pv)
{
    const u8 *p = (const u8 *)pv;
    if (!p) return STATUS_INVALID_PARAMETER;
    u32 cb = *(const u32 *)p, fl = *(const u32 *)(p + 4);
    if ((fl & ~0xFFu) || cb < 16 || ((fl & 0x01) && cb < 18) || ((fl & 0x02) && cb < 20) || ((fl & 0x04) && cb < 32) ||
        ((fl & 0x08) && cb < 40) || ((fl & 0x20) && cb < 48) || ((fl & 0x80) && cb < 56))
        return STATUS_INVALID_PARAMETER;
    if ((fl & 0x08) && !*(void *const *)(p + 32)) return STATUS_INVALID_PARAMETER;
    /* El manifiesto no se interpreta, pero SI se exige: sin modulo es un ARCHIVO (que no exista es ERROR_FILE_NOT_FOUND) y tiene que
     * ser un manifiesto —un «<assembly» en su primer KiB, en ASCII/UTF-8 o UTF-16—, si no Windows no puede generar el contexto
     * (STATUS_SXS_CANT_GEN_ACTCTX → ERROR_SXS_CANT_GEN_ACTCTX).  Con modulo, el recurso RT_MANIFEST (24) tiene que estar. */
    const u16 *src = *(const u16 *const *)(p + 8);
    if (fl & 0x80) {
        LDR_RESOURCE_INFO ri; ri.Type = 24; ri.Name = (fl & 0x08) ? (u64)*(void *const *)(p + 32) : 1; ri.Language = 0;
        void *ent = 0;
        NTSTATUS rs = LdrFindResource_U(*(void *const *)(p + 48), &ri, 2, &ent);
        if (rs) return rs;
    } else {
        if (!src) return STATUS_INVALID_PARAMETER;
        UNICODE_STRING nt;
        if (!RtlDosPathNameToNtPathName_U(src, &nt, 0, 0)) return (NTSTATUS)0xC0000033u;   /* STATUS_OBJECT_NAME_INVALID */
        u32 fl_len = 0; u8 *f = dn_read_whole(nt.Buffer, &fl_len);
        if (!f) {                                               /* el motivo es el de NtOpenFile: archivo o directorio que falta */
            dn_openfile_fn op = (dn_openfile_fn)dave_native_imports[DN_IMP_OpenFile];
            struct { u32 len; u32 pad; void *root; UNICODE_STRING *name; u32 attr; u32 pad2; void *sd, *qos; } oa = { 48, 0, 0, &nt, 0x40, 0, 0, 0 };
            u64 iosb[2] = { 0, 0 }; void *h = 0;
            NTSTATUS os = op ? op(&h, 0x80100080, &oa, iosb, 1, 0x20) : (NTSTATUS)0xC0000034u;
            if (!os) { DN_IMP(dn_close_fn, DN_IMP_Close)(h); os = (NTSTATUS)0xC0150002u; }   /* existe pero no se lee: no hay manifiesto */
            RtlFreeUnicodeString(&nt);
            return os;
        }
        RtlFreeUnicodeString(&nt);
        static const char TAG[] = "<assembly";
        int ok = 0; u32 lim = fl_len < 1024 ? fl_len : 1024;
        for (u32 i = 0; i + 9 <= lim && !ok; ++i) {
            u32 k = 0; while (k < 9 && f[i + k] == (u8)TAG[k]) ++k;
            if (k == 9) ok = 1;
            k = 0; while (k < 9 && i + 2 * k + 1 < lim && f[i + 2 * k] == (u8)TAG[k] && !f[i + 2 * k + 1]) ++k;
            if (k == 9) ok = 1;
        }
        RtlFreeHeap(0, 0, f);
        if (!ok) return (NTSTATUS)0xC0150002u;                  /* STATUS_SXS_CANT_GEN_ACTCTX */
    }
    DN_ACTX *a = (DN_ACTX *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, sizeof(*a));
    if (!a) return STATUS_NO_MEMORY;
    a->magic = DN_ACTX_MAGIC; a->ref = 1; a->flags = fl;
    dn_actx_acq();
    u32 i = 0; while (i < 64 && dn_actx_live[i]) ++i;
    if (i < 64) dn_actx_live[i] = a;
    dn_actx_rel();
    if (i == 64) { dn_free(a); return STATUS_NO_MEMORY; }
    *out = a;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlZombifyActivationContext(void *h) { return dn_actx_check(h) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER; }
DN_EXPORT NTSTATUS RtlActivateActivationContextEx(u32 flags, u8 *teb, void *h, u64 *cookie)
{
    (void)flags; (void)teb;
    DN_ACTSTACK *s = dn_actstack();
    if (!s) return STATUS_NO_MEMORY;
    DN_ACTFRAME *f = (DN_ACTFRAME *)RtlAllocateHeap(0, 0, sizeof(*f));
    if (!f) return STATUS_NO_MEMORY;
    f->prev = s->active; f->ctx = h; f->flags = 0;
    s->active = f;
    RtlAddRefActivationContext(h);
    *cookie = (u64)f;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlActivateActivationContext(u32 unused, void *h, u64 *cookie)
{ (void)unused; return RtlActivateActivationContextEx(0, dn_teb(), h, cookie); }
DN_EXPORT void RtlDeactivateActivationContext(u32 flags, u64 cookie)
{
    DN_ACTSTACK *s = dn_actstack();
    DN_ACTFRAME *top = s ? s->active : 0, *f = top;
    while (f && (u64)f != cookie) f = f->prev;
    if (!f) RtlRaiseStatus((NTSTATUS)0xC0150010u);              /* STATUS_SXS_INVALID_DEACTIVATION */
    if (f != top && !(flags & 1)) RtlRaiseStatus((NTSTATUS)0xC015000Fu);   /* STATUS_SXS_EARLY_DEACTIVATION */
    s->active = f->prev;
    while (top != s->active) { DN_ACTFRAME *p = top->prev; RtlReleaseActivationContext(top->ctx); dn_free(top); top = p; }
}
DN_EXPORT void RtlFreeActivationContextStack(DN_ACTSTACK *s)
{
    if (!s) return;
    DN_ACTFRAME *f = s->active;
    while (f) { DN_ACTFRAME *p = f->prev; RtlReleaseActivationContext(f->ctx); dn_free(f); f = p; }
    s->active = 0;
}
DN_EXPORT void RtlFreeThreadActivationContextStack(void) { u8 *t = dn_teb(); if (t) RtlFreeActivationContextStack(*(DN_ACTSTACK **)(t + 0x2C8)); }
static void *dn_actx_current(void) { DN_ACTSTACK *s = dn_actstack(); return (s && s->active) ? s->active->ctx : 0; }
DN_EXPORT NTSTATUS RtlGetActiveActivationContext(void **h) { *h = dn_actx_current(); RtlAddRefActivationContext(*h); return STATUS_SUCCESS; }
DN_EXPORT u8 RtlIsActivationContextActive(void *h)
{
    DN_ACTSTACK *s = dn_actstack();
    for (DN_ACTFRAME *f = s ? s->active : 0; f; f = f->prev) if (f->ctx == h) return 1;
    return 0;
}
/* QueryActCtxW · las seis clases.  Sin manifiesto no hay ensamblados: el detalle dice 0, el nivel de ejecucion «sin especificar» y
 * la compatibilidad 0 elementos; los indices de ensamblado no existen (INVALID_PARAMETER, como Wine con num_assemblies == 0).  El
 * directorio de la aplicacion es el de la imagen del proceso, con su barra final. */
DN_EXPORT NTSTATUS RtlQueryInformationActivationContext(u32 flags, void *h, void *sub, u32 cls, void *buf, u64 size, u64 *ret)
{
    (void)sub;
    if (ret) *ret = 0;
    if (flags & 0x04) { if (h) return STATUS_INVALID_PARAMETER; h = dn_actx_current(); }
    else if (flags & (0x08 | 0x10)) { if (!h) return STATUS_INVALID_PARAMETER; h = &dn_actx_process; }
    else if (!h && cls != 1) h = &dn_actx_process;
    u8 *b = (u8 *)buf;
    switch (cls) {
    case 1: {                                                   /* ACTIVATION_CONTEXT_BASIC_INFORMATION { HANDLE; DWORD } */
        if (ret) *ret = 16;
        if (!b || size < 16) return STATUS_BUFFER_TOO_SMALL;
        *(void **)b = h; *(u32 *)(b + 8) = 0;
        if (!(flags & 0x80000000u)) RtlAddRefActivationContext(h);
        return STATUS_SUCCESS; }
    case 2: {                                                   /* ACTIVATION_CONTEXT_DETAILED_INFORMATION · 64 B + el directorio */
        if (!dn_actx_check(h)) return STATUS_INVALID_PARAMETER;
        u8 *peb = dn_peb(); u8 *pp = peb ? *(u8 **)(peb + 0x20) : 0;
        const UNICODE_STRING *img = pp ? (const UNICODE_STRING *)(pp + 0x60) : 0;
        u32 dl = 0;
        if (img && img->Buffer) for (u32 i = 0; i < img->Length / 2u; ++i) if (img->Buffer[i] == '\\') dl = i + 1;
        u64 need = 64 + (dl ? (dl + 1) * 2u : 0);
        if (ret) *ret = need;
        if (!b || size < need) return STATUS_BUFFER_TOO_SMALL;
        for (u32 i = 0; i < 64; ++i) b[i] = 0;
        *(u32 *)(b + 12) = 0;                                   /* ulRootManifestPathType */
        *(u32 *)(b + 20) = 1;                                   /* ulRootConfigurationPathType · NONE */
        *(u32 *)(b + 28) = 2;                                   /* ulAppDirPathType · WIN32_FILE */
        *(u32 *)(b + 32) = dl;
        if (dl) {
            u16 *d = (u16 *)(b + 64);
            for (u32 i = 0; i < dl; ++i) d[i] = img->Buffer[i];
            d[dl] = 0;
            *(u16 **)(b + 56) = d;
        }
        return STATUS_SUCCESS; }
    case 3: case 4:
        return STATUS_INVALID_PARAMETER;                        /* no hay ensamblado n */
    case 5: {                                                   /* ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION { flags; RunLevel; UiAccess } */
        if (!dn_actx_check(h)) return STATUS_INVALID_PARAMETER;
        if (ret) *ret = 12;
        if (!b || size < 12) return STATUS_BUFFER_TOO_SMALL;
        for (u32 i = 0; i < 12; ++i) b[i] = 0;
        return STATUS_SUCCESS; }
    case 6: {                                                   /* ACTIVATION_CONTEXT_COMPATIBILITY_INFORMATION { ElementCount } */
        if (!dn_actx_check(h)) return STATUS_INVALID_PARAMETER;
        if (ret) *ret = 4;
        if (!b || size < 4) return STATUS_BUFFER_TOO_SMALL;
        *(u32 *)b = 0;
        return STATUS_SUCCESS; }
    default:
        return STATUS_INVALID_PARAMETER;
    }
}
/* ACTCTX_SECTION_KEYED_DATA: cbSize >= offsetof(ulAssemblyRosterIndex) = 0x30; la unica bandera es RETURN_HACTCTX (1). */
DN_EXPORT NTSTATUS RtlFindActivationContextSectionString(u32 flags, const void *guid, u32 kind, const UNICODE_STRING *name, void *data)
{
    (void)kind;
    if (guid || (flags & ~1u)) return STATUS_INVALID_PARAMETER;
    if ((data && *(const u32 *)data < 0x30) || !name || !name->Buffer) return STATUS_INVALID_PARAMETER;
    return STATUS_SXS_KEY_NOT_FOUND_;
}
DN_EXPORT NTSTATUS RtlFindActivationContextSectionGuid(u32 flags, const void *extguid, u32 kind, const void *guid, void *data)
{
    (void)kind;
    if (extguid || (flags & ~1u)) return STATUS_INVALID_PARAMETER;
    if (!data || *(const u32 *)data < 0x30 || !guid) return STATUS_INVALID_PARAMETER;
    return STATUS_SXS_KEY_NOT_FOUND_;
}
/* Los espacios de nombres de windowsSettings que Windows acepta; otro es INVALID_PARAMETER.  Sin manifiesto no hay ajuste: KEY_NOT_FOUND. */
static int dn_wcs_eq_a(const u16 *w, const char *a) { while (*a && *w == (u8)*a) { ++w; ++a; } return !*a && !*w; }
DN_EXPORT NTSTATUS RtlQueryActivationContextApplicationSettings(u32 flags, void *h, const u16 *ns, const u16 *name, u16 *buf, u64 size, u64 *written)
{
    (void)name; (void)buf; (void)size; (void)written;
    if (flags) return STATUS_INVALID_PARAMETER;
    if (ns) {
        static const char NS[] = "http://schemas.microsoft.com/SMI/2005/WindowsSettings\0http://schemas.microsoft.com/SMI/2011/WindowsSettings\0"
                                 "http://schemas.microsoft.com/SMI/2016/WindowsSettings\0http://schemas.microsoft.com/SMI/2017/WindowsSettings\0"
                                 "http://schemas.microsoft.com/SMI/2019/WindowsSettings\0http://schemas.microsoft.com/SMI/2020/WindowsSettings\0";
        int ok = 0;
        for (const char *p = NS; *p; p += dn_strlen(p) + 1) if (dn_wcs_eq_a(ns, p)) { ok = 1; break; }
        if (!ok) return STATUS_INVALID_PARAMETER;
    }
    if (!h) h = &dn_actx_process;
    if (!dn_actx_check(h)) return STATUS_INVALID_PARAMETER;
    return STATUS_SXS_KEY_NOT_FOUND_;
}

/* ── EL MONTON POR DENTRO (HeapQueryInformation, HeapSetInformation, HeapWalk, GlobalAlloc movible) ──
 * HeapCompatibilityInformation es 2 (LFH): Windows lo activa por defecto y SOLO lo apaga bajo un depurador —leerlo en 0 es una
 * comprobacion anti-depuracion conocida—.  Una vez activo no se apaga (pedir 0 es STATUS_UNSUCCESSFUL).
 * El valor de usuario de un bloque (HEAP_SETTABLE_USER_VALUE, 0x100, y las banderas 0x200-0x800) es lo que kernelbase usa para
 * GlobalAlloc/LocalAlloc MOVIBLES: guarda el handle en el bloque y GlobalHandle lo lee.  Vive en una tabla aparte, por puntero. */
static volatile u32 dn_heap_compat = 2;
DN_EXPORT NTSTATUS RtlQueryHeapInformation(void *heap, u32 cls, void *info, u64 size, u64 *ret)
{
    (void)heap;
    if (cls != 0) return (NTSTATUS)0xC0000003u;                 /* STATUS_INVALID_INFO_CLASS */
    if (ret) *ret = 4;
    if (size < 4) return STATUS_BUFFER_TOO_SMALL;
    *(u32 *)info = dn_heap_compat;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlSetHeapInformation(void *heap, u32 cls, void *info, u64 size)
{
    (void)heap;
    if (cls != 0) return STATUS_SUCCESS;                        /* TerminationOnCorruption, OptimizeResources: aceptadas */
    if (size < 4) return STATUS_BUFFER_TOO_SMALL;
    u32 v = *(const u32 *)info;
    if (v == 2) return STATUS_SUCCESS;
    return (NTSTATUS)0xC0000001u;                               /* STATUS_UNSUCCESSFUL · el LFH no se apaga */
}
typedef struct { void *p; void *val; u32 fl; u32 _pad; } DN_UV;
#define DN_UV_N 4096u
static DN_UV *dn_uv;
static u32 dn_uv_hash(void *p) { u64 x = (u64)p >> 4; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ull; return (u32)(x >> 40) & (DN_UV_N - 1); }
static DN_UV *dn_uv_find(void *p, int make)                     /* bajo dn_hacq */
{
    if (!dn_uv) {
        if (!make) return 0;
        dn_uv = (DN_UV *)dn_vm(DN_UV_N * sizeof(DN_UV));
        if (!dn_uv) return 0;
    }
    u32 i = dn_uv_hash(p);
    for (u32 k = 0; k < DN_UV_N; ++k, i = (i + 1) & (DN_UV_N - 1)) {
        if (dn_uv[i].p == p) return &dn_uv[i];
        if (!dn_uv[i].p) {
            if (!make || dn_uv_used >= DN_UV_N - 1) return 0;
            dn_uv[i].p = p; dn_uv[i].val = 0; dn_uv[i].fl = 0; ++dn_uv_used;
            return &dn_uv[i];
        }
    }
    return 0;
}
static void dn_uv_drop(void *p)                                 /* bajo dn_hacq · borrado con reinsercion del racimo */
{
    if (!dn_uv || !dn_uv_used) return;
    DN_UV *e = dn_uv_find(p, 0);
    if (!e) return;
    u32 i = (u32)(e - dn_uv);
    dn_uv[i].p = 0; --dn_uv_used;
    for (u32 j = (i + 1) & (DN_UV_N - 1); dn_uv[j].p; j = (j + 1) & (DN_UV_N - 1)) {
        DN_UV t = dn_uv[j]; dn_uv[j].p = 0; --dn_uv_used;
        DN_UV *n = dn_uv_find(t.p, 1); if (n) { n->val = t.val; n->fl = t.fl; }
    }
}
static void dn_uv_alloc(void *p, u32 flags)
{ if (!p || !(flags & 0xF00u)) return; dn_hacq(); DN_UV *e = dn_uv_find(p, 1); if (e) { e->fl = flags & 0xF00u; e->val = 0; } dn_hrel(); }
static void dn_uv_move(void *from, void *to)
{
    if (!dn_uv_used) return;
    dn_hacq();
    DN_UV *e = dn_uv_find(from, 0);
    if (e && from != to) { void *v = e->val; u32 f = e->fl; dn_uv_drop(from); DN_UV *n = dn_uv_find(to, 1); if (n) { n->val = v; n->fl = f; } }
    dn_hrel();
}
DN_EXPORT u8 RtlGetUserInfoHeap(void *heap, u32 flags, void *p, void **val, u32 *ufl)
{
    (void)heap; (void)flags;
    *ufl = 0;
    dn_hacq();
    if (!dn_hdr_of(p)) { dn_hrel(); *val = 0; return 0; }
    DN_UV *e = dn_uv_find(p, 0);
    if (e) { *ufl = e->fl & ~0x100u; *val = e->val; }
    dn_hrel();
    return 1;
}
DN_EXPORT u8 RtlSetUserValueHeap(void *heap, u32 flags, void *p, void *val)
{
    (void)heap; (void)flags;
    dn_hacq();
    DN_UV *e = dn_hdr_of(p) ? dn_uv_find(p, 0) : 0;
    u8 ok = e && (e->fl & 0x100u);
    if (ok) e->val = val;
    dn_hrel();
    return ok;
}
DN_EXPORT u8 RtlSetUserFlagsHeap(void *heap, u32 flags, void *p, u32 clear, u32 set)
{
    (void)heap; (void)flags;
    if ((clear | set) & ~0xE00u) return 0;
    dn_hacq();
    DN_UV *e = dn_hdr_of(p) ? dn_uv_find(p, 0) : 0;
    if (e) e->fl = (e->fl & ~clear) | set;
    dn_hrel();
    return e != 0;
}
/* HeapWalk · rtl_heap_entry { lpData; cbData; cbOverhead; iRegionIndex; wFlags; union { Block; Region } } (48 B).  Recorre cada trozo
 * (una entrada REGION y despues sus bloques contiguos, ocupados o libres, hasta donde se uso) y despues los bloques grandes.  El
 * estado ES la entrada anterior, como en Windows. */
#define DN_HE_BUSY 0x0001u
#define DN_HE_REGION 0x0002u
#define DN_HE_BLOCK 0x0010u
#define DN_HE_COMMITTED 0x4000u
static u64 dn_chunk_used(u32 i) { return (i + 1 == dn_nchunks) ? (u64)(dn_cur - dn_chunks[i].base) : dn_chunks[i].used; }
static void dn_walk_block(u8 *e, u8 *blk)
{
    dn_hdr *h = (dn_hdr *)blk; u64 bs = (u64)32 << h->cls;
    *(void **)e = blk + DN_HDR; e[16] = (u8)DN_HDR; e[17] = 0;
    if (h->magic == DN_HMAGIC) { *(u64 *)(e + 8) = h->size; *(u16 *)(e + 18) = DN_HE_COMMITTED | DN_HE_BLOCK | DN_HE_BUSY; }
    else { *(u64 *)(e + 8) = bs - DN_HDR; *(u16 *)(e + 18) = 0; }
    for (u32 i = 24; i < 48; ++i) e[i] = 0;
}
static void dn_walk_region(u8 *e, u32 i)
{
    *(void **)e = dn_chunks[i].base; *(u64 *)(e + 8) = 0; e[16] = 0; e[17] = 0; *(u16 *)(e + 18) = DN_HE_REGION;
    *(u32 *)(e + 24) = (u32)dn_chunks[i].size; *(u32 *)(e + 28) = 0;
    *(void **)(e + 32) = dn_chunks[i].base; *(void **)(e + 40) = dn_chunks[i].base + dn_chunks[i].size;
}
static NTSTATUS dn_walk_from_chunk(u8 *e, u32 i)
{
    for (; i < dn_nchunks; ++i) { dn_walk_region(e, i); return STATUS_SUCCESS; }
    if (!dn_nbigs) return STATUS_NO_MORE_ENTRIES;
    dn_hdr *h = (dn_hdr *)dn_bigs[0].base;
    *(void **)e = dn_bigs[0].base + DN_HDR; *(u64 *)(e + 8) = h->size; e[16] = (u8)DN_HDR; e[17] = 0;
    *(u16 *)(e + 18) = DN_HE_COMMITTED | DN_HE_BLOCK | DN_HE_BUSY;
    for (u32 k = 24; k < 48; ++k) e[k] = 0;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlWalkHeap(void *heap, void *entry)
{
    (void)heap;
    u8 *e = (u8 *)entry;
    if (!e) return STATUS_INVALID_PARAMETER;
    u8 *d = *(u8 **)e; u16 fl = *(u16 *)(e + 18);
    NTSTATUS st = STATUS_INVALID_PARAMETER;
    dn_hacq();
    if (!d) st = dn_walk_from_chunk(e, 0);
    else if (fl & DN_HE_REGION) {
        for (u32 i = 0; i < dn_nchunks; ++i) if (dn_chunks[i].base == d) {
            { u32 h0 = i == 0 ? DN_HEAP0_HDR : 0;
              st = dn_chunk_used(i) > h0 ? (dn_walk_block(e, d + h0), STATUS_SUCCESS) : dn_walk_from_chunk(e, i + 1); }
            break;
        }
    } else {
        int found = 0;
        for (u32 i = 0; i < dn_nchunks && !found; ++i) {
            u8 *b = dn_chunks[i].base;
            if (d < b + DN_HDR || d >= b + dn_chunks[i].size) continue;
            found = 1;
            u8 *nx = d - DN_HDR + ((u64)32 << ((dn_hdr *)(d - DN_HDR))->cls);
            st = (nx < b + dn_chunk_used(i)) ? (dn_walk_block(e, nx), STATUS_SUCCESS) : dn_walk_from_chunk(e, i + 1);
        }
        for (u32 j = 0; j < dn_nbigs && !found; ++j) if (d == dn_bigs[j].base + DN_HDR) {
            found = 1;
            if (j + 1 < dn_nbigs) {
                dn_hdr *h = (dn_hdr *)dn_bigs[j + 1].base;
                *(void **)e = dn_bigs[j + 1].base + DN_HDR; *(u64 *)(e + 8) = h->size;
                st = STATUS_SUCCESS;
            } else st = STATUS_NO_MORE_ENTRIES;
        }
    }
    dn_hrel();
    return st;
}

/* ── LOS OBJETOS DE SEGURIDAD PRIVADOS (CreatePrivateObjectSecurity*, ConvertToAutoInheritPrivateObjectSecurity) ──
 * Wine los deja en un stub que da TODOS acceso con dueño Todos.  Aca se arma el descriptor como NT: dueño y grupo del creador o del
 * token (TokenOwner / TokenPrimaryGroup); DACL explicita del creador si la trae, si no la HEREDADA del padre (OI/CI/NP/IO, con
 * CREATOR OWNER/GROUP sustituidos y los GENERIC_* traducidos por el GenericMapping), si no la defaulteada del creador, y si no la
 * TokenDefaultDacl; SACL solo la del creador.  Autoherencia (SEF_DACL_AUTO_INHERIT): la explicita se completa con la heredada y el
 * descriptor lleva SE_DACL_AUTO_INHERITED.  DIVERGENCIA ANOTADA: no hereda SACL del padre ni ACE de objeto por tipo (GUID). */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_optok_fn)(void *, u32, void **);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_qtok_fn)(void *, u32, void *, u32, u32 *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_duptok_fn)(void *, u32, void *, u8, u32, void **);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_sit_fn)(void *, u32, void *, u32);
static NTSTATUS dn_tok_info(void *tok, u32 cls, u8 *buf, u32 cap)
{
    void *h = tok; NTSTATUS st;
    if (!h && (st = DN_IMP(dn_optok_fn, DN_IMP_OpenProcTok)((void *)(s64)-1, 0x8 /* TOKEN_QUERY */, &h))) return st;
    u32 ret = 0;
    st = DN_IMP(dn_qtok_fn, DN_IMP_QueryTok)(h, cls, buf, cap, &ret);
    if (!tok) DN_IMP(dn_close_fn, DN_IMP_Close)(h);
    return st;
}
static const u8 DN_SID_CREATOR_OWNER[12] = { 1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0 };
static const u8 DN_SID_CREATOR_GROUP[12] = { 1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0 };
static int dn_sid_is(const u8 *a, const u8 *b) { return RtlEqualSid((const DN_SID *)a, (const DN_SID *)b); }
static u32 dn_map_generic(u32 m, const u32 *map)
{
    if (!map) return m;
    if (m & 0x80000000u) m |= map[0];
    if (m & 0x40000000u) m |= map[1];
    if (m & 0x20000000u) m |= map[2];
    if (m & 0x10000000u) m |= map[3];
    return m & ~0xF0000000u;
}
/* Agrega una ACE a `acl` (con espacio de sobra) · tipos basicos (0-3, 0x11): cuerpo { mask; SID } y se puede sustituir el SID y
 * traducir la mascara; los de objeto (5-8) se copian tal cual con las banderas nuevas. */
static void dn_ace_emit(u8 *acl, const u8 *ace, u8 flags, const u8 *sid, const u32 *map)
{
    DN_ACE_HDR *t; RtlFirstFreeAce((DN_ACL *)acl, &t);
    u8 *d = (u8 *)t; u8 type = ace[0];
    int basic = type <= 3 || type == 0x11;
    const u8 *s = basic ? (sid ? sid : ace + 8) : 0;
    u32 sz = basic ? 8u + RtlLengthSid((const DN_SID *)s) : *(const u16 *)(ace + 2);
    if (basic) {
        d[0] = type; d[1] = flags; *(u16 *)(d + 2) = (u16)sz;
        u32 m = *(const u32 *)(ace + 4);
        *(u32 *)(d + 4) = (flags & 0x08) ? m : dn_map_generic(m, map);
        for (u32 i = 0; i < sz - 8; ++i) d[8 + i] = s[i];
    } else {
        for (u32 i = 0; i < sz; ++i) d[i] = ace[i];
        d[1] = flags;
    }
    ((DN_ACL *)acl)->AceCount++;
}
/* La herencia de una ACL · por cada ACE heredable del padre, lo que recibe el hijo (objeto o contenedor). */
static void dn_acl_inherit(u8 *out, const DN_ACL *par, int container, const u8 *owner, const u8 *group, const u32 *map)
{
    if (!par) return;
    const u8 *ace = (const u8 *)(par + 1);
    for (u32 i = 0; i < par->AceCount; ace += *(const u16 *)(ace + 2), ++i) {
        u8 f = ace[1];
        u8 oi = f & 0x01, ci = f & 0x02, np = f & 0x04;
        const u8 *asid = (ace[0] <= 3 || ace[0] == 0x11) ? ace + 8 : 0;
        const u8 *subst = 0;
        if (asid && dn_sid_is(asid, DN_SID_CREATOR_OWNER)) subst = owner;
        else if (asid && dn_sid_is(asid, DN_SID_CREATOR_GROUP)) subst = group;
        int generic = (ace[0] <= 3) && (*(const u32 *)(ace + 4) & 0xF0000000u);
        if (!container) { if (oi) dn_ace_emit(out, ace, 0x10, subst, map); continue; }
        if (ci) {
            if (np) { dn_ace_emit(out, ace, 0x10, subst, map); continue; }
            if (!subst && !generic) { dn_ace_emit(out, ace, (u8)((f & 0x03) | 0x10), 0, map); continue; }
            dn_ace_emit(out, ace, 0x10, subst, map);                        /* la efectiva, ya resuelta */
            dn_ace_emit(out, ace, (u8)((f & 0x03) | 0x08 | 0x10), 0, 0);    /* y la que sigue bajando, intacta */
        } else if (oi && !np) {
            dn_ace_emit(out, ace, (u8)(0x01 | 0x08 | 0x10), 0, 0);
        }
    }
}
static void dn_acl_append(u8 *out, const DN_ACL *src, const u32 *map)
{
    if (!src) return;
    const u8 *ace = (const u8 *)(src + 1);
    for (u32 i = 0; i < src->AceCount; ace += *(const u16 *)(ace + 2), ++i) dn_ace_emit(out, ace, ace[1], 0, map);
}
static u32 dn_acl_inheritable(const DN_ACL *par, int container)
{
    if (!par) return 0;
    const u8 *ace = (const u8 *)(par + 1); u32 n = 0;
    for (u32 i = 0; i < par->AceCount; ace += *(const u16 *)(ace + 2), ++i)
        if ((ace[1] & 0x01) || (container && (ace[1] & 0x02))) ++n;
    return n;
}
static NTSTATUS dn_new_secobj(void *parent, void *creator, void **out, u8 container, u32 sef, void *token, const u32 *map, u16 extra_ctl)
{
    if (!out) return STATUS_INVALID_PARAMETER;
    u8 tokbuf[512]; void *o = 0, *g = 0; u8 def = 0;
    const u8 *owner = 0, *group = 0;
    if (creator) { RtlGetOwnerSecurityDescriptor(creator, &o, &def); RtlGetGroupSecurityDescriptor(creator, &g, &def); }
    u8 obuf[80], gbuf[80];
    if (o) owner = (const u8 *)o;
    else { NTSTATUS st = dn_tok_info(token, 4, tokbuf, sizeof(tokbuf)); if (st) return st;
           RtlCopySid(sizeof(obuf), (DN_SID *)obuf, *(DN_SID **)tokbuf); owner = obuf; }
    if (g) group = (const u8 *)g;
    else { NTSTATUS st = dn_tok_info(token, 5, tokbuf, sizeof(tokbuf)); if (st) return st;
           RtlCopySid(sizeof(gbuf), (DN_SID *)gbuf, *(DN_SID **)tokbuf); group = gbuf; }
    u8 cpres = 0, cdef = 0, spres = 0, sdef = 0, ppres = 0, pdef = 0;
    void *cacl = 0, *sacl = 0, *pacl = 0;
    u16 cctl = 0; u32 crev = 0;
    if (creator) {
        RtlGetDaclSecurityDescriptor(creator, &cpres, &cacl, &cdef);
        RtlGetSaclSecurityDescriptor(creator, &spres, &sacl, &sdef);
        RtlGetControlSecurityDescriptor(creator, &cctl, &crev);
    }
    if (parent) RtlGetDaclSecurityDescriptor(parent, &ppres, &pacl, &pdef);
    const DN_ACL *pa = ppres ? (const DN_ACL *)pacl : 0;
    u32 cap = 64 + (pa ? pa->AclSize * 2u : 0) + (cacl ? ((const DN_ACL *)cacl)->AclSize : 0) + 512;
    u8 *dacl = (u8 *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, cap);
    if (!dacl) return STATUS_NO_MEMORY;
    RtlCreateAcl((DN_ACL *)dacl, cap, 2);
    int null_dacl = 0; u16 ctl = 0x8000u | 0x0004u | extra_ctl;
    int protect = (cctl & 0x1000u) != 0;
    if (cpres && !cdef) {                                       /* explicita */
        if (!cacl) null_dacl = 1;
        else dn_acl_append(dacl, (const DN_ACL *)cacl, map);
        if ((sef & 1) && !protect && cacl) { dn_acl_inherit(dacl, pa, container, owner, group, map); ctl |= 0x0400u; }
        if (protect) ctl |= 0x1000u;
    } else if (dn_acl_inheritable(pa, container)) {
        dn_acl_inherit(dacl, pa, container, owner, group, map);
        if (sef & 1) ctl |= 0x0400u;
    } else if (cpres) {
        if (!cacl) null_dacl = 1; else dn_acl_append(dacl, (const DN_ACL *)cacl, map);
    } else {
        NTSTATUS st = dn_tok_info(token, 6, tokbuf, sizeof(tokbuf));
        if (st) { dn_free(dacl); return st; }
        if (*(DN_ACL **)tokbuf) dn_acl_append(dacl, *(DN_ACL **)tokbuf, map); else null_dacl = 1;
    }
    /* La ACL cierra en su ultimo ACE: AclSize es lo usado, no la capacidad del borrador. */
    DN_ACE_HDR *end; RtlFirstFreeAce((DN_ACL *)dacl, &end);
    u32 dsz = null_dacl ? 0 : (u32)((u8 *)end - dacl);
    if (!null_dacl) ((DN_ACL *)dacl)->AclSize = (u16)dsz;
    u32 ssz = (spres && sacl) ? ((const DN_ACL *)sacl)->AclSize : 0;
    u32 osz = RtlLengthSid((const DN_SID *)owner), gsz = RtlLengthSid((const DN_SID *)group);
    u32 need = 20 + osz + gsz + ssz + dsz;
    u8 *sd = (u8 *)RtlAllocateHeap(0, HEAP_ZERO_MEMORY, need);
    if (!sd) { dn_free(dacl); return STATUS_NO_MEMORY; }
    sd[0] = 1;
    if (ssz) ctl |= 0x0010u;
    u32 at = 20;
    if (ssz) { *(u32 *)(sd + 12) = at; for (u32 i = 0; i < ssz; ++i) sd[at + i] = ((const u8 *)sacl)[i]; at += ssz; }
    if (dsz) { *(u32 *)(sd + 16) = at; for (u32 i = 0; i < dsz; ++i) sd[at + i] = dacl[i]; at += dsz; }
    *(u32 *)(sd + 4) = at; for (u32 i = 0; i < osz; ++i) sd[at + i] = owner[i]; at += osz;
    *(u32 *)(sd + 8) = at; for (u32 i = 0; i < gsz; ++i) sd[at + i] = group[i];
    *(u16 *)(sd + 2) = ctl;
    dn_free(dacl);
    *out = sd;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlNewSecurityObjectEx(void *parent, void *creator, void **out, void *type, u8 container, u32 sef, void *token, const u32 *map)
{ (void)type; return dn_new_secobj(parent, creator, out, container, sef, token, map, 0); }
DN_EXPORT NTSTATUS RtlNewSecurityObject(void *parent, void *creator, void **out, u8 container, void *token, const u32 *map)
{ return dn_new_secobj(parent, creator, out, container, 0, token, map, 0); }
DN_EXPORT NTSTATUS RtlNewSecurityObjectWithMultipleInheritance(void *parent, void *creator, void **out, void **types, u32 count,
                                                               u8 container, u32 sef, void *token, const u32 *map)
{ (void)types; (void)count; return dn_new_secobj(parent, creator, out, container, sef, token, map, 0); }
DN_EXPORT NTSTATUS RtlDeleteSecurityObject(void **sd) { if (sd && *sd) dn_free(*sd); return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlConvertToAutoInheritSecurityObject(void *parent, void *current, void **out, void *type, u8 isdir, const u32 *map)
{ (void)type; return dn_new_secobj(parent, current, out, isdir, 1, 0, map, 0x0400u); }

/* ── LAS ACE DE OBJETO (ACCESS_ALLOWED/DENIED/SYSTEM_AUDIT_OBJECT_ACE, tipos 5/6/7) · Active Directory ──
 * { header; mask; Flags; [GUID ObjectType]; [GUID InheritedObjectType]; SID }, Flags 1/2 dicen cuales GUID estan.  Exigen una ACL
 * de revision DS (4): la ACL se sube a 4 y una revision de ACE menor es REVISION_MISMATCH.  Wine las deja NOT_IMPLEMENTED. */
static NTSTATUS dn_add_obj_ace(DN_ACL *acl, u32 rev, u32 flags, u32 mask, const u8 *ot, const u8 *iot, const DN_SID *sid, u8 type)
{
    if (!RtlValidSid(sid)) return STATUS_INVALID_SID;
    if (acl->AclRevision > 4 || rev > 4) return STATUS_REVISION_MISMATCH_;
    if (rev < acl->AclRevision) rev = acl->AclRevision;        /* la de la ACL manda (como ReactOS); por debajo de DS no hay ACE de objeto */
    if (rev < 4) return STATUS_REVISION_MISMATCH_;
    DN_ACE_HDR *h;
    if (!RtlValidAcl(acl) || !RtlFirstFreeAce(acl, &h)) return STATUS_INVALID_ACL_;
    if (!h) return STATUS_ALLOTTED_SPACE_EXCEEDED_;
    u32 sl = RtlLengthSid(sid), sz = 4 + 4 + 4 + (ot ? 16u : 0) + (iot ? 16u : 0) + sl;
    if ((u8 *)h + sz > (u8 *)acl + acl->AclSize) return STATUS_ALLOTTED_SPACE_EXCEEDED_;
    u8 *d = (u8 *)h;
    d[0] = type; d[1] = (u8)flags; *(u16 *)(d + 2) = (u16)sz;
    *(u32 *)(d + 4) = mask; *(u32 *)(d + 8) = (ot ? 1u : 0) | (iot ? 2u : 0);
    u32 o = 12;
    if (ot) { for (u32 i = 0; i < 16; ++i) d[o + i] = ot[i]; o += 16; }
    if (iot) { for (u32 i = 0; i < 16; ++i) d[o + i] = iot[i]; o += 16; }
    RtlCopySid(sl, (DN_SID *)(d + o), sid);
    acl->AclRevision = 4;
    acl->AceCount++;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS RtlAddAccessAllowedObjectAce(DN_ACL *a, u32 rev, u32 fl, u32 mask, const u8 *ot, const u8 *iot, const DN_SID *s)
{ return dn_add_obj_ace(a, rev, fl, mask, ot, iot, s, 5); }
DN_EXPORT NTSTATUS RtlAddAccessDeniedObjectAce(DN_ACL *a, u32 rev, u32 fl, u32 mask, const u8 *ot, const u8 *iot, const DN_SID *s)
{ return dn_add_obj_ace(a, rev, fl, mask, ot, iot, s, 6); }
DN_EXPORT NTSTATUS RtlAddAuditAccessObjectAce(DN_ACL *a, u32 rev, u32 fl, u32 mask, const u8 *ot, const u8 *iot, const DN_SID *s, u8 ok, u8 bad)
{ return dn_add_obj_ace(a, rev, fl | (ok ? 0x40u : 0) | (bad ? 0x80u : 0), mask, ot, iot, s, 7); }

/* ── IMPERSONARSE A SI MISMO (ImpersonateSelf) · copia de impersonacion del token del proceso, asignada al hilo ──
 * El host ahora distingue: antes, OpenThreadToken contestaba con un token aunque el hilo no impersonara (un delator); ahora da
 * STATUS_NO_TOKEN hasta que esto (o SetThreadToken) le asigne uno. */
DN_EXPORT NTSTATUS RtlImpersonateSelfEx(u32 level, u32 access, void **out)
{
    void *pt = 0, *it = 0;
    NTSTATUS st = DN_IMP(dn_optok_fn, DN_IMP_OpenProcTok)((void *)(s64)-1, 0x2 /* TOKEN_DUPLICATE */, &pt);
    if (st) return st;
    u32 sqos[3] = { 12, level, 0 };
    u8 oa[48]; for (u32 i = 0; i < 48; ++i) oa[i] = 0;
    *(u32 *)oa = 48; *(void **)(oa + 40) = sqos;
    st = DN_IMP(dn_duptok_fn, DN_IMP_DupTok)(pt, 0x4 | 0x8 | access /* IMPERSONATE|QUERY */, oa, 0, 2 /* TokenImpersonation */, &it);
    DN_IMP(dn_close_fn, DN_IMP_Close)(pt);
    if (st) return st;
    st = DN_IMP(dn_sit_fn, DN_IMP_SetInfoThr)((void *)(s64)-2, 5 /* ThreadImpersonationToken */, &it, 8);
    if (st || !out) DN_IMP(dn_close_fn, DN_IMP_Close)(it);
    else *out = it;
    return st;
}
DN_EXPORT NTSTATUS RtlImpersonateSelf(u32 level) { return RtlImpersonateSelfEx(level, 0, 0); }

/* ── NORMALIZACION UNICODE E IDN (NormalizeString, IsNormalizedString, IdnToAscii/Unicode/NameprepUnicode) ──
 * Wine las hace con las tablas normn*.nls de todo Unicode.  Aca, con normtab.h (tools/dave-gen-normtab.py): descomposiciones de los
 * bloques latinos, griego, cirilico, compatibilidades comunes y Hangul por aritmetica; lo de fuera se trata como estable.  Formas:
 * C 1, D 2, KC 5, KD 6, IDNA 13 (= minusculas + quitar los «map to nothing» de nameprep + KC).  El algoritmo es el de UAX #15:
 * descomponer (recursivo), ordenar las marcas por clase combinante, y para C/KC recomponer las parejas no bloqueadas y no excluidas. */
#include "normtab.h"
#define STATUS_NO_UNICODE_TRANSLATION_ ((NTSTATUS)0xC0000717u)
#define STATUS_INVALID_IDN_NORMALIZATION_ ((NTSTATUS)0xC0000716u)
static int dn_bsearch16(const u16 *base, u32 n, u32 stride, u16 key)
{
    u32 lo = 0, hi = n;
    while (lo < hi) { u32 m = (lo + hi) / 2; u16 v = base[m * stride]; if (v == key) return (int)m; if (v < key) lo = m + 1; else hi = m; }
    return -1;
}
#define DN_NN(t) ((u32)(sizeof(t) / sizeof(t[0])))
static u8 dn_ccc(u16 c)
{
    int i = dn_bsearch16(&DN_NCCC[0][0], DN_NN(DN_NCCC), 2, c);
    return i < 0 ? 0 : (u8)DN_NCCC[i][1];
}
/* Escribe la descomposicion de `c` en out[*n..] (cap) · 0 si no entra. */
static int dn_decomp(u16 c, int compat, u16 *out, u32 *n, u32 cap)
{
    if (c >= 0xAC00 && c < 0xAC00 + 11172) {
        u32 s = c - 0xAC00u, t = s % 28u;
        if (*n + 3 > cap) return 0;
        out[(*n)++] = (u16)(0x1100 + s / 588u); out[(*n)++] = (u16)(0x1161 + (s % 588u) / 28u);
        if (t) out[(*n)++] = (u16)(0x11A7 + t);
        return 1;
    }
    int i;
    if (compat && (i = dn_bsearch16(&DN_NCOMPAT[0][0], DN_NN(DN_NCOMPAT), 4, c)) >= 0) {
        for (u32 k = 1; k < 4 && DN_NCOMPAT[i][k]; ++k) if (!dn_decomp(DN_NCOMPAT[i][k], compat, out, n, cap)) return 0;
        return 1;
    }
    if ((i = dn_bsearch16(&DN_NCANON[0][0], DN_NN(DN_NCANON), 3, c)) >= 0) {
        if (!dn_decomp(DN_NCANON[i][1], compat, out, n, cap)) return 0;
        return DN_NCANON[i][2] ? dn_decomp(DN_NCANON[i][2], compat, out, n, cap) : 1;
    }
    if (*n >= cap) return 0;
    out[(*n)++] = c;
    return 1;
}
static u16 dn_compose(u16 a, u16 b)
{
    if (a >= 0x1100 && a < 0x1113 && b >= 0x1161 && b < 0x1176) return (u16)(0xAC00 + ((a - 0x1100) * 21 + (b - 0x1161)) * 28);
    if (a >= 0xAC00 && a < 0xAC00 + 11172 && !((a - 0xAC00) % 28) && b > 0x11A7 && b < 0x11C3) return (u16)(a + (b - 0x11A7));
    for (u32 i = 0; i < DN_NN(DN_NCANON); ++i)
        if (DN_NCANON[i][1] == a && DN_NCANON[i][2] == b && dn_bsearch16(DN_NEXCL, DN_NN(DN_NEXCL), 1, DN_NCANON[i][0]) < 0)
            return DN_NCANON[i][0];
    return 0;
}
static int dn_nameprep_drop(u16 c)
{
    return c == 0x00AD || c == 0x034F || c == 0x1806 || (c >= 0x180B && c <= 0x180D) || (c >= 0x200B && c <= 0x200D) || c == 0x2060 ||
           (c >= 0xFE00 && c <= 0xFE0F) || c == 0xFEFF;
}
/* Normaliza src[0..len) en un bloque nuevo · *out_n su largo.  NO_UNICODE_TRANSLATION ante un sustituto suelto. */
static NTSTATUS dn_normalize(u32 form, const u16 *src, u32 len, u16 **outp, u32 *out_n)
{
    int compat = (form == 5 || form == 6 || form == 13), comp = (form == 1 || form == 5 || form == 13);
    u32 cap = len * 18u + 4;
    u16 *b = (u16 *)RtlAllocateHeap(0, 0, cap * 2u);
    if (!b) return STATUS_NO_MEMORY;
    u32 n = 0;
    for (u32 i = 0; i < len; ++i) {
        u16 c = src[i];
        if (c >= 0xD800 && c < 0xDC00) {
            if (i + 1 >= len || src[i + 1] < 0xDC00 || src[i + 1] >= 0xE000) { dn_free(b); return STATUS_NO_UNICODE_TRANSLATION_; }
            b[n++] = c; b[n++] = src[++i]; continue;
        }
        if (c >= 0xDC00 && c < 0xE000) { dn_free(b); return STATUS_NO_UNICODE_TRANSLATION_; }
        if (form == 13) { if (dn_nameprep_drop(c)) continue; c = dn_downcase(c); }
        if (!dn_decomp(c, compat, b, &n, cap)) { dn_free(b); return STATUS_NO_MEMORY; }
    }
    for (u32 i = 1; i < n; ++i) {                               /* orden canonico: burbuja estable dentro de cada racimo de marcas */
        u8 cc = dn_ccc(b[i]);
        if (!cc) continue;
        for (u32 j = i; j > 0 && dn_ccc(b[j - 1]) > cc; --j) { u16 t = b[j]; b[j] = b[j - 1]; b[j - 1] = t; }
    }
    if (comp && n) {
        u32 st = 0, w = 1; u8 last = dn_ccc(b[0]) ? 0xFF : 0;
        for (u32 i = 1; i < n; ++i) {
            u16 c = b[i]; u8 cc = dn_ccc(c);
            u16 k = (last == 0xFF) ? 0 : ((w - 1 == st || (last && last < cc)) ? dn_compose(b[st], c) : 0);
            if (k && (last < cc || (!last && w - 1 == st))) { b[st] = k; continue; }
            if (!cc) { st = w; last = 0; } else last = cc;
            b[w++] = c;
        }
        n = w;
    }
    *outp = b; *out_n = n;
    return STATUS_SUCCESS;
}
static int dn_norm_form_ok(u32 f) { return f == 1 || f == 2 || f == 5 || f == 6 || f == 13; }
DN_EXPORT NTSTATUS RtlNormalizeString(u32 form, const u16 *src, s32 srclen, u16 *dst, s32 *dstlen)
{
    if (!dn_norm_form_ok(form)) return STATUS_INVALID_PARAMETER;
    if (srclen == -1) srclen = (s32)dn_wcslen(src) + 1;
    if (!*dstlen) {
        s32 f = form == 1 ? 3 : form == 2 ? 4 : 18;
        s32 e = srclen * f;
        if (e > 64) { e = srclen + srclen / 8; if (e < 64) e = 64; }
        *dstlen = e;
        return STATUS_SUCCESS;
    }
    if (!srclen) { *dstlen = 0; return STATUS_SUCCESS; }
    u16 *b; u32 n;
    NTSTATUS st = dn_normalize(form, src, (u32)srclen, &b, &n);
    if (st) return st;
    if ((u32)*dstlen >= n) for (u32 i = 0; i < n; ++i) dst[i] = b[i];
    else st = STATUS_BUFFER_TOO_SMALL;
    *dstlen = (s32)n;
    dn_free(b);
    return st;
}
DN_EXPORT NTSTATUS RtlIsNormalizedString(u32 form, const u16 *str, s32 len, u8 *res)
{
    if (!dn_norm_form_ok(form)) return STATUS_INVALID_PARAMETER;
    if (len == -1) len = (s32)dn_wcslen(str);
    u16 *b; u32 n;
    NTSTATUS st = dn_normalize(form, str, (u32)len, &b, &n);
    if (st) return st;
    u8 eq = n == (u32)len;
    for (u32 i = 0; eq && i < n; ++i) if (b[i] != str[i]) eq = 0;
    dn_free(b);
    *res = eq;
    return STATUS_SUCCESS;
}
#define DN_IDN_ALLOW_UNASSIGNED 1u
#define DN_IDN_STD3 2u
static int dn_std3(u16 c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'; }
DN_EXPORT NTSTATUS RtlIdnToNameprepUnicode(u32 flags, const u16 *src, s32 srclen, u16 *dst, s32 *dstlen)
{
    if (flags & ~(DN_IDN_ALLOW_UNASSIGNED | DN_IDN_STD3)) return STATUS_INVALID_PARAMETER;
    if (!src || srclen < -1) return STATUS_INVALID_PARAMETER;
    if (srclen == -1) srclen = (s32)dn_wcslen(src) + 1;
    u16 buf[256]; s32 bl = 0, i;
    for (i = 0; i < srclen; ++i) if (src[i] < 0x20 || src[i] >= 0x7F) break;
    if (i == srclen || (i == srclen - 1 && !src[i])) {
        if (srclen > 256) return STATUS_INVALID_IDN_NORMALIZATION_;
        for (i = 0; i < srclen; ++i) buf[i] = src[i];
        bl = srclen;
    } else {
        u16 *b; u32 n;
        NTSTATUS st = dn_normalize(13, src, (u32)srclen, &b, &n);
        if (st) return st == STATUS_NO_UNICODE_TRANSLATION_ ? STATUS_INVALID_IDN_NORMALIZATION_ : st;
        if (n > 256) { dn_free(b); return STATUS_INVALID_IDN_NORMALIZATION_; }
        for (u32 k = 0; k < n; ++k) buf[k] = b[k];
        bl = (s32)n; dn_free(b);
    }
    s32 start = 0;
    for (i = 0; i < bl && buf[i]; ++i) {
        u16 c = buf[i];
        if (c == '.') {
            if (start == i || i - start > 63) return STATUS_INVALID_IDN_NORMALIZATION_;
            if ((flags & DN_IDN_STD3) && (buf[start] == '-' || buf[i - 1] == '-')) return STATUS_INVALID_IDN_NORMALIZATION_;
            start = i + 1; continue;
        }
        if ((flags & DN_IDN_STD3) && !dn_std3(c)) return STATUS_INVALID_IDN_NORMALIZATION_;
    }
    if (!i || i - start > 63) return STATUS_INVALID_IDN_NORMALIZATION_;
    if ((flags & DN_IDN_STD3) && (buf[start] == '-' || buf[i - 1] == '-')) return STATUS_INVALID_IDN_NORMALIZATION_;
    NTSTATUS st = STATUS_SUCCESS;
    if (*dstlen) { if (bl <= *dstlen) for (s32 k = 0; k < bl; ++k) dst[k] = buf[k]; else st = STATUS_BUFFER_TOO_SMALL; }
    *dstlen = bl;
    return st;
}
/* Punycode (RFC 3492) · base 36, tmin 1, tmax 26, skew 38, damp 700, bias inicial 72, n inicial 0x80. */
static s32 dn_puny_adapt(s32 delta, s32 numpoints, int first)
{
    delta = first ? delta / 700 : delta / 2;
    delta += delta / numpoints;
    s32 k = 0;
    while (delta > ((36 - 1) * 26) / 2) { delta /= 36 - 1; k += 36; }
    return k + (36 * delta) / (delta + 38);
}
DN_EXPORT NTSTATUS RtlIdnToAscii(u32 flags, const u16 *src, s32 srclen, u16 *dst, s32 *dstlen)
{
    u16 norm[256], res[256]; s32 nl = 256, out = 0;
    NTSTATUS st = RtlIdnToNameprepUnicode(flags, src, srclen, norm, &nl);
    if (st) return st;
    for (s32 start = 0, end; start < nl; start = end + 1) {
        u32 cps[64]; s32 n = 0, b = 0, i;
        s32 lab = out;
        for (i = start; i < nl; ++i) {
            u32 c = norm[i];
            if (!c || c == '.') break;
            if (c >= 0xD800 && c < 0xDC00 && i + 1 < nl) { c = 0x10000u + ((c - 0xD800u) << 10) + (norm[i + 1] - 0xDC00u); ++i; }
            if (c < 0x80) ++b;
            if (n >= 64) return STATUS_INVALID_IDN_NORMALIZATION_;
            cps[n++] = c;
        }
        end = i;
        if (b == n) {                                           /* etiqueta ASCII: tal cual, con su separador */
            s32 k = end - start + (end < nl ? 1 : 0);
            if (out + k > 256) return STATUS_INVALID_IDN_NORMALIZATION_;
            for (s32 j = 0; j < k; ++j) res[out++] = norm[start + j];
            continue;
        }
        if (n >= 4 && cps[2] == '-' && cps[3] == '-') return STATUS_INVALID_IDN_NORMALIZATION_;
        if ((flags & DN_IDN_STD3) && (cps[0] == '-' || cps[n - 1] == '-')) return STATUS_INVALID_IDN_NORMALIZATION_;
        if (out + 5 + b > 256) return STATUS_INVALID_IDN_NORMALIZATION_;
        res[out++] = 'x'; res[out++] = 'n'; res[out++] = '-'; res[out++] = '-';
        if (b) { for (s32 j = 0; j < n; ++j) if (cps[j] < 0x80) res[out++] = (u16)cps[j]; res[out++] = '-'; }
        u32 nn = 0x80; s32 delta = 0, bias = 72, h = b;
        while (h < n) {
            u32 m = 0x10FFFF;
            for (s32 j = 0; j < n; ++j) if (cps[j] >= nn && cps[j] < m) m = cps[j];
            delta += (s32)(m - nn) * (h + 1);
            nn = m;
            for (s32 j = 0; j < n; ++j) {
                if (cps[j] < nn) ++delta;
                if (cps[j] != nn) continue;
                s32 q = delta;
                for (s32 k = 36;; k += 36) {
                    s32 t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
                    if (q < t) break;
                    s32 dg = t + (q - t) % (36 - t);
                    if (out >= 256) return STATUS_INVALID_IDN_NORMALIZATION_;
                    res[out++] = (u16)(dg < 26 ? 'a' + dg : '0' + dg - 26);
                    q = (q - t) / (36 - t);
                }
                if (out >= 256) return STATUS_INVALID_IDN_NORMALIZATION_;
                res[out++] = (u16)(q < 26 ? 'a' + q : '0' + q - 26);
                bias = dn_puny_adapt(delta, h + 1, h == b);
                delta = 0; ++h;
            }
            ++delta; ++nn;
        }
        if (out - lab > 63) return STATUS_INVALID_IDN_NORMALIZATION_;
        if (end < nl) { if (out >= 256) return STATUS_INVALID_IDN_NORMALIZATION_; res[out++] = norm[end]; }
    }
    st = STATUS_SUCCESS;
    if (*dstlen) { if (out <= *dstlen) for (s32 j = 0; j < out; ++j) dst[j] = res[j]; else st = STATUS_BUFFER_TOO_SMALL; }
    *dstlen = out;
    return st;
}
DN_EXPORT NTSTATUS RtlIdnToUnicode(u32 flags, const u16 *src, s32 srclen, u16 *dst, s32 *dstlen)
{
    if (!src || srclen < -1) return STATUS_INVALID_PARAMETER;
    if (srclen == -1) srclen = (s32)dn_wcslen(src) + 1;
    s32 out = 0;
    for (s32 start = 0; start < srclen;) {
        s32 i, delim = -1; u16 ch = 0;
        for (i = start; i < srclen; ++i) {
            ch = src[i];
            if (ch > 0x7F || (i != srclen - 1 && !ch)) return STATUS_INVALID_IDN_NORMALIZATION_;
            if (!ch || ch == '.') break;
            if (ch == '-') delim = i;
            if ((flags & DN_IDN_STD3) && !dn_std3(ch)) return STATUS_INVALID_IDN_NORMALIZATION_;
        }
        s32 end = i;
        if (start == end && ch) return STATUS_INVALID_IDN_NORMALIZATION_;
        int ace = end - start >= 4 && (src[start] | 0x20) == 'x' && (src[start + 1] | 0x20) == 'n' && src[start + 2] == '-' && src[start + 3] == '-';
        if (!ace) {
            if (end - start > 63) return STATUS_INVALID_IDN_NORMALIZATION_;
            if ((flags & DN_IDN_STD3) && end > start && (src[start] == '-' || src[end - 1] == '-')) return STATUS_INVALID_IDN_NORMALIZATION_;
            if (end < srclen) ++end;
            if (*dstlen) { if (out + end - start > *dstlen) return STATUS_BUFFER_TOO_SMALL; for (s32 j = start; j < end; ++j) dst[out + j - start] = src[j]; }
            out += end - start; start = end; continue;
        }
        u32 cps[64]; s32 n = 0;
        s32 p = start + 4;
        if (delim > start + 3) { for (s32 j = start + 4; j < delim; ++j) { if (n >= 64) return STATUS_INVALID_IDN_NORMALIZATION_; cps[n++] = src[j]; } p = delim + 1; }
        u32 nn = 0x80; s32 idx = 0, bias = 72;
        while (p < end) {
            s32 old = idx, w = 1;
            for (s32 k = 36;; k += 36) {
                if (p >= end) return STATUS_INVALID_IDN_NORMALIZATION_;
                u16 c = src[p++]; s32 dg;
                if (c >= '0' && c <= '9') dg = c - '0' + 26; else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') dg = (c | 0x20) - 'a';
                else return STATUS_INVALID_IDN_NORMALIZATION_;
                idx += dg * w;
                s32 t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
                if (dg < t) break;
                w *= 36 - t;
            }
            bias = dn_puny_adapt(idx - old, n + 1, old == 0);
            nn += (u32)(idx / (n + 1)); idx %= (n + 1);
            if (n >= 64) return STATUS_INVALID_IDN_NORMALIZATION_;
            for (s32 j = n; j > idx; --j) cps[j] = cps[j - 1];
            cps[idx++] = nn; ++n;
        }
        s32 need = 0;
        for (s32 j = 0; j < n; ++j) need += cps[j] >= 0x10000 ? 2 : 1;
        if (need > 63) return STATUS_INVALID_IDN_NORMALIZATION_;
        if (end < srclen) ++need;
        if (*dstlen) {
            if (out + need > *dstlen) return STATUS_BUFFER_TOO_SMALL;
            s32 o = out;
            for (s32 j = 0; j < n; ++j) {
                if (cps[j] >= 0x10000) { dst[o++] = (u16)(0xD800 + ((cps[j] - 0x10000) >> 10)); dst[o++] = (u16)(0xDC00 + (cps[j] & 0x3FF)); }
                else dst[o++] = (u16)cps[j];
            }
            if (end < srclen) dst[o++] = src[end];
        }
        out += need;
        start = end < srclen ? end + 1 : end;
    }
    *dstlen = out;
    return STATUS_SUCCESS;
}

/* ── LA INTERFAZ DE DEPURADOR (DebugActiveProcess, WaitForDebugEvent, ContinueDebugEvent, DebugBreakProcess) ──
 * Los envoltorios de NT sobre el objeto de depuracion del hilo, que vive en TEB->DbgSsReserved[1] (+0x16A8).  Lo que pase con el
 * objeto lo decide el host (dave/nt/om.c); estas solo lo cablean como NT. */
typedef NTSTATUS (__attribute__((ms_abi)) *dn_mkdbg_fn)(void **, u32, void *, u32);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_dbg2_fn)(void *, void *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_dbgwait_fn)(void *, u8, void *, void *);
typedef NTSTATUS (__attribute__((ms_abi)) *dn_dbgcont_fn)(void *, void *, NTSTATUS);
#ifdef _WIN32
__attribute__((ms_abi)) void DbgBreakPoint(void);
#else
static void DbgBreakPoint(void) { __builtin_trap(); }        /* los unit del host no la llaman */
#endif
DN_EXPORT void *DbgUiGetThreadDebugObject(void) { u8 *t = dn_teb(); return t ? *(void **)(t + 0x16A8) : 0; }
DN_EXPORT void DbgUiSetThreadDebugObject(void *h) { u8 *t = dn_teb(); if (t) *(void **)(t + 0x16A8) = h; }
DN_EXPORT NTSTATUS DbgUiConnectToDbg(void)
{
    if (DbgUiGetThreadDebugObject()) return STATUS_SUCCESS;
    u8 oa[48]; for (u32 i = 0; i < 48; ++i) oa[i] = 0;
    *(u32 *)oa = 48;
    void *h = 0;
    NTSTATUS st = DN_IMP(dn_mkdbg_fn, DN_IMP_MkDbg)(&h, 0x1F000F /* DEBUG_ALL_ACCESS */, oa, 1 /* KILL_ON_CLOSE */);
    if (!st) DbgUiSetThreadDebugObject(h);
    return st;
}
DN_EXPORT NTSTATUS DbgUiContinue(void *cid, NTSTATUS status) { return DN_IMP(dn_dbgcont_fn, DN_IMP_DbgCont)(DbgUiGetThreadDebugObject(), cid, status); }
DN_EXPORT NTSTATUS DbgUiWaitStateChange(void *state, void *timeout) { return DN_IMP(dn_dbgwait_fn, DN_IMP_DbgWait)(DbgUiGetThreadDebugObject(), 1, timeout, state); }
DN_EXPORT NTSTATUS DbgUiStopDebugging(void *proc) { return DN_IMP(dn_dbg2_fn, DN_IMP_DbgRemove)(proc, DbgUiGetThreadDebugObject()); }
DN_EXPORT void DbgUiRemoteBreakin(void *arg)
{
    (void)arg;
    u8 *peb = dn_peb();
    if (peb && peb[2]) DbgBreakPoint();
    RtlExitUserThread(0);
}
DN_EXPORT NTSTATUS DbgUiIssueRemoteBreakin(void *proc)
{
    void *h = 0;
    NTSTATUS st = RtlCreateUserThread(proc, 0, 0, 0, 0, 0x1000, (void *)DbgUiRemoteBreakin, 0, &h, 0);
    if (!st && h) DN_IMP(dn_close_fn, DN_IMP_Close)(h);
    return st;
}
DN_EXPORT NTSTATUS DbgUiDebugActiveProcess(void *proc)
{
    NTSTATUS st = DN_IMP(dn_dbg2_fn, DN_IMP_DbgActive)(proc, DbgUiGetThreadDebugObject());
    if (st) return st;
    st = DbgUiIssueRemoteBreakin(proc);
    if (st) DbgUiStopDebugging(proc);
    return st;
}

/* ── LA CARGA DIFERIDA (__delayLoadHelper2 de los binarios de MSVC con /DELAYLOAD) ──
 * IMAGE_DELAYLOAD_DESCRIPTOR { Attributes; DllNameRVA; ModuleHandleRVA; ImportAddressTableRVA; ImportNameTableRVA; ... }: carga la DLL
 * la primera vez (guarda el modulo en ModuleHandleRVA), resuelve la funcion del INT y la escribe en el IAT.  Si falla, el gancho de
 * la DLL (DELAYLOAD_INFO, motivo 4) o el del sistema (nombre de DLL, nombre u ordinal), como Windows. */
typedef void *(__attribute__((ms_abi)) *dn_dlhook_fn)(u32, void *);
typedef void *(__attribute__((ms_abi)) *dn_dlsys_fn)(const char *, const char *);
DN_EXPORT void *LdrResolveDelayLoadedAPI(u8 *base, const u32 *desc, dn_dlhook_fn dllhook, dn_dlsys_fn syshook, u64 *addr, u32 flags)
{
    (void)flags;
    void **phmod = (void **)(base + desc[2]);
    u64 *iat = (u64 *)(base + desc[3]), *intt = (u64 *)(base + desc[4]);
    const char *name = (const char *)(base + desc[1]);
    u64 id = (u64)(addr - iat);
    NTSTATUS st = STATUS_SUCCESS;
    void *fp = 0;
    if (!*phmod) {
        UNICODE_STRING m;
        if (!RtlCreateUnicodeStringFromAsciiz(&m, name)) st = STATUS_NO_MEMORY;
        else { st = LdrLoadDll(0, 0, &m, phmod); RtlFreeUnicodeString(&m); }
    }
    int byord = (intt[id] >> 63) != 0;
    if (!st) {
        if (byord) st = LdrGetProcedureAddress(*phmod, 0, (u32)(intt[id] & 0xFFFF), &fp);
        else { ANSI_STRING f; RtlInitAnsiString(&f, (const char *)(base + (u32)intt[id] + 2)); st = LdrGetProcedureAddress(*phmod, &f, 0, &fp); }
        if (!st) { iat[id] = (u64)fp; return fp; }
    }
    u8 info[72]; for (u32 i = 0; i < 72; ++i) info[i] = 0;
    *(u32 *)info = 72; *(const void **)(info + 8) = desc; *(void **)(info + 16) = addr; *(const char **)(info + 24) = name;
    *(u32 *)(info + 32) = !byord;
    if (byord) *(u64 *)(info + 40) = intt[id] & 0xFFFF; else *(const char **)(info + 40) = (const char *)(base + (u32)intt[id] + 2);
    *(void **)(info + 48) = *phmod; *(u32 *)(info + 64) = (u32)st;
    if (dllhook) return dllhook(4, info);
    if (!syshook) return 0;
    return syshook(name, byord ? (const char *)(intt[id] & 0xFFFF) : (const char *)(base + (u32)intt[id] + 2));
}

/* ── LOS CONJUNTOS DE API (IsApiSetImplemented) ──
 * daVE no carga el esquema de apisetschema.dll (PEB->ApiSetMap queda en cero) y resuelve los api-ms-win-* por nombre en el cargador.
 * Para la consulta, un esquema minimo: los contratos core/security/crt/eventing/devices/shell versionados (…-lN-N-N) estan en el
 * esquema y presentes, los ext-ms-* en el esquema pero sin anfitrion, el resto ausente.  DIVERGENCIA ANOTADA: no distingue
 * versiones de contrato que Windows 11 no tiene. */
static int dn_apiset_shape(const u16 *s, u32 n)
{
    /* termina en -l<d>-<d>-<d> (digitos de uno o mas) */
    u32 i = n, parts = 0;
    while (parts < 3) {
        u32 d = 0; while (i > 0 && s[i - 1] >= '0' && s[i - 1] <= '9') { --i; ++d; }
        if (!d) return 0;
        ++parts;
        if (parts == 3) break;
        if (!i || s[i - 1] != '-') return 0;
        --i;
    }
    return i >= 2 && (s[i - 1] | 0x20) == 'l' && s[i - 2] == '-';
}
static int dn_prefix_ci(const u16 *s, u32 n, const char *p)
{ u32 i = 0; for (; p[i]; ++i) { if (i >= n) return 0; u16 c = s[i]; if (c >= 'A' && c <= 'Z') c += 32; if (c != (u8)p[i]) return 0; } return 1; }
DN_EXPORT NTSTATUS ApiSetQueryApiSetPresenceEx(const UNICODE_STRING *name, u8 *in_schema, u8 *present)
{
    u32 n = name->Length / 2u;
    for (u32 i = 0; i < n; ++i) if (name->Buffer[i] == '.') return STATUS_INVALID_PARAMETER;
    *in_schema = *present = 0;
    if (!dn_apiset_shape(name->Buffer, n)) return STATUS_SUCCESS;
    static const char HOSTED[] = "api-ms-win-core-\0api-ms-win-security-\0api-ms-win-crt-\0api-ms-win-eventing-\0api-ms-win-devices-\0"
                                 "api-ms-win-shell-\0api-ms-win-base-\0api-ms-win-service-\0";
    for (const char *p = HOSTED; *p; p += dn_strlen(p) + 1)
        if (dn_prefix_ci(name->Buffer, n, p)) { *in_schema = *present = 1; return STATUS_SUCCESS; }
    if (dn_prefix_ci(name->Buffer, n, "ext-ms-")) *in_schema = 1;
    return STATUS_SUCCESS;
}
DN_EXPORT NTSTATUS ApiSetQueryApiSetPresence(const UNICODE_STRING *name, u8 *present)
{
    u8 in = 0; u32 n = name->Length / 2u;
    UNICODE_STRING t = *name;
    for (u32 i = 0; i < n; ++i) if (name->Buffer[i] == '.') { t.Length = (u16)(i * 2u); break; }   /* aca la extension se tolera */
    NTSTATUS st = ApiSetQueryApiSetPresenceEx(&t, &in, present);
    return st;
}

/* ── LA PILA DE LLAMADAS (RtlCaptureStackBackTrace, RtlWalkFrameChain, RtlGetCallersAddress) ──
 * El blob no tiene tablas de unwind (se compila sin ellas), asi que no se puede desenrollar A TRAVES de el.  Por eso las entradas son
 * thunks en ensamblador que capturan el contexto del LLAMADOR —Rip = la vuelta, Rsp el de antes del call, no volatiles intactos— y el
 * trabajo desenrolla desde ahi con las tablas de cada modulo (RtlLookupFunctionEntry + RtlVirtualUnwind).  Sin entrada de funcion se
 * trata como hoja (la vuelta esta en [Rsp]).  Para en Rip 0 o al salir de la pila del TEB. */
__attribute__((ms_abi, used)) u32 dn_walk_worker(void **buf, u32 count, u32 skip, u8 *ctx)
{
    u8 *t = dn_teb();
    u64 hi = t ? *(u64 *)(t + 0x08) : ~(u64)0, lo = t ? *(u64 *)(t + 0x10) : 0;
    u32 n = 0;
    for (u32 i = 0; i < count; ++i) {
        u64 rip = *(u64 *)(ctx + DN_CTX_RIP), rsp = *(u64 *)(ctx + DN_CTX_RSP);
        if (!rip || rsp < lo || rsp >= hi) break;
        if (i >= skip) buf[n++] = (void *)rip;
        u64 ib = 0;
        RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(rip, &ib, 0);
        if (f) { void *data = 0; u64 fr = 0; RtlVirtualUnwind(0, ib, rip, f, ctx, &data, &fr, 0); }
        else { if (rsp + 8 > hi) break; *(u64 *)(ctx + DN_CTX_RIP) = *(u64 *)rsp; *(u64 *)(ctx + DN_CTX_RSP) = rsp + 8; }
    }
    return n;
}
__attribute__((ms_abi, used)) u16 dn_backtrace_worker(u32 skip, u32 count, void **buf, u32 *hash, u8 *ctx)
{
    u32 n = dn_walk_worker(buf, count + skip, skip, ctx);
    if (hash) { u32 h = 0; for (u32 i = 0; i < n; ++i) h += (u32)(u64)buf[i]; *hash = h; }
    return (u16)n;
}
__attribute__((ms_abi, used)) void dn_callers_worker(void **caller, void **parent, u8 *ctx)
{
    void *b[3] = { 0, 0, 0 };
    u32 n = dn_walk_worker(b, 3, 1, ctx);                       /* [0] es el que llamo: su llamador y el de este */
    if (caller) *caller = n > 0 ? b[0] : 0;
    if (parent) *parent = n > 1 ? b[1] : 0;
}
#ifdef _WIN32
#define DN_CALLER_THUNK(NAME, WORKER, CTXARG) \
    ".globl " NAME "\n.def " NAME "; .scl 2; .type 32; .endef\n" NAME ":\n" \
    "mov %rsp,%rax\nsub $0x538,%rsp\nlea 0x60(%rsp),%r10\n" \
    DN_CAPTURE_REGS("%r10") \
    "mov %rax,%r11\npushfq\npop %rax\nmov %eax,0x44(%r10)\nmov %r11,%rax\n" \
    "mov (%rax),%r11\nmov %r11,0xf8(%r10)\nlea 8(%rax),%r11\nmov %r11,0x98(%r10)\n" \
    CTXARG \
    "call " WORKER "\nadd $0x538,%rsp\nret\n"
__asm__(
    ".text\n"
    DN_CALLER_THUNK("RtlWalkFrameChain", "dn_walk_frames_entry", "mov %r10,%r9\n")
    DN_CALLER_THUNK("RtlCaptureStackBackTrace", "dn_backtrace_worker", "mov %r10,0x20(%rsp)\n")
    DN_CALLER_THUNK("RtlGetCallersAddress", "dn_callers_worker", "mov %r10,%r8\n")
);
#endif
/* RtlWalkFrameChain(buf, count, flags) · los cuadros a saltar van en flags >> 8. */
__attribute__((ms_abi, used)) u32 dn_walk_frames_entry(void **buf, u32 count, u32 flags, u8 *ctx) { return dn_walk_worker(buf, count, flags >> 8, ctx); }

/* ── EL RESTO ── */
/* RtlCopyMemory · kernel32 la reenvia (CopyMemory de la cabecera es una macro, pero hay quien la importa por nombre): memmove. */
DN_EXPORT void RtlCopyMemory(void *d, const void *s, u64 n) { RtlMoveMemory(d, s, n); }
/* RtlCreateProcessParametersEx · la de siempre con banderas: PROCESS_PARAMS_FLAG_NORMALIZED (1) la deja con punteros, y sin ella con
 * desplazamientos (como sale de RtlCreateProcessParameters). */
DN_EXPORT NTSTATUS RtlCreateProcessParametersEx(void **out, const UNICODE_STRING *image, const UNICODE_STRING *dllpath,
                                                const UNICODE_STRING *curdir, const UNICODE_STRING *cmdline, u16 *env,
                                                const UNICODE_STRING *title, const UNICODE_STRING *desktop,
                                                const UNICODE_STRING *shell, const UNICODE_STRING *runtime, u32 flags)
{
    NTSTATUS st = RtlCreateProcessParameters(out, image, dllpath, curdir, cmdline, env, title, desktop, shell, runtime);
    if (!st && (flags & 1)) RtlNormalizeProcessParams(*out);
    return st;
}
/* RtlSetIoCompletionCallback (BindIoCompletionCallback) · asocia el archivo al pool.  El pool de daVE no entrega terminaciones de E/S
 * (la misma divergencia que TP_IO, lote 10): la asociacion se acepta y no se entrega nada. */
DN_EXPORT NTSTATUS RtlSetIoCompletionCallback(void *file, void *cb, u32 flags)
{ (void)cb; if (flags) return STATUS_INVALID_PARAMETER; return file ? STATUS_SUCCESS : (NTSTATUS)0xC0000008u; }
/* Las de WOW64 en un proceso de 64 bits · no hay redireccion que apagar ni contexto de 32 bits que leer: Windows contesta lo mismo
 * (Wow64DisableWow64FsRedirection → ERROR_INVALID_FUNCTION; Wow64GetThreadContext → ERROR_INVALID_PARAMETER). */
DN_EXPORT NTSTATUS RtlWow64EnableFsRedirection(u8 enable) { (void)enable; return (NTSTATUS)0xC0000002u; }
DN_EXPORT NTSTATUS RtlWow64GetThreadContext(void *thread, void *ctx) { (void)thread; (void)ctx; return STATUS_INVALID_PARAMETER; }
DN_EXPORT NTSTATUS RtlWow64SetThreadContext(void *thread, const void *ctx) { (void)thread; (void)ctx; return STATUS_INVALID_PARAMETER; }
