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
typedef int                NTSTATUS;

#define STATUS_SUCCESS            0x00000000
#define STATUS_NO_MEMORY          0xC0000017
#define STATUS_INVALID_PARAMETER  0xC000000D
#define STATUS_BUFFER_TOO_SMALL   0xC0000023

#define MEM_COMMIT_RESERVE  0x3000
#define PAGE_READWRITE      0x04

typedef struct { u16 Length, MaximumLength; u8 *Buffer; } ANSI_STRING;
typedef struct { u16 Length, MaximumLength; u16 *Buffer; } UNICODE_STRING;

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
    DN_IMP_COUNT
};

/* Vive en .data y module.c la escribe.  `volatile` porque quien la rellena es
 * otro: sin eso el compilador puede probar que siempre es cero y borrar las
 * llamadas enteras. */
__attribute__((section(".dndata"), used))
volatile void *dave_native_imports[DN_IMP_COUNT];

typedef NTSTATUS (__attribute__((ms_abi)) *alloc_fn)(void *, void **, u64,
                                                     u64 *, u32, u32);

/* ── UN MONTON MINIMO ─────────────────────────────────────────────────────
 *
 * RtlAllocateHeap de verdad es un asignador con listas, arenas y estadisticas.
 * Aqui hay un bump sobre NtAllocateVirtualMemory, y NO SE LIBERA — igual que
 * el del arnes de pruebas, y por el mismo motivo: una caja daVE corre un
 * binario y muere.
 *
 * Queda DICHO y no disimulado.  El dia que un binario recicle memoria en
 * serio, este es el sitio, y el sintoma de no hacerlo sera quedarse sin
 * memoria y no corromperse — que es el fallo correcto de los dos. */
#define DN_ARENA  (256u * 1024u)
static u8 *dn_arena;
static u64 dn_used;

static void *dn_alloc(u64 n)
{
    n = (n + 15u) & ~(u64)15u;
    if (!dn_arena) {
        alloc_fn f = (alloc_fn)dave_native_imports[DN_IMP_AllocVM];
        if (!f) return 0;
        void *base = 0; u64 size = DN_ARENA;
        if (f((void *)(s64)-1, &base, 0, &size, MEM_COMMIT_RESERVE,
              PAGE_READWRITE) != STATUS_SUCCESS)
            return 0;
        dn_arena = (u8 *)base;
        dn_used = 0;
    }
    if (dn_used + n > DN_ARENA) return 0;
    void *p = dn_arena + dn_used;
    dn_used += n;
    return p;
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
 * `add` es una mascara: 1 = añadir el NUL, 2 = duplicar tambien la cadena
 * vacia.  Sin el bit 1, la copia NO va terminada y quien la use como cadena C
 * lee mas alla — que es exactamente lo que hace `debugstr_w` del oraculo.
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
    if ((add & ~3u) || (add == 3u)) return 0xC000000Du;
    if (src->Length == 0 && !(add & 2u)) {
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
DN_EXPORT void RtlFreeUnicodeString(UNICODE_STRING *s)
{
    if (!s) return;
    s->Length = s->MaximumLength = 0;
    s->Buffer = 0;
}

DN_EXPORT void RtlFreeAnsiString(ANSI_STRING *s)
{
    if (!s) return;
    s->Length = s->MaximumLength = 0;
    s->Buffer = 0;
}

DN_EXPORT NTSTATUS RtlUnicodeStringToAnsiString(ANSI_STRING *d,
                                                const UNICODE_STRING *s,
                                                u8 alloc)
{
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u64 n = s->Length / 2;
    if (alloc) {
        u8 *b = (u8 *)dn_alloc(n + 1);
        if (!b) return STATUS_NO_MEMORY;
        d->Buffer = b;
        d->MaximumLength = (u16)(n + 1);
    } else if (d->MaximumLength < n + 1) {
        /* SIN asignar y no cabe · el largo que HARIA FALTA se deja igual, que
         * es la mitad util de la respuesta cuando falla. */
        d->Length = (u16)n;
        return STATUS_BUFFER_TOO_SMALL;
    }
    for (u64 i = 0; i < n; ++i) {
        u16 w = s->Buffer[i];
        /* Fuera de ASCII se marca y no se trunca a la brava · un '?' es un
         * caracter que el programa puede ver; los ocho bits bajos de un
         * caracter cualquiera son basura que parece texto. */
        d->Buffer[i] = w < 0x80 ? (u8)w : (u8)'?';
    }
    d->Buffer[n] = 0;
    d->Length = (u16)n;
    return STATUS_SUCCESS;
}

/* Comparar cadenas UNICODE · `ci` pliega mayusculas ASCII.  Devuelve <0, 0
 * o >0 como strcmp.  La usa medio mundo para comparar nombres de objeto, y
 * hacerla sensible a mayusculas cuando el llamador pidio que no lo sea es
 * como se esconde un nombre detras de una capitalizacion. */
static u16 dn_fold(u16 c) { return (c >= 'A' && c <= 'Z') ? (u16)(c + 32) : c; }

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
 * RtlAllocateHeap y companyia sobre el mismo bump.  `heap` se ignora: daVE
 * tiene UN monton, y un programa que pase el handle de otro recibe memoria
 * igual en vez de un fallo.  Es una divergencia ANOTADA y del lado seguro —
 * el fallo contrario (devolver NULL porque el handle no coincide) rompe
 * programas correctos.
 *
 * HEAP_ZERO_MEMORY (0x8) se honra · es el unico flag que cambia lo que el
 * llamador ve, y no honrarlo devuelve basura donde el programa espera ceros. */
#define HEAP_ZERO_MEMORY 0x00000008

DN_EXPORT void *RtlAllocateHeap(void *heap, u32 flags, u64 size)
{
    (void)heap;
    void *p = dn_alloc(size ? size : 1);
    if (p && (flags & HEAP_ZERO_MEMORY)) {
        u8 *b = (u8 *)p;
        for (u64 i = 0; i < size; ++i) b[i] = 0;
    }
    return p;
}

/* No libera · ver el comentario del monton.  Devuelve exito porque el
 * programa que libera algo valido no tiene que ver un fallo: el recurso se
 * devuelve cuando la caja muere, que es enseguida. */
DN_EXPORT u8 RtlFreeHeap(void *heap, u32 flags, void *p)
{ (void)heap; (void)flags; return p != 0; }

/* Reasignar COPIA · no hay cabecera de bloque de la que sacar el tamaño
 * viejo, asi que se copia `size` bytes desde el puntero viejo.  Eso lee de
 * mas si el bloque anterior era menor, y por eso el bump entrega bloques
 * alineados a 16 con espacio detras: la lectura cae dentro del arena.  Queda
 * DICHO, porque es el tipo de atajo que despues nadie recuerda. */
DN_EXPORT void *RtlReAllocateHeap(void *heap, u32 flags, void *p, u64 size)
{
    void *q = RtlAllocateHeap(heap, flags, size);
    if (!q || !p) return q;
    u8 *a = (u8 *)q; const u8 *b = (const u8 *)p;
    for (u64 i = 0; i < size; ++i) a[i] = b[i];
    return q;
}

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
    if (!d || !s) return STATUS_INVALID_PARAMETER;
    u64 n = dn_wcslen(s);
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

DN_EXPORT NTSTATUS RtlCreateRegistryKey(u32 rel, const u16 *path)
{
    createkey_fn f = (createkey_fn)dave_native_imports[DN_IMP_CreateKey];
    if (!f || !path) return STATUS_INVALID_PARAMETER;
    (void)rel;   /* RTL_REGISTRY_* · daVE no modela las raices relativas */
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    DN_OA oa; RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa); oa.Name = &name; oa.Attributes = 0x40;
    void *k = 0; u32 disp = 0;
    return f(&k, 0x000F003F /*KEY_ALL_ACCESS*/, &oa, 0, 0, 0, &disp);
}

DN_EXPORT NTSTATUS RtlCheckRegistryKey(u32 rel, const u16 *path)
{
    openkey_fn f = (openkey_fn)dave_native_imports[DN_IMP_OpenKey];
    if (!f || !path) return STATUS_INVALID_PARAMETER;
    (void)rel;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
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
DN_EXPORT NTSTATUS RtlQueryRegistryValues(u32 rel, const u16 *path,
                                          void *tbl, void *ctx, void *env)
{ (void)rel; (void)path; (void)tbl; (void)ctx; (void)env; return (NTSTATUS)0xC0000002; }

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
static u32 dn_u64_to_str(u64 v, u32 base, char *tmp)
{
    static const char D[] = "0123456789abcdef";
    u32 n = 0;
    if (!v) { tmp[n++] = '0'; }
    while (v) { tmp[n++] = D[v % base]; v /= base; }
    return n;
}

DN_EXPORT NTSTATUS RtlLargeIntegerToChar(const s64 *val, u32 base,
                                         u32 len, char *out)
{
    if (!val || !out) return STATUS_INVALID_PARAMETER;
    if (!base) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return STATUS_INVALID_PARAMETER;

    char tmp[80];
    u64 v = (u64)*val;
    /* En base 10 el valor se trata como SIN signo · es lo que hace NT, y
     * tratarlo con signo convierte un valor alto en uno negativo. */
    u32 n = dn_u64_to_str(v, base, tmp);
    if (n + 1 > len) return STATUS_BUFFER_TOO_SMALL;
    for (u32 i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    out[n] = 0;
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
    /* MaximumLength en BYTES, y hace falta sitio para el NUL · el mismo
     * criterio que arriba: si no cabe entero, no se escribe nada. */
    if ((n + 1) * 2 > str->MaximumLength) return STATUS_BUFFER_TOO_SMALL;
    for (u32 i = 0; i < n; ++i) str->Buffer[i] = (u8)tmp[n - 1 - i];
    str->Buffer[n] = 0;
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
DN_EXPORT void KiUserExceptionDispatcher(void *rec, void *ctx)
{
    DN_EXC_POINTERS p;
    p.rec = rec; p.ctx = ctx;

    for (u32 i = 0; i < dave_native_veh_count; ++i) {
        veh_fn h = (veh_fn)(void *)(u64)dave_native_veh[i];
        if (!h) continue;
        if (h(&p) == EXCEPTION_CONTINUE_EXECUTION) {
            cont_fn c = (cont_fn)dave_native_imports[DN_IMP_Continue];
            if (c) c(ctx, 0);
            break;   /* NtContinue no vuelve · si volvio, algo esta mal */
        }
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
 * `C:\foo` en el espacio de nombres de Win32 es `\??\C:\foo` en el de NT.  La
 * conversion la hace ntdll en USUARIO, y por eso vive aqui: ninguna syscall
 * acepta una ruta DOS.
 *
 * Importa para el analisis y no solo para compilar: un programa que pasa una
 * ruta sin convertir recibe OBJECT_PATH_NOT_FOUND, y esa es una de las
 * diferencias que separan «la muestra fallo» de «la muestra nunca intento».
 *
 * Lo que NO hace, y queda dicho: no resuelve rutas relativas contra el
 * directorio actual (daVE no tiene uno), no expande `..`, y no trata los
 * dispositivos con nombre (`CON`, `NUL`).  Una ruta que ya empieza por `\??\`
 * o por `\` se deja como esta, que es lo que hace NT. */
DN_EXPORT u8 RtlDosPathNameToNtPathName_U(const u16 *dos, UNICODE_STRING *out,
                                          u16 **file_part, void *reserved)
{
    (void)reserved;
    if (!dos || !out) return 0;
    u64 n = dn_wcslen(dos);
    if (!n) return 0;

    /* ¿Ya es una ruta NT?  `\??\…` o cualquier cosa que empiece por `\`. */
    int ya_nt = (dos[0] == '\\');
    static const u16 PFX[] = { '\\','?','?','\\' };
    u64 np = ya_nt ? 0 : 4;

    u16 *b = (u16 *)dn_alloc((np + n + 1) * 2);
    if (!b) return 0;
    for (u64 i = 0; i < np; ++i) b[i] = PFX[i];
    for (u64 i = 0; i < n; ++i) b[np + i] = dos[i];
    b[np + n] = 0;

    out->Length = (u16)((np + n) * 2);
    out->MaximumLength = (u16)((np + n + 1) * 2);
    out->Buffer = b;

    /* `file_part` apunta al ULTIMO componente · un NULL ahi es legal y
     * significa «no me lo digas», pero devolver el principio de la cadena
     * seria peor que no contestar: el llamador creeria que el archivo se
     * llama como el volumen. */
    if (file_part) {
        u16 *last = 0;
        for (u64 i = 0; i < np + n; ++i) if (b[i] == '\\') last = b + i + 1;
        *file_part = last;
    }
    return 1;
}

/* WoW64 · daVE no lo tiene (Hito 7, bloqueado en el sustrato · ver
 * docs/dave-oracle.md).  Se exporta diciendo que NO en vez de faltar: por
 * faltar UNA sola, el archivo entero del oraculo salta a la direccion 0 y no
 * mide nada — es el hallazgo O9, y van cinco veces. */
DN_EXPORT NTSTATUS RtlWow64EnableFsRedirectionEx(void *disable, void *old)
{ (void)disable; (void)old; return (NTSTATUS)0xC0000002; }
