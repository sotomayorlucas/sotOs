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
typedef int                NTSTATUS;

#define STATUS_SUCCESS            0x00000000
#define STATUS_NO_MEMORY          0xC0000017
#define STATUS_INVALID_PARAMETER  0xC000000D
#define STATUS_INVALID_PARAMETER_3 ((NTSTATUS)0xC00000F1u)
#define STATUS_INVALID_PARAMETER_2 ((NTSTATUS)0xC00000F0u)
#define STATUS_NAME_TOO_LONG       ((NTSTATUS)0xC0000106u)
#define STATUS_BUFFER_TOO_SMALL   0xC0000023
#define STATUS_TIMEOUT            0x00000102
#define STATUS_ACCESS_VIOLATION   0xC0000005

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
    DN_IMP_EnumValueKey,    /* NtEnumerateValueKey     */
    DN_IMP_Delay,           /* NtDelayExecution        */
    DN_IMP_CreateThread,    /* NtCreateThreadEx        */
    DN_IMP_QueryThread,     /* NtQueryInformationThread */
    DN_IMP_TerminateThread, /* NtTerminateThread       */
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

/* Busca `name` (largo `n`, sin distinguir mayusculas) y devuelve el valor. */
static const u16 *dn_env_find(const u16 *name, u32 n, u32 *vlen)
{
    const u16 *e = dn_env_block();
    if (!e) return 0;
    while (*e) {
        u32 k = 0;
        while (e[k] && e[k] != '=') ++k;
        if (k == n) {
            u32 i = 0;
            while (i < n && dn_fold(e[i]) == dn_fold(name[i])) ++i;
            if (i == n && e[k] == '=') {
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

/* Expande en `dst` (capacidad en CARACTERES).  Devuelve el largo TOTAL que
 * hace falta, contando lo que no entro -- como `snprintf`, no como `strcpy`.
 *
 * ANTES abortaba (devolvia 0, sin escribir nada) apenas el resultado no
 * entraba en `cap`.  Real NT no hace eso: `RtlExpandEnvironmentStrings[_U]`
 * SIEMPRE dice cuanto hace falta (para que el llamador pida un buffer mas
 * grande y reintente, el patron de siempre en esta API) y ADEMAS deja lo que
 * entro escrito -- env.c:325 lo mide con el buffer envenenado con
 * "abcdefghijklmnopqrstuv" y comparando cuanto de eso sigue intacto. */
static u32 dn_expand(const u16 *src, u32 n, u16 *dst, u32 cap)
{
    u32 o = 0;
    for (u32 i = 0; i < n; ) {
        if (src[i] != '%') {
            if (o < cap) dst[o] = src[i];
            ++o; ++i;
            continue;
        }
        u32 j = i + 1;
        while (j < n && src[j] != '%') ++j;
        u32 vl = 0;
        const u16 *v = (j < n) ? dn_env_find(src + i + 1, j - i - 1, &vl) : 0;
        if (!v) {   /* no esta · se copia el `%` y se sigue, sin perder nada */
            if (o < cap) dst[o] = src[i];
            ++o; ++i;
            continue;
        }
        for (u32 k = 0; k < vl; ++k) { if (o < cap) dst[o] = v[k]; ++o; }
        i = j + 1;
    }
    if (o < cap) dst[o] = 0;
    return o;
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
    (void)env;   /* Un bloque de entorno ALTERNATIVO · daVE usa siempre el del
                  * proceso.  Divergencia anotada: un programa que arme uno
                  * propio para un hijo veria el suyo ignorado. */
    static u16 tmp[2048];
    if (!src || !dst) return STATUS_INVALID_PARAMETER;
    u32 n = dn_expand(src->Buffer, (u32)(src->Length / 2), tmp, 2048);
    u32 need = (n + 1) * 2;
    if (ret_len) *ret_len = need;
    if (!dst->Buffer) return STATUS_BUFFER_TOO_SMALL;
    u32 avail = dst->MaximumLength / 2;   /* capacidad de dst, en WCHARs */
    if (avail > n) {
        /* Entra CON el cero final. */
        for (u32 i = 0; i <= n; ++i) dst->Buffer[i] = tmp[i];
        dst->Length = (u16)(n * 2);
        return STATUS_SUCCESS;
    }
    /* No entra.  Se copia lo que SI entra -- reservando UN lugar que se deja
     * SIN TOCAR (no es el cero: `avail-1` queda con lo que ya tuviera el
     * llamador, env.c:327/348 lo comprueban byte a byte contra el veneno del
     * buffer) -- y se dice cuanto hacia falta de verdad via `ret_len`, que ya
     * quedo puesto arriba. */
    u32 copy_n = avail ? avail - 1 : 0;
    for (u32 i = 0; i < copy_n; ++i) dst->Buffer[i] = tmp[i];
    dst->Length = (u16)(copy_n * 2);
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

/* Mayuscula de UN caracter · ASCII y la mitad baja de Latin-1, que es lo que
 * daVE puede afirmar sin una tabla de Unicode.  Lo que NO cubre se devuelve
 * tal cual, que es mejor que devolver otra letra. */
DN_EXPORT u16 RtlUpcaseUnicodeChar(u16 c)
{
    if (c >= 'a' && c <= 'z') return (u16)(c - 32);
    if (c >= 0xE0 && c <= 0xFE && c != 0xF7) return (u16)(c - 32);
    return c;
}

DN_EXPORT u16 RtlDowncaseUnicodeChar(u16 c)
{
    if (c >= 'A' && c <= 'Z') return (u16)(c + 32);
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return (u16)(c + 32);
    return c;
}

/* Un caracter ANSI a Unicode · AVANZA el puntero que recibe, que es la parte
 * que sorprende: la firma es `WCHAR (CHAR **)` porque en una pagina de codigo
 * DBCS un caracter puede ocupar dos bytes.  Aqui es ASCII, asi que avanza
 * uno — y eso queda dicho en vez de escondido. */
DN_EXPORT u16 RtlAnsiCharToUnicodeChar(u8 **src)
{
    if (!src || !*src) return 0;
    u16 c = (u16)**src;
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

/* Busca la entrada `name` y devuelve su principio, o 0. */
static const u16 *dn_env_entry(const u16 *e, const u16 *name, u32 n)
{
    if (!e) return 0;
    while (*e) {
        u32 k = 0;
        while (e[k] && e[k] != '=') ++k;
        if (k == n) {
            u32 i = 0;
            while (i < n && dn_fold(e[i]) == dn_fold(name[i])) ++i;
            if (i == n && e[k] == '=') return e;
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

    u32 k = 0;
    while (ent[k] != '=') ++k;
    const u16 *v = ent + k + 1;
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
    return STATUS_SUCCESS;
}

/* Poner o BORRAR una variable · `value == NULL` borra.
 *
 * El bloque se rearma ENTERO en vez de parchearse en el sitio.  Es mas caro y
 * es lo correcto: una ristra de cadenas no tiene hueco donde crecer, y
 * escribir «un poco mas» sobre la que sigue es como se pierde la mitad del
 * entorno sin que nada lo diga. */
DN_EXPORT NTSTATUS RtlSetEnvironmentVariable(u16 **env,
                                             const UNICODE_STRING *name,
                                             const UNICODE_STRING *value)
{
    if (!name || !name->Length) return STATUS_INVALID_PARAMETER;
    /* Un `=` en el NOMBRE partiria la entrada en dos al releerla. */
    for (u16 i = 0; i < name->Length / 2; ++i)
        if (name->Buffer[i] == '=') return STATUS_INVALID_PARAMETER;

    const u16 *src = env ? (const u16 *)*env : dn_env_block();
    u32 nn = (u32)(name->Length / 2);
    u32 vn = value ? (u32)(value->Length / 2) : 0;

    u64 have = dn_env_bytes(src);
    u64 cap = have + (u64)(nn + vn + 3) * 2 + 8;
    u16 *dst = (u16 *)dn_alloc(cap);
    if (!dst) return STATUS_NO_MEMORY;

    u64 o = 0;
    int found = 0;
    if (src) {
        const u16 *e = src;
        while (*e) {
            u32 k = 0;
            while (e[k] && e[k] != '=') ++k;
            int same = 0;
            if (k == nn) {
                u32 i = 0;
                while (i < nn && dn_fold(e[i]) == dn_fold(name->Buffer[i])) ++i;
                same = (i == nn && e[k] == '=');
            }
            u32 len = 0;
            while (e[len]) ++len;
            if (same) found = 1;
            else { for (u32 i = 0; i <= len; ++i) dst[o++] = e[i]; }
            e += len + 1;
        }
    }
    if (!value && !found)
        return (NTSTATUS)0xC0000100u /*STATUS_VARIABLE_NOT_FOUND*/;
    if (value) {
        for (u32 i = 0; i < nn; ++i) dst[o++] = name->Buffer[i];
        dst[o++] = '=';
        for (u32 i = 0; i < vn; ++i) dst[o++] = value->Buffer[i];
        dst[o++] = 0;
    }
    dst[o] = 0;   /* el cero de cierre */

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

static u16 dn_ctype(u32 c)
{
    u16 m = 0;
    if (c > 0xFF) return 0;   /* daVE no lleva tabla de Unicode · se dice */
    if (c >= 'A' && c <= 'Z') m |= DN_UPPER | DN_ALPHA;
    if (c >= 'a' && c <= 'z') m |= DN_LOWER | DN_ALPHA;
    if (c >= '0' && c <= '9') m |= DN_DIGIT | DN_HEX;
    if ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) m |= DN_HEX;
    if (c == ' ' || (c >= 0x09 && c <= 0x0D)) m |= DN_SPACE;
    if (c == ' ' || c == '\t') m |= DN_BLANK;
    if (c < 0x20 || c == 0x7F) m |= DN_CONTROL;
    if (c > 0x20 && c < 0x7F && !(m & (DN_ALPHA | DN_DIGIT))) m |= DN_PUNCT;
    return m;
}

DN_EXPORT s32 isalnum(s32 c)  { return dn_ctype((u32)c) & (DN_ALPHA|DN_DIGIT); }
DN_EXPORT s32 isalpha(s32 c)  { return dn_ctype((u32)c) & DN_ALPHA; }
DN_EXPORT s32 iscntrl(s32 c)  { return dn_ctype((u32)c) & DN_CONTROL; }
DN_EXPORT s32 isdigit(s32 c)  { return dn_ctype((u32)c) & DN_DIGIT; }
DN_EXPORT s32 islower(s32 c)  { return dn_ctype((u32)c) & DN_LOWER; }
DN_EXPORT s32 isupper(s32 c)  { return dn_ctype((u32)c) & DN_UPPER; }
DN_EXPORT s32 isspace(s32 c)  { return dn_ctype((u32)c) & DN_SPACE; }
DN_EXPORT s32 ispunct(s32 c)  { return dn_ctype((u32)c) & DN_PUNCT; }
DN_EXPORT s32 isxdigit(s32 c) { return dn_ctype((u32)c) & DN_HEX; }
/* `isgraph` e `isprint` NO estan en la tabla · son «imprimible» con y sin el
 * espacio, y se derivan en vez de guardarse dos veces. */
DN_EXPORT s32 isgraph(s32 c)
{ return (u32)c > 0x20 && (u32)c < 0x7F; }
DN_EXPORT s32 isprint(s32 c)
{ return (u32)c >= 0x20 && (u32)c < 0x7F; }

DN_EXPORT s32 tolower(s32 c)
{ return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
DN_EXPORT s32 toupper(s32 c)
{ return (c >= 'a' && c <= 'z') ? c - 32 : c; }

DN_EXPORT s32 iswalpha(u16 c)  { return dn_ctype(c) & DN_ALPHA; }
DN_EXPORT s32 iswdigit(u16 c)  { return dn_ctype(c) & DN_DIGIT; }
DN_EXPORT s32 iswlower(u16 c)  { return dn_ctype(c) & DN_LOWER; }
DN_EXPORT s32 iswspace(u16 c)  { return dn_ctype(c) & DN_SPACE; }
DN_EXPORT s32 iswxdigit(u16 c) { return dn_ctype(c) & DN_HEX; }
DN_EXPORT s32 iswctype(u16 c, u16 mask) { return dn_ctype(c) & mask; }
DN_EXPORT u16 towlower(u16 c) { return RtlDowncaseUnicodeChar(c); }
DN_EXPORT u16 towupper(u16 c) { return RtlUpcaseUnicodeChar(c); }

/* ── CADENA → ENTERO ─────────────────────────────────────────────────────
 *
 * Un solo motor con dos lectores (estrecho y ancho) en vez de ocho copias.
 * Ocho copias de una regla de parseo se separan, y el sintoma seria que
 * `atoi` y `_wtoi` difieren en el espacio inicial o en el signo. */
typedef struct { const void *p; u64 i; int wide; } dn_rd;
static u32 dn_rd_at(const dn_rd *r, u64 k)
{ return r->wide ? ((const u16 *)r->p)[k] : (u32)((const u8 *)r->p)[k]; }

static s64 dn_strtoll(dn_rd *r, u32 base, int *ok)
{
    u64 i = 0;
    if (ok) *ok = 0;
    while (dn_ctype(dn_rd_at(r, i)) & DN_SPACE) ++i;
    int neg = 0;
    u32 c = dn_rd_at(r, i);
    if (c == '-') { neg = 1; ++i; } else if (c == '+') ++i;
    /* `0x` solo cuando la base lo admite · con base 10 el `0` es un digito y
     * la `x` termina el numero, que es lo que hace el CRT. */
    if ((base == 0 || base == 16) && dn_rd_at(r, i) == '0' &&
        (dn_rd_at(r, i + 1) == 'x' || dn_rd_at(r, i + 1) == 'X')) {
        base = 16; i += 2;
    } else if (base == 0) {
        base = (dn_rd_at(r, i) == '0') ? 8 : 10;
    }
    u64 v = 0; int any = 0;
    for (;; ++i) {
        u32 d = dn_rd_at(r, i), n;
        if (d >= '0' && d <= '9') n = d - '0';
        else if (d >= 'a' && d <= 'z') n = d - 'a' + 10;
        else if (d >= 'A' && d <= 'Z') n = d - 'A' + 10;
        else break;
        if (n >= base) break;
        v = v * base + n;
        any = 1;
    }
    r->i = i;
    if (ok) *ok = any;
    return neg ? -(s64)v : (s64)v;
}

DN_EXPORT s32 atoi(const char *s)
{ dn_rd r = { s, 0, 0 }; return (s32)dn_strtoll(&r, 10, 0); }
DN_EXPORT s32 atol(const char *s)
{ dn_rd r = { s, 0, 0 }; return (s32)dn_strtoll(&r, 10, 0); }
DN_EXPORT s64 _atoi64(const char *s)
{ dn_rd r = { s, 0, 0 }; return dn_strtoll(&r, 10, 0); }
DN_EXPORT s32 _wtoi(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return (s32)dn_strtoll(&r, 10, 0); }
DN_EXPORT s32 _wtol(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return (s32)dn_strtoll(&r, 10, 0); }
DN_EXPORT s64 _wtoi64(const u16 *s)
{ dn_rd r = { s, 0, 1 }; return dn_strtoll(&r, 10, 0); }

DN_EXPORT s32 wcstol(const u16 *s, u16 **end, s32 base)
{
    dn_rd r = { s, 0, 1 };
    s64 v = dn_strtoll(&r, (u32)base, 0);
    if (end) *end = (u16 *)(s + r.i);
    return (s32)v;
}
DN_EXPORT u32 wcstoul(const u16 *s, u16 **end, s32 base)
{
    dn_rd r = { s, 0, 1 };
    s64 v = dn_strtoll(&r, (u32)base, 0);
    if (end) *end = (u16 *)(s + r.i);
    return (u32)v;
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
DN_EXPORT u16 *_wcslwr(u16 *s)
{ for (u16 *p = s; p && *p; ++p) *p = RtlDowncaseUnicodeChar(*p); return s; }
DN_EXPORT u16 *_wcsupr(u16 *s)
{ for (u16 *p = s; p && *p; ++p) *p = RtlUpcaseUnicodeChar(*p); return s; }

DN_EXPORT s32 _wcsicmp(const u16 *a, const u16 *b)
{
    for (;; ++a, ++b) {
        u16 x = RtlDowncaseUnicodeChar(*a), y = RtlDowncaseUnicodeChar(*b);
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
}
DN_EXPORT s32 _wcsnicmp(const u16 *a, const u16 *b, u64 n)
{
    for (; n; --n, ++a, ++b) {
        u16 x = RtlDowncaseUnicodeChar(*a), y = RtlDowncaseUnicodeChar(*b);
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
    return 0;
}
DN_EXPORT s32 _strnicmp(const char *a, const char *b, u64 n)
{
    for (; n; --n, ++a, ++b) {
        u32 x = (u8)*a, y = (u8)*b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return x < y ? -1 : 1;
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
 * `qsort` es un MONTICULO y no un quicksort, a proposito: el peor caso de un
 * quicksort ingenuo sobre datos ya ordenados es cuadratico, y esto corre
 * dentro de una caja con reloj.  El contrato de `qsort` no promete
 * estabilidad ni algoritmo, solo que quede ordenado. */
static void dn_swap(u8 *a, u8 *b, u64 n)
{ for (u64 i = 0; i < n; ++i) { u8 t = a[i]; a[i] = b[i]; b[i] = t; } }

typedef s32 (__attribute__((ms_abi)) *dn_cmp_fn)(const void *, const void *);

static void dn_sift(u8 *base, u64 n, u64 sz, u64 root, dn_cmp_fn cmp)
{
    for (;;) {
        u64 big = root, l = 2 * root + 1, r = l + 1;
        if (l < n && cmp(base + l * sz, base + big * sz) > 0) big = l;
        if (r < n && cmp(base + r * sz, base + big * sz) > 0) big = r;
        if (big == root) return;
        dn_swap(base + root * sz, base + big * sz, sz);
        root = big;
    }
}

DN_EXPORT void qsort(void *base, u64 n, u64 sz, dn_cmp_fn cmp)
{
    if (!base || !cmp || sz == 0 || n < 2) return;
    u8 *b = (u8 *)base;
    for (u64 i = n / 2; i-- > 0; ) dn_sift(b, n, sz, i, cmp);
    for (u64 i = n; i-- > 1; ) { dn_swap(b, b + i * sz, sz); dn_sift(b, i, sz, 0, cmp); }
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
    if (o->n < o->cap) {
        if (o->wide) ((u16 *)o->p)[o->n] = (u16)c;
        else ((char *)o->p)[o->n] = (char)c;
    }
    o->n++;
}

static void dn_pad(dn_out *o, u32 c, s64 k)
{ while (k-- > 0) dn_put(o, c); }

static u64 dn_vfmt(dn_out *o, const void *fmt, int fmt_wide, __builtin_va_list ap)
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

        /* `I64` es la forma de Microsoft y `ll` la de C · las dos valen, y
         * `h`/`w`/`l` deciden el ANCHO DEL ARGUMENTO de cadena. */
        int lng = 0, sz64 = 0, narrow = fmt_wide ? 0 : 1, wch = fmt_wide ? 1 : 0;
        for (;;) {
            u32 f = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
            if (f == 'l') { lng++; if (lng >= 2) sz64 = 1; narrow = 0; wch = 1; ++i; }
            else if (f == 'h') { narrow = 1; wch = 0; ++i; }
            else if (f == 'w') { narrow = 0; wch = 1; ++i; }
            else if (f == 'I') {
                u32 a = fmt_wide ? ((const u16 *)fmt)[i+1] : (u32)((const u8 *)fmt)[i+1];
                u32 b = fmt_wide ? ((const u16 *)fmt)[i+2] : (u32)((const u8 *)fmt)[i+2];
                if (a == '6' && b == '4') { sz64 = 1; i += 3; }
                else { sz64 = 1; ++i; }              /* `%Ix` · tamaño de puntero */
            } else break;
        }
        u32 cv = fmt_wide ? ((const u16 *)fmt)[i] : (u32)((const u8 *)fmt)[i];
        if (cv) ++i;

        char num[80];
        u32 nlen = 0;
        const char *pre = "";
        switch (cv) {
        case 'd': case 'i': {
            s64 v = sz64 ? __builtin_va_arg(ap, s64) : (s64)__builtin_va_arg(ap, s32);
            int neg = v < 0;
            nlen = dn_itoa_core(neg ? (u64)(-v) : (u64)v, 0, 10, num);
            pre = neg ? "-" : (plus ? "+" : (space ? " " : ""));
            break; }
        case 'u': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
            nlen = dn_itoa_core(v, 0, 10, num); break; }
        case 'o': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
            nlen = dn_itoa_core(v, 0, 8, num); if (alt) pre = "0"; break; }
        case 'x': case 'X': {
            u64 v = sz64 ? __builtin_va_arg(ap, u64) : (u64)__builtin_va_arg(ap, u32);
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
        case 'c': {
            u32 ch = __builtin_va_arg(ap, u32);
            s64 k = width - 1;
            if (!left) dn_pad(o, ' ', k);
            dn_put(o, wch ? (u16)ch : (u32)(u8)ch);
            if (left) dn_pad(o, ' ', k);
            continue; }
        case 's': case 'S': {
            int sw = (cv == 'S') ? !wch : wch;
            const void *sp = __builtin_va_arg(ap, void *);
            static const u16 NULW[] = { '(','n','u','l','l',')',0 };
            static const char NULA[] = "(null)";
            if (!sp) { sp = sw ? (const void *)NULW : (const void *)NULA; }
            u64 sl = 0;
            while ((sw ? ((const u16 *)sp)[sl] : (u32)((const u8 *)sp)[sl]) &&
                   (prec < 0 || sl < (u64)prec)) ++sl;
            s64 k = width - (s64)sl;
            if (!left) dn_pad(o, ' ', k);
            for (u64 j = 0; j < sl; ++j)
                dn_put(o, sw ? ((const u16 *)sp)[j] : (u32)((const u8 *)sp)[j]);
            if (left) dn_pad(o, ' ', k);
            continue; }
        case '%': dn_put(o, '%'); continue;
        case 0:   continue;
        default:
            /* Un especificador que daVE no modela se emite TAL CUAL, con su
             * porciento · borrarlo dejaria un texto que parece bien. */
            dn_put(o, '%'); dn_put(o, cv); continue;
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

DN_EXPORT s32 _snprintf(char *buf, u64 cap, const char *fmt, ...)
{
    dn_out o = { buf, cap, 0, 0 };
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 0, ap);
    __builtin_va_end(ap);
    /* SIN CERO cuando llena justo · es la diferencia con `snprintf` de C99,
     * y el llamador que la ignore lee mas alla del buffer. */
    if (n < cap) buf[n] = 0;
    return (n > cap) ? -1 : (s32)n;
}

DN_EXPORT s32 _snwprintf(u16 *buf, u64 cap, const u16 *fmt, ...)
{
    dn_out o = { buf, cap, 0, 1 };
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 1, ap);
    __builtin_va_end(ap);
    if (n < cap) buf[n] = 0;
    return (n > cap) ? -1 : (s32)n;
}

/* Las `_s` SIEMPRE terminan en cero y devuelven -1 si no entro · el cero se
 * come un caracter del buffer, que es justamente el precio de la version
 * «segura». */
DN_EXPORT s32 _snprintf_s(char *buf, u64 cap, u64 count, const char *fmt, ...)
{
    u64 lim = (count < cap) ? count : cap;
    dn_out o = { buf, lim ? lim : 0, 0, 0 };
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 0, ap);
    __builtin_va_end(ap);
    if (!cap) return -1;
    if (n >= lim) { buf[lim ? lim - 1 : 0] = 0; return -1; }
    buf[n] = 0;
    return (s32)n;
}

DN_EXPORT s32 _snwprintf_s(u16 *buf, u64 cap, u64 count, const u16 *fmt, ...)
{
    u64 lim = (count < cap) ? count : cap;
    dn_out o = { buf, lim ? lim : 0, 0, 1 };
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    u64 n = dn_vfmt(&o, fmt, 1, ap);
    __builtin_va_end(ap);
    if (!cap) return -1;
    if (n >= lim) { buf[lim ? lim - 1 : 0] = 0; return -1; }
    buf[n] = 0;
    return (s32)n;
}

/* ── `sscanf` ────────────────────────────────────────────────────────────
 *
 * Lo que daVE modela: `%d %i %u %x %o %c %s %n %%`, con ancho y con `*`
 * (leer y descartar).  Lo que NO: punto flotante y clases `%[...]`.  Estan
 * dichos, y un especificador que no se modela CORTA la lectura y devuelve lo
 * que llevaba — que es lo que hace el CRT cuando algo no casa. */
DN_EXPORT s32 sscanf(const char *src, const char *fmt, ...)
{
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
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
            int ok = 0;
            s64 v = dn_strtoll(&r, base, &ok);
            if (!ok) break;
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
    __builtin_va_end(ap);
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
 * `RtlCharToInteger` y `RtlUnicodeStringToInteger` son el mismo parseo con
 * dos lectores, y comparten el de arriba (`dn_strtoll`) en vez de traer uno
 * propio.  Diferencias con el CRT que hay que respetar: base 0 significa
 * «deducila del prefijo» —`0x`, `0o`, `0b`, `0` octal— y un numero que no
 * empieza con digito es INVALID_PARAMETER, no cero. */
static NTSTATUS dn_str_to_int(dn_rd *r, u32 base, u32 *out)
{
    if (!out) return STATUS_ACCESS_VIOLATION;
    u64 i = 0;
    while (dn_ctype(dn_rd_at(r, i)) & DN_SPACE) ++i;
    int neg = 0;
    u32 c = dn_rd_at(r, i);
    if (c == '-') { neg = 1; ++i; } else if (c == '+') ++i;
    if (base == 0) {
        base = 10;
        if (dn_rd_at(r, i) == '0') {
            u32 p = dn_rd_at(r, i + 1);
            if (p == 'x' || p == 'X') { base = 16; i += 2; }
            else if (p == 'o' || p == 'O') { base = 8; i += 2; }
            else if (p == 'b' || p == 'B') { base = 2; i += 2; }
            else { base = 8; ++i; }
        }
    } else if (base != 2 && base != 8 && base != 10 && base != 16) {
        return STATUS_INVALID_PARAMETER;
    }
    u64 v = 0;
    int any = 0;
    for (;; ++i) {
        u32 d = dn_rd_at(r, i), n;
        if (d >= '0' && d <= '9') n = d - '0';
        else if (d >= 'a' && d <= 'z') n = d - 'a' + 10;
        else if (d >= 'A' && d <= 'Z') n = d - 'A' + 10;
        else break;
        if (n >= base) break;
        v = v * base + n;
        any = 1;
    }
    if (!any) { *out = 0; return STATUS_SUCCESS; }
    *out = neg ? (u32)(0u - (u32)v) : (u32)v;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlCharToInteger(const char *s, u32 base, u32 *out)
{ if (!s) return STATUS_ACCESS_VIOLATION;
  dn_rd r = { s, 0, 0 }; return dn_str_to_int(&r, base, out); }

DN_EXPORT NTSTATUS RtlUnicodeStringToInteger(const UNICODE_STRING *s, u32 base,
                                             u32 *out)
{ if (!s || !s->Buffer) return STATUS_ACCESS_VIOLATION;
  dn_rd r = { s->Buffer, 0, 1 }; return dn_str_to_int(&r, base, out); }

/* ── ENTERO → CADENA, LA FORMA DE NT ─────────────────────────────────────
 *
 * `length` NO es «el tamaño del buffer»: es el ANCHO MINIMO, y se rellena
 * con ceros a la izquierda.  Cero quiere decir «lo que haga falta».
 * Confundirlo con la capacidad hace que un numero corto salga con basura
 * delante. */
static NTSTATUS dn_int_to_str(u32 v, u32 base, s32 length, char *tmp, u32 *n)
{
    if (base == 0) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return STATUS_INVALID_PARAMETER;
    u32 k = dn_itoa_core(v, 0, base, tmp);
    if (length < 0) length = -length;
    if ((u32)length > k) {
        u32 pad = (u32)length - k;
        for (u32 i = k + 1; i-- > 0; ) tmp[i + pad] = tmp[i];
        for (u32 i = 0; i < pad; ++i) tmp[i] = '0';
        k += pad;
    }
    *n = k;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlIntegerToChar(u32 v, u32 base, s32 length, char *out)
{
    char tmp[80]; u32 n = 0;
    NTSTATUS st = dn_int_to_str(v, base, length, tmp, &n);
    if (st != STATUS_SUCCESS) return st;
    if (!out) return STATUS_ACCESS_VIOLATION;
    for (u32 i = 0; i <= n; ++i) out[i] = tmp[i];
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlIntegerToUnicodeString(u32 v, u32 base,
                                             UNICODE_STRING *out)
{
    char tmp[80]; u32 n = 0;
    NTSTATUS st = dn_int_to_str(v, base, 0, tmp, &n);
    if (st != STATUS_SUCCESS) return st;
    if (!out) return STATUS_ACCESS_VIOLATION;
    /* El cero final CUENTA para la capacidad y NO para `Length` · es la
     * distincion de siempre entre `MaximumLength` y `Length`, y aqui decide
     * si el numero entra o no. */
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
    for (u32 i = 0; i < n; ++i) d->Buffer[i] = (u16)(u8)s->Buffer[i];
    d->Buffer[n] = 0;
    d->Length = (u16)(n * 2);
    return STATUS_SUCCESS;
}

/* Una pagina OEM que no es la ANSI seria otra tabla · daVE usa la misma y lo
 * dice, en vez de tener dos nombres para el mismo codigo. */
DN_EXPORT NTSTATUS RtlOemStringToUnicodeString(UNICODE_STRING *d,
                                               const ANSI_STRING *s, u8 alloc)
{ return RtlAnsiStringToUnicodeString(d, s, alloc); }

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
        if (x != y) return x < y ? -1 : 1;
    }
    return alen == blen ? 0 : (alen < blen ? -1 : 1);
}

/* ── BUSCAR UN CARACTER DE UN CONJUNTO ───────────────────────────────────
 *
 * Las banderas son bits y cada una invierte una parte: 1 = de atras hacia
 * adelante, 2 = el que NO este en el conjunto, 4 = devolver el desplazamiento
 * del SIGUIENTE.  Tratarlas como un enumerado —que es la lectura natural—
 * daria la respuesta de otra combinacion. */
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
    int back = (flags & 1) != 0, inv = (flags & 2) != 0, after = (flags & 4) != 0;
    for (u32 k = 0; k < n; ++k) {
        u32 i = back ? (n - 1 - k) : k;
        int in = 0;
        for (u32 j = 0; j < m; ++j) if (str->Buffer[i] == chars->Buffer[j]) { in = 1; break; }
        if (in == !inv) {
            /* El desplazamiento va en BYTES, y «el siguiente» significa el
             * siguiente en la direccion en que se buscaba. */
            u32 off = after ? (back ? i : i + 1) : i;
            *pos = (u16)(off * 2);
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
    if (alg != 0) return STATUS_INVALID_PARAMETER;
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
#define DN_IS_UNICODE_SIGNATURE       0x0008
#define DN_IS_UNICODE_ODD_LENGTH      0x0200
#define DN_IS_UNICODE_NULL_BYTES      0x0010
#define DN_IS_UNICODE_REVERSE_SIGNATURE 0x0080

DN_EXPORT u8 RtlIsTextUnicode(const void *buf, s32 len, s32 *flags)
{
    const u16 *s = (const u16 *)buf;
    s32 want = flags ? *flags : ~0;
    s32 got = 0;
    u8 ret = 1;
    if (!buf || len < (s32)sizeof(u16)) { if (flags) *flags = 0; return 0; }

    if (len & 1) { got |= DN_IS_UNICODE_ODD_LENGTH; ret = 0; }
    if (s[0] == 0xFEFF) got |= DN_IS_UNICODE_SIGNATURE;
    else if (s[0] == 0xFFFE) { got |= DN_IS_UNICODE_REVERSE_SIGNATURE; ret = 0; }

    /* Un byte alto en cero en casi todos los caracteres es la señal mas
     * fuerte de que ESTO es UTF-16 de texto latino. */
    { s32 n = (len / 2), z = 0;
      for (s32 i = 0; i < n; ++i) if ((s[i] & 0xFF00) == 0) ++z;
      if (n && z * 2 >= n) got |= DN_IS_UNICODE_NULL_BYTES; else ret = 0; }

    if (flags) *flags = got & want;
    return ret;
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
    if (dst) for (u32 i = 0; i < n; ++i) dst[i] = (u16)(u8)src[i];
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
        dst[i] = (src[i] < 0x100) ? (char)src[i] : '?';
    if (reslen) *reslen = n;
    return (n < srclen / 2) ? (NTSTATUS)0x80000005u : STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlMultiByteToUnicodeSize(u32 *size, const char *src, u32 n)
{ if (!size) return STATUS_INVALID_PARAMETER; (void)src; *size = n * 2;
  return STATUS_SUCCESS; }
DN_EXPORT NTSTATUS RtlUnicodeToMultiByteSize(u32 *size, const u16 *src, u32 n)
{ if (!size) return STATUS_INVALID_PARAMETER; (void)src; *size = n / 2;
  return STATUS_SUCCESS; }

DN_EXPORT NTSTATUS RtlUnicodeToUTF8N(char *dst, u32 dstmax, u32 *reslen,
                                     const u16 *src, u32 srcbytes)
{
    if (!reslen) return STATUS_INVALID_PARAMETER;
    if (!src) return STATUS_INVALID_PARAMETER;
    if (srcbytes & 1) return STATUS_INVALID_PARAMETER;
    u32 n = srcbytes / 2, o = 0;
    NTSTATUS st = STATUS_SUCCESS;
    for (u32 i = 0; i < n; ++i) {
        u32 c = src[i];
        /* Los SUSTITUTOS van de a pares · uno suelto no es un caracter, y
         * NT lo dice con SOME_NOT_MAPPED en vez de emitir basura. */
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < n &&
            src[i+1] >= 0xDC00 && src[i+1] <= 0xDFFF) {
            c = 0x10000 + ((c - 0xD800) << 10) + (src[i+1] - 0xDC00);
            ++i;
        } else if (c >= 0xD800 && c <= 0xDFFF) {
            c = 0xFFFD; st = (NTSTATUS)0x80000005u;
        }
        u32 need = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
        if (dst && o + need > dstmax) { st = (NTSTATUS)0x80000005u; break; }
        if (!dst) { o += need; continue; }
        if (need == 1) dst[o++] = (char)c;
        else if (need == 2) { dst[o++] = (char)(0xC0 | (c >> 6));
                              dst[o++] = (char)(0x80 | (c & 0x3F)); }
        else if (need == 3) { dst[o++] = (char)(0xE0 | (c >> 12));
                              dst[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
                              dst[o++] = (char)(0x80 | (c & 0x3F)); }
        else { dst[o++] = (char)(0xF0 | (c >> 18));
               dst[o++] = (char)(0x80 | ((c >> 12) & 0x3F));
               dst[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
               dst[o++] = (char)(0x80 | (c & 0x3F)); }
    }
    *reslen = o;
    return st;
}

DN_EXPORT NTSTATUS RtlUTF8ToUnicodeN(u16 *dst, u32 dstmax, u32 *reslen,
                                     const char *src, u32 srclen)
{
    if (!reslen || !src) return STATUS_INVALID_PARAMETER;
    u32 o = 0;
    NTSTATUS st = STATUS_SUCCESS;
    for (u32 i = 0; i < srclen; ) {
        u32 b = (u8)src[i], c, extra;
        if (b < 0x80) { c = b; extra = 0; }
        else if ((b & 0xE0) == 0xC0) { c = b & 0x1F; extra = 1; }
        else if ((b & 0xF0) == 0xE0) { c = b & 0x0F; extra = 2; }
        else if ((b & 0xF8) == 0xF0) { c = b & 0x07; extra = 3; }
        else { c = 0xFFFD; extra = 0; st = (NTSTATUS)0x80000005u; }
        ++i;
        for (u32 k = 0; k < extra; ++k) {
            if (i >= srclen || ((u8)src[i] & 0xC0) != 0x80) {
                c = 0xFFFD; st = (NTSTATUS)0x80000005u; break;
            }
            c = (c << 6) | ((u8)src[i] & 0x3F);
            ++i;
        }
        u32 need = (c >= 0x10000) ? 2 : 1;
        if (dst && (o + need) * 2 > dstmax) { st = (NTSTATUS)0x80000005u; break; }
        if (!dst) { o += need; continue; }
        if (need == 1) dst[o++] = (u16)c;
        else { c -= 0x10000;
               dst[o++] = (u16)(0xD800 + (c >> 10));
               dst[o++] = (u16)(0xDC00 + (c & 0x3FF)); }
    }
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

/* `RtlFormatMessage` se DECLARA y dice que no · formatear un mensaje con
 * insercion de argumentos tiene su propio lenguaje (`%1!s!`, `%n`, anchos) y
 * hacerlo a medias daria textos que parecen bien.  Existe para que el que la
 * resuelva por nombre no salte a cero, y contesta el codigo que corresponde:
 * la funcion esta, el modelo no. */
DN_EXPORT NTSTATUS RtlFormatMessage(const u16 *src, u32 width, u8 ignore,
                                    u8 ansi, u8 array, void *args,
                                    u16 *buf, u32 size, u32 *reslen)
{
    (void)src; (void)width; (void)ignore; (void)ansi; (void)array;
    (void)args; (void)buf; (void)size; (void)reslen;
    return (NTSTATUS)0xC0000002u /*STATUS_NOT_IMPLEMENTED*/;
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
enum {
    DN_PATH_UNKNOWN = 0,   /* nada de lo de abajo            */
    DN_PATH_UNC,           /* \\servidor\recurso             */
    DN_PATH_ABS_DRIVE,     /* C:\algo                        */
    DN_PATH_REL_DRIVE,     /* C:algo · relativo a SU unidad  */
    DN_PATH_ABS_NODRIVE,   /* \algo · la unidad actual       */
    DN_PATH_RELATIVE,      /* algo                           */
    DN_PATH_DEVICE,        /* \\.\algo                       */
    DN_PATH_DEVICE_UNC     /* \\?\algo                       */
};

DN_EXPORT u32 RtlDetermineDosPathNameType_U(const u16 *p)
{
    if (!p) return DN_PATH_UNKNOWN;
    /* La barra NORMAL y la INVERTIDA valen lo mismo en Win32 · tratarlas
     * distinto es como una ruta con `/` se escapa de la clasificacion. */
    #define DN_SEP(c) ((c) == '\\' || (c) == '/')
    if (DN_SEP(p[0])) {
        if (!DN_SEP(p[1])) return DN_PATH_ABS_NODRIVE;
        if (p[2] != '.' && p[2] != '?') return DN_PATH_UNC;
        if (p[3] == 0 || DN_SEP(p[3]))
            return (p[2] == '.') ? DN_PATH_DEVICE : DN_PATH_DEVICE_UNC;
        return DN_PATH_UNC;
    }
    if (p[0] && p[1] == ':')
        return DN_SEP(p[2]) ? DN_PATH_ABS_DRIVE : DN_PATH_REL_DRIVE;
    return p[0] ? DN_PATH_RELATIVE : DN_PATH_UNKNOWN;
}

/* ¿Este nombre ES un dispositivo de DOS? · `CON`, `PRN`, `AUX`, `NUL`,
 * `COM1`..`COM9`, `LPT1`..`LPT9`.  Devuelve el desplazamiento del nombre en
 * la mitad alta y su largo en la baja, o 0.
 *
 * NO es una curiosidad historica: `CreateFile("NUL")` en CUALQUIER carpeta
 * abre el dispositivo y no un archivo, y `foo.txt:CON` tambien.  Un sistema
 * que no lo sepa crea archivos que en Windows nunca existirian. */
DN_EXPORT u32 RtlIsDosDeviceName_U(const u16 *p)
{
    if (!p || !p[0]) return 0;
    u32 n = (u32)dn_wcslen(p);
    /* El tipo manda: en una ruta de dispositivo (`\\.\`) el nombre de atras
     * NO se reinterpreta. */
    u32 t = RtlDetermineDosPathNameType_U(p);
    if (t == DN_PATH_DEVICE || t == DN_PATH_DEVICE_UNC || t == DN_PATH_UNC)
        return 0;
    /* Se mira la ULTIMA componente, y se le quitan el punto y los espacios
     * del final — que es como `NUL.` y `NUL   ` siguen siendo el dispositivo. */
    u32 start = 0;
    for (u32 i = 0; i < n; ++i) if (p[i] == '\\' || p[i] == '/' || p[i] == ':') start = i + 1;
    u32 end = n;
    while (end > start && (p[end-1] == ' ' || p[end-1] == '.')) --end;
    u32 len = end - start;
    if (len < 3 || len > 4) return 0;
    u16 a = RtlUpcaseUnicodeChar(p[start]);
    u16 b = RtlUpcaseUnicodeChar(p[start+1]);
    u16 c = RtlUpcaseUnicodeChar(p[start+2]);
    int ok = 0;
    if (len == 3) {
        ok = (a=='C'&&b=='O'&&c=='N') || (a=='P'&&b=='R'&&c=='N') ||
             (a=='A'&&b=='U'&&c=='X') || (a=='N'&&b=='U'&&c=='L');
    } else {
        u16 d = p[start+3];
        ok = ((a=='C'&&b=='O'&&c=='M') || (a=='L'&&b=='P'&&c=='T')) &&
             d >= '1' && d <= '9';
    }
    if (!ok) return 0;
    return (start * 2) << 16 | (len * 2);
}

/* `RtlGetFullPathName_U` · la ruta COMPLETA, con `.` y `..` resueltos.
 *
 * Lo que daVE hace y esta dicho: resuelve `.` y `..`, colapsa las barras
 * repetidas y antepone el directorio actual —que vive en el PEB— cuando la
 * ruta es relativa.  Lo que NO hace: seguir enlaces ni normalizar unidades
 * de red, que piden un sistema de archivos que no esta en usuario. */
DN_EXPORT u32 RtlGetFullPathName_U(const u16 *name, u32 size, u16 *buf,
                                   u16 **file_part)
{
    if (!name || !name[0]) return 0;
    static u16 tmp[1040];
    u32 o = 0;
    u32 t = RtlDetermineDosPathNameType_U(name);
    if (t == DN_PATH_RELATIVE || t == DN_PATH_ABS_NODRIVE) {
        /* El directorio actual, del PEB · un segundo sitio donde guardarlo
         * seria el defecto de siempre. */
        u8 *teb = dn_teb();
        u8 *peb = teb ? *(u8 **)(teb + 0x60) : 0;
        u8 *par = peb ? *(u8 **)(peb + 0x20) : 0;
        if (par) {
            u16 cl = *(u16 *)(par + 0x38);
            const u16 *cb = *(const u16 **)(par + 0x38 + 8);
            u32 cn = cl / 2;
            if (t == DN_PATH_ABS_NODRIVE && cn > 2) cn = 2;   /* solo `C:` */
            for (u32 i = 0; i < cn && o + 1 < 1040; ++i) tmp[o++] = cb[i];
            if (o && tmp[o-1] != '\\' && o + 1 < 1040) tmp[o++] = '\\';
        }
    } else if (t == DN_PATH_REL_DRIVE) {
        /* `C:algo` · relativo a la unidad QUE SEA, no a la actual.  daVE
         * lleva UN solo directorio actual (el del proceso, no uno por
         * unidad como NT de verdad); si la letra coincide se usa ese, y si
         * no se cae a la raiz de esa unidad — mejor una raiz que una ruta
         * sin resolver. */
        u8 *teb = dn_teb();
        u8 *peb = teb ? *(u8 **)(teb + 0x60) : 0;
        u8 *par = peb ? *(u8 **)(peb + 0x20) : 0;
        u16 drive = name[0];
        u32 cn = 0; const u16 *cb = 0;
        if (par) {
            u16 cl = *(u16 *)(par + 0x38);
            cb = *(const u16 **)(par + 0x38 + 8);
            cn = cl / 2;
        }
        if (cn >= 2 && cb && (cb[0] | 0x20) == (drive | 0x20)) {
            for (u32 i = 0; i < cn && o + 1 < 1040; ++i) tmp[o++] = cb[i];
            if (o && tmp[o-1] != '\\' && o + 1 < 1040) tmp[o++] = '\\';
        } else if (o + 3 < 1040) {
            tmp[o++] = drive; tmp[o++] = ':'; tmp[o++] = '\\';
        }
        name += 2;   /* saltar la "X:" del original: ya esta en tmp */
    }
    for (u32 i = 0; name[i] && o + 1 < 1040; ++i)
        tmp[o++] = (name[i] == '/') ? (u16)'\\' : name[i];
    tmp[o] = 0;

    /* Ahora se recorre por componentes · `.` desaparece y `..` se come la
     * anterior.  Hacerlo con cadenas y no con indices es como se pierde el
     * limite de la raiz y `C:\..` termina en otra unidad. */
    static u16 out[1040];
    u32 w = 0, root = 0;
    if (out && o >= 2 && tmp[1] == ':') { out[w++] = tmp[0]; out[w++] = ':'; root = w; }
    u32 i = root;
    if (i < o && tmp[i] == '\\') { out[w++] = '\\'; ++i; root = w; }
    while (i < o) {
        u32 j = i;
        while (j < o && tmp[j] != '\\') ++j;
        u32 len = j - i;
        if (len == 1 && tmp[i] == '.') { /* nada */ }
        else if (len == 2 && tmp[i] == '.' && tmp[i+1] == '.') {
            while (w > root && out[w-1] != '\\') --w;
            if (w > root) --w;
        } else if (len) {
            if (w > root && out[w-1] != '\\' && w + 1 < 1040) out[w++] = '\\';
            for (u32 k = 0; k < len && w + 1 < 1040; ++k) out[w++] = tmp[i+k];
        }
        i = (j < o) ? j + 1 : j;
    }
    if (w == root && root) { /* `C:` a secas · la raiz lleva su barra */ }
    if (w && out[w-1] == ':' && w + 1 < 1040) out[w++] = '\\';
    /* La barra final se PRESERVA cuando la entrada la traia — es la señal
     * de «esto es un directorio» que NtCreateFile usa para exigir
     * FILE_DIRECTORY_FILE.  Perderla aca (el bug real: este componente
     * vacio se salta en el recorrido de arriba, en `if (len) {...}`, y sin
     * este agregado esa barra desaparecia sin dejar rastro) hacia que una
     * ruta terminada en `\` se viera igual que una sin terminar — el
     * oraculo lo mide en test_RtlDosPathNameToNtPathName_U Y en
     * test_CreateFile · las dos fallaban por la misma causa. */
    if (o && tmp[o-1] == '\\' && w > root && out[w-1] != '\\' && w + 1 < 1040)
        out[w++] = '\\';
    out[w] = 0;

    u32 need = (w + 1) * 2;
    if (!buf || size < need) return need;
    for (u32 k = 0; k <= w; ++k) buf[k] = out[k];
    if (file_part) {
        u16 *last = 0;
        for (u32 k = 0; k < w; ++k) if (buf[k] == '\\') last = buf + k + 1;
        /* NULL cuando lo que queda es la RAIZ · no hay nombre de archivo, y
         * devolver el principio haria creer que el archivo se llama como el
         * volumen. */
        *file_part = (last && *last) ? last : 0;
    }
    return w * 2;
}

DN_EXPORT u8 RtlDosPathNameToNtPathName_U(const u16 *dos, UNICODE_STRING *out,
                                          u16 **file_part, void *reserved);

DN_EXPORT NTSTATUS RtlDosPathNameToNtPathName_U_WithStatus(const u16 *dos,
                                                           UNICODE_STRING *out,
                                                           u16 **file_part,
                                                           void *reserved)
{
    if (!dos || !dos[0]) return (NTSTATUS)0xC000003Bu /*OBJECT_PATH_SYNTAX_BAD*/;
    return RtlDosPathNameToNtPathName_U(dos, out, file_part, reserved)
         ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}

/* ¿Cabe este nombre en 8.3? · lo que decidia si un archivo tenia nombre
 * corto en FAT, y lo que hoy decide si Windows le genera uno.  Es
 * observable: un nombre largo tiene DOS nombres y una enumeracion los
 * muestra los dos. */
DN_EXPORT u8 RtlIsNameLegalDOS8Dot3(const UNICODE_STRING *name,
                                    ANSI_STRING *oem, u8 *spaces)
{
    static const char BAD[] = "*?<>|\"+=,;[]:/\\";
    if (!name || !name->Buffer) return 0;
    u32 n = name->Length / 2;
    if (!n || n > 12) return 0;
    u32 dot = 0xFFFFFFFFu, sp = 0;
    for (u32 i = 0; i < n; ++i) {
        u16 c = name->Buffer[i];
        if (c > 0x7F || c < 0x20) return 0;
        for (const char *b = BAD; *b; ++b) if (c == (u16)(u8)*b) return 0;
        if (c == '.') { if (dot != 0xFFFFFFFFu) return 0; dot = i; }
        if (c == ' ') sp = 1;
    }
    u32 base = (dot == 0xFFFFFFFFu) ? n : dot;
    u32 ext  = (dot == 0xFFFFFFFFu) ? 0 : n - dot - 1;
    if (!base || base > 8 || ext > 3) return 0;
    if (spaces) *spaces = (u8)sp;
    if (oem) {
        if (oem->MaximumLength < (u16)n) return 0;
        for (u32 i = 0; i < n; ++i)
            oem->Buffer[i] = (u8)RtlUpcaseUnicodeChar(name->Buffer[i]);
        oem->Length = (u16)n;
    }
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
    /* El bloque lleva las cadenas DETRAS de la estructura, y los
     * `UNICODE_STRING` de dentro apuntan ahi · es lo que hace que se pueda
     * copiar entero a otro proceso con un solo `NtWriteVirtualMemory`. */
    const UNICODE_STRING *all[8] = { image, dllpath, curdir, cmdline,
                                     title, desktop, shell, runtime };
    u64 bytes = 0x410;
    for (int i = 0; i < 8; ++i) if (all[i]) bytes += (u64)all[i]->Length + 2;
    bytes = (bytes + 7) & ~(u64)7;

    /* `env == NULL` quiere decir EL DEL PROCESO — la misma convencion que
     * `dn_env_of` ya respeta para las cuatro Rtl* de entorno (ver su
     * comentario, mas arriba).  Esta era la UNICA que no la seguia: dejaba
     * el puntero NULL tal cual, y `params->Environment` NULL es lo que hace
     * `get_env_length()` (asi se llama en la propia suite de tests de
     * Wine — y lo mismo haria una muestra real leyendo `%PATH%`) un
     * null-deref inmediato en vez de un entorno vacio.
     *
     * El entorno va DETRAS de las cadenas, DENTRO del mismo bloque — no un
     * puntero a memoria ajena — por la MISMA razon que las cadenas ya
     * viven ahi: un solo `NtWriteVirtualMemory` copia el bloque entero a
     * otro proceso. */
    const u16 *src_env = env ? env : dn_env_block();
    u64 env_bytes = dn_env_bytes(src_env);
    if (!env_bytes) env_bytes = 2;                  /* al menos el cero de cierre */
    env_bytes = (env_bytes + 1) & ~(u64)1;           /* par · alineado a WCHAR */
    u64 total = bytes + env_bytes;

    u8 *p = (u8 *)dn_alloc(total);
    if (!p) return STATUS_NO_MEMORY;
    for (u64 i = 0; i < total; ++i) p[i] = 0;

    *(u32 *)(p + 0x00) = (u32)bytes;    /* MaximumLength */
    *(u32 *)(p + 0x04) = (u32)bytes;    /* Length        */
    /* REVERTIDO -- ver env.c:429 en el commit que lo probo.  `Flags == 0` es
     * lo que la suite espera de un bloque recien creado (NORMALIZED se pone
     * DESPUES, con `RtlNormalizeProcessParams`), pero esta implementacion
     * SIEMPRE escribe punteros absolutos en los `UNICODE_STRING.Buffer` de
     * abajo -- nunca offsets.  Poner Flags=0 sin cambiar eso mockea la mitad
     * de la convencion: el codigo de prueba de Wine lee el bit, cree que
     * `Buffer` es un OFFSET chico, y lo desreferencia como si lo fuera ->
     * `VMFault` en un puntero de pocos cientos de KB, medido de verdad en
     * QEMU.  Arreglarlo bien pide que `Buffer` tambien sea offset cuando
     * Flags=0, que es un cambio mas grande que esta pasada — se deja
     * anotado, no se fuerza. */
    *(u32 *)(p + 0x08) = 1;             /* PROCESS_PARAMS_FLAG_NORMALIZED */
    {
        u16 *envdst = (u16 *)(p + bytes);
        for (u64 i = 0; i < env_bytes / 2; ++i) envdst[i] = src_env[i];
        *(void **)(p + 0x80) = envdst;
    }

    static const u16 OFF[8] = { 0x60, 0x50, 0x38, 0x70, 0xB0, 0xC0, 0xD0, 0xE0 };
    u64 at = 0x410;
    for (int i = 0; i < 8; ++i) {
        UNICODE_STRING *d = (UNICODE_STRING *)(p + OFF[i]);
        if (!all[i] || !all[i]->Buffer) continue;
        u32 n = all[i]->Length / 2;
        u16 *b = (u16 *)(p + at);
        for (u32 k = 0; k < n; ++k) b[k] = all[i]->Buffer[k];
        b[n] = 0;
        d->Length = (u16)(n * 2);
        d->MaximumLength = (u16)((n + 1) * 2);
        d->Buffer = b;
        at += (u64)(n + 1) * 2;
    }
    *out = p;
    return STATUS_SUCCESS;
}

DN_EXPORT NTSTATUS RtlDestroyProcessParameters(void *p)
{ (void)p; return STATUS_SUCCESS; }   /* el arena no libera · ya anotado */

/* Las dos formas SIN `_U` · la de ANSI.  Convierten y delegan, en vez de
 * traer su propia copia de la busqueda. */
DN_EXPORT NTSTATUS RtlQueryEnvironmentVariable(u16 *env, const u16 *name,
                                               u64 namelen, u16 *value,
                                               u64 valuelen, u64 *reslen)
{
    UNICODE_STRING n, v;
    n.Buffer = (u16 *)name;
    n.Length = (u16)(namelen * 2);
    n.MaximumLength = n.Length;
    v.Buffer = value;
    v.Length = 0;
    v.MaximumLength = (u16)(valuelen * 2 + 2);
    NTSTATUS st = RtlQueryEnvironmentVariable_U(env, &n, &v);
    if (reslen) *reslen = v.Length / 2;
    return st;
}

DN_EXPORT NTSTATUS RtlExpandEnvironmentStrings(u16 *env, const u16 *src,
                                               u64 srclen, u16 *dst,
                                               u64 dstlen, u64 *reslen)
{
    (void)env;
    /* Mismo veneno que `_U` (env.c:325): un lugar se deja SIN TOCAR cuando no
     * entra -- por eso el `cap` que se le pasa a `dn_expand` es `avail-1`, no
     * `avail`.  Y el status es `STATUS_BUFFER_TOO_SMALL`, no
     * `STATUS_BUFFER_OVERFLOW`: son dos codigos de NT distintos, y esta
     * familia de funciones usa el primero (env.c:326 lo compara exacto). */
    u32 avail = (u32)dstlen;
    u32 n = dn_expand(src, (u32)srclen, dst, avail ? avail - 1 : 0);
    /* `reslen` cuenta el CERO final, no solo el texto -- env.c:325 pide
     * exactamente `strlen+1` (lo mismo que ya hacia bien la version `_U` de
     * al lado, que arma `need` como `(n+1)*2` bytes). */
    if (reslen) *reslen = n + 1;
    if (n < avail) { dst[n] = 0; return STATUS_SUCCESS; }
    return STATUS_BUFFER_TOO_SMALL;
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
    u32 k = dn_expand((const u16 *)data, n, dn_rq_exp, 2048);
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
 * EL BUG QUE ENCONTRO EL ORACULO: esta funcion copiaba la ruta VERBATIM
 * despues del prefijo — ni barras convertidas, ni `.`/`..` resueltos, ni
 * directorio actual para las relativas — cuando `RtlGetFullPathName_U`,
 * ACA AL LADO, ya hace las tres cosas.  El sintoma era literal: pasar
 * "C:/foo/bar" devolvia "\??\C:/foo/bar" (barras intactas) en vez de
 * "\??\C:\foo\bar".  Es la falla mas repetida de todo el oraculo de
 * path.c — 96 de 316 — y todas por la misma causa: no reusar el
 * canonicalizador que ya estaba escrito y ya andaba bien.
 *
 * Lo que SIGUE sin hacer, y queda dicho: los prefijos de dispositivo Win32
 * (`\\?\`, `\\.\`) y las rutas ya-NT (`\??\`) se dejan casi verbatim — sus
 * reglas de normalizacion son otras y no las mide este archivo tanto como
 * mide el camino comun.  Tampoco trata los dispositivos con nombre
 * (`CON`, `NUL`) como nombres reservados: los deja pasar como un archivo
 * mas. */
DN_EXPORT u8 RtlDosPathNameToNtPathName_U(const u16 *dos, UNICODE_STRING *out,
                                          u16 **file_part, void *reserved)
{
    (void)reserved;
    if (!dos || !dos[0] || !out) return 0;
    u64 n = dn_wcslen(dos);

    static const u16 PFX[]     = { '\\','?','?','\\' };
    static const u16 PFX_UNC[] = { '\\','?','?','\\','U','N','C','\\' };

    /* `\??\…` · ya es una ruta NT · se deja verbatim. */
    int is_nt_prefix  = (n >= 4 && dos[0] == '\\' && dos[1] == '?' &&
                          dos[2] == '?' && dos[3] == '\\');
    if (is_nt_prefix) {
        u16 *b = (u16 *)dn_alloc((n + 1) * 2);
        if (!b) return 0;
        for (u64 i = 0; i < n; ++i) b[i] = dos[i];
        b[n] = 0;
        out->Length = (u16)(n * 2);
        out->MaximumLength = (u16)((n + 1) * 2);
        out->Buffer = b;
        if (file_part) {
            u16 *last = 0;
            for (u64 i = 0; i < n; ++i) if (b[i] == '\\') last = b + i + 1;
            *file_part = last;
        }
        return 1;
    }

    /* `\\?\…` / `\\.\…` · el prefijo de dispositivo Win32.  Se PELA (4
     * caracteres) y se antepone `\??\` — lo que sigue va VERBATIM, sin
     * convertir barras ni resolver `.`/`..`: es lo que separa este prefijo
     * del camino comun de mas abajo, y confundirlos era el bug (`\\?\foo/bar`
     * tiene que dar `\??\foo/bar`, barra `/` intacta, no `\??\foo\bar`). */
    int is_dev_prefix = (n >= 4 && (dos[0] == '\\' || dos[0] == '/') &&
                          (dos[1] == '\\' || dos[1] == '/') &&
                          (dos[2] == '?' || dos[2] == '.') &&
                          (dos[3] == '\\' || dos[3] == '/'));
    if (is_dev_prefix) {
        u64 rest = n - 4;
        u16 *b = (u16 *)dn_alloc((4 + rest + 1) * 2);
        if (!b) return 0;
        for (u64 i = 0; i < 4; ++i) b[i] = PFX[i];
        for (u64 i = 0; i < rest; ++i) b[4 + i] = dos[4 + i];
        b[4 + rest] = 0;
        out->Length = (u16)((4 + rest) * 2);
        out->MaximumLength = (u16)((4 + rest + 1) * 2);
        out->Buffer = b;
        if (file_part) {
            u16 *last = 0;
            for (u64 i = 0; i < 4 + rest; ++i) if (b[i] == '\\') last = b + i + 1;
            *file_part = (last && *last) ? last : 0;
        }
        return 1;
    }

    /* UNC: `\\server\share` o `//server/share` — dos separadores de
     * entrada, ninguno de los prefijos especiales de arriba. */
    int is_unc = (n >= 2 && (dos[0] == '\\' || dos[0] == '/') &&
                  (dos[1] == '\\' || dos[1] == '/'));

    /* EL CAMINO COMUN: la MISMA normalizacion de barras, `.`/`..` y
     * directorio actual que `RtlGetFullPathName_U` ya hace, con el
     * prefijo NT antepuesto — que es exactamente lo que NT hace por
     * dentro (la una llama a la otra). */
    static u16 full[1040];
    u32 flen = RtlGetFullPathName_U(dos, sizeof(full), full, 0);
    if (!flen) return 0;
    u32 blen = flen / 2;
    const u16 *body = full;
    if (is_unc)
        while (blen && (body[0] == '\\' || body[0] == '/')) { ++body; --blen; }

    const u16 *pfx = is_unc ? PFX_UNC : PFX;
    u64 pn = is_unc ? 8 : 4;

    u16 *b = (u16 *)dn_alloc((pn + blen + 1) * 2);
    if (!b) return 0;
    for (u64 i = 0; i < pn; ++i) b[i] = pfx[i];
    for (u64 i = 0; i < blen; ++i) b[pn + i] = body[i];
    b[pn + blen] = 0;

    out->Length = (u16)((pn + blen) * 2);
    out->MaximumLength = (u16)((pn + blen + 1) * 2);
    out->Buffer = b;

    /* `file_part` apunta al ULTIMO componente · un NULL ahi es legal y
     * significa «no me lo digas», pero devolver el principio de la cadena
     * seria peor que no contestar: el llamador creeria que el archivo se
     * llama como el volumen. */
    if (file_part) {
        u16 *last = 0;
        for (u64 i = 0; i < pn + blen; ++i) if (b[i] == '\\') last = b + i + 1;
        *file_part = (last && *last) ? last : 0;
    }
    return 1;
}

/* WoW64 · daVE no lo tiene (Hito 7, bloqueado en el sustrato · ver
 * docs/dave-oracle.md).  Se exporta diciendo que NO en vez de faltar: por
 * faltar UNA sola, el archivo entero del oraculo salta a la direccion 0 y no
 * mide nada — es el hallazgo O9, y van cinco veces. */
DN_EXPORT NTSTATUS RtlWow64EnableFsRedirectionEx(void *disable, void *old)
{ (void)disable; (void)old; return (NTSTATUS)0xC0000002; }
