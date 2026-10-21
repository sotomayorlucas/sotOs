/*
 * daVE · el andamio que la suite de Wine necesita alrededor de las Nt*.
 *
 * QUE PROBLEMA RESUELVE
 *
 * Los .exe de la suite, compilados como PE normales, importan 721 entradas de
 * kernel32 y 805 de los apisets de la UCRT.  Implementar eso dentro de daVE
 * seria escribir `printf` en el supervisor de un microkernel — y ademas
 * estaria midiendo la CRT, no el NT Executive.
 *
 * Los tests miden `ntdll`.  Todo lo demas es plomeria del arnes.
 *
 * Asi que la plomeria se compila DENTRO del binario de prueba y se apoya en
 * las mismas Nt* que se estan midiendo.  El .exe resultante importa SOLO
 * ntdll.dll, que es exactamente la superficie que daVE presenta.
 *
 * EL LIMITE, OTRA VEZ
 *
 * Es el mismo trato que `shim.cc` con gVisor: se reemplazan los archivos de
 * SOPORTE que arrastrarian el sistema de build del proyecto de origen, y el
 * codigo que MIDE queda intacto.  Ni una asercion se toca.
 *
 * Y hay una linea que no se cruza: **nada de aqui puede decidir un
 * resultado**.  `printf` mal escrito ensucia un mensaje; `CloseHandle`
 * devolviendo exito sin cerrar nada cambiaria lo que un test observa.  Por eso
 * todo lo que tiene semantica de NT llama a la Nt* correspondiente y no
 * inventa: si daVE la tiene mal, el test TIENE que verlo.
 *
 * `__imp_X` en vez de `X`: las cabeceras de Wine declaran estas funciones como
 * dllimport, asi que el compilador emite una llamada indirecta por el puntero
 * `__imp_X`.  Definir el puntero satisface el enlace sin tocar una sola
 * cabecera — que es justo lo que no se puede hacer con un oraculo.
 */
#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winternl.h>
#include <stdarg.h>

#define DS_SUCCESS          ((NTSTATUS)0x00000000)
#define DS_TIMEOUT          ((NTSTATUS)0x00000102)
#define DS_INFO_LEN         ((NTSTATUS)0xC0000004)

/* ── las Nt* sobre las que se apoya todo ─────────────────────────────────
 * Se declaran a mano y se resuelven por la IAT de ntdll · que es el unico
 * import que queda en el binario. */
/* winternl.h de Wine ya las declara TODAS · redeclararlas aqui solo consigue
 * que el compilador compare firmas y se queje, y peor: invita a escribir una
 * firma de memoria.  Se usan las de la cabecera. */

#define CURRENT_PROCESS ((HANDLE)(LONG_PTR)-1)

/* ── el heap · un bump sobre NtAllocateVirtualMemory ──────────────────────
 * No hay `free`.  Es a proposito y esta dicho: un arnes de prueba que corre y
 * sale no necesita liberar, y un allocator de verdad aqui seria codigo con
 * bugs propios metido entre las aserciones y el sistema medido. */
static char  *g_heap;
static SIZE_T g_heap_left;
/* La BASE del primer bloque · es lo que devuelve `GetProcessHeap`.
 *
 * En Windows el «handle» de un heap ES su direccion base, y el oraculo se
 * apoya en eso: le pregunta a `NtQueryVirtualMemory` por lo que devolvio
 * `GetProcessHeap` y espera una region COMPROMETIDA y escribible
 * (info.c:2976-2983).  Devolver un 1 —que era lo que habia— hace que esa
 * pregunta falle con INVALID_PARAMETER sobre una direccion que no es una
 * direccion.  Es un numero inventado con forma de handle. */
static void  *g_heap_base;

/* ── EL BLOQUE LLEVA SU TAMAÑO DELANTE ──────────────────────────────────
 *
 * `HeapSize` tiene que poder contestar cuanto mide un bloque, y un bump
 * allocator que no lo guarde solo puede INVENTARLO.  Dieciseis bytes de
 * cabecera —no ocho— porque el bloque que se devuelve tiene que seguir
 * alineado a 16: en x64 el compilador emite `movaps` sobre memoria del heap
 * y una desalineacion ahi no falla donde se comete. */
#define DS_HEAP_HDR 16

static void *ds_alloc(SIZE_T n)
{
    SIZE_T want = n;
    n = (n + DS_HEAP_HDR + 15) & ~(SIZE_T)15;
    if (n > g_heap_left) {
        PVOID base = 0;
        SIZE_T want = n > (1u << 20) ? n + 0x10000 : (1u << 20);
        if (NtAllocateVirtualMemory(CURRENT_PROCESS, &base, 0, &want,
                                    0x3000 /*COMMIT|RESERVE*/, 4 /*RW*/) != DS_SUCCESS)
            return 0;
        g_heap = (char *)base;
        g_heap_left = want;
        if (!g_heap_base) g_heap_base = base;
    }
    char *p = g_heap;
    g_heap += n;
    g_heap_left -= n;
    *(SIZE_T *)p = want;          /* lo que PIDIO, no lo redondeado */
    return p + DS_HEAP_HDR;
}

/* ── cadenas y memoria ───────────────────────────────────────────────────*/
void *memcpy(void *d, const void *s, size_t n)
{ char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n)
{ char *a = d; while (n--) *a++ = (char)c; return d; }
void *memmove(void *d, const void *s, size_t n)
{
    char *a = d; const char *b = s;
    if (a < b) { while (n--) *a++ = *b++; }
    else { a += n; b += n; while (n--) *--a = *--b; }
    return d;
}
int memcmp(const void *x, const void *y, size_t n)
{
    const unsigned char *a = x, *b = y;
    while (n--) { if (*a != *b) return *a - *b; a++; b++; }
    return 0;
}
size_t strlen(const char *s) { const char *p = s; while (*p) ++p; return (size_t)(p - s); }
int strcmp(const char *a, const char *b)
{ while (*a && *a == *b) { ++a; ++b; } return (unsigned char)*a - (unsigned char)*b; }
int strncmp(const char *a, const char *b, size_t n)
{ while (n && *a && *a == *b) { ++a; ++b; --n; } return n ? (unsigned char)*a - (unsigned char)*b : 0; }
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)); return r; }
char *strcat(char *d, const char *s) { char *r = d; while (*d) ++d; while ((*d++ = *s++)); return r; }
char *strchr(const char *s, int c)
{ for (; *s; ++s) if (*s == (char)c) return (char *)s; return c ? 0 : (char *)s; }
char *strrchr(const char *s, int c)
{ const char *r = 0; for (; *s; ++s) if (*s == (char)c) r = s; return (char *)r; }
char *strstr(const char *h, const char *n)
{
    if (!*n) return (char *)h;
    for (; *h; ++h) {
        const char *a = h, *b = n;
        while (*a && *b && *a == *b) { ++a; ++b; }
        if (!*b) return (char *)h;
    }
    return 0;
}
char *strdup(const char *s)
{ size_t n = strlen(s) + 1; char *p = ds_alloc(n); if (p) memcpy(p, s, n); return p; }
int atoi(const char *s)
{
    int sign = 1, v = 0;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '-') { sign = -1; ++s; } else if (*s == '+') ++s;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v * sign;
}
long strtol(const char *s, char **end, int base)
{
    long v = 0; int sign = 1;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '-') { sign = -1; ++s; } else if (*s == '+') ++s;
    if ((base == 16 || base == 0) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
    { s += 2; base = 16; }
    if (base == 0) base = 10;
    for (;;) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * base + d; ++s;
    }
    if (end) *end = (char *)s;
    return v * sign;
}

/* ── formato ─────────────────────────────────────────────────────────────
 * Un vsnprintf compacto.  NO decide resultados: un formato mal implementado
 * ensucia un MENSAJE, nunca una asercion — `ok()` decide por la condicion y
 * solo imprime por el formato.  Eso es lo que lo hace aceptable aqui.
 *
 * Cubre lo que la suite usa: %s %c %d %i %u %x %X %p %% con ancho, relleno de
 * ceros, y los modificadores l, ll, z, I64, %I<conv> (sin el 64 · el mismo
 * tamaño en Windows LLP64: SIZE_T/ptrdiff_t son de 64 bits igual que con
 * I64, la I sola es solo la forma corta que MSVC/mingw admiten).  Un
 * especificador desconocido se copia LITERAL en vez de ignorarse: asi un
 * mensaje raro se nota en el log en vez de desaparecer.
 *
 * `%Id`/`%Iu`/`%Ix` SIN el 64 faltaban, y no fallaban en silencio: la I
 * sola no calzaba en NINGUN caso (ni `l`, ni `z`, ni el `I64` de tres
 * caracteres), asi que caia al `default:` — copiaba "%Id" LITERAL y **no
 * consumia el argumento**.  El proximo especificador de la MISMA llamada a
 * `ok()` leia el argumento QUE LE TOCABA A `%Id`, desincronizado uno para
 * atras: si el corrido era number, string, el `%s` terminaba leyendo el
 * numero como puntero.  `strlen()` sobre un entero chico (visto: 0x4, 0xc)
 * hace fault, y el fault no cierra nunca (0xc no es una direccion mapeada),
 * asi que la caja se mataba a la mitad de la corrida — env.c y path.c, las
 * dos con `%Id` en el mensaje de `ok()` que fallaba, las dos murieron ahi. */
static int u_to_buf(char *b, unsigned long long v, unsigned base, int upper)
{
    static const char *dl = "0123456789abcdef", *du = "0123456789ABCDEF";
    const char *dig = upper ? du : dl;
    char tmp[32]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = dig[v % base]; v /= base; }
    for (int i = 0; i < n; ++i) b[i] = tmp[n - 1 - i];
    return n;
}

int vsnprintf(char *out, size_t cap, const char *fmt, va_list ap)
{
    size_t o = 0;
    #define PUT(c) do { if (o + 1 < cap) out[o] = (char)(c); ++o; } while (0)
    for (const char *f = fmt; *f; ++f) {
        if (*f != '%') { PUT(*f); continue; }
        const char *start = f;
        ++f;
        int zero = 0, left = 0, width = 0, lng = 0;
        for (;;) {
            if (*f == '0') { zero = 1; ++f; }
            else if (*f == '-') { left = 1; ++f; }
            else if (*f == '+' || *f == ' ' || *f == '#') { ++f; }
            else break;
        }
        if (*f == '*') { width = va_arg(ap, int); ++f; }
        else while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
        /* precision ignorada PARA EL FORMATO — pero `%.*s` toma su valor de un
         * argumento (el mismo protocolo que el ancho con `*`, arriba), y ese
         * argumento HAY que consumirlo aunque no se use para nada: si no, el
         * proximo especificador de la MISMA llamada lee el argumento que le
         * tocaba a este, desincronizado uno para atras. Era el otro camino al
         * mismo choque que %Id: path.c usa `%.*s` con oem_ret.Length (12, el
         * tamaño de su buffer) como precision, y sin este consumo ese 12
         * terminaba leido como PUNTERO por el `%s` que seguia — `strlen(12)`
         * hace fault, y el fault no cierra (0xc no es una direccion mapeada). */
        if (*f == '.') {
            ++f;
            if (*f == '*') { (void)va_arg(ap, int); ++f; }
            else while (*f >= '0' && *f <= '9') ++f;
        }
        while (*f == 'l') { lng++; ++f; }
        if (*f == 'z' || *f == 'j' || *f == 't') { lng = 2; ++f; }
        if (*f == 'h') { ++f; if (*f == 'h') ++f; }
        if (f[0] == 'I' && f[1] == '6' && f[2] == '4') { lng = 2; f += 3; }
        else if (f[0] == 'I' && (f[1] == 'd' || f[1] == 'i' || f[1] == 'u' ||
                                  f[1] == 'x' || f[1] == 'X')) { lng = 2; f += 1; }

        char buf[64]; int n = 0; const char *src = buf;
        switch (*f) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            src = s; n = (int)strlen(s);
            break;
        }
        case 'c': buf[0] = (char)va_arg(ap, int); n = 1; break;
        case 'd': case 'i': {
            long long v = lng >= 2 ? va_arg(ap, long long)
                        : lng == 1 ? va_arg(ap, long) : va_arg(ap, int);
            if (v < 0) { buf[n++] = '-'; n += u_to_buf(buf + n, (unsigned long long)(-v), 10, 0); }
            else n = u_to_buf(buf, (unsigned long long)v, 10, 0);
            break;
        }
        case 'u': {
            unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long)
                                 : lng == 1 ? va_arg(ap, unsigned long)
                                            : va_arg(ap, unsigned int);
            n = u_to_buf(buf, v, 10, 0);
            break;
        }
        case 'x': case 'X': {
            unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long)
                                 : lng == 1 ? va_arg(ap, unsigned long)
                                            : va_arg(ap, unsigned int);
            n = u_to_buf(buf, v, 16, *f == 'X');
            break;
        }
        case 'p': {
            void *v = va_arg(ap, void *);
            buf[n++] = '0'; buf[n++] = 'X';
            n += u_to_buf(buf + n, (unsigned long long)(ULONG_PTR)v, 16, 1);
            break;
        }
        case '%': buf[0] = '%'; n = 1; break;
        default:
            /* Especificador que no se entiende · se copia LITERAL.  Ignorarlo
             * lo haria desaparecer del log, y un mensaje que falta se lee como
             * «no paso nada». */
            for (const char *q = start; q <= f && *q; ++q) PUT(*q);
            continue;
        }
        int pad = width > n ? width - n : 0;
        if (!left) { for (int i = 0; i < pad; ++i) PUT(zero ? '0' : ' '); }
        for (int i = 0; i < n; ++i) PUT(src[i]);
        if (left)  { for (int i = 0; i < pad; ++i) PUT(' '); }
    }
    if (cap) out[o < cap ? o : cap - 1] = 0;
    #undef PUT
    return (int)o;
}

int snprintf(char *b, size_t c, const char *f, ...)
{ va_list ap; va_start(ap, f); int r = vsnprintf(b, c, f, ap); va_end(ap); return r; }
int sprintf(char *b, const char *f, ...)
{ va_list ap; va_start(ap, f); int r = vsnprintf(b, (size_t)-1, f, ap); va_end(ap); return r; }
int vsprintf(char *b, const char *f, va_list ap)
{ return vsnprintf(b, (size_t)-1, f, ap); }

/* ── la salida · SIEMPRE por NtWriteFile ─────────────────────────────────
 * Es lo que hace que el log del arnes pase por el mismo camino que se esta
 * midiendo, y que el grafo de procedencia lo vea. */
static HANDLE g_stdout;
void __ds_set_stdout(HANDLE h) { g_stdout = h; }

static int ds_write(const char *s, int n)
{
    if (!g_stdout || n <= 0) return 0;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER off; off.QuadPart = 0;
    if (NtWriteFile(g_stdout, 0, 0, 0, &iosb, (PVOID)s, (ULONG)n, &off, 0) != DS_SUCCESS)
        return 0;
    return n;
}

int vprintf(const char *f, va_list ap)
{
    static char line[4096];
    int n = vsnprintf(line, sizeof(line), f, ap);
    if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
    return ds_write(line, n);
}
int printf(const char *f, ...)
{ va_list ap; va_start(ap, f); int r = vprintf(f, ap); va_end(ap); return r; }
int puts(const char *s) { ds_write(s, (int)strlen(s)); ds_write("\n", 1); return 0; }
int fputs(const char *s, void *st) { (void)st; return ds_write(s, (int)strlen(s)); }
size_t fwrite(const void *p, size_t sz, size_t n, void *st)
{ (void)st; ds_write((const char *)p, (int)(sz * n)); return n; }
int fflush(void *st) { (void)st; return 0; }
int fprintf(void *st, const char *f, ...)
{ (void)st; va_list ap; va_start(ap, f); int r = vprintf(f, ap); va_end(ap); return r; }

/* Este mingw-w64 (distinto del que compilo esta suite la primera vez —
 * ver el comentario de build.sh sobre la cadena de compilacion) reescribe
 * printf/fprintf/vs[n]printf en su propio <stdio.h> para llamar a las
 * variantes `__mingw_*`, no a las de siempre — una conformidad de UCRT que
 * winshim.c no tenia por que anticipar cuando se escribio. env.c/path.c
 * (arbol de Wine, no se toca) incluyen <stdio.h> directo, asi que solo
 * hace falta REENVIAR a lo que ya esta arriba, no reimplementarlo. */
int __mingw_vsnprintf(char *b, size_t c, const char *f, va_list ap)
{ return vsnprintf(b, c, f, ap); }
int __mingw_vsprintf(char *b, const char *f, va_list ap)
{ return vsnprintf(b, (size_t)-1, f, ap); }
int __mingw_vfprintf(void *st, const char *f, va_list ap)
{ (void)st; return vprintf(f, ap); }
/* Este mingw-w64 (13.2.0) redirige tambien la variante SIN va_list —
 * `sprintf` directo, no solo `vsprintf` — a `__mingw_sprintf`.  path.c la
 * llama asi (`<stdio.h>` de Wine, sin tocar), y sin este reenvio el link
 * fallaba con "undefined reference to `__mingw_sprintf'" recien al pasar a
 * un mingw mas nuevo que el que se uso la vez anterior — mismo patron que
 * los tres de arriba, un simbolo mas del mismo problema. */
int __mingw_sprintf(char *b, const char *f, ...)
{ va_list ap; va_start(ap, f); int r = vsnprintf(b, (size_t)-1, f, ap); va_end(ap); return r; }
/* Mismo cuento con `vprintf`/`printf`: el sitio que LLAMA los ve redirigidos
 * por el header, pero la DEFINICION de aca arriba no pasa por ese mismo
 * header (viene antes en la cadena de includes) asi que queda con el
 * nombre viejo — el linker pide el nuevo y no lo encuentra. */
int __mingw_vprintf(const char *f, va_list ap)
{ return vprintf(f, ap); }
int __mingw_printf(const char *f, ...)
{ va_list ap; va_start(ap, f); int r = vprintf(f, ap); va_end(ap); return r; }

int setvbuf(void *st, char *b, int m, size_t s) { (void)st; (void)b; (void)m; (void)s; return 0; }
int fileno(void *st) { (void)st; return 1; }
int isatty(int fd) { (void)fd; return 0; }
void *__acrt_iob_func(unsigned i) { (void)i; return (void *)(ULONG_PTR)1; }
intptr_t _get_osfhandle(int fd) { (void)fd; return (intptr_t)g_stdout; }
void __main(void) { }
void abort(void) { NtTerminateProcess(CURRENT_PROCESS, 3); for (;;) { } }
void exit(int c) { NtTerminateProcess(CURRENT_PROCESS, c); for (;;) { } }

/* ══ la mitad de kernel32 ═══════════════════════════════════════════════════
 *
 * Nada de aqui inventa semantica: todo lo que tiene significado de NT llama a
 * la Nt* correspondiente.  Si daVE la tiene mal, el test TIENE que verlo.
 */

/* ── el TEB, el PEB y la lista de modulos ────────────────────────────────
 *
 * OFFSETS VERIFICADOS contra um/winternl.h del Windows Kit de este disco:
 *
 *   _TEB { PVOID Reserved1[12]; PPEB ProcessEnvironmentBlock; }
 *       → TEB.Peb en 12*8 = 0x60   (y KernelBase.dll hace `mov %gs:0x60,%r13`)
 *   _PEB { BYTE Reserved1[2]; BYTE BeingDebugged; BYTE Reserved2[1];
 *          PVOID Reserved3[2]; PPEB_LDR_DATA Ldr; ... }
 *       → PEB.Ldr en 0x18
 *   _PEB_LDR_DATA { BYTE Reserved1[8]; PVOID Reserved2[3];
 *                   LIST_ENTRY InMemoryOrderModuleList; }
 *       → la lista en 0x20
 *   _LDR_DATA_TABLE_ENTRY { PVOID Reserved1[2]; LIST_ENTRY InMemoryOrderLinks;
 *                           PVOID Reserved2[2]; PVOID DllBase;
 *                           PVOID Reserved3[2]; UNICODE_STRING FullDllName; }
 *       → InMemoryOrderLinks en 0x10 · DllBase en 0x30 · FullDllName en 0x40
 *
 * Este recorrido no es una curiosidad academica: es EXACTAMENTE como una
 * muestra encuentra ntdll o kernel32 sin importar nada.  Que el arnes lo use
 * quiere decir que daVE tiene que sostenerlo de verdad.
 */
static void *ds_teb(void)
{
    void *p;
    __asm__ __volatile__ ("movq %%gs:0x30, %0" : "=r"(p));
    return p;
}
static void *ds_peb(void)
{
    void *p;
    __asm__ __volatile__ ("movq %%gs:0x60, %0" : "=r"(p));
    return p;
}

static int ds_name_matches(const unsigned short *w, unsigned short wlen_bytes,
                           const char *want)
{
    /* Compara el final del camino, sin distinguir mayusculas · GetModuleHandleA
     * recibe "ntdll.dll" y la lista guarda el camino completo. */
    int n = wlen_bytes / 2, wl = (int)strlen(want);
    if (n < wl) return 0;
    for (int i = 0; i < wl; ++i) {
        int a = w[n - wl + i], b = (unsigned char)want[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return n == wl || w[n - wl - 1] == '\\' || w[n - wl - 1] == '/';
}

static char ds_kernel32_module;
static void *ds_kernel32_by_name(const char *n);
static BOOL WINAPI ds_not_impl(void);

/* Comparacion ASCII sin distinguir mayusculas · los nombres de modulo llegan
 * como el test los escribio ("kernel32.dll", "KERNEL32"). */
static int ds_streq_i(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        int x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return *a == *b;
}

static void *ds_get_module(const char *name)
{
    /* kernel32 no esta cargado · ver el comentario en ds_GetProcAddress. */
    if (name && (ds_streq_i(name, "kernel32") || ds_streq_i(name, "kernel32.dll")))
        return (void *)&ds_kernel32_module;
    char *peb = ds_peb();
    if (!peb) return 0;
    char *ldr = *(char **)(peb + 0x18);
    if (!ldr) return 0;
    char *head = ldr + 0x20;                       /* InMemoryOrderModuleList */
    char *cur = *(char **)head;
    for (int guard = 0; cur && cur != head && guard < 256; ++guard) {
        char *ent = cur - 0x10;                    /* al principio de la entrada */
        void *dllbase = *(void **)(ent + 0x30);
        /* SE COMPARA CONTRA `BaseDllName` (0x58), NO CONTRA `FullDllName`.
         *
         * Es lo que hace Windows y lo que hace una muestra: el nombre corto.
         * Este bucle leia 0x40 —donde vive `SizeOfImage`— porque daVE escribia
         * el nombre ocho bytes antes de donde va.  Los dos se entendian
         * perfectamente entre ellos y los dos estaban mal: un oraculo que
         * comparta la equivocacion del sistema que mide no mide nada. */
        unsigned short len = *(unsigned short *)(ent + 0x58);
        unsigned short *buf = *(unsigned short **)(ent + 0x60);
        if (dllbase && buf && ds_name_matches(buf, len, name)) return dllbase;
        cur = *(char **)cur;
    }
    return 0;
}

/* GetProcAddress · camina el IMAGE_EXPORT_DIRECTORY del modulo.
 * um/winnt.h:20959 · Name(12) Base(16) NumberOfFunctions(20) NumberOfNames(24)
 * AddressOfFunctions(28) AddressOfNames(32) AddressOfNameOrdinals(36). */
static void *ds_get_proc(void *mod, const char *name)
{
    if (!mod || !name) return 0;
    unsigned char *b = mod;
    unsigned pe = *(unsigned *)(b + 0x3C);
    if (b[0] != 'M' || b[1] != 'Z' || b[pe] != 'P' || b[pe + 1] != 'E') return 0;
    unsigned ed = *(unsigned *)(b + pe + 24 + 112);
    if (!ed) return 0;
    unsigned char *e = b + ed;
    unsigned base  = *(unsigned *)(e + 16);
    unsigned nfun  = *(unsigned *)(e + 20);
    unsigned nname = *(unsigned *)(e + 24);
    unsigned *afun = (unsigned *)(b + *(unsigned *)(e + 28));
    unsigned *anam = (unsigned *)(b + *(unsigned *)(e + 32));
    unsigned short *aord = (unsigned short *)(b + *(unsigned *)(e + 36));
    (void)base;
    for (unsigned i = 0; i < nname; ++i) {
        const char *s = (const char *)(b + anam[i]);
        if (strcmp(s, name)) continue;
        unsigned short k = aord[i];
        if (k >= nfun) return 0;
        return b + afun[k];
    }
    return 0;
}

/* GetModuleHandle(NULL) devuelve la IMAGEN PRINCIPAL, no «el modulo que se
 * llama vacio».  Sale del PEB, en `ImageBaseAddress` (offset 0x10 en x64).
 *
 * Se buscaba por nombre con la cadena vacia, que no coincide con nada, asi
 * que daba NULL.  El coste era el de siempre: el test hace
 * `RtlImageNtHeader(GetModuleHandleA(0))` y despues lee
 * `nt->OptionalHeader.AddressOfEntryPoint` sin mirar si vino NULL — la
 * corrida moria leyendo la direccion 0x28. */
static void *ds_main_module(void)
{
    char *peb = ds_peb();
    return peb ? *(void **)(peb + 0x10) : 0;
}

static void *WINAPI ds_GetModuleHandleA(const char *n)
{
    if (!n || !*n) return ds_main_module();
    void *m = ds_get_module(n);
    if (m) return m;

    /* Windows le AGREGA `.dll` al nombre que no trae extension.
     *
     * info.c pide `GetModuleHandleA("ntdll")` —sin extension— y sin esto
     * devolvia NULL: los veinte GetProcAddress de despues fallaban y el
     * archivo entero se saltaba sin ejecutar una sola asercion.  El sintoma
     * era «GetProcAddress(NtQuerySystemInformation) failed» sobre una funcion
     * que daVE SI exporta. */
    const char *dot = 0, *p = n;
    for (; *p; ++p) if (*p == '.') dot = p;
    if (dot) return 0;
    char with[64];
    size_t i = 0;
    for (; i < sizeof(with) - 5 && n[i]; ++i) with[i] = n[i];
    with[i++] = '.'; with[i++] = 'd'; with[i++] = 'l'; with[i++] = 'l'; with[i] = 0;
    return ds_get_module(with);
}
/* kernel32 · UN MODULO QUE NO EXISTE PERO TIENE QUE TENER DIRECCION.
 *
 * El .exe del oraculo importa SOLO ntdll — esa es la superficie que daVE
 * presenta — asi que no hay ningun kernel32 cargado y GetModuleHandleA
 * devolvia 0.  Los tests no lo comprueban, porque en Windows kernel32
 * SIEMPRE esta: `pGetLogicalProcessorInformationEx = GetProcAddress(
 * hkernel32, ...)` y se llama sin mirar si vino NULL.
 *
 * El coste era el mismo que ya se pago del lado de daVE con el hallazgo O9:
 * la corrida no fallaba una asercion, se iba a la direccion 0 y moria — y
 * con ella todo lo que venia detras.  info.c llegaba a la linea 1297 de
 * 4000 y ahi se acababa la medicion.
 *
 * Asi que el arnes devuelve un handle propio para kernel32, y sobre ese
 * handle GetProcAddress devuelve el stub de «no implementada» en vez de
 * NULL.  Esto NO decide un resultado: el stub falla, pone
 * ERROR_CALL_NOT_IMPLEMENTED y la asercion del test sale roja — que es un
 * hallazgo, medido, en su linea.  Devolver NULL decidia bastante mas: que
 * las 2700 aserciones siguientes no se midieran nunca. */
static void *WINAPI ds_GetProcAddress(void *m, const char *n)
{
    if (m == (void *)&ds_kernel32_module) {
        void *p = 0;
        /* Lo que el arnes SI tiene se devuelve de verdad · la lista es la de
         * los __imp_ de mas abajo, y se consulta por nombre. */
        p = ds_kernel32_by_name(n);
        return p ? p : (void *)ds_not_impl;
    }
    return ds_get_proc(m, n);
}
static BOOL  WINAPI ds_FreeLibrary(void *m) { (void)m; return TRUE; }

/* ── el ultimo error · TEB.LastErrorValue en 0x68 ────────────────────────
 * Cae dentro de un Reserved de winternl.h, asi que NO esta verificado por la
 * cabecera.  Se marca, y el efecto de estar mal es acotado: GetLastError
 * devuelve otra cosa, y los tests que lo miran lo dirian. */
static DWORD WINAPI ds_GetLastError(void) { return *(DWORD *)((char *)ds_teb() + 0x68); }
static void  WINAPI ds_SetLastError(DWORD e) { *(DWORD *)((char *)ds_teb() + 0x68) = e; }

static HANDLE WINAPI ds_GetProcessHeap(void)
{
    /* El handle de un heap ES su base · si todavia no se pidio memoria, se
     * pide ahora: contestar cero seria decir que el proceso no tiene heap. */
    if (!g_heap_base) (void)ds_alloc(16);
    return (HANDLE)g_heap_base;
}
/* HeapAlloc/HeapFree/HeapReAlloc/HeapSize van al monton de ntdll (RtlAllocateHeap y
 * companyia), NO al bump de arriba.  El motivo es medible: env.c compara
 * `HeapSize(params)` y `HeapSize(env)` con lo que RtlCreateProcessParameters y
 * RtlSetEnvironmentVariable pusieron en EnvironmentSize, y esos bloques los
 * asigna ntdll; si el arnes mide su propio bump sobre un bloque ajeno lee
 * basura (asi fallaban 12 aserciones de env.c, 468-641).  El bump queda solo
 * para lo interno del arnes (ds_widen, cadenas, el handle de GetProcessHeap). */
static void * WINAPI ds_HeapAlloc(HANDLE h, DWORD fl, SIZE_T n)
{ return RtlAllocateHeap(h, fl, n); }
static BOOL  WINAPI ds_HeapFree(HANDLE h, DWORD fl, void *p)
{ return RtlFreeHeap(h, fl, p); }
static void *WINAPI ds_HeapReAlloc(HANDLE h, DWORD fl, void *p, SIZE_T n)
{ return RtlReAllocateHeap(h, fl, p, n); }

static BOOL WINAPI ds_CloseHandle(HANDLE h) { return NtClose(h) == DS_SUCCESS; }

/* `SetHandleInformation` es la mitad Win32 de NtSetInformationObject sobre
 * ObjectHandleFlagInformation (clase 4) -- que solo acepta un valor
 * ABSOLUTO. La mascara (`mask`, que bits tocar) es invencion de kernel32:
 * lee el estado VIEJO con NtQueryObject, lo combina con `flags`, y recien
 * ahi llama a NT. Sin este puente la llamada entera volvia
 * ERROR_CALL_NOT_IMPLEMENTED -- estaba en `ds_not_impl`. */
static BOOL WINAPI ds_SetHandleInformation(HANDLE h, DWORD mask, DWORD flags)
{
    unsigned char cur[2] = { 0, 0 };
    NtQueryObject(h, 4 /*ObjectHandleFlagInformation*/, cur, sizeof(cur), NULL);
    if (mask & 1 /*HANDLE_FLAG_INHERIT*/)
        cur[0] = (flags & 1) ? 1 : 0;
    if (mask & 2 /*HANDLE_FLAG_PROTECT_FROM_CLOSE*/)
        cur[1] = (flags & 2) ? 1 : 0;
    NTSTATUS st = NtSetInformationObject(h, 4, cur, sizeof(cur));
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}
/* SI NtTerminateProcess VUELVE, ALGO ESTA MAL · y colgarse es la peor
 * respuesta posible.
 *
 * El `for(;;)` que habia aqui hacia exactamente eso, y costo caro: error.c
 * ejecuto sus 1448 pruebas, imprimio su resumen, y despues giro para siempre.
 * orch no tiene temporizador con que desalojar una caja que no faultea, asi
 * que la corrida entera se quedo ahi y todo lo que venia detras no se midio.
 * El sintoma era un timeout de QEMU, que no menciona ni la caja ni el
 * binario.
 *
 * Ahora se provoca un fault a proposito.  La caja MUERE, orch la reapea y la
 * corrida sigue.  Es codigo del ARNES, no del sistema bajo prueba: no decide
 * ningun resultado, solo decide como fallar. */
static void ds_die_loudly(void)
{
    *(volatile int *)0 = 0xDEAD;
}

static void WINAPI ds_ExitProcess(UINT c)
{ NtTerminateProcess(CURRENT_PROCESS, (LONG)c); ds_die_loudly(); }

static DWORD WINAPI ds_GetTickCount(void)
{
    LARGE_INTEGER c, f;
    if (NtQueryPerformanceCounter(&c, &f) != DS_SUCCESS || !f.QuadPart) return 0;
    return (DWORD)((c.QuadPart * 1000) / f.QuadPart);
}
static void WINAPI ds_Sleep(DWORD ms)
{
    LARGE_INTEGER t;
    t.QuadPart = -((LONGLONG)ms * 10000);   /* NEGATIVO = relativo, 100 ns */
    NtDelayExecution(FALSE, &t);
}

static DWORD ds_wait(ULONG n, HANDLE *h, BOOL all, DWORD ms)
{
    LARGE_INTEGER t, *pt = 0;
    if (ms != 0xFFFFFFFFu) { t.QuadPart = -((LONGLONG)ms * 10000); pt = &t; }
    NTSTATUS st = n == 1 && !all
                  ? NtWaitForSingleObject(h[0], FALSE, pt)
                  : NtWaitForMultipleObjects(n, h, all ? 0 : 1, FALSE, pt);
    if (st == DS_TIMEOUT) return 0x00000102u;       /* WAIT_TIMEOUT */
    if ((int)st < 0) return 0xFFFFFFFFu;            /* WAIT_FAILED */
    return (DWORD)st;
}
static DWORD WINAPI ds_WaitForSingleObject(HANDLE h, DWORD ms)
{ return ds_wait(1, &h, FALSE, ms); }
static DWORD WINAPI ds_WaitForMultipleObjects(DWORD n, const HANDLE *h, BOOL all, DWORD ms)
{ return ds_wait(n, (HANDLE *)h, all, ms); }

/* ── LOS OBJETOS CON NOMBRE · `\Sessions\N\BaseNamedObjects\<nombre>` ────
 *
 * `CreateEventA("foo")` no crea un objeto llamado `foo`: crea uno llamado
 * `\Sessions\<sesion>\BaseNamedObjects\foo`.  Ese prefijo es lo que hace que
 * dos procesos de la misma sesion se encuentren y que dos de sesiones
 * distintas NO — que es exactamente el mecanismo por el que un malware busca
 * su propio mutex para no correr dos veces.
 *
 * El arnes ignoraba el nombre («con nombre es Hito 4»).  El Hito 4 esta hecho:
 * daVE tiene el espacio de nombres, y sin esto el oraculo media objetos
 * ANONIMOS — `NtQueryObject` devolvia la cadena vacia sobre un evento que el
 * test acababa de nombrar.
 *
 * EL NUMERO DE SESION SE LEE DEL PEB, NO SE ESCRIBE AQUI.
 *
 * Es el mismo registro que usa daVE para armar el directorio, y el defecto que
 * este arbol ya pago una vez: el PEB decia 0 y el espacio de nombres 1, asi
 * que `get_base_dir()` fallaba y con el toda la corrida. */
static unsigned ds_session_id(void)
{
    unsigned char *teb = (unsigned char *)ds_teb();
    if (!teb) return 0;
    unsigned char *peb = *(unsigned char **)(teb + 0x60);
    return peb ? *(unsigned *)(peb + 0x2C0) : 0;
}

/* Arma la ruta completa en `out` (UTF-16) y devuelve el numero de caracteres,
 * o 0 si `nm` es NULL — que significa ANONIMO y no es un error. */
static unsigned ds_base_named(const char *nm, unsigned short *out, unsigned cap)
{
    if (!nm || !nm[0]) return 0;
    static const char PRE[] = "\\Sessions\\";
    static const char MID[] = "\\BaseNamedObjects\\";
    unsigned i = 0, k;
    for (k = 0; PRE[k] && i < cap - 1; ++k) out[i++] = (unsigned char)PRE[k];
    { unsigned sid = ds_session_id(), div = 1000000000u; int started = 0;
      if (!sid && i < cap - 1) { out[i++] = '0'; }
      else for (; div; div /= 10) {
          unsigned d = (sid / div) % 10;
          if (d || started) { started = 1; if (i < cap - 1) out[i++] = (unsigned short)('0' + d); }
      } }
    for (k = 0; MID[k] && i < cap - 1; ++k) out[i++] = (unsigned char)MID[k];
    for (k = 0; nm[k] && i < cap - 1; ++k) out[i++] = (unsigned char)nm[k];
    out[i] = 0;
    return i;
}

/* `OBJECT_NAME_EXISTS` no es un error · es exito CON aviso.
 *
 * NT devuelve el handle igual y Win32 pone `ERROR_ALREADY_EXISTS` en el ultimo
 * error.  Un malware usa EXACTAMENTE eso para saber si ya hay otra copia suya
 * corriendo: crea su mutex y mira el ultimo error, no el handle.  Tratarlo
 * como fallo haria que la segunda copia se creyera la primera. */
static HANDLE ds_named_result(NTSTATUS st, HANDLE h)
{
    if (st == 0x40000000 /*STATUS_OBJECT_NAME_EXISTS*/) {
        ds_SetLastError(183 /*ERROR_ALREADY_EXISTS*/);
        return h;
    }
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return 0; }
    ds_SetLastError(0);
    return h;
}

static void ds_oa_named(const char *nm, unsigned short *buf, unsigned cap,
                        UNICODE_STRING *us, OBJECT_ATTRIBUTES *oa,
                        OBJECT_ATTRIBUTES **poa)
{
    unsigned n = ds_base_named(nm, buf, cap);
    if (!n) { *poa = 0; return; }     /* anonimo · OBJECT_ATTRIBUTES NULL */
    us->Length = (USHORT)(n * 2);
    us->MaximumLength = (USHORT)(n * 2 + 2);
    us->Buffer = buf;
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
    oa->Attributes = 0x40 /*OBJ_CASE_INSENSITIVE*/;
    *poa = oa;
}

static HANDLE WINAPI ds_CreateEventA(void *sa, BOOL manual, BOOL init, const char *nm)
{
    (void)sa;
    HANDLE h = 0;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm, buf, 320, &us, &oa, &poa);
    /* EventType = !bManualReset · decodificado de CreateEventW en KernelBase. */
    NTSTATUS st = NtCreateEvent(&h, 0x1F0003, poa, manual ? 0 : 1, (BOOLEAN)!!init);
    return ds_named_result(st, h);
}
static BOOL WINAPI ds_SetEvent(HANDLE h) { return NtSetEvent(h, 0) == DS_SUCCESS; }
static HANDLE WINAPI ds_CreateMutexA(void *sa, BOOL owner, const char *nm)
{
    (void)sa;
    HANDLE h = 0;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm, buf, 320, &us, &oa, &poa);
    NTSTATUS st = NtCreateMutant(&h, 0x1F0001, poa, (BOOLEAN)!!owner);
    return ds_named_result(st, h);
}
static BOOL WINAPI ds_ReleaseMutex(HANDLE h) { return NtReleaseMutant(h, 0) == DS_SUCCESS; }
/* SEMAFOROS · los pide rtl.c (sus pruebas de colas de trabajo).  daVE los tiene (sync.c); aca solo se traduce Win32 → Nt. */
NTSYSAPI NTSTATUS WINAPI NtCreateSemaphore(HANDLE *, ACCESS_MASK, const OBJECT_ATTRIBUTES *, LONG, LONG);
NTSYSAPI NTSTATUS WINAPI NtReleaseSemaphore(HANDLE, ULONG, ULONG *);
static HANDLE WINAPI ds_CreateSemaphoreW(void *sa, LONG init, LONG max, const unsigned short *nm)
{
    (void)sa;
    HANDLE h = 0;
    /* con nombre: el nombre ancho tal cual (ds_oa_named es para el ANSI) */
    UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa = 0;
    if (nm && nm[0]) {
        size_t n = 0; while (nm[n]) ++n;
        us.Length = (USHORT)(n * 2); us.MaximumLength = (USHORT)(n * 2 + 2); us.Buffer = (WCHAR *)nm;
        memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &us; oa.Attributes = 0x40; poa = &oa;
    }
    NTSTATUS st = NtCreateSemaphore(&h, 0x1F0003 /*SEMAPHORE_ALL_ACCESS*/, poa, init, max);
    return ds_named_result(st, h);
}
/* InitializeAcl · RtlCreateAcl (advapi32 la traduce asi en Windows) */
NTSYSAPI NTSTATUS WINAPI RtlCreateAcl(PACL, DWORD, DWORD);
static BOOL WINAPI ds_InitializeAcl(PACL acl, DWORD size, DWORD rev)
{
    NTSTATUS st = RtlCreateAcl(acl, size, rev);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
static BOOL WINAPI ds_ReleaseSemaphore(HANDLE h, LONG n, LONG *prev)
{
    NTSTATUS st = NtReleaseSemaphore(h, (ULONG)n, (ULONG *)prev);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
/* SECCIONES CRITICAS · las de ntdll, que son las mismas que exporta kernel32 en Windows (son reenvios). */
static void WINAPI ds_InitializeCriticalSection(RTL_CRITICAL_SECTION *cs) { RtlInitializeCriticalSection(cs); }
static void WINAPI ds_EnterCriticalSection(RTL_CRITICAL_SECTION *cs)      { RtlEnterCriticalSection(cs); }
static void WINAPI ds_LeaveCriticalSection(RTL_CRITICAL_SECTION *cs)      { RtlLeaveCriticalSection(cs); }
static void WINAPI ds_DeleteCriticalSection(RTL_CRITICAL_SECTION *cs)     { RtlDeleteCriticalSection(cs); }
/* La ventana del escritorio · daVE no tiene win32k: no hay escritorio, y decirlo es 0 (atom.c lo usa para la tabla de atomos de
 * usuario, que sin escritorio no existe). */
static HWND WINAPI ds_GetDesktopWindow(void) { return 0; }

static DWORD WINAPI ds_GetCurrentProcessId(void)
{
    /* PROCESS_BASIC_INFORMATION · UniqueProcessId en +32 (um/winternl.h:243). */
    unsigned char pbi[48];
    if (NtQueryInformationProcess(CURRENT_PROCESS, 0, pbi, sizeof(pbi), 0) != DS_SUCCESS)
        return 0;
    return (DWORD)*(ULONG_PTR *)(pbi + 32);
}
static DWORD WINAPI ds_GetProcessId(HANDLE h) { (void)h; return ds_GetCurrentProcessId(); }

/* Consola y modo de error · daVE no tiene ninguna de las dos cosas todavia, y
 * el arnes solo las usa para decidir si pinta con color.  Devolver "no hay
 * consola" es la respuesta VERDADERA, no un stub: el color se apaga y el log
 * sale limpio, que ademas es lo que hace falta para diffearlo. */
static BOOL  WINAPI ds_GetConsoleMode(HANDLE h, DWORD *m) { (void)h; (void)m; return FALSE; }
static BOOL  WINAPI ds_SetConsoleMode(HANDLE h, DWORD m)  { (void)h; (void)m; return FALSE; }
static UINT  WINAPI ds_SetErrorMode(UINT m) { (void)m; return 0; }
static void *WINAPI ds_SetUnhandledExceptionFilter(void *f) { (void)f; return 0; }

/* EL ENTORNO EXISTE · vive en PEB->ProcessParameters->Environment, lo arma la caja y lo administra el ntdll sintetizado
 * (RtlQueryEnvironmentVariable_U / RtlSetEnvironmentVariable con env NULL = el del proceso).  Esto es la traduccion de Win32, como kernelbase:
 * ANSI → UTF-16, consulta, y el contrato de dos respuestas de GetEnvironmentVariable (si entra, el largo sin el cero; si no, con el). */
static unsigned ds_widen(const char *a, unsigned short *w, unsigned cap);
static unsigned ds_narrow(const unsigned short *w, char *a, unsigned cap);
static DWORD WINAPI ds_GetEnvironmentVariableA(const char *n, char *b, DWORD c)
{
    if (!n) { ds_SetLastError(87); return 0; }
    unsigned short wn[260], wv[1024];
    unsigned nl = ds_widen(n, wn, 260);
    UNICODE_STRING un = { (USHORT)(nl * 2), (USHORT)(nl * 2 + 2), wn };
    UNICODE_STRING uv = { 0, sizeof(wv), wv };
    NTSTATUS st = RtlQueryEnvironmentVariable_U(0, &un, &uv);
    if (st != DS_SUCCESS) { ds_SetLastError(203 /*ERROR_ENVVAR_NOT_FOUND*/); return 0; }
    unsigned vl = uv.Length / 2;
    if (!b || c <= vl) return vl + 1;
    wv[vl] = 0;
    ds_narrow(wv, b, c);
    return vl;
}

/* TLS · los slots viven en el propio arnes.  El TEB de verdad los tiene en
 * 0x1480, pero ese offset NO esta verificado por ninguna cabecera de este
 * disco, y un arnes que escribe en un offset inventado del TEB corrompe la
 * caja en vez de medirla. */
#define DS_TLS_SLOTS 64
static void *g_tls[DS_TLS_SLOTS];
static DWORD g_tls_next;
static DWORD WINAPI ds_TlsAlloc(void)
{ return g_tls_next < DS_TLS_SLOTS ? g_tls_next++ : 0xFFFFFFFFu; }
static void *WINAPI ds_TlsGetValue(DWORD i)
{ return i < DS_TLS_SLOTS ? g_tls[i] : 0; }
static BOOL  WINAPI ds_TlsSetValue(DWORD i, void *v)
{ if (i >= DS_TLS_SLOTS) return FALSE; g_tls[i] = v; return TRUE; }

/* Lo que daVE todavia no tiene · se declara FALLANDO, nunca con exito.
 *
 * Un CreateThread que devuelve un handle falso haria que el test espere para
 * siempre un hilo que no existe; uno que devuelve 0 con ERROR_CALL_NOT_
 * IMPLEMENTED hace que el test lo diga y siga.  Cero stubs silenciosos vale
 * para el arnes igual que para el Executive. */
static BOOL WINAPI ds_not_impl(void)
{ ds_SetLastError(120 /*ERROR_CALL_NOT_IMPLEMENTED*/); return FALSE; }

/* ── `__imp_X` NO ALCANZA · HACE FALTA TAMBIEN EL SIMBOLO `X` ─────────────
 *
 * Un `__declspec(dllimport)` hace que el compilador emita `call [__imp_X]`, y
 * para eso la variable sola basta.  Pero cuando la cabecera NO lo declara asi
 * —y muchas no: `EnumProcesses` de psapi.h es una— el compilador emite
 * `call X` a secas.
 *
 * Ahi el enlazador de mingw no falla: aplica AUTO-IMPORT.  Ve que existe
 * `__imp_X`, emite `call __imp_X` —una llamada A LA VARIABLE— y anota una
 * entrada en `__RUNTIME_PSEUDO_RELOC_LIST__` para que
 * `_pei386_runtime_relocator()` la reescriba al arrancar.
 *
 * ESE RELOCADOR VIVE EN LA CRT DE MINGW, Y ESTOS BINARIOS SE ENLAZAN CON
 * `-nostdlib`.  Nunca corre.  El programa termina llamando a la DIRECCION DE
 * UN PUNTERO, o sea saltando a ocho bytes de datos.
 *
 * El sintoma no se parece en nada a la causa: un `ifetch` en `.data` sobre
 * los bytes de una direccion.  La corrida de `info.c` se moria ahi desde el
 * principio y perdia sus ultimas treinta aserciones sin que nada lo dijera,
 * porque «se murio» y «llego al final» se veian igual en la metrica de
 * linea maxima.
 *
 * La salida no es implementar el relocador: es que no haga falta.  Con el
 * simbolo `X` definido, el enlazador resuelve directo y no hay auto-import. */
#define IMP(name, fn) void *__imp_##name = (void *)(fn)

/* El thunk que define `X` · se emite APARTE, al final del archivo.
 *
 * Aparte porque este ensamblador de COFF no tiene `.pushsection`: hay que
 * cambiar de seccion a mano, y un `.text`/`.data` por entrada deja al
 * ensamblador donde UNO CREE que estaba y no donde estaba.  Con un bloque por
 * entrada, el `ret` final de una funcion termino emitido en `.data` — la
 * pagina no es ejecutable y el fault volvio a ser un `ifetch` sobre datos, o
 * sea el MISMO sintoma que se venia arreglando, producido por el arreglo.
 *
 * Con un bloque UNICO se entra a `.text` una vez y se termina ahi, que es la
 * seccion por defecto. */
#define THUNK(name)  ".globl " #name "\n" #name ": jmp *__imp_" #name "(%rip)\n"
IMP(GetModuleHandleA, ds_GetModuleHandleA);
IMP(GetProcAddress, ds_GetProcAddress);
IMP(FreeLibrary, ds_FreeLibrary);
IMP(GetLastError, ds_GetLastError);
IMP(SetLastError, ds_SetLastError);
IMP(GetProcessHeap, ds_GetProcessHeap);
IMP(HeapAlloc, ds_HeapAlloc);
IMP(HeapFree, ds_HeapFree);
IMP(HeapReAlloc, ds_HeapReAlloc);
IMP(CloseHandle, ds_CloseHandle);
IMP(ExitProcess, ds_ExitProcess);
IMP(GetTickCount, ds_GetTickCount);
IMP(Sleep, ds_Sleep);
IMP(WaitForSingleObject, ds_WaitForSingleObject);
IMP(WaitForMultipleObjects, ds_WaitForMultipleObjects);
IMP(CreateEventA, ds_CreateEventA);
IMP(SetEvent, ds_SetEvent);
IMP(CreateMutexA, ds_CreateMutexA);
IMP(ReleaseMutex, ds_ReleaseMutex);
IMP(CreateSemaphoreW, ds_CreateSemaphoreW);
IMP(ReleaseSemaphore, ds_ReleaseSemaphore);
IMP(InitializeCriticalSection, ds_InitializeCriticalSection);
IMP(EnterCriticalSection, ds_EnterCriticalSection);
IMP(LeaveCriticalSection, ds_LeaveCriticalSection);
IMP(DeleteCriticalSection, ds_DeleteCriticalSection);
IMP(GetDesktopWindow, ds_GetDesktopWindow);
IMP(GetCurrentProcessId, ds_GetCurrentProcessId);
IMP(GetProcessId, ds_GetProcessId);
IMP(GetConsoleMode, ds_GetConsoleMode);
IMP(SetConsoleMode, ds_SetConsoleMode);
IMP(SetErrorMode, ds_SetErrorMode);
IMP(SetUnhandledExceptionFilter, ds_SetUnhandledExceptionFilter);
/* ── EL ENTORNO · daVE NO TIENE BLOQUE, Y ESO SE DICE ───────────────────
 *
 * `SetEnvironmentVariable` sin bloque de entorno no puede guardar nada.
 * Devolver TRUE seria el stub silencioso exacto: el programa cree que la
 * variable esta puesta y la siguiente lectura le dice que no — y la
 * contradiccion aparece lejos del `Set`.
 *
 * Se dice con `ERROR_CALL_NOT_IMPLEMENTED`, que es lo que Windows usa cuando
 * la funcion existe y el sistema no la soporta.  La divergencia queda
 * DECLARADA en vez de escondida, y el dia que daVE arme el bloque esto se
 * borra entero. */
static BOOL WINAPI ds_SetEnvironmentVariableW(const unsigned short *n,
                                              const unsigned short *v)
{
    if (!n) { ds_SetLastError(87); return FALSE; }
    unsigned nl = 0; while (n[nl]) ++nl;
    unsigned vl = 0; if (v) while (v[vl]) ++vl;
    UNICODE_STRING un = { (USHORT)(nl * 2), (USHORT)(nl * 2 + 2), (unsigned short *)n };
    UNICODE_STRING uv = { (USHORT)(vl * 2), (USHORT)(vl * 2 + 2), (unsigned short *)v };
    NTSTATUS st = RtlSetEnvironmentVariable(0, &un, v ? &uv : 0);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
IMP(SetEnvironmentVariableW, ds_SetEnvironmentVariableW);
static BOOL WINAPI ds_SetEnvironmentVariableA(const char *n, const char *v)
{
    unsigned short wn[260], wv[1024];
    if (!n) { ds_SetLastError(87); return FALSE; }
    ds_widen(n, wn, 260);
    if (v) ds_widen(v, wv, 1024);
    return ds_SetEnvironmentVariableW(wn, v ? wv : 0);
}
IMP(SetEnvironmentVariableA, ds_SetEnvironmentVariableA);

IMP(GetEnvironmentVariableA, ds_GetEnvironmentVariableA);
IMP(TlsAlloc, ds_TlsAlloc);
IMP(TlsGetValue, ds_TlsGetValue);
IMP(TlsSetValue, ds_TlsSetValue);
/* CreateProcessA · SOLO self-relaunch (ver el comentario de `procback` en
 * dave/nt/io.h). La suite de Wine solo pide esto: sus cuatro sitios pasan
 * `lpApplicationName=NULL` y arman `cmdline` como "<su propio argv[0]> ...
 * debuggee" — se relanzan a si mismos con un token de mas, que es como
 * reconocen a su propio hijo y se quedan quietos en vez de correr la
 * bateria entera otra vez. Una imagen ARBITRARIA no esta en este alcance.
 *
 * La funcion vive mas abajo (necesita `ds_widen`/`ds_GetModuleFileNameW`,
 * que se definen despues en este archivo); aca solo el prototipo, para que
 * `IMP` tenga a que apuntar en su lugar alfabetico de siempre. */
static BOOL WINAPI ds_CreateProcessA(const char *app, char *cmdline, void *pa,
                                     void *ta, BOOL inherit, DWORD flags,
                                     void *env, const char *curdir, void *si,
                                     PROCESS_INFORMATION *pi);
IMP(CreateProcessA, ds_CreateProcessA);
IMP(GetExitCodeProcess, ds_not_impl);
IMP(SignalObjectAndWait, ds_not_impl);
IMP(GetQueuedCompletionStatus, ds_not_impl);
IMP(GetQueuedCompletionStatusEx, ds_not_impl);
IMP(PostQueuedCompletionStatus, ds_not_impl);

/* La UCRT tambien declara estas dos como dllimport · el compilador emite la
 * llamada indirecta igual que para kernel32. */
IMP(__acrt_iob_func, __acrt_iob_func);
IMP(_get_osfhandle, _get_osfhandle);

/* ── el arranque ─────────────────────────────────────────────────────────
 *
 * CONVENCION DE daVE, y esta escrita en los dos extremos (ver
 * src/orch/dave_box.c): al entrar, rcx trae el HANDLE de la consola.  Es el
 * mismo andamio declarado que usan hello_syscall.exe y antivm.exe, y lo
 * reemplaza NtCreateFile sobre \\Device\\ConDrv cuando el Hito 4 lo tenga. */
int main(int argc, char **argv);
/* `ds_narrow` se define mucho mas abajo (junto a `ds_widen`, que la
 * necesita) pero `mainCRTStartup` la usa aca arriba -- forward declaration,
 * mismo motivo que la de `main` en la linea de encima. */
static unsigned ds_narrow(const unsigned short *w, char *a, unsigned cap);

void mainCRTStartup(void)
{
    HANDLE con;
    __asm__ __volatile__ ("movq %%rcx, %0" : "=r"(con));
    __ds_set_stdout(con);

    /* argc/argv REALES, leidos del PEB -- no el "argc=1" fijo de antes.
     *
     * El self-relaunch (ds_CreateProcessA, mas abajo) arma un cmdline con UN
     * TOKEN DE MAS ("<self> ... subprocess"/"debuggee") para que el hijo se
     * reconozca y se quede quieto en vez de correr la bateria entera otra
     * vez -- es el mecanismo que el comentario de arriba de ds_CreateProcessA
     * ya describia. Con argc fijo en 1 esa distincion nunca llegaba al
     * hijo: el proceso reentrante volvia a correr TODO el test, incluyendo
     * su propio CreateProcessA -- una recursion sin fin que terminaba
     * matando al padre con un fault y dejando una caja huerfana.
     *
     * El token 0 del cmdline real es el self-path (lo arma ds_CreateProcessA
     * con GetModuleFileNameW) -- se descarta porque ya tenemos `arg0` fijo
     * abajo; los tokens siguientes SI son los que el test compara. */
    static char arg0[] = "ntdll_test.exe";
    static char argbuf[512];
    static char *argv[8];
    int argc = 1;
    argv[0] = arg0;

    PEB *peb = (PEB *)ds_peb();
    if (peb && peb->ProcessParameters
        && peb->ProcessParameters->CommandLine.Buffer
        && peb->ProcessParameters->CommandLine.Length) {
        unsigned n = ds_narrow(peb->ProcessParameters->CommandLine.Buffer,
                               argbuf, sizeof(argbuf));
        char *p = argbuf, *end = argbuf + n;
        int tok_index = 0;
        while (p < end && argc < 8) {
            while (p < end && *p == ' ') *p++ = 0;
            if (p >= end) break;
            char *tok = p;
            while (p < end && *p != ' ') ++p;
            if (p < end) *p++ = 0;
            if (tok_index++ == 0) continue;  /* self-path: ya esta en arg0 */
            argv[argc++] = tok;
        }
    }
    if (argc < 8) argv[argc] = 0;

    int rc = main(argc, argv);
    NtTerminateProcess(CURRENT_PROCESS, rc);
    ds_die_loudly();   /* ver el comentario de ds_ExitProcess */
}

/* ══ segunda tanda · lo que piden virtual.c, error.c y large_int.c ═════════
 *
 * Cada una es o bien REAL sobre una Nt*, o bien un fallo declarado.  Ninguna
 * devuelve exito sin hacer el trabajo: un CreateFileA que devuelve un handle
 * falso haria que el test crea que abrio un archivo y mida sobre nada. */

/* ___chkstk_ms · la sonda de pila que GCC emite para marcos grandes.
 *
 * En Windows toca pagina por pagina para que la PAGE_GUARD del stack crezca la
 * pila.  La pila de una caja daVE esta mapeada ENTERA de antemano, asi que no
 * hay nada que hacer y un `ret` es la implementacion correcta — no un stub.
 *
 * Cuando daVE tenga paginas de guarda esto TIENE que volverse real, y por eso
 * queda dicho aqui y no escondido. */
__asm__(".globl ___chkstk_ms\n___chkstk_ms:\n\tret\n");

void free(void *p) { (void)p; }          /* el bump no libera · ver ds_alloc */
void *malloc(size_t n) { return ds_alloc(n); }
void *calloc(size_t a, size_t b)
{ size_t n = a * b; void *p = ds_alloc(n); if (p) memset(p, 0, n); return p; }
void *realloc(void *p, size_t n)
{ void *q = ds_alloc(n); if (q && p) memcpy(q, p, n); return q; }
void *memchr(const void *s, int c, size_t n)
{ const unsigned char *p = s; while (n--) { if (*p == (unsigned char)c) return (void *)p; ++p; } return 0; }
size_t wcslen(const unsigned short *s)
{ const unsigned short *p = s; while (*p) ++p; return (size_t)(p - s); }

static void *WINAPI ds_LoadLibraryA(const char *n)
{
    /* Solo devuelve lo que YA esta cargado · cargar una DLL de verdad es el
     * cargador completo, y devolver un handle inventado haria que el test
     * llame a GetProcAddress sobre una imagen que no existe. */
    void *m = ds_get_module(n);
    if (!m) ds_SetLastError(126 /*ERROR_MOD_NOT_FOUND*/);
    return m;
}
static void *WINAPI ds_GetModuleHandleW(const unsigned short *n)
{
    /* Se pasa a ASCII para reusar la comparacion · los nombres de modulo son
     * ASCII en la practica, y un caracter fuera de rango hace que NO coincida
     * en vez de coincidir con otro. */
    char buf[64]; size_t i = 0;
    if (!n) return ds_main_module();
    for (; i < sizeof(buf) - 1 && n[i]; ++i) buf[i] = n[i] < 0x80 ? (char)n[i] : '?';
    buf[i] = 0;
    return ds_get_module(buf);
}
/* LoadLibraryW · como GetModuleHandleW: solo lo YA cargado (ver ds_LoadLibraryA). */
static void *WINAPI ds_LoadLibraryW(const unsigned short *n)
{
    void *m = n ? ds_GetModuleHandleW(n) : 0;
    if (!m) ds_SetLastError(126 /*ERROR_MOD_NOT_FOUND*/);
    return m;
}
/* ── LA RUTA DE LA PROPIA IMAGEN ─────────────────────────────────────────
 *
 * Devolvia CERO y dejaba el buffer vacio, y el oraculo lo usaba para abrir su
 * propio ejecutable: `CreateFileW(L"")` con INVALID_PARAMETER, y detras un
 * bloque entero midiendo sobre un handle que no existe.  El sintoma que
 * imprimia era `can't open L"": 87` — un mensaje sobre una ruta vacia, que no
 * dice de donde salio el vacio.
 *
 * LA RUTA NO SE ESCRIBE AQUI · se pide a
 * `NtQueryInformationProcess(ProcessImageFileNameWin32)`, que es el MISMO
 * registro que contesta daVE por la tabla `Nt*`.  Una segunda copia se
 * separaria, y entonces `GetModuleFileNameW` y `QueryFullProcessImageName`
 * darian dos rutas para la misma imagen — que es justo lo que un analista
 * cruza.
 *
 * Solo contesta por el modulo PRINCIPAL (`NULL` o la base de la imagen).  Para
 * otro modulo haria falta recorrer la lista del PEB, y devolver la ruta del
 * principal para cualquier handle seria contestar sobre otra cosa. */
static DWORD WINAPI ds_GetModuleFileNameW(void *m, unsigned short *b, DWORD c)
{
    if (!b || !c) { ds_SetLastError(87); return 0; }
    /* LA RUTA SALE DE `FullDllName` DE LA ENTRADA DEL PEB · el campo existe
     * para esto, y recorrer la lista es lo que hace Windows.  Con `NULL` se
     * pide la del modulo principal, que es el convenio de Win32. */
    void *want = m ? m : ds_main_module();
    unsigned short len = 0, *src = 0;
    { char *peb = ds_peb();
      char *ldr = peb ? *(char **)(peb + 0x18) : 0;
      char *head = ldr ? ldr + 0x20 : 0;
      char *cur = head ? *(char **)head : 0;
      for (int guard = 0; cur && cur != head && guard < 256; ++guard) {
          char *ent = cur - 0x10;
          if (*(void **)(ent + 0x30) == want) {
              len = *(unsigned short *)(ent + 0x48);      /* FullDllName */
              src = *(unsigned short **)(ent + 0x50);
              break;
          }
          cur = *(char **)cur;
      } }
    unsigned n = len / 2;
    if (!src || !n) { ds_SetLastError(120); b[0] = 0; return 0; }
    if (n + 1 > c) {
        /* Windows TRUNCA y devuelve `c` · no falla.  Devolver el largo
         * necesario seria el contrato de `GetSystemDirectoryW`, que es otro:
         * dos funciones parecidas con dos contratos, y confundirlos hace que
         * el llamador reserve mal. */
        for (unsigned i = 0; i + 1 < c; ++i) b[i] = src[i];
        b[c - 1] = 0;
        ds_SetLastError(122 /*ERROR_INSUFFICIENT_BUFFER*/);
        return c;
    }
    for (unsigned i = 0; i < n; ++i) b[i] = src[i];
    b[n] = 0;
    return n;
}

/* ── EL DIRECTORIO DE SISTEMA · y por que NO puede devolver cero ─────────
 *
 * `ds_not_impl` devuelve FALSE, o sea 0.  Para una funcion que contesta un
 * BOOL eso es «no pude», que es un fallo medido y esta bien.  Para una que
 * contesta un TAMAÑO es otra cosa: el llamador hace ARITMETICA con el.
 *
 * file.c (3855-3871) lo hace asi:
 *
 *     file_name_size = GetSystemDirectoryW(NULL, 0);        // 0
 *     file_name      = HeapAlloc(..., file_name_size * 2);  // 0 bytes
 *     ...
 *     memcpy(expected, file_name + len,
 *            (file_name_size - len - 1) * sizeof(WCHAR));   // 0-len-1 → enorme
 *
 * `file_name_size - len - 1` es aritmetica SIN SIGNO: con cero da 0xFFFF…, y
 * el memcpy se lleva la corrida por delante.  Efectivamente paso — daVE
 * fallaba en un bucle de copia de 68 KiB y la suite moria ahi, perdiendo todo
 * lo que venia detras.
 *
 * Es literalmente lo que el comentario de mas abajo dice que no hay que
 * hacer: «lo que NO se puede hacer es devolver NULL y que la corrida muera,
 * porque eso decide que todo lo que viene detras no se mida».  La regla vale
 * igual para el cero cuando el cero es un tamaño.
 *
 * EL CONTRATO DE WINDOWS, QUE TIENE DOS RESPUESTAS DISTINTAS
 *
 *   · si el buffer alcanza · devuelve el largo SIN el terminador y copia;
 *   · si no alcanza (o es NULL) · devuelve el largo CON el terminador y no
 *     copia nada.
 *
 * Uno mas uno de diferencia, y el test lo comprueba en las dos direcciones
 * (`len == file_name_size - 1`).  Devolver el mismo numero en los dos casos
 * es el atajo obvio y hace que el llamador reserve un caracter de menos. */
/* EL DIRECTORIO DE SISTEMA ESTA DENTRO DEL DE WINDOWS · una sola cadena.
 *
 * `C:\windows` y `C:\windows\system32` no son dos hechos: el segundo es el
 * primero mas un sufijo.  Escritos aparte, el dia que uno cambie el otro se
 * queda, y un programa que concatene o compare los dos vera una maquina cuyo
 * directorio de sistema no esta dentro de su directorio de Windows.  Eso no
 * existe, y es el tipo de incoherencia que un anti-sandbox mira. */
static const unsigned short DS_SYSDIR[] = {
    'C',':','\\','w','i','n','d','o','w','s','\\','s','y','s','t','e','m','3','2', 0
};
#define DS_WINDIR_LEN 10u   /* `C:\windows`            · sin el terminador */
#define DS_SYSDIR_LEN 19u   /* `C:\windows\system32`   · idem */

/* El contrato tiene DOS respuestas · con buffer suficiente, el largo SIN el
 * terminador; sin el, el largo CON el.  Uno mas uno de diferencia, y el test
 * lo comprueba en las dos direcciones. */
static UINT ds_copy_dir(unsigned short *b, UINT c, unsigned len)
{
    if (!b || c < len + 1) return len + 1;
    for (unsigned i = 0; i < len; ++i) b[i] = DS_SYSDIR[i];
    b[len] = 0;
    return len;
}
static UINT ds_copy_dir_a(char *b, UINT c, unsigned len)
{
    if (!b || c < len + 1) return len + 1;
    for (unsigned i = 0; i < len; ++i) b[i] = (char)DS_SYSDIR[i];
    b[len] = 0;
    return len;
}

static UINT WINAPI ds_GetSystemDirectoryW(unsigned short *b, UINT c)
{ return ds_copy_dir(b, c, DS_SYSDIR_LEN); }
static UINT WINAPI ds_GetSystemDirectoryA(char *b, UINT c)
{ return ds_copy_dir_a(b, c, DS_SYSDIR_LEN); }
static UINT WINAPI ds_GetWindowsDirectoryW(unsigned short *b, UINT c)
{ return ds_copy_dir(b, c, DS_WINDIR_LEN); }
static UINT WINAPI ds_GetWindowsDirectoryA(char *b, UINT c)
{ return ds_copy_dir_a(b, c, DS_WINDIR_LEN); }

/* ── GetVolumePathNameW · el PREFIJO DE VOLUMEN de una ruta ──────────────
 *
 * file.c la usa para separar `C:\` de `\windows\system32` y comparar contra
 * lo que `FileNameInformation` devuelve — el nombre de NT NO lleva el
 * volumen, y esa resta es como el test lo verifica.
 *
 * Estaba fuera a proposito («ponerla devolviendo algo seria decidir un
 * resultado en vez de medirlo»), y eso era correcto mientras la respuesta
 * hubiera sido inventada.  Ya no lo es: desde que `GetSystemDirectoryW`
 * contesta `C:\windows\system32`, el prefijo de volumen de esa ruta es un
 * hecho de esta maquina y no una eleccion.
 *
 * Y el coste de no tenerla era peor que un fallo: el test hacia
 * `lstrlenW(volume_prefix)` sobre un buffer sin escribir y restaba ESE largo,
 * o sea que comparaba contra un trozo arbitrario de la ruta.  Un oraculo que
 * mide contra basura no mide. */
static BOOL WINAPI ds_GetVolumePathNameW(const unsigned short *name,
                                         unsigned short *out, DWORD cch)
{
    if (!name || !out || cch < 4) { ds_SetLastError(87); return FALSE; }
    /* La unidad de la ruta, con su barra · `C:\`.  Si la ruta no trae una
     * letra de unidad no hay prefijo que dar, y decirlo es mejor que
     * devolver `C:\` sobre algo que no esta en C. */
    if (!((name[0] >= 'A' && name[0] <= 'Z') ||
          (name[0] >= 'a' && name[0] <= 'z')) || name[1] != ':') {
        ds_SetLastError(123 /*ERROR_INVALID_NAME*/); return FALSE;
    }
    out[0] = name[0]; out[1] = ':'; out[2] = '\\'; out[3] = 0;
    return TRUE;
}

static void WINAPI ds_GetSystemInfo(void *si)
{
    /* SYSTEM_INFO · los cuatro campos que virtual.c mira.  Los offsets son los
     * del struct de winbase.h en x64: dwPageSize@4, lpMinimumApplicationAddress@8,
     * lpMaximumApplicationAddress@16, dwAllocationGranularity@28.
     *
     * NO VERIFICADOS contra una cabecera de este disco · derivados del uso.  Si
     * estuvieran mal, el test lo diria: compara la granularidad con lo que
     * NtAllocateVirtualMemory le devuelve. */
    unsigned char *s = si;
    if (!s) return;
    memset(s, 0, 48);
    *(DWORD *)(s + 4) = 0x1000;
    *(void **)(s + 8) = (void *)(ULONG_PTR)0x10000;
    *(void **)(s + 16) = (void *)(ULONG_PTR)0x00007FFFFFFEFFFFull;
    *(DWORD *)(s + 28) = 0x10000;
}

/* ── `IsBad*Ptr` DEVOLVIENDO FALSE AFIRMA QUE EL PUNTERO ES BUENO ────────
 *
 * Era un stub con la polaridad invertida: `FALSE` no significa «no se» sino
 * «esta bien».  O sea que el arnes CERTIFICABA cualquier direccion.
 *
 * Costo caro y de la forma mas indirecta posible.  `wine_dbgstr_wn` la usa
 * para no desreferenciar basura (include/wine/debug.h:259), y el oraculo pasa
 * `(WCHAR*)0xdeadbeef` A PROPOSITO como dato por defecto de una fila de
 * `RtlQueryRegistryValues` — justo para comprobar que nadie lo toca.  Con el
 * stub diciendo «esta bien», el `trace` del propio test lo desreferenciaba y
 * la caja moria con un VMFault en 0xdeadbeef.  La suite entera dejaba de
 * llegar a su resumen, y el sintoma apuntaba al motor del registro.
 *
 * Ahora se PREGUNTA, con `NtQueryVirtualMemory`: la region tiene que estar
 * comprometida y no ser NOACCESS ni GUARD.
 *
 * Se mira el ARRANQUE, no la cadena entera · recorrer hasta el cero pidiendo
 * la region de cada pagina cuesta mas de lo que aporta, y lo que esta funcion
 * evita en la practica es el puntero basura, no el que se pasa de largo dos
 * paginas mas alla.  Queda dicho en vez de disimulado. */
static BOOL ds_ptr_malo(const void *p, int escribir)
{
    if (!p) return TRUE;
    /* Los punteros por debajo de 64K no son direcciones · son handles,
     * atomos o enteros disfrazados.  `wine_dbgstr_wn` ya los trata aparte. */
    if ((ULONG_PTR)p < 0x10000u) return TRUE;

    unsigned char mbi[48];
    SIZE_T got = 0;
    memset(mbi, 0, sizeof(mbi));
    if (NtQueryVirtualMemory((HANDLE)(LONG_PTR)-1, (void *)p, 0 /*Basic*/,
                             mbi, sizeof(mbi), &got) != DS_SUCCESS)
        return TRUE;
    DWORD state = *(DWORD *)(mbi + 32);
    DWORD prot  = *(DWORD *)(mbi + 36);
    if (state != 0x1000 /*MEM_COMMIT*/) return TRUE;
    if (prot & 0x101u /*PAGE_NOACCESS | PAGE_GUARD*/) return TRUE;
    if (escribir && !(prot & 0xCCu /*READWRITE|WRITECOPY|EXEC_RW|EXEC_WC*/))
        return TRUE;
    return FALSE;
}

static BOOL WINAPI ds_IsBadStringPtrW(const unsigned short *s, UINT_PTR n)
{ (void)n; return ds_ptr_malo(s, 0); }
static BOOL WINAPI ds_IsBadStringPtrA(const char *s, UINT_PTR n)
{ (void)n; return ds_ptr_malo(s, 0); }
static BOOL WINAPI ds_IsBadReadPtr(const void *p, UINT_PTR n)
{ (void)n; return ds_ptr_malo(p, 0); }
static BOOL WINAPI ds_IsBadWritePtr(void *p, UINT_PTR n)
{ (void)n; return ds_ptr_malo(p, 1); }

/* `VirtualAlloc` NO es `NtAllocateVirtualMemory` con otro nombre.
 *
 * Win32 documenta que con `lpAddress` NULL el sistema elige la direccion — y
 * para elegirla hay que RESERVAR, aunque el llamador solo haya pedido
 * `MEM_COMMIT`.  La `Nt*` no hace eso: sin `MEM_RESERVE` exige que el rango ya
 * este reservado, y con base NULL no hay ninguno.
 *
 * Pasar el `type` tal cual es el atajo evidente y falla justo en la llamada
 * mas comun que existe: `VirtualAlloc(NULL, n, MEM_COMMIT, ...)`.  El oraculo
 * la hace en `virtual.c:2102` para copiar el stub de `NtClose` a memoria RWX y
 * llamarlo desde ahi — que es, literalmente, la tecnica que daVE existe para
 * observar. */
static void *WINAPI ds_VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD prot)
{
    PVOID b = addr; SIZE_T s = size;
    if (!addr) type |= 0x2000u /*MEM_RESERVE*/;
    if (NtAllocateVirtualMemory(CURRENT_PROCESS, &b, 0, &s, type, prot) != DS_SUCCESS)
        return 0;
    return b;
}
static BOOL WINAPI ds_VirtualFree(void *addr, SIZE_T size, DWORD type)
{
    PVOID b = addr; SIZE_T s = size;
    return NtFreeVirtualMemory(CURRENT_PROCESS, &b, &s, type) == DS_SUCCESS;
}
static BOOL WINAPI ds_VirtualProtect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    PVOID b = addr; SIZE_T s = size; ULONG o = 0;
    NTSTATUS st = NtProtectVirtualMemory(CURRENT_PROCESS, &b, &s, prot, &o);
    if (old) *old = o;
    return st == DS_SUCCESS;
}
static SIZE_T WINAPI ds_VirtualQuery(const void *addr, void *mbi, SIZE_T len)
{
    SIZE_T ret = 0;
    if (NtQueryVirtualMemory(CURRENT_PROCESS, (PVOID)addr, 0, mbi, len, &ret)
            != DS_SUCCESS)
        return 0;
    return ret;
}
static BOOL WINAPI ds_ReadProcessMemory(HANDLE p, const void *a, void *b,
                                        SIZE_T n, SIZE_T *got)
{ return NtReadVirtualMemory(p, (PVOID)a, b, n, got) == DS_SUCCESS; }
static BOOL WINAPI ds_TerminateProcess(HANDLE p, UINT c)
{ return NtTerminateProcess(p, (LONG)c) == DS_SUCCESS; }
/* ── LOS HILOS · `CreateThread` NO ES UN ENVOLTORIO ──────────────────────
 *
 * Entre `CreateThread` y `NtCreateThreadEx` hay dos traducciones que no son
 * cosmeticas, y las dos las hace kernel32 de verdad:
 *
 *   · `dwStackSize` SIGNIFICA DOS COSAS.  Normalmente es el COMPROMISO y la
 *     reserva sale de la imagen; con `STACK_SIZE_PARAM_IS_A_RESERVATION`
 *     (0x10000) es la RESERVA y el compromiso sale de la imagen.  El oraculo
 *     crea el mismo hilo de las dos formas y compara los dos tamaños
 *     (virtual.c:1312 y 1319), asi que confundirlos se ve.
 *   · EL HILO NO PUEDE «VOLVER».  El punto de entrada de un hilo de NT no
 *     tiene a donde retornar: quien lo arranca pone rsp en el tope de la
 *     pila y no hay direccion de retorno valida debajo.  kernel32 mete en el
 *     medio `BaseThreadInitThunk`, que llama a la rutina y luego a
 *     `ExitThread`.  Sin ese intermedio, un `return 0` de la rutina salta a
 *     basura — y el fallo aparece LEJOS, cuando el hilo ya termino su
 *     trabajo, que es el peor sitio para buscarlo.
 *
 * Y `ExitThread` termina EL HILO.  Terminaba el PROCESO, que mientras no
 * habia mas que un hilo daba lo mismo y ahora no: un hilo que se va no se
 * lleva puestos a los demas. */

static void WINAPI ds_ExitThread(DWORD c)
{ RtlExitUserThread(c); ds_die_loudly(); }

static HANDLE WINAPI ds_CreateThread(void *sa, SIZE_T stack, void *start,
                                     void *param, DWORD flags, DWORD *tid)
{
    (void)sa;
    if (!start) { ds_SetLastError(87 /*ERROR_INVALID_PARAMETER*/); return 0; }
    SIZE_T reserve = 0, commit = 0;
    if (flags & 0x10000u) reserve = stack; else commit = stack;

    HANDLE h = 0;
    ULONG_PTR cid[2] = { 0, 0 };
    NTSTATUS st = RtlCreateUserThread(CURRENT_PROCESS, 0,
                                      (flags & 4u /*CREATE_SUSPENDED*/) ? TRUE
                                                                        : FALSE,
                                      0, reserve, commit,
                                      (PRTL_THREAD_START_ROUTINE)start,
                                      param, &h, (CLIENT_ID *)cid);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return 0; }
    if (tid) *tid = (DWORD)cid[1];
    return h;
}

static HANDLE WINAPI ds_CreateEventW(void *sa, BOOL man, BOOL init, const unsigned short *n)
{ (void)n; return ds_CreateEventA(sa, man, init, 0); }

IMP(LoadLibraryA, ds_LoadLibraryA);
IMP(GetModuleHandleW, ds_GetModuleHandleW);
IMP(LoadLibraryW, ds_LoadLibraryW);
IMP(GetModuleFileNameW, ds_GetModuleFileNameW);

/* La forma ESTRECHA · el nombre sale del mismo sitio (la entrada del PEB), y
 * se estrecha aqui en vez de duplicar la busqueda: dos caminos que arman la
 * ruta por su cuenta se separan el dia que uno aprenda algo. */
static DWORD WINAPI ds_GetModuleFileNameA(void *m, char *b, DWORD c)
{
    unsigned short w[520];
    DWORD n = ds_GetModuleFileNameW(m, w, 520);
    if (!n || !b || !c) return 0;
    if (n >= c) n = c - 1;
    for (DWORD i = 0; i < n; ++i) b[i] = (char)w[i];
    b[n] = 0;
    return n;
}
IMP(GetModuleFileNameA, ds_GetModuleFileNameA);
IMP(GetSystemInfo, ds_GetSystemInfo);
IMP(IsBadStringPtrW, ds_IsBadStringPtrW);
IMP(IsBadStringPtrA, ds_IsBadStringPtrA);
IMP(IsBadReadPtr, ds_IsBadReadPtr);
IMP(IsBadWritePtr, ds_IsBadWritePtr);
IMP(VirtualAlloc, ds_VirtualAlloc);
IMP(VirtualFree, ds_VirtualFree);
IMP(VirtualProtect, ds_VirtualProtect);
IMP(VirtualQuery, ds_VirtualQuery);
IMP(ReadProcessMemory, ds_ReadProcessMemory);
IMP(TerminateProcess, ds_TerminateProcess);
IMP(ExitThread, ds_ExitThread);
IMP(CreateThread, ds_CreateThread);
IMP(CreateEventW, ds_CreateEventW);

/* Archivos y secciones · daVE tiene la mitad, pero el camino Win32 (rutas DOS,
 * CreateFileMapping) es Hito 4.  Fallar es la respuesta honesta: el test lo
 * dice y sigue, en vez de medir sobre un handle inventado. */
/* ── CreateFileW · la traduccion de Win32 a NT, que no es un envoltorio ───
 *
 * Es la puerta por la que file.c llega a `NtCreateFile`, y sin ella la suite
 * mide sobre un handle que nunca existio: devolvia FALSE (o sea 0, NULL) y
 * todo lo que seguia se llevaba INVALID_HANDLE.
 *
 * La traduccion tiene TRES partes y ninguna es mecanica:
 *
 * 1 · LA RUTA · Win32 y NT son dos espacios de nombres.  `C:\x` en NT es
 *     `\??\C:\x`, donde `\??` es el directorio de enlaces por dispositivo.
 *     Pasar la ruta de Win32 tal cual busca un objeto en la raiz, que no esta.
 *
 * 2 · LA DISPOSICION · los dos juegos existen y NO coinciden ni en los
 *     numeros ni en la cantidad.  `CREATE_ALWAYS` (2) de Win32 es
 *     `FILE_OVERWRITE_IF` (5) de NT, y `FILE_CREATE` de NT tambien vale 2 —
 *     asi que pasar el numero sin traducir no falla: crea cuando le pidieron
 *     sobreescribir, y devuelve COLLISION sobre un archivo que existia y que
 *     el programa esperaba truncado.
 *
 * 3 · FILE_FLAG_BACKUP_SEMANTICS · ES PARA LO QUE EXISTE LA BANDERA.
 *     `CreateFileW` agrega `FILE_NON_DIRECTORY_FILE` por su cuenta, que es lo
 *     que hace que abrir un directorio falle; con BACKUP_SEMANTICS NO lo
 *     agrega, y por eso es la unica forma de conseguir el handle de un
 *     directorio desde Win32.  Traducirla mal deja exactamente el sintoma que
 *     tenia file.c: el directorio de sistema no se puede abrir.
 *
 * Constantes de external/wine-tests/include/{winbase,winternl}.h, que son las
 * cabeceras contra las que compila el oraculo. */
#define DS_INVALID_HANDLE  ((HANDLE)(LONG_PTR)-1)

/* Las APIs con forma de ARCHIVO devuelven `INVALID_HANDLE_VALUE`, no NULL.
 *
 * `CreateMailslot`, `CreateNamedPipe` y `CreateFile` fallan con -1; los
 * objetos de kernel32 (evento, mutex, seccion) fallan con 0.  Devolver el
 * equivocado no rompe la llamada: rompe la COMPROBACION del llamador, que
 * compara contra una constante concreta.  El oraculo hace
 * `ok(h != INVALID_HANDLE_VALUE)` y un NULL se la cuela — la asercion pasa y
 * las diez siguientes miden sobre un handle invalido. */
static HANDLE ds_file_result(NTSTATUS st, HANDLE h)
{
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return DS_INVALID_HANDLE; }
    ds_SetLastError(0);
    return h;
}


/* `C:\x` → `\??\C:\x` · lo usan las cuatro funciones de abajo, y va en una
 * sola porque el prefijo es UN hecho: escrito en cuatro sitios, el dia que
 * cambie cambiara en tres.
 *
 * EL BUFFER LO PONE EL LLAMADOR.  Un estatico aqui adentro haria que dos
 * llamadas anidadas —`DeleteFileW` llama a `CreateFileW`— se pisaran la ruta,
 * y el sintoma seria borrar el archivo equivocado: la clase de fallo que no se
 * parece en nada a su causa. */
static void ds_nt_path(const unsigned short *name, unsigned short *buf,
                       UNICODE_STRING *us, OBJECT_ATTRIBUTES *oa)
{
    unsigned i = 0;
    /* ── `\\.\X` Y `\\?\X` YA SON NOMBRES DE DISPOSITIVO ─────────────────
     *
     * `RtlDosPathNameToNtPathName_U` los convierte en `\??\X` · los cuatro
     * primeros caracteres SE REEMPLAZAN, no se anteponen.  Pegarle `\??\`
     * delante produce `\??\\\.\pipe\algo`, que no resuelve a nada y hace
     * que abrir una tuberia por su nombre de Win32 falle aunque el objeto
     * exista.
     *
     * Es el prefijo por el que pasa TODO lo que no es una letra de unidad:
     * tuberias, mailslots, volumenes por GUID y los caminos largos. */
    unsigned skip = 0;
    if (name[0] == '\\' && name[1] == '\\' &&
        (name[2] == '.' || name[2] == '?') && name[3] == '\\')
        skip = 4;
    buf[i++] = '\\'; buf[i++] = '?'; buf[i++] = '?'; buf[i++] = '\\';
    for (unsigned k = skip; name[k] && i < 519; ++k) buf[i++] = name[k];
    buf[i] = 0;
    us->Length = (USHORT)(i * 2);
    us->MaximumLength = (USHORT)(i * 2 + 2);
    us->Buffer = buf;
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
}

static HANDLE WINAPI ds_CreateFileW(const unsigned short *name, DWORD access,
                                    DWORD share, void *sa, DWORD disp,
                                    DWORD flags, HANDLE tmpl)
{
    (void)sa; (void)tmpl;
    if (!name || !name[0]) { ds_SetLastError(87 /*INVALID_PARAMETER*/);
                             return DS_INVALID_HANDLE; }

    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    unsigned short nt[520];
    ds_nt_path(name, nt, &us, &oa);

    ULONG ntdisp;
    switch (disp) {
    case 1 /*CREATE_NEW*/:        ntdisp = 2 /*FILE_CREATE*/;       break;
    case 2 /*CREATE_ALWAYS*/:     ntdisp = 5 /*FILE_OVERWRITE_IF*/; break;
    case 3 /*OPEN_EXISTING*/:     ntdisp = 1 /*FILE_OPEN*/;         break;
    case 4 /*OPEN_ALWAYS*/:       ntdisp = 3 /*FILE_OPEN_IF*/;      break;
    case 5 /*TRUNCATE_EXISTING*/: ntdisp = 4 /*FILE_OVERWRITE*/;    break;
    default: ds_SetLastError(87); return DS_INVALID_HANDLE;
    }

    /* ── `dwFlagsAndAttributes` SON DOS COSAS EN UN SOLO PARAMETRO ───────
     *
     * La mitad baja son ATRIBUTOS del archivo (READONLY, HIDDEN, SYSTEM…) y
     * viajan en el sexto argumento de `NtCreateFile`.  La mitad alta son
     * BANDERAS del open (FILE_FLAG_*) y viajan en `CreateOptions`, que es el
     * noveno.  El arnes las tiraba las dos: pasaba 0 y 0.
     *
     * No es un detalle del arnes.  Todo `file.c` crea sus temporales con
     * `CreateFileA(..., FILE_FLAG_DELETE_ON_CLOSE, 0)`, y esa bandera le suma
     * DELETE al acceso — por eso `FileAccessInformation` daba 0012019f donde
     * Windows da 0013019f: faltaba exactamente ese bit.  Un arnes que no
     * traduce lo que traduce kernel32 mide OTRA llamada. */
    ULONG fattr = flags & 0x00007FB7u;     /* FILE_ATTRIBUTE_VALID_FLAGS */

    ULONG opts = 0;
    if (!(flags & 0x40000000u /*FILE_FLAG_OVERLAPPED*/))
        opts |= 0x20 /*FILE_SYNCHRONOUS_IO_NONALERT*/;
    if (!(flags & 0x02000000u /*FILE_FLAG_BACKUP_SEMANTICS*/))
        opts |= 0x40 /*FILE_NON_DIRECTORY_FILE*/;
    if (flags & 0x80000000u) opts |= 0x00000002u; /* WRITE_THROUGH        */
    if (flags & 0x08000000u) opts |= 0x00000004u; /* SEQUENTIAL_SCAN      */
    if (flags & 0x20000000u) opts |= 0x00000008u; /* NO_BUFFERING         */
    if (flags & 0x10000000u) opts |= 0x00000800u; /* RANDOM_ACCESS        */
    if (flags & 0x00200000u) opts |= 0x00200000u; /* OPEN_REPARSE_POINT   */
    if (flags & 0x04000000u) {                    /* DELETE_ON_CLOSE      */
        opts   |= 0x00001000u;
        access |= 0x00010000u /*DELETE*/;         /* lo suma kernel32     */
    }

    HANDLE h = 0;
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtCreateFile(&h, access | 0x00100000u /*SYNCHRONIZE*/, &oa,
                               &iosb, 0, fattr, share, ntdisp, opts, 0, 0);
    if (st != DS_SUCCESS) {
        /* EL CODIGO DE WIN32 SALE DEL NTSTATUS, no de una constante fija ·
         * un `ERROR_ACCESS_DENIED` donde hubo `OBJECT_NAME_NOT_FOUND` manda a
         * buscar un problema de permisos que no existe. */
        ds_SetLastError(RtlNtStatusToDosError(st));
        return DS_INVALID_HANDLE;
    }
    return h;
}
/* ── LAS TEMPORALES · lo que cada prueba de archivos hace ANTES de medir ──
 *
 * `create_temp_file()` es la primera linea de media docena de funciones de
 * `file.c`, y con las tres piezas sin implementar ninguna llegaba a su primera
 * asercion: 112 «failed to create temp file» y 42 «failed to create temp
 * directory» son UNA causa repetida, no 154 hallazgos.
 *
 * Las tres son traduccion pura sobre Nt* que daVE YA tiene.  Ninguna decide un
 * resultado: si la Nt* de abajo falla, esto falla y lo dice. */

/* El directorio temporal · con su barra final, que es lo que devuelve Windows
 * y lo que el llamador concatena sin pensar.  Sin la barra, `tmp + "foo"` sale
 * `C:\tempfoo` — un nombre valido, en otro sitio. */
static const unsigned short DS_TMPDIR[] = { 'C',':','\\','t','e','m','p','\\', 0 };
#define DS_TMPDIR_LEN 8u

static DWORD WINAPI ds_GetTempPathW(DWORD cch, unsigned short *b)
{
    /* MISMO contrato de dos respuestas que GetSystemDirectoryW: si entra,
     * el largo SIN el terminador; si no, CON el. */
    if (!b || cch < DS_TMPDIR_LEN + 1) return DS_TMPDIR_LEN + 1;
    for (unsigned i = 0; i <= DS_TMPDIR_LEN; ++i) b[i] = DS_TMPDIR[i];
    return DS_TMPDIR_LEN;
}

static BOOL WINAPI ds_CreateDirectoryW(const unsigned short *name, void *sa)
{
    (void)sa;
    /* UN DIRECTORIO SE CREA CON `NtCreateFile` · en NT no hay otra llamada, y
     * lo que lo hace directorio es `FILE_DIRECTORY_FILE`.
     *
     * Por eso NO pasa por `ds_CreateFileW`: esa funcion es la traduccion de
     * Win32, y Win32 no tiene forma de pedir «creame un directorio» por ahi —
     * `CreateFileW` con BACKUP_SEMANTICS solo sabe ABRIR uno que ya esta.
     * Hacerla pasar por ahi crearia un ARCHIVO con nombre de carpeta, y el
     * error saldria mucho despues, en el primer intento de entrar.
     *
     * `FILE_CREATE` y no `FILE_OPEN_IF`, para que crear sobre uno que ya
     * existe FALLE — que es lo que Win32 promete y lo que el llamador usa
     * para saber si gano la carrera. */
    if (!name || !name[0]) { ds_SetLastError(87); return FALSE; }
    UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
    unsigned short nt[520];
    ds_nt_path(name, nt, &us, &oa);

    HANDLE h = 0;
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtCreateFile(&h, 0x00100000u /*SYNCHRONIZE*/ | 0x80u, &oa,
                               &iosb, 0, 0x10u /*ATTRIBUTE_DIRECTORY*/,
                               7 /*FILE_SHARE_ todo*/, 2 /*FILE_CREATE*/,
                               0x21u /*DIRECTORY_FILE|SYNCHRONOUS*/, 0, 0);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    NtClose(h);
    return TRUE;
}

static BOOL WINAPI ds_DeleteFileW(const unsigned short *name)
{
    /* Borrar en NT es abrir con DELETE y poner la disposicion · no hay una
     * `NtDeleteFile` que Win32 use.  Y el `FILE_DISPOSITION` se aplica al
     * CERRAR, asi que el NtClose es parte del borrado y no una limpieza. */
    /* COMPARTIENDO TODO · es lo que hace kernelbase (FILE_SHARE_READ|WRITE|DELETE): borrar un archivo que otro tiene abierto con
     * FILE_SHARE_DELETE tiene que funcionar (file.c:3503-3529), y sin compartir nada el open chocaba con el handle del otro. */
    HANDLE h = ds_CreateFileW(name, 0x00010000u /*DELETE*/, 0x7u, 0,
                              3 /*OPEN_EXISTING*/, 0, 0);
    if (h == DS_INVALID_HANDLE) return FALSE;
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    BOOLEAN del = 1;
    NTSTATUS st = NtSetInformationFile(h, &iosb, &del, sizeof(del),
                                       13 /*FileDispositionInformation*/);
    NtClose(h);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

/* `RemoveDirectoryW` es `DeleteFileW` con `BACKUP_SEMANTICS`.
 *
 * En NT no hay dos llamadas: borrar es abrir con DELETE y poner la
 * disposicion, y lo unico que cambia es que para ABRIR un directorio hace
 * falta la bandera.  Win32 tiene dos nombres porque tiene dos tipos; NT tiene
 * uno porque un directorio es un archivo.
 *
 * Sin esto los directorios temporales del oraculo se quedaban VIVOS para
 * siempre y llenaban el almacen: los archivos borrados dejan una lapida que
 * se puede reciclar, pero un directorio que nunca se borra ocupa su ranura
 * hasta el final.  El sintoma salia lejos — «failed to create temp file», en
 * otra funcion de prueba. */
static BOOL WINAPI ds_RemoveDirectoryW(const unsigned short *name)
{
    HANDLE h = ds_CreateFileW(name, 0x00010000u /*DELETE*/, 0x7u /*comparte todo, como kernelbase*/, 0,
                              3 /*OPEN_EXISTING*/,
                              0x02000000u /*BACKUP_SEMANTICS*/, 0);
    if (h == DS_INVALID_HANDLE) return FALSE;
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    BOOLEAN del = 1;
    NTSTATUS st = NtSetInformationFile(h, &iosb, &del, sizeof(del),
                                       13 /*FileDispositionInformation*/);
    NtClose(h);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

static UINT WINAPI ds_GetTempFileNameW(const unsigned short *dir,
                                       const unsigned short *pfx,
                                       UINT unique, unsigned short *out)
{
    if (!dir || !out) { ds_SetLastError(87); return 0; }
    /* El nombre es <dir><prefijo de 3><4 hex>.TMP · y con `unique == 0`
     * Windows ADEMAS crea el archivo, que es de lo que depende el llamador:
     * `create_temp_file` no lo crea despues, lo abre. */
    static UINT seq = 0x1000u;
    UINT u = unique ? unique : ++seq;
    unsigned i = 0;
    for (; dir[i] && i < 240; ++i) out[i] = dir[i];
    if (i && out[i-1] != '\\') out[i++] = '\\';
    for (unsigned k = 0; pfx && pfx[k] && k < 3; ++k) out[i++] = pfx[k];
    for (int sh = 12; sh >= 0; sh -= 4) {
        unsigned d = (u >> sh) & 0xF;
        out[i++] = (unsigned short)(d < 10 ? '0' + d : 'a' + (d - 10));
    }
    out[i++] = '.'; out[i++] = 'T'; out[i++] = 'M'; out[i++] = 'P';
    out[i] = 0;

    if (!unique) {
        HANDLE h = ds_CreateFileW(out, 0x40000000u /*GENERIC_WRITE*/, 0, 0,
                                  2 /*CREATE_ALWAYS*/, 0, 0);
        if (h == DS_INVALID_HANDLE) return 0;
        NtClose(h);
    }
    return u;
}

/* ── LOS ATRIBUTOS DE UN ARCHIVO · el hueco mas grande de `file.c` ───────
 *
 * Ciento cincuenta y cuatro aserciones fallaban con «SetFileAttribute failed
 * with 120» — una sola funcion sin implementar.
 *
 * Y no es conformidad de adorno: `FILE_ATTRIBUTE_READONLY` es lo PRIMERO que
 * limpia un ransomware antes de cifrar, y `HIDDEN|SYSTEM` es como una muestra
 * esconde lo que deja.  Sin esto daVE no puede ver ninguno de los dos gestos.
 *
 * En NT no hay `NtSetFileAttributes`: se abre con `FILE_WRITE_ATTRIBUTES` y se
 * pone un `FILE_BASIC_INFORMATION` con los tiempos en cero —que significa «no
 * los toques»— y los atributos puestos.  Ese cero es parte del contrato, no un
 * relleno: un valor cualquiera ahi le cambiaria las fechas a un archivo por
 * pedir otra cosa. */
static BOOL WINAPI ds_SetFileAttributesW(const unsigned short *name, DWORD attrs)
{
    HANDLE h = ds_CreateFileW(name, 0x00000100u /*FILE_WRITE_ATTRIBUTES*/,
                              7, 0, 3 /*OPEN_EXISTING*/,
                              0x02000000u /*BACKUP_SEMANTICS · tambien vale
                                           * para directorios*/, 0);
    if (h == DS_INVALID_HANDLE) return FALSE;

    unsigned char fbi[40];
    memset(fbi, 0, sizeof(fbi));          /* los cuatro tiempos en CERO */
    memcpy(fbi + 32, &attrs, 4);

    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtSetInformationFile(h, &iosb, fbi, sizeof(fbi),
                                       4 /*FileBasicInformation*/);
    NtClose(h);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

static DWORD WINAPI ds_GetFileAttributesW(const unsigned short *name)
{
    HANDLE h = ds_CreateFileW(name, 0x00000080u /*FILE_READ_ATTRIBUTES*/,
                              7, 0, 3 /*OPEN_EXISTING*/, 0x02000000u, 0);
    if (h == DS_INVALID_HANDLE) return 0xFFFFFFFFu /*INVALID_FILE_ATTRIBUTES*/;

    unsigned char fbi[40];
    memset(fbi, 0, sizeof(fbi));
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtQueryInformationFile(h, &iosb, fbi, sizeof(fbi),
                                         4 /*FileBasicInformation*/);
    NtClose(h);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return 0xFFFFFFFFu; }
    DWORD a = 0;
    memcpy(&a, fbi + 32, 4);
    return a;
}

/* `CreateFileA` es `CreateFileW` con la ruta ensanchada · NO una segunda
 * implementacion.  Dos caminos al mismo `NtCreateFile` se separarian, y el que
 * se quede atras es el que nadie ejercita a diario. */
static HANDLE WINAPI ds_CreateFileA(const char *name, DWORD access, DWORD share,
                                    void *sa, DWORD disp, DWORD flags, HANDLE t)
{
    if (!name) { ds_SetLastError(87); return DS_INVALID_HANDLE; }
    unsigned short w[520];
    unsigned i = 0;
    for (; name[i] && i < 519; ++i) w[i] = (unsigned char)name[i];
    w[i] = 0;
    return ds_CreateFileW(w, access, share, sa, disp, flags, t);
}

/* ── LAS VARIANTES ANSI · ensanchar y delegar, NUNCA reimplementar ───────
 *
 * Cada `...A` es su `...W` con la cadena ensanchada.  Escribirlas por separado
 * seria tener el mismo camino dos veces, y el que se quede atras es el que
 * nadie ejercita a diario — hasta que un binario viejo lo usa.
 *
 * El ensanchado es directo porque el arnes trabaja en ASCII: un byte por
 * caracter.  Con una pagina de codigos de verdad esto seria
 * `MultiByteToWideChar`, y el dia que haga falta va AQUI, en un solo sitio. */
static unsigned ds_widen(const char *a, unsigned short *w, unsigned cap)
{
    unsigned i = 0;
    if (!a) { if (cap) w[0] = 0; return 0; }
    for (; a[i] && i + 1 < cap; ++i) w[i] = (unsigned char)a[i];
    w[i] = 0;
    return i;
}
static unsigned ds_narrow(const unsigned short *w, char *a, unsigned cap)
{
    unsigned i = 0;
    if (!w) { if (cap) a[0] = 0; return 0; }
    for (; w[i] && i + 1 < cap; ++i) a[i] = (char)(w[i] < 0x80 ? w[i] : '?');
    a[i] = 0;
    return i;
}

/* `RtlCreateProcessParameters`/`NtCreateUserProcess` ya estan declaradas por
 * winternl.h (WINE/include, en el -I de esta compilada) con los tipos REALES
 * -- RTL_USER_PROCESS_PARAMETERS**, PS_CREATE_INFO*, etc. Nada que declarar
 * de nuevo aca. */
static BOOL WINAPI ds_CreateProcessA(const char *app, char *cmdline, void *pa,
                                     void *ta, BOOL inherit, DWORD flags,
                                     void *env, const char *curdir, void *si,
                                     PROCESS_INFORMATION *pi)
{
    (void)pa; (void)ta; (void)inherit; (void)flags; (void)env; (void)curdir; (void)si;
    if (!cmdline && !app) { ds_SetLastError(87 /*ERROR_INVALID_PARAMETER*/); return FALSE; }

    /* La IMAGEN es la que YA esta corriendo -- self-relaunch, no
     * `lpApplicationName` (que la suite nunca usa: siempre pasa NULL). */
    unsigned short wimg[520];
    DWORD nimg = ds_GetModuleFileNameW(0, wimg, 520);
    UNICODE_STRING us_img;
    us_img.Length = (USHORT)(nimg * 2);
    us_img.MaximumLength = (USHORT)(nimg * 2 + 2);
    us_img.Buffer = wimg;

    unsigned short wcmd[520];
    unsigned ncmd = ds_widen(cmdline ? cmdline : app, wcmd, 520);
    UNICODE_STRING us_cmd;
    us_cmd.Length = (USHORT)(ncmd * 2);
    us_cmd.MaximumLength = (USHORT)(ncmd * 2 + 2);
    us_cmd.Buffer = wcmd;

    RTL_USER_PROCESS_PARAMETERS *params = 0;
    NTSTATUS st = RtlCreateProcessParameters(&params, &us_img, NULL, NULL,
                                             &us_cmd, NULL, NULL, NULL, NULL, NULL);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return FALSE; }

    PS_CREATE_INFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.Size = sizeof(ci);
    HANDLE hproc = 0, hthr = 0;
    st = NtCreateUserProcess(&hproc, &hthr, PROCESS_ALL_ACCESS,
                             THREAD_ALL_ACCESS, NULL, NULL, 0, 0,
                             params, &ci, NULL);
    if (st != DS_SUCCESS || ci.State != PsCreateSuccess) {
        ds_SetLastError(st != DS_SUCCESS ? RtlNtStatusToDosError(st) : 31 /*ERROR_GEN_FAILURE*/);
        return FALSE;
    }

    if (pi) {
        pi->hProcess = hproc;
        pi->hThread  = hthr;
        /* PS_CREATE_INFO no lleva un campo de pid (Windows real lo saca con
         * NtQueryInformationProcess sobre el handle, algo que esta pasada no
         * construye para handles cruzados) -- ver el comentario de
         * nt_create_user_process en dave/nt/proc.c: reusa
         * SuccessState.UserProcessParametersWow64, que un hijo de 64 bits
         * nunca ocupa, para cargarlo. daVE tampoco distingue todavia el tid
         * del hilo inicial del pid del proceso, asi que los dos campos
         * llevan el mismo numero -- decirlo es mejor que inventar un tid
         * que nadie verifico. */
        pi->dwProcessId = ci.SuccessState.UserProcessParametersWow64;
        pi->dwThreadId  = ci.SuccessState.UserProcessParametersWow64;
    }
    return TRUE;
}

static BOOL WINAPI ds_DeleteFileA(const char *n)
{ unsigned short w[520]; ds_widen(n, w, 520); return ds_DeleteFileW(w); }

/* `RemoveDirectoryA` ancho→angosto, igual que `DeleteFileA` con `DeleteFileW`
 * dos lineas arriba · faltaba SOLO este wrapper, `ds_RemoveDirectoryW` ya
 * estaba bien.  Sin el, file.c abre el directorio, `RemoveDirectoryA`
 * devuelve FALSE sin tocar nada (el stub `ds_not_impl` de mas abajo), y las
 * aserciones que siguen ven un directorio que nunca se marco para borrar. */
static BOOL WINAPI ds_RemoveDirectoryA(const char *n)
{ unsigned short w[520]; ds_widen(n, w, 520); return ds_RemoveDirectoryW(w); }

static BOOL WINAPI ds_CreateDirectoryA(const char *n, void *sa)
{ unsigned short w[520]; ds_widen(n, w, 520); return ds_CreateDirectoryW(w, sa); }

static BOOL WINAPI ds_SetFileAttributesA(const char *n, DWORD a)
{ unsigned short w[520]; ds_widen(n, w, 520); return ds_SetFileAttributesW(w, a); }

static DWORD WINAPI ds_GetFileAttributesA(const char *n)
{ unsigned short w[520]; ds_widen(n, w, 520); return ds_GetFileAttributesW(w); }

static DWORD WINAPI ds_GetTempPathA(DWORD c, char *b)
{
    unsigned short w[320];
    DWORD n = ds_GetTempPathW(320, w);
    if (!n || n >= 320) return n;
    /* El contrato es el mismo que el de la version ancha · con buffer
     * suficiente, el largo SIN el terminador; sin el, CON el. */
    if (!b || c < n + 1) return n + 1;
    return ds_narrow(w, b, c);
}

static UINT WINAPI ds_GetTempFileNameA(const char *dir, const char *pfx,
                                       UINT unique, char *out)
{
    unsigned short wd[520], wp[8], wo[560];
    ds_widen(dir, wd, 520);
    ds_widen(pfx, wp, 8);
    UINT r = ds_GetTempFileNameW(wd, wp, unique, wo);
    if (r && out) ds_narrow(wo, out, 520);
    return r;
}

IMP(CreateFileA, ds_CreateFileA);
IMP(CreateFileW, ds_CreateFileW);
/* `CreateFileMappingA` es la ANCHA con el nombre angosto · hasta ahora era
 * `ds_not_impl` (FALSE), y con eso el oraculo no podia crear NI UNA seccion por
 * la puerta ANSI — que es la que usa virtual.c:1403.  El wrapper vive mas
 * abajo, junto a `ds_CreateFileMappingW` que necesita. */
static HANDLE WINAPI ds_CreateFileMappingA(HANDLE file, void *sa, DWORD prot,
                                           DWORD hi, DWORD lo, const char *name);
/* ── LAS TRES DE MAPEO · `CreateFileMapping` NO ES `NtCreateSection` ─────
 *
 * Win32 mete DOS cosas en `flProtect`: la proteccion de pagina en el byte
 * bajo y las banderas `SEC_*` arriba.  NT las recibe en argumentos DISTINTOS,
 * y pasarlas juntas hace que la seccion se rechace por proteccion invalida —
 * un error que apunta al argumento equivocado.
 *
 * Y si el llamador no pide ninguna `SEC_*`, kernel32 pone `SEC_COMMIT`.  Sin
 * eso, una seccion anonima queda sin respaldo y el primer acceso falta.
 *
 * `FILE_MAP_*` tampoco son protecciones: son un juego de banderas propio que
 * se traduce.  Tenerlo escrito aqui es lo que evita que el arnes mida una
 * llamada distinta de la que el test creyo hacer. */
static HANDLE WINAPI ds_CreateFileMappingW(HANDLE file, void *sa, DWORD prot,
                                           DWORD hi, DWORD lo,
                                           const unsigned short *name)
{
    (void)sa;
    DWORD page = prot & 0xFFu;
    DWORD sec  = prot & 0xFFFFFF00u;
    if (!sec) sec = 0x08000000u /*SEC_COMMIT*/;

    LARGE_INTEGER max;
    max.QuadPart = ((unsigned long long)hi << 32) | lo;

    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa, *poa = 0;
    unsigned short buf[320];
    if (name && name[0]) {
        /* Un mapeo CON NOMBRE vive en el espacio de nombres de la sesion,
         * igual que un evento o un mutex · es como dos procesos comparten
         * memoria sin pasarse un handle. */
        unsigned n = 0;
        char nm[256];
        while (name[n] && n < sizeof(nm) - 1) { nm[n] = (char)name[n]; ++n; }
        nm[n] = 0;
        ds_oa_named(nm, buf, 320, &us, &oa, &poa);
    }

    HANDLE h = 0;
    NTSTATUS st = NtCreateSection(&h, 0x000F001Fu /*SECTION_ALL_ACCESS*/, poa,
                                  max.QuadPart ? &max : 0, page, sec,
                                  (file == DS_INVALID_HANDLE) ? 0 : file);
    return ds_named_result(st, h);
}

static HANDLE WINAPI ds_CreateFileMappingA(HANDLE file, void *sa, DWORD prot,
                                           DWORD hi, DWORD lo, const char *name)
{
    unsigned short w[320];
    const unsigned short *wn = 0;
    if (name && name[0]) { ds_widen(name, w, 320); wn = w; }
    return ds_CreateFileMappingW(file, sa, prot, hi, lo, wn);
}

static void *WINAPI ds_MapViewOfFile(HANDLE sec, DWORD access, DWORD hi,
                                     DWORD lo, SIZE_T bytes)
{
    DWORD page;
    if (access & 0x01u /*FILE_MAP_COPY*/)       page = 0x08u /*WRITECOPY*/;
    else if (access & 0x02u /*FILE_MAP_WRITE*/) page = 0x04u /*READWRITE*/;
    else                                        page = 0x02u /*READONLY*/;
    if (access & 0x20u /*FILE_MAP_EXECUTE*/)    page <<= 4;   /* a los EXECUTE_* */

    void *base = 0;
    SIZE_T view = bytes;
    LARGE_INTEGER off;
    off.QuadPart = ((unsigned long long)hi << 32) | lo;
    NTSTATUS st = NtMapViewOfSection(sec, (HANDLE)(LONG_PTR)-1, &base, 0, 0,
                                     &off, &view, 1 /*ViewShare*/, 0, page);
    if (st != DS_SUCCESS && st != 0x40000003u /*IMAGE_NOT_AT_BASE*/) {
        ds_SetLastError(RtlNtStatusToDosError(st));
        return 0;
    }
    return base;
}

static BOOL WINAPI ds_UnmapViewOfFile(const void *p)
{
    NTSTATUS st = NtUnmapViewOfSection((HANDLE)(LONG_PTR)-1, (void *)p);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

IMP(CreateFileMappingW, ds_CreateFileMappingW);
IMP(CreateFileMappingA, ds_CreateFileMappingA);
IMP(MapViewOfFile, ds_MapViewOfFile);
IMP(UnmapViewOfFile, ds_UnmapViewOfFile);
IMP(DeleteFileA, ds_DeleteFileA);

/* ── UN `OVERLAPPED` SOBRE UN HANDLE SINCRONO ES UN DESPLAZAMIENTO ──────
 *
 * No es E/S asincrona: es «leeme desde AQUI».  La operacion se completa antes
 * de volver, y el sistema deja en la propia estructura el estado
 * (`Internal`) y los bytes movidos (`InternalHigh`) — que son el
 * IO_STATUS_BLOCK con otros nombres.
 *
 * El arnes contestaba 120 a cualquier `OVERLAPPED`, y eso descartaba una
 * forma de llamar que el codigo real usa todo el tiempo.  Lo que daVE no
 * modela es la E/S que NO se completa de inmediato, y eso se distingue por el
 * HANDLE (abierto con FILE_FLAG_OVERLAPPED), no por el parametro.
 *
 * `OVERLAPPED` en x64 · Internal(8) InternalHigh(8) Offset(4) OffsetHigh(4)
 * hEvent(8). */
static LARGE_INTEGER *ds_ovl_off(void *ov, LARGE_INTEGER *out)
{
    if (!ov) return 0;
    unsigned char *o = ov;
    out->QuadPart = ((unsigned long long)*(DWORD *)(o + 20) << 32) |
                    *(DWORD *)(o + 16);
    return out;
}
static void ds_ovl_done(void *ov, NTSTATUS st, unsigned long long n)
{
    if (!ov) return;
    unsigned char *o = ov;
    *(unsigned long long *)(o + 0) = (unsigned long long)(long long)(int)st;
    *(unsigned long long *)(o + 8) = n;
}

static BOOL WINAPI ds_WriteFile(HANDLE h, const void *buf, DWORD n,
                                DWORD *written, void *ov)
{
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER off;
    LARGE_INTEGER *poff = ds_ovl_off(ov, &off);
    memset(&iosb, 0, sizeof(iosb));
    /* NULL, NO CERO · `WriteFile` escribe DONDE QUEDO EL PUNTERO.
     *
     * Pasar un desplazamiento cero explicito hacia que cada escritura pisara
     * el principio del archivo: tres `WriteFile` seguidos de siete bytes
     * dejaban un archivo de siete, no de veintiuno.  Es la misma confusion que
     * el `-1`: «ninguno» no es «el primero». */
    NTSTATUS st = NtWriteFile(h, 0, 0, 0, &iosb, (PVOID)buf, n, poff, 0);
    if (written) *written = (DWORD)iosb.Information;
    ds_ovl_done(ov, st, iosb.Information);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}
IMP(WriteFile, ds_WriteFile);

/* ── `ReadFile` · lo que sostiene toda la region de lectura de file.c ────
 *
 * Tres detalles que el oraculo comprueba uno por uno (file.c:4997-5024) y que
 * no son obvios:
 *
 *   · con un handle invalido, `*read` se pone en CERO igual · el llamador
 *     tipico lo inicializa en basura y mira el conteo antes que el booleano.
 *   · leer CERO bytes es EXITO y no toca `GetLastError`.
 *   · leer en el fin de archivo es EXITO con cero bytes, NO un error ·
 *     STATUS_END_OF_FILE es como NT dice «no queda nada», y traducirlo a
 *     ERROR_HANDLE_EOF haria que un bucle de lectura normal parezca roto. */
static BOOL WINAPI ds_ReadFile(HANDLE h, void *buf, DWORD n,
                               DWORD *read, void *ov)
{
    if (read) *read = 0;
    if (!h || h == DS_INVALID_HANDLE) {
        ds_SetLastError(6 /*ERROR_INVALID_HANDLE*/);
        return FALSE;
    }
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER off;
    LARGE_INTEGER *poff = ds_ovl_off(ov, &off);
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtReadFile(h, 0, 0, 0, &iosb, buf, n, poff, 0);
    /* EL FIN DE ARCHIVO SE CUENTA DISTINTO SEGUN COMO SE PIDIO LA LECTURA.
     *
     * SIN `OVERLAPPED` —«leeme desde donde quedaste»— llegar al final es
     * EXITO con cero bytes: es como termina cualquier bucle de lectura, y
     * devolver un error lo haria parecer roto.
     *
     * CON `OVERLAPPED` —«leeme DESDE AQUI»— el llamador nombro un
     * desplazamiento que esta pasado el final, y eso si es un error:
     * `ERROR_HANDLE_EOF`, con `Internal` en STATUS_END_OF_FILE (file.c:5113).
     *
     * Son la misma condicion del modelo contada de dos formas, y la
     * diferencia esta aqui —en la capa Win32— porque es aqui donde existe la
     * distincion: NT devuelve STATUS_END_OF_FILE en los dos casos. */
    if (st == 0xC0000011u /*STATUS_END_OF_FILE*/ && !ov) {
        ds_ovl_done(ov, 0, 0);
        return TRUE;
    }
    ds_ovl_done(ov, st, iosb.Information);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    if (read) *read = (DWORD)iosb.Information;
    return TRUE;
}

/* `SetFilePointer` · el puntero vive en el handle y se mueve por
 * `FilePositionInformation`.  Las tres formas de contarlo son las mismas tres
 * que tiene NT; `FILE_END` necesita el tamanio, que sale de
 * `FileStandardInformation` — no de una segunda copia del dato. */
static DWORD WINAPI ds_SetFilePointer(HANDLE h, LONG lo, LONG *hi, DWORD how)
{
    IO_STATUS_BLOCK iosb;
    long long dist = (long long)lo;
    if (hi) dist = ((long long)*hi << 32) | (unsigned long)lo;

    unsigned long long base = 0;
    if (how == 1 /*FILE_CURRENT*/) {
        unsigned long long pos = 0;
        memset(&iosb, 0, sizeof(iosb));
        if (NtQueryInformationFile(h, &iosb, &pos, 8, 14) != DS_SUCCESS)
            goto fallo;
        base = pos;
    } else if (how == 2 /*FILE_END*/) {
        unsigned char sbi[24];
        memset(&iosb, 0, sizeof(iosb));
        if (NtQueryInformationFile(h, &iosb, sbi, sizeof(sbi), 5) != DS_SUCCESS)
            goto fallo;
        memcpy(&base, sbi + 8, 8);      /* EndOfFile */
    } else if (how != 0 /*FILE_BEGIN*/) {
        ds_SetLastError(87); return 0xFFFFFFFFu;
    }

    long long nueva = (long long)base + dist;
    if (nueva < 0) { ds_SetLastError(131 /*NEGATIVE_SEEK*/);
                     return 0xFFFFFFFFu; }
    unsigned long long pos = (unsigned long long)nueva;
    memset(&iosb, 0, sizeof(iosb));
    if (NtSetInformationFile(h, &iosb, &pos, 8, 14) != DS_SUCCESS) goto fallo;
    if (hi) *hi = (LONG)(pos >> 32);
    return (DWORD)pos;
fallo:
    ds_SetLastError(6 /*INVALID_HANDLE*/);
    return 0xFFFFFFFFu;
}

/* `SetEndOfFile` · corta (o extiende) DONDE ESTA EL PUNTERO.  No lleva
 * tamanio: el tamanio ES la posicion, y por eso las dos cosas tienen que
 * salir del mismo sitio. */
static BOOL WINAPI ds_SetEndOfFile(HANDLE h)
{
    IO_STATUS_BLOCK iosb;
    unsigned long long pos = 0;
    memset(&iosb, 0, sizeof(iosb));
    if (NtQueryInformationFile(h, &iosb, &pos, 8, 14) != DS_SUCCESS) {
        ds_SetLastError(6); return FALSE;
    }
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = NtSetInformationFile(h, &iosb, &pos, 8,
                                       20 /*FileEndOfFileInformation*/);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}
/* Las tres IMP van DESPUES de sus funciones · `IMP` toma la direccion, y una
 * definicion mas abajo no existe todavia para el compilador. */
IMP(SetEndOfFile, ds_SetEndOfFile);
IMP(SetFilePointer, ds_SetFilePointer);

/* ══ tercera tanda · lo que pide info.c ════════════════════════════════════
 *
 * info.c mide la familia Query*Information — la superficie que la cadena de
 * deception transforma.  Casi todo lo que le falta al arnes es depuracion y
 * descriptores de seguridad: daVE no tiene ninguna de las dos, asi que la
 * respuesta honesta es FALLAR.  TOKENS dejo de estar en esta lista el dia que
 * dave/nt/token.c empezo a contestar NtOpenProcessToken/NtQueryInformation-
 * Token de verdad — ver OpenProcessToken/GetTokenInformation mas abajo, que
 * son el mismo puente angosto que SetHandleInformation. */

unsigned long strtoul(const char *s, char **end, int base)
{ return (unsigned long)strtol(s, end, base); }

int wcscmp(const unsigned short *a, const unsigned short *b)
{ while (*a && *a == *b) { ++a; ++b; } return (int)*a - (int)*b; }

static HANDLE WINAPI ds_OpenProcess(DWORD acc, BOOL inh, DWORD pid)
{
    (void)acc; (void)inh;
    /* Solo «yo mismo» · abrir OTRO proceso pide un modelo de procesos que no
     * existe todavia, y devolver un handle que apunta a uno mismo haria que un
     * test de inyeccion crea que abrio a la victima. */
    if (pid == ds_GetCurrentProcessId()) return CURRENT_PROCESS;
    ds_SetLastError(87 /*ERROR_INVALID_PARAMETER*/);
    return 0;
}

static BOOL WINAPI ds_IsWow64Process(HANDLE h, BOOL *out)
{
    /* La VERDAD · un proceso x64 nativo.  Lo dice NtQueryInformationProcess
     * (ProcessWow64Information), no una constante escrita aqui: asi la
     * respuesta sale del mismo sitio que la que ve una muestra. */
    ULONG_PTR peb32 = 0;
    (void)h;
    if (NtQueryInformationProcess(CURRENT_PROCESS, 26 /*Wow64Information*/,
                                  &peb32, sizeof(peb32), 0) != DS_SUCCESS)
        return FALSE;
    if (out) *out = peb32 != 0;
    return TRUE;
}

static BOOL WINAPI ds_FileTimeToSystemTime(const void *ft, void *st)
{ (void)ft; if (st) memset(st, 0, 16); return TRUE; }
static BOOL WINAPI ds_SystemTimeToTzSpecificLocalTime(const void *tz, const void *in, void *out)
{ (void)tz; if (out && in) memcpy(out, in, 16); return TRUE; }

/* `OpenProcessToken`/`GetTokenInformation` son la mitad Win32 de
 * NtOpenProcessToken/NtQueryInformationToken -- traduccion de NTSTATUS a
 * codigo de error de Win32 y nada mas, el mismo puente angosto que
 * SetHandleInformation. `DuplicateTokenEx` queda en ds_not_impl: nadie la
 * mide todavia (a diferencia de NtDuplicateToken, que si tiene aserciones
 * propias en om.c y llama a NT directo, sin pasar por este arnes). */
static BOOL WINAPI ds_OpenProcessToken(HANDLE proc, DWORD access, HANDLE *tok)
{
    NTSTATUS st = NtOpenProcessToken(proc, access, tok);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

static BOOL WINAPI ds_GetTokenInformation(HANDLE tok, TOKEN_INFORMATION_CLASS cls,
                                          void *info, DWORD len, DWORD *retlen)
{
    NTSTATUS st = NtQueryInformationToken(tok, cls, info, len, retlen);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}

IMP(OpenProcess, ds_OpenProcess);
IMP(IsWow64Process, ds_IsWow64Process);
IMP(FileTimeToSystemTime, ds_FileTimeToSystemTime);
IMP(SystemTimeToTzSpecificLocalTime, ds_SystemTimeToTzSpecificLocalTime);

/* Depuracion y seguridad · daVE no tiene ninguna de las dos.
 * Fallar es la respuesta honesta y ademas la util: el test lo dice y sigue. */
IMP(AddAccessAllowedAce, ds_not_impl);
IMP(ContinueDebugEvent, ds_not_impl);
IMP(DebugActiveProcess, ds_not_impl);
IMP(DebugActiveProcessStop, ds_not_impl);
IMP(WaitForDebugEvent, ds_not_impl);
IMP(DuplicateTokenEx, ds_not_impl);
IMP(GetTokenInformation, ds_GetTokenInformation);
IMP(OpenProcessToken, ds_OpenProcessToken);
IMP(InitializeAcl, ds_InitializeAcl);
IMP(InitializeSecurityDescriptor, ds_not_impl);
IMP(SetSecurityDescriptorDacl, ds_not_impl);
IMP(SetHandleInformation, ds_SetHandleInformation);
IMP(GetPriorityClass, ds_not_impl);
IMP(SetPriorityClass, ds_not_impl);
IMP(SuspendThread, ds_not_impl);
IMP(ResumeThread, ds_not_impl);
IMP(K32EnumProcesses, ds_not_impl);

/* _pei386_runtime_relocator · las pseudo-relocaciones de mingw.
 *
 * mingw las usa cuando un dato importado se referencia como si fuera local.
 * Su CRT las aplica al arrancar; con `-nostdlib` esa parte no viene y el
 * enlazador se queja.
 *
 * NO se pone un `ret` a ciegas: si la lista trajera entradas y no se
 * aplicaran, quedarian punteros apuntando al sitio equivocado — un fallo
 * silencioso y difuso, justo el peor tipo.  Asi que se MIRA la lista, y si
 * tiene algo se DICE en vez de seguir como si nada.
 *
 * El enlazador define los dos simbolos siempre, aunque la lista este vacia. */
extern char __RUNTIME_PSEUDO_RELOC_LIST__[];
extern char __RUNTIME_PSEUDO_RELOC_LIST_END__[];

void _pei386_runtime_relocator(void)
{
    long n = __RUNTIME_PSEUDO_RELOC_LIST_END__ - __RUNTIME_PSEUDO_RELOC_LIST__;
    if (n > 0)
        printf("[arnes] AVISO · %ld bytes de pseudo-relocaciones SIN aplicar · "
               "los datos importados por auto-import apuntan mal\n", n);
}

/* ── lo que el arnes SI tiene de kernel32, por nombre ────────────────────
 *
 * La tabla guarda la direccion del puntero `__imp_*` y no su valor, porque
 * un inicializador de ambito de fichero tiene que ser constante — y de paso
 * queda UNA sola lista: la de los IMP de arriba.  Un nombre que no este aqui
 * cae en el stub de «no implementada», que es un fallo medido y no una
 * muerte en la direccion 0.
 *
 * Las que la suite pide por GetProcAddress y NO estan
 * (GetLogicalProcessorInformationEx, GetSystemDEPPolicy,
 * GetSystemWow64DirectoryW, IsWow64Process): el arnes no las implementa, y
 * ponerlas devolviendo algo seria decidir un resultado en vez de medirlo.
 *
 * `GetVolumePathNameW` SALIO de esta lista · ver su comentario: desde que el
 * arnes contesta el directorio de sistema, el prefijo de volumen de esa ruta
 * es un hecho de esta maquina y no una eleccion. */
/* ── lo que reg.c pide y el arnes no tiene ───────────────────────────────
 *
 * Las `Reg*` de advapi32 y las de archivos temporales.  Van al stub de «no
 * implementada», que falla y pone ERROR_CALL_NOT_IMPLEMENTED — o sea que la
 * asercion sale roja EN SU LINEA, que es un hallazgo medido.  Es la misma
 * decision que O14: lo que NO se puede hacer es devolver NULL y que la
 * corrida muera, porque eso decide que todo lo que viene detras no se mida.
 *
 * Ninguna de estas DECIDE un resultado: todas dicen que no. */
IMP(DeleteFileW, ds_DeleteFileW);
IMP(GetTempPathW, ds_GetTempPathW);
IMP(GetTempFileNameW, ds_GetTempFileNameW);
/* ── `ds_not_impl` MIENTE EN LA FAMILIA `Reg*` ───────────────────────────
 *
 * `ds_not_impl` devuelve FALSE, que para la familia BOOL de kernel32 es
 * exactamente «no pude».  Pero las `Reg*` de advapi32 no devuelven BOOL:
 * devuelven un CODIGO DE ERROR de Win32, y ahi FALSE es 0 — ERROR_SUCCESS.
 *
 * O sea que el stub que creiamos honesto contestaba EXITO.  Se noto midiendo
 * `test_RtlQueryRegistryValues`: sus cuatro `RegSetKeyValueW` de preparacion
 * pasaban sus `ok()` sin crear un solo valor, y las cincuenta y tres filas de
 * la tabla median contra una clave vacia.  Un stub silencioso disfrazado de
 * stub honesto — la peor version, porque el conteo de pendientes ya lo daba
 * por declarado.
 *
 * La convencion del valor de retorno es parte de la firma, y un «digo que no»
 * generico no puede existir sin ella. */
static LONG WINAPI ds_not_impl_win32err(void)
{ return 120 /*ERROR_CALL_NOT_IMPLEMENTED*/; }

/* Las cuatro raices predefinidas · `HKEY_*` son enteros magicos, no handles.
 * Devuelve el prefijo NT o NULL.
 *
 * `HKEY_CURRENT_USER` cae en `\Registry\User` a secas y no en
 * `\Registry\User\<SID>` · es la divergencia que ya declara
 * `RtlFormatCurrentUserKeyPath`, y tiene que ser LA MISMA en los dos sitios:
 * si el arnes escribe en una raiz y el ntdll lee en otra, el valor existe y
 * la busqueda no lo encuentra. */
static const char *ds_hkey_root(HANDLE h)
{
    switch ((unsigned)(unsigned long long)h) {
    case 0x80000000u: return "\\Registry\\Machine\\Software\\Classes";
    case 0x80000001u: return "\\Registry\\User";
    case 0x80000002u: return "\\Registry\\Machine";
    case 0x80000003u: return "\\Registry\\User";
    default: return 0;
    }
}

/* Arma `<raiz>\<subclave>` en UTF-16 y abre/crea la clave. */
static NTSTATUS ds_reg_open_sub(HANDLE root, const unsigned short *sub,
                                HANDLE *out)
{
    unsigned short path[512];
    unsigned i = 0, k;
    const char *r = ds_hkey_root(root);
    if (!r) return 0xC0000008u /*INVALID_HANDLE*/;
    for (k = 0; r[k] && i < 500; ++k) path[i++] = (unsigned char)r[k];
    if (sub && sub[0]) {
        path[i++] = '\\';
        for (k = 0; sub[k] && i < 500; ++k) path[i++] = sub[k];
    }
    path[i] = 0;

    UNICODE_STRING us;
    us.Length = (USHORT)(i * 2);
    us.MaximumLength = (USHORT)(i * 2 + 2);
    us.Buffer = path;
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    oa.Attributes = 0x40 /*OBJ_CASE_INSENSITIVE*/;
    ULONG disp = 0;
    return NtCreateKey(out, 0x000F003F /*KEY_ALL_ACCESS*/, &oa, 0, 0, 0, &disp);
}

static LONG WINAPI ds_RegSetKeyValueW(HANDLE root, const unsigned short *sub,
                                      const unsigned short *name, DWORD type,
                                      const void *data, DWORD cb)
{
    HANDLE k = 0;
    NTSTATUS st = ds_reg_open_sub(root, sub, &k);
    if (st != DS_SUCCESS) return (LONG)RtlNtStatusToDosError(st);

    UNICODE_STRING vn;
    unsigned n = 0;
    if (name) while (name[n]) n++;
    vn.Length = (USHORT)(n * 2);
    vn.MaximumLength = (USHORT)(n * 2 + 2);
    vn.Buffer = (unsigned short *)name;

    st = NtSetValueKey(k, &vn, 0, type, (void *)data, cb);
    NtClose(k);
    return st == DS_SUCCESS ? 0 : (LONG)RtlNtStatusToDosError(st);
}

static LONG WINAPI ds_RegDeleteKeyValueW(HANDLE root, const unsigned short *sub,
                                         const unsigned short *name)
{
    HANDLE k = 0;
    NTSTATUS st = ds_reg_open_sub(root, sub, &k);
    if (st != DS_SUCCESS) return (LONG)RtlNtStatusToDosError(st);

    UNICODE_STRING vn;
    unsigned n = 0;
    if (name) while (name[n]) n++;
    vn.Length = (USHORT)(n * 2);
    vn.MaximumLength = (USHORT)(n * 2 + 2);
    vn.Buffer = (unsigned short *)name;

    st = NtDeleteValueKey(k, &vn);
    NtClose(k);
    return st == DS_SUCCESS ? 0 : (LONG)RtlNtStatusToDosError(st);
}

IMP(RegSetKeyValueW, ds_RegSetKeyValueW);
IMP(RegSaveKeyW, ds_not_impl_win32err);
IMP(RegDeleteTreeW, ds_not_impl_win32err);
IMP(RegDeleteKeyValueW, ds_RegDeleteKeyValueW);
IMP(LookupPrivilegeValueA, ds_not_impl);
IMP(AdjustTokenPrivileges, ds_not_impl);

/* wcschr y wcsstr SI son de verdad · son CRT pura sobre la memoria del
 * propio test, no una respuesta del sistema.  Implementarlas no decide nada;
 * dejarlas fuera deja el archivo entero sin compilar. */
unsigned short *wcschr(const unsigned short *s, unsigned short c)
{
    for (; *s; ++s) if (*s == c) return (unsigned short *)s;
    return c ? 0 : (unsigned short *)s;
}
unsigned short *wcsstr(const unsigned short *h, const unsigned short *n)
{
    if (!*n) return (unsigned short *)h;
    for (; *h; ++h) {
        const unsigned short *a = h, *b = n;
        while (*a && *b && *a == *b) { ++a; ++b; }
        if (!*b) return (unsigned short *)h;
    }
    return 0;
}

/* ── lo que om.c y file.c piden y el arnes no tiene ─────────────────────
 *
 * Escritorios, estaciones de ventana, pipes con nombre, mailslots…  Todo al
 * stub de «no implementada», que falla y pone ERROR_CALL_NOT_IMPLEMENTED: la
 * asercion sale roja EN SU LINEA, que es un hallazgo medido.  Devolver NULL y
 * que la corrida muera decide bastante mas — que todo lo que viene detras no
 * se mida (hallazgo O14). */
/* ── `CreateNamedPipeA` Y `CreateMailslotA` · LA MITAD QUE SI SE MODELA ──
 *
 * daVE no lleva el TRANSITO de una tuberia —bytes, modos de mensaje, el
 * bloqueo del otro extremo— pero si su EXISTENCIA con nombre, que es la mitad
 * observable y no es la menos importante: `\\.\pipe\<algo>` es como una
 * muestra habla con su segunda etapa, y el nombre de la tuberia es una firma
 * tan buena como la de un mutex.
 *
 * El arnes las tenia en `ds_not_impl`, asi que esa mitad no se medía.  Aqui se
 * traducen a las Nt* que daVE ya implementa, y lo unico que hace falta con
 * cuidado es el NOMBRE: `\\.\pipe\X` pasa por `\??\pipe\X` y llega a
 * `\Device\NamedPipe\X` siguiendo un enlace simbolico — el que faltaba en el
 * espacio de nombres. */
static HANDLE WINAPI ds_CreateNamedPipeW(const unsigned short *name,
                                         DWORD open_mode, DWORD pipe_mode,
                                         DWORD max_inst, DWORD out_buf,
                                         DWORD in_buf, DWORD timeout, void *sa)
{
    (void)sa;
    if (!name || !name[0]) { ds_SetLastError(87); return DS_INVALID_HANDLE; }

    UNICODE_STRING us; OBJECT_ATTRIBUTES oa; unsigned short nt[520];
    ds_nt_path(name, nt, &us, &oa);
    oa.Attributes = 0x40 /*OBJ_CASE_INSENSITIVE*/;

    /* `dwOpenMode` mezcla el ACCESO con las banderas del archivo · los dos
     * bits bajos son la direccion (INBOUND/OUTBOUND/DUPLEX) y hay que
     * traducirlos, no pasarlos. */
    DWORD access = 0x00100000u /*SYNCHRONIZE*/;
    switch (open_mode & 3u) {
    case 1 /*PIPE_ACCESS_INBOUND*/:  access |= 0x80000000u; break;
    case 2 /*PIPE_ACCESS_OUTBOUND*/: access |= 0x40000000u; break;
    default:                         access |= 0xC0000000u; break;
    }

    HANDLE h = 0;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER to;
    memset(&iosb, 0, sizeof(iosb));
    /* El tiempo de espera va en unidades de 100 ns y NEGATIVO · un valor
     * positivo es una hora absoluta, y una tuberia con tiempo de espera «el
     * 1 de enero de 1601» no espera nada. */
    to.QuadPart = -((long long)timeout * 10000);

    NTSTATUS st = NtCreateNamedPipeFile(&h, access, &oa, &iosb,
                                        3 /*FILE_SHARE_READ|WRITE*/,
                                        3 /*FILE_OPEN_IF*/,
                                        0x20 /*FILE_SYNCHRONOUS_IO_NONALERT*/,
                                        (pipe_mode & 4u) ? 1 : 0, /*type msg*/
                                        (pipe_mode & 2u) ? 1 : 0, /*read msg*/
                                        (open_mode & 1u) ? 1 : 0, /*completion*/
                                        max_inst, in_buf, out_buf, &to);
    return ds_file_result(st, h);
}

static HANDLE WINAPI ds_CreateNamedPipeA(const char *name, DWORD open_mode,
                                         DWORD pipe_mode, DWORD max_inst,
                                         DWORD out_buf, DWORD in_buf,
                                         DWORD timeout, void *sa)
{
    unsigned short w[320];
    ds_widen(name, w, 320);
    return ds_CreateNamedPipeW(w, open_mode, pipe_mode, max_inst, out_buf,
                               in_buf, timeout, sa);
}

static HANDLE WINAPI ds_CreateMailslotA(const char *name, DWORD max_msg,
                                        DWORD timeout, void *sa)
{
    (void)sa;
    if (!name || !name[0]) { ds_SetLastError(87); return DS_INVALID_HANDLE; }
    unsigned short w[320];
    ds_widen(name, w, 320);

    UNICODE_STRING us; OBJECT_ATTRIBUTES oa; unsigned short nt[520];
    ds_nt_path(w, nt, &us, &oa);
    oa.Attributes = 0x40;

    HANDLE h = 0;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER to;
    memset(&iosb, 0, sizeof(iosb));
    to.QuadPart = -((long long)timeout * 10000);
    NTSTATUS st = NtCreateMailslotFile(&h, 0x80100000u /*GENERIC_READ|SYNC*/,
                                       &oa, &iosb,
                                       0x20 /*FILE_SYNCHRONOUS_IO_NONALERT*/,
                                       0, max_msg, &to);
    return ds_named_result(st, h);
}

IMP(CreateNamedPipeA, ds_CreateNamedPipeA);
IMP(CreateNamedPipeW, ds_CreateNamedPipeW);
IMP(CreateMailslotA, ds_CreateMailslotA);

/* ── LA ESTACION DE VENTANAS Y EL ESCRITORIO · los seis de om.c:3721-3786 ─
 *
 * Van por syscall CRUDA de win32k, igual que GetProcessWindowStation /
 * GetThreadDesktop de mas abajo.  Los numeros salen de
 * `dave/nt_syscalls_win32k.c` (extraido de win32u.dll real).
 *
 * El OBJECT_ATTRIBUTES se arma con `ds_oa_named`, que ya sabe poner el
 * prefijo de sesion.  El ACCESS_MASK viaja tal cual: es el que decide el
 * GrantedAccess que NtQueryObject despues devuelve (om.c:3761-3768). */

/* Syscall de win32k con hasta 7 argumentos · el maximo que pide
 * NtUserCreateWindowStation.  Los argumentos van en rcx, rdx, r8, r9 y
 * despues en la pila, igual que la convencion de Windows x64. */
static ULONG_PTR ds_win32k_call7(ULONG sysno, ULONG_PTR a1, ULONG_PTR a2,
                                 ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5,
                                 ULONG_PTR a6, ULONG_PTR a7)
{
    ULONG_PTR ret;
    __asm__ __volatile__ (
        "movq %%rcx, %%r10\n\t"
        "syscall"
        : "=a"(ret)
        : "a"(sysno), "c"(a1), "d"(a2), "r"(a3), "r"(a4),
          "r"(a5), "r"(a6), "r"(a7)
        : "r11", "memory");
    return ret;
}

/* NtUserCreateWindowStation(OBJECT_ATTRIBUTES*, ACCESS_MASK, ULONG×5)
 *   → 0x13DB (5083).  Devuelve HWINSTA. */
static HANDLE WINAPI ds_CreateWindowStationA(const char *nm, DWORD reserved,
                                             DWORD access, void *sa)
{
    (void)reserved; (void)sa;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm ? nm : "WinSta0", buf, 320, &us, &oa, &poa);
    ULONG_PTR r = ds_win32k_call7(0x13DBu /*NtUserCreateWindowStation*/,
                                  (ULONG_PTR)poa, access, 0, 0, 0, 0, 0);
    if (!r) ds_SetLastError(RtlNtStatusToDosError(0xC0000022u /*ACCESS_DENIED*/));
    return (HANDLE)r;
}

/* NtUserOpenWindowStation(OBJECT_ATTRIBUTES*, ACCESS_MASK) → 0x1097 (4247) */
static HANDLE WINAPI ds_OpenWindowStationA(const char *nm, BOOL inherit,
                                           DWORD access)
{
    (void)inherit;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm ? nm : "WinSta0", buf, 320, &us, &oa, &poa);
    ULONG_PTR r = ds_win32k_call7(0x1097u /*NtUserOpenWindowStation*/,
                                  (ULONG_PTR)poa, access, 0, 0, 0, 0, 0);
    if (!r) ds_SetLastError(RtlNtStatusToDosError(0xC0000022u));
    return (HANDLE)r;
}

/* NtUserCloseWindowStation(HWINSTA) → 0x10A7 (4263).  Devuelve BOOL. */
static BOOL WINAPI ds_CloseWindowStation(HANDLE h)
{
    return (BOOL)ds_win32k_call7(0x10A7u /*NtUserCloseWindowStation*/,
                                 (ULONG_PTR)h, 0, 0, 0, 0, 0, 0);
}

/* NtUserCreateDesktopEx(OBJECT_ATTRIBUTES*, UNICODE_STRING*, DEVMODEW*,
 *                       DWORD flags, ACCESS_MASK, ULONG heap_size)
 *   → 0x13D2 (5074).  Devuelve HDESK.
 *
 * Los parametros 2-3 (device, devmode) y el 6 (heap_size) no se modelan:
 * daVE tiene UN escritorio sin heap propio.  El ACCESS_MASK es el que
 * decide el GrantedAccess (om.c:3761-3768). */
static HANDLE WINAPI ds_CreateDesktopA(const char *nm, const char *device,
                                       void *devmode, DWORD flags,
                                       DWORD access, void *sa)
{
    (void)device; (void)devmode; (void)flags; (void)sa;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm ? nm : "default", buf, 320, &us, &oa, &poa);
    ULONG_PTR r = ds_win32k_call7(0x13D2u /*NtUserCreateDesktopEx*/,
                                  (ULONG_PTR)poa, 0, 0, flags, access, 0, 0);
    if (!r) ds_SetLastError(RtlNtStatusToDosError(0xC0000022u));
    return (HANDLE)r;
}

/* NtUserOpenDesktop(OBJECT_ATTRIBUTES*, DWORD flags, ACCESS_MASK)
 *   → 0x109A (4250).  Devuelve HDESK. */
static HANDLE WINAPI ds_OpenDesktopA(const char *nm, DWORD flags,
                                     BOOL inherit, DWORD access)
{
    (void)inherit;
    unsigned short buf[320]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa, *poa;
    ds_oa_named(nm ? nm : "default", buf, 320, &us, &oa, &poa);
    ULONG_PTR r = ds_win32k_call7(0x109Au /*NtUserOpenDesktop*/,
                                  (ULONG_PTR)poa, flags, access, 0, 0, 0, 0);
    if (!r) ds_SetLastError(RtlNtStatusToDosError(0xC0000022u));
    return (HANDLE)r;
}

/* NtUserCloseDesktop(HDESK) → 0x1099 (4249).  Devuelve BOOL. */
static BOOL WINAPI ds_CloseDesktop(HANDLE h)
{
    return (BOOL)ds_win32k_call7(0x1099u /*NtUserCloseDesktop*/,
                                 (ULONG_PTR)h, 0, 0, 0, 0, 0, 0);
}

/* NtUserOpenInputDesktop(DWORD flags, BOOL inherit, ACCESS_MASK)
 *   → 0x14E6 (5350).  Devuelve HDESK. */
static HANDLE WINAPI ds_OpenInputDesktop(DWORD flags, BOOL inherit,
                                         DWORD access)
{
    (void)inherit;
    ULONG_PTR r = ds_win32k_call7(0x14E6u /*NtUserOpenInputDesktop*/,
                                  flags, 0, access, 0, 0, 0, 0);
    if (!r) ds_SetLastError(RtlNtStatusToDosError(0xC0000022u));
    return (HANDLE)r;
}

IMP(CloseDesktop, ds_CloseDesktop);
IMP(CloseWindowStation, ds_CloseWindowStation);
IMP(CreateDesktopA, ds_CreateDesktopA);
/* ── `CreateMutexW` · la forma ANCHA, que es la que usa el oraculo ───────
 *
 * Era un stub, y el que se lo comio no fue un test de mutex: `get_base_dir()`
 * (om.c:255) crea un mutex con nombre para ASEGURARSE de que el directorio de
 * la sesion existe, y despues abre ese directorio.  Sin el mutex no hay
 * directorio, y sin directorio todo `test_name_limits` —ciento y pico de
 * aserciones sobre catorce tipos de objeto— mide contra un handle en cero.
 *
 * El nombre se estrecha en vez de duplicar la traduccion: el arnes trabaja en
 * ASCII y `ds_oa_named` ya sabe armar el OBJECT_ATTRIBUTES con el prefijo de
 * sesion, que es la parte que importa. */
static HANDLE WINAPI ds_CreateMutexW(void *sa, BOOL owner,
                                     const unsigned short *nm)
{
    char a[320];
    if (nm) ds_narrow(nm, a, sizeof(a));
    return ds_CreateMutexA(sa, owner, nm ? a : 0);
}
IMP(CreateMutexW, ds_CreateMutexW);
IMP(CreateSemaphoreA, ds_not_impl);
IMP(CreateWaitableTimerA, ds_not_impl);
IMP(CreateWindowStationA, ds_CreateWindowStationA);
/* ── `GetProcessWindowStation` / `GetThreadDesktop` · POR SYSCALL CRUDA ──
 *
 * Estas dos no estan en ntdll: viven en win32u.dll, que usa la SEGUNDA tabla
 * de syscalls de NT (la de win32k, distinguida por el bit 0x1000 del numero).
 * El arnes no tiene una biblioteca de importacion para esa tabla, asi que la
 * llamada se hace a mano — que es exactamente lo que hace un binario que se
 * salta ntdll, y de paso ejercita ese camino de daVE.
 *
 * Los numeros salen de la tabla generada de win32u (`dave/nt_syscalls_win32k.c`)
 * y no se inventan.  Las dos devuelven un HANDLE en rax, no un NTSTATUS.
 *
 * Importa para lo que daVE mira: la estacion de ventanas y el escritorio son
 * el limite de aislamiento de la ENTRADA, y crearse un escritorio propio es
 * como una muestra corre algo sin que aparezca en la pantalla del usuario. */
static ULONG_PTR ds_win32k_call1(ULONG sysno, ULONG_PTR a1)
{
    ULONG_PTR ret;
    __asm__ __volatile__ (
        "movq %%rcx, %%r10\n\t"
        "syscall"
        : "=a"(ret)
        : "a"(sysno), "c"(a1)
        : "r11", "memory");
    return ret;
}

static HANDLE WINAPI ds_GetProcessWindowStation(void)
{ return (HANDLE)ds_win32k_call1(0x101Fu /*NtUserGetProcessWindowStation*/, 0); }
IMP(GetProcessWindowStation, ds_GetProcessWindowStation);

static HANDLE WINAPI ds_GetThreadDesktop(DWORD tid)
{ return (HANDLE)ds_win32k_call1(0x107Bu /*NtUserGetThreadDesktop*/, tid); }
IMP(GetThreadDesktop, ds_GetThreadDesktop);
IMP(GetTempFileNameA, ds_GetTempFileNameA);
IMP(GetTempPathA, ds_GetTempPathA);
IMP(GetThreadId, ds_not_impl);
IMP(GetWindowsDirectoryA, ds_GetWindowsDirectoryA);
IMP(GetSystemDirectoryA, ds_GetSystemDirectoryA);
IMP(OpenDesktopA, ds_OpenDesktopA);
IMP(OpenInputDesktop, ds_OpenInputDesktop);
IMP(OpenWindowStationA, ds_OpenWindowStationA);
IMP(ReadFile, ds_ReadFile);

/* Lo que file.c pide y el arnes no tiene · mismo criterio: dicen que NO. */
IMP(CharLowerW, ds_not_impl);
IMP(CreateDirectoryA, ds_CreateDirectoryA);
IMP(CreateDirectoryW, ds_CreateDirectoryW);
IMP(CreateIoCompletionPort, ds_not_impl);
/* ── `DuplicateHandle` · UN SEGUNDO NOMBRE PARA LA MISMA CAPACIDAD ───────
 *
 * En daVE los handles SON capacidades, asi que duplicar uno es exactamente lo
 * que suena: otra entrada de la tabla apuntando al mismo objeto, con los
 * derechos que se pidan.  `NtDuplicateObject` ya lo hace; esto es la
 * traduccion de Win32, que son dos detalles:
 *
 *   · `DUPLICATE_SAME_ACCESS` (2) hace que `dwDesiredAccess` se IGNORE · sin
 *     el, un cero ahi quiere decir «ningun derecho» y no «los mismos»;
 *   · los procesos son pseudo-handles · daVE solo tiene el propio, y pedir
 *     otro se dice en vez de inventarse un duplicado hacia ningun lado. */
static BOOL WINAPI ds_DuplicateHandle(HANDLE sp, HANDLE src, HANDLE tp,
                                      HANDLE *out, DWORD access, BOOL inherit,
                                      DWORD opts)
{
    if (out) *out = 0;
    if (sp != CURRENT_PROCESS || tp != CURRENT_PROCESS) {
        ds_SetLastError(6 /*ERROR_INVALID_HANDLE*/);
        return FALSE;
    }
    NTSTATUS st = NtDuplicateObject(CURRENT_PROCESS, src, CURRENT_PROCESS, out,
                                    access, inherit ? 2u /*OBJ_INHERIT*/ : 0u,
                                    opts);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st));
                            return FALSE; }
    return TRUE;
}
IMP(DuplicateHandle, ds_DuplicateHandle);
IMP(FindClose, ds_not_impl);
IMP(FindFirstFileW, ds_not_impl);
/* ── EL DIRECTORIO ACTUAL SALE DEL PEB, COMO EN WINDOWS ─────────────────
 *
 * `ProcessParameters->CurrentDirectory.DosPath` es donde vive, y kernel32 lo
 * lee de ahi — no lleva una copia propia.  El arnes lo tenia en `ds_not_impl`
 * y file.c arranca con `GetCurrentDirectoryW`: con el stub, el buffer quedaba
 * con lo que hubiera y la suite abria un nombre inventado.  Ocho aserciones
 * seguidas midiendo sobre `\??\02`.
 *
 * EL CONTRATO TIENE DOS RESPUESTAS, como `GetSystemDirectoryW`: con buffer
 * suficiente devuelve el largo SIN el terminador; sin el, el largo CON el.
 *
 * Y LA BARRA FINAL SE QUITA · el PEB la lleva (ahi es una ruta de directorio)
 * y `GetCurrentDirectoryW` no (ahi es un nombre).  Salvo en la raiz, donde
 * `C:\` sin barra no es una ruta.  Dejarla puesta hace que
 * `RtlDosPathNameToNtPathName_U` produzca un nombre que termina en separador,
 * y eso —como ya se pago en `NtCreateFile`— AFIRMA que es un directorio. */
static DWORD WINAPI ds_GetCurrentDirectoryW(DWORD cap, unsigned short *buf)
{
    char *peb = ds_peb();
    char *par = peb ? *(char **)(peb + 0x20) : 0;
    if (!par) { ds_SetLastError(120); return 0; }
    unsigned short len = *(unsigned short *)(par + 0x38);   /* CurDir.DosPath */
    unsigned short *src = *(unsigned short **)(par + 0x38 + 8);
    if (!src || !len) { ds_SetLastError(120); return 0; }
    unsigned n = len / 2;
    if (n > 3 && src[n - 1] == '\\') n--;    /* `C:\algo\` → `C:\algo` */
    if (!buf || cap < n + 1) return n + 1;
    for (unsigned i = 0; i < n; ++i) buf[i] = src[i];
    buf[n] = 0;
    return n;
}
static DWORD WINAPI ds_GetCurrentDirectoryA(DWORD cap, char *buf)
{
    unsigned short w[520];
    DWORD n = ds_GetCurrentDirectoryW(520, w);
    if (!n) return 0;
    if (!buf || cap < n + 1) return n + 1;
    for (DWORD i = 0; i < n; ++i) buf[i] = (char)w[i];
    buf[n] = 0;
    return n;
}
/* ── CUATRO PIEZAS QUE DESBLOQUEAN CUATRO ARCHIVOS DEL ORACULO ───────────
 *
 * Ninguna decide un resultado: son comparacion de cadenas, el directorio
 * actual que ya vive en el PEB, el tamaño de un bloque que el propio arnes
 * reparte, y una funcion de CRT.  Lo que si deciden es si `string.c`,
 * `path.c`, `env.c` y `directory.c` COMPILAN — y un archivo del oraculo que
 * no compila es una superficie entera sin medir, que es peor que una
 * superficie medida en rojo. */
static int WINAPI ds_lstrcmpiA(const char *a, const char *b)
{
    if (!a || !b) return a == b ? 0 : (a ? 1 : -1);
    for (;; ++a, ++b) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x >= 'A' && x <= 'Z') x = (unsigned char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (unsigned char)(y + 32);
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
}
IMP(lstrcmpiA, ds_lstrcmpiA);

static int WINAPI ds_lstrcmpiW(const unsigned short *a, const unsigned short *b)
{
    if (!a || !b) return a == b ? 0 : (a ? 1 : -1);
    for (;; ++a, ++b) {
        unsigned short x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (unsigned short)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (unsigned short)(y + 32);
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
}
IMP(lstrcmpiW, ds_lstrcmpiW);

static int WINAPI ds_lstrcmpA(const char *a, const char *b)
{
    if (!a || !b) return a == b ? 0 : (a ? 1 : -1);
    for (;; ++a, ++b) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
}
IMP(lstrcmpA, ds_lstrcmpA);

/* `SetCurrentDirectoryW` · el directorio actual VIVE EN EL PEB, en los
 * `RTL_USER_PROCESS_PARAMETERS`, y `GetCurrentDirectory` ya lo lee de ahi.
 * Escribirlo en otro sitio serian dos registros del mismo hecho, y el
 * sintoma clasico: se cambia por un camino y se lee por el otro. */
static BOOL WINAPI ds_SetCurrentDirectoryW(const unsigned short *path)
{
    char *peb = ds_peb();
    char *par = peb ? *(char **)(peb + 0x20) : 0;
    if (!par || !path) { ds_SetLastError(87); return FALSE; }
    unsigned short *dst = *(unsigned short **)(par + 0x38 + 8);
    unsigned short maxl = *(unsigned short *)(par + 0x38 + 2);
    if (!dst || !maxl) { ds_SetLastError(120); return FALSE; }
    unsigned n = 0;
    while (path[n] && (n + 2) * 2 <= maxl) { dst[n] = path[n]; ++n; }
    /* NT guarda el directorio actual CON barra final · `GetCurrentDirectory`
     * la saca al devolverlo, y las dos cosas juntas son el contrato. */
    if (n && dst[n - 1] != '\\') dst[n++] = '\\';
    dst[n] = 0;
    *(unsigned short *)(par + 0x38) = (unsigned short)(n * 2);
    return TRUE;
}
IMP(SetCurrentDirectoryW, ds_SetCurrentDirectoryW);

static BOOL WINAPI ds_SetCurrentDirectoryA(const char *path)
{
    unsigned short w[520];
    if (!path) { ds_SetLastError(87); return FALSE; }
    ds_widen(path, w, 520);
    return ds_SetCurrentDirectoryW(w);
}
IMP(SetCurrentDirectoryA, ds_SetCurrentDirectoryA);

/* `HeapSize` · lo que el llamador PIDIO, no lo que se redondeo (es lo que
 * devuelve Windows, y un programa que use el valor para copiar escribiria en el
 * relleno).  Lo contesta RtlSizeHeap sobre el monton de ntdll · ver HeapAlloc. */
static SIZE_T WINAPI ds_HeapSize(HANDLE h, DWORD fl, const void *p)
{
    if (!p) { ds_SetLastError(87); return (SIZE_T)-1; }
    return RtlSizeHeap(h, fl, (void *)p);
}
IMP(HeapSize, ds_HeapSize);

/* CRT · `wcspbrk` no es una respuesta del sistema, es aritmetica sobre la
 * memoria del propio test.  Misma razon que `wcschr` y `wcsstr`. */
unsigned short *wcspbrk(const unsigned short *s, const unsigned short *set)
{
    for (; *s; ++s)
        for (const unsigned short *k = set; *k; ++k)
            if (*s == *k) return (unsigned short *)s;
    return 0;
}
IMP(GetCurrentDirectoryW, ds_GetCurrentDirectoryW);
IMP(GetCurrentDirectoryA, ds_GetCurrentDirectoryA);
IMP(GetFileAttributesA, ds_GetFileAttributesA);
IMP(GetFileAttributesW, ds_GetFileAttributesW);
IMP(GetFileInformationByHandle, ds_not_impl);
/* ── `GetOverlappedResult` · LEER EL RESULTADO QUE YA ESTA ───────────────
 *
 * El `OVERLAPPED` NO es solo la entrada de una operacion: es tambien su
 * SALIDA.  `Internal` es el NTSTATUS y `InternalHigh` los bytes — son el
 * IO_STATUS_BLOCK con otros nombres, que es el detalle que hace que esto sea
 * cuatro lineas y no un subsistema.
 *
 * daVE completa la E/S en el acto, asi que cuando se llama aqui el resultado
 * ya esta puesto y `bWait` no tiene a que esperar.  Eso NO se disimula: si
 * alguna vez quedara una operacion de verdad pendiente, `STATUS_PENDING`
 * sigue ahi y se contesta `ERROR_IO_INCOMPLETE`, que es lo que NT dice.
 * Inventar un exito seria darle al programa un conteo de bytes de una
 * operacion que no termino. */
static BOOL WINAPI ds_GetOverlappedResult(HANDLE h, void *ov, DWORD *bytes,
                                          BOOL wait)
{
    (void)h; (void)wait;
    if (!ov) { ds_SetLastError(87 /*ERROR_INVALID_PARAMETER*/); return FALSE; }
    unsigned char *o = ov;
    NTSTATUS st = (NTSTATUS)*(unsigned long long *)(o + 0);
    unsigned long long n = *(unsigned long long *)(o + 8);
    if (st == (NTSTATUS)0x00000103 /*STATUS_PENDING*/) {
        ds_SetLastError(996 /*ERROR_IO_INCOMPLETE*/);
        return FALSE;
    }
    if (bytes) *bytes = (DWORD)n;
    if (st < 0) { ds_SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
IMP(GetOverlappedResult, ds_GetOverlappedResult);
IMP(GetSystemDirectoryW, ds_GetSystemDirectoryW);
IMP(GetVolumePathNameW, ds_GetVolumePathNameW);
IMP(GetTempFileNameW2, ds_not_impl);
IMP(GetWindowsDirectoryW, ds_GetWindowsDirectoryW);
static int WINAPI ds_lstrcmpW(const unsigned short *a, const unsigned short *b)
{
    if (!a || !b) return a == b ? 0 : (a ? 1 : -1);
    for (;; ++a, ++b) {
        if (*a != *b) return *a < *b ? -1 : 1;
        if (!*a) return 0;
    }
}
IMP(lstrcmpW, ds_lstrcmpW);
/* ── `MultiByteToWideChar` / `WideCharToMultiByte` ───────────────────────
 *
 * Como en Windows de verdad, kernelbase NO convierte: llama a ntdll.  `CP_UTF8` va a `RtlUTF8ToUnicodeN` /
 * `RtlUnicodeToUTF8N` y cualquier otra pagina a `RtlMultiByteToUnicodeN` / `RtlUnicodeToMultiByteN` (la ANSI, que en
 * daVE es la 1252).  Asi lo que mide el oraculo con estas dos es LA CONVERSION DE daVE y no la del arnes: antes esto
 * ensanchaba byte a byte e ignoraba la pagina, y una tercera parte de los «hallazgos» de rtlstr.c eran el arnes
 * midiendose a si mismo (`\xC2\x80` salia como dos caracteres).
 *
 * NO son cosmeticas.  `nt_get_file_attrs` (file.c) empieza convirtiendo el nombre y, si la conversion devuelve cero, se
 * va con STATUS_UNSUCCESSFUL sin llegar a llamar a `NtQueryAttributesFile`.
 *
 * `cch == -1` quiere decir «hasta el terminador, y cuentalo»; con `cap == 0` se contesta cuanto haria falta sin escribir
 * nada, que es como se pregunta el tamaño.  Con `MB_ERR_INVALID_CHARS` (8) una entrada UTF-8 invalida da 0 y
 * ERROR_NO_UNICODE_TRANSLATION (1113) —y el buffer queda escrito, como en Windows. */
typedef LONG (WINAPI *ds_mb2wc_fn)(unsigned short *, ULONG, ULONG *, const char *, ULONG);
typedef LONG (WINAPI *ds_wc2mb_fn)(char *, ULONG, ULONG *, const unsigned short *, ULONG);
typedef LONG (WINAPI *ds_mb2size_fn)(ULONG *, const char *, ULONG);
typedef LONG (WINAPI *ds_wc2size_fn)(ULONG *, const unsigned short *, ULONG);
static void *ds_ntdll_fn(const char *name) { return ds_get_proc(ds_GetModuleHandleA("ntdll.dll"), name); }

static int WINAPI ds_MultiByteToWideChar(UINT cp, DWORD fl, const char *in,
                                         int cch, unsigned short *out, int cap)
{
    if (!in || !cch || cap < 0 || (cap && !out)) { ds_SetLastError(87); return 0; }
    int n = cch;
    if (n < 0) { n = 0; while (in[n]) n++; n++; }   /* con el terminador */
    int utf8 = (cp == 65001);
    ds_mb2wc_fn f = (ds_mb2wc_fn)ds_ntdll_fn(utf8 ? "RtlUTF8ToUnicodeN" : "RtlMultiByteToUnicodeN");
    if (!f) { ds_SetLastError(120); return 0; }
    ULONG bytes = 0;
    LONG st;
    if (!cap && !utf8) {                              /* preguntar el tamaño: la funcion de conversion no cuenta, la de `...Size` si */
        ds_mb2size_fn g = (ds_mb2size_fn)ds_ntdll_fn("RtlMultiByteToUnicodeSize");
        st = g ? g(&bytes, in, (ULONG)n) : (LONG)0xC0000002;
    } else
        st = f(cap ? out : 0, (ULONG)cap * 2, &bytes, in, (ULONG)n);
    if (st == (LONG)0xC0000023 || st == (LONG)0x80000005) { ds_SetLastError(122 /*INSUFFICIENT_BUFFER*/); return 0; }
    if (st == 0x107 && utf8 && (fl & 8)) { ds_SetLastError(1113 /*NO_UNICODE_TRANSLATION*/); return 0; }
    if (st < 0) { ds_SetLastError(87); return 0; }
    return (int)(bytes / 2);
}
IMP(MultiByteToWideChar, ds_MultiByteToWideChar);

static int WINAPI ds_WideCharToMultiByte(UINT cp, DWORD fl,
                                         const unsigned short *in, int cch,
                                         char *out, int cap,
                                         const char *def, BOOL *used)
{
    (void)def;
    if (used) *used = FALSE;
    if (!in || !cch || cap < 0 || (cap && !out)) { ds_SetLastError(87); return 0; }
    int n = cch;
    if (n < 0) { n = 0; while (in[n]) n++; n++; }
    int utf8 = (cp == 65001);
    ds_wc2mb_fn f = (ds_wc2mb_fn)ds_ntdll_fn(utf8 ? "RtlUnicodeToUTF8N" : "RtlUnicodeToMultiByteN");
    if (!f) { ds_SetLastError(120); return 0; }
    ULONG bytes = 0;
    LONG st;
    if (!cap && !utf8) {
        ds_wc2size_fn g = (ds_wc2size_fn)ds_ntdll_fn("RtlUnicodeToMultiByteSize");
        st = g ? g(&bytes, in, (ULONG)n * 2) : (LONG)0xC0000002;
    } else
        st = f(cap ? out : 0, (ULONG)cap, &bytes, in, (ULONG)n * 2);
    if (st == (LONG)0xC0000023 || st == (LONG)0x80000005) { ds_SetLastError(122); return 0; }
    if (st == 0x107 && utf8 && (fl & 0x80 /*WC_ERR_INVALID_CHARS*/)) { ds_SetLastError(1113 /*NO_UNICODE_TRANSLATION*/); return 0; }
    if (st < 0) { ds_SetLastError(87); return 0; }
    return (int)bytes;
}
IMP(WideCharToMultiByte, ds_WideCharToMultiByte);

/* `QueueUserAPC` NO es una Nt* propia · kernel32 la arma sobre
 * `NtQueueApcThread`, reinterpretando el `PAPCFUNC` de un argumento
 * (`void (ULONG_PTR)`) como el `PNTAPCFUNC` de tres que la rutina de APC
 * recibe de verdad -- el hilo que la entrega solo llena el primero, y el
 * resto quedan sin usar en los registros donde `PAPCFUNC` no los lee.  daVE
 * ya implementa NtQueueApcThread entero (dave/nt/thread.c); faltaba SOLO
 * este puente, como con RemoveDirectoryA/W dos IMP mas abajo. */
static DWORD WINAPI ds_QueueUserAPC(PAPCFUNC apc, HANDLE thread, ULONG_PTR data)
{
    NTSTATUS st = NtQueueApcThread(thread, (PNTAPCFUNC)apc, data, 0, 0);
    if (st != DS_SUCCESS) { ds_SetLastError(RtlNtStatusToDosError(st)); return 0; }
    return 1;
}
IMP(QueueUserAPC, ds_QueueUserAPC);
IMP(RemoveDirectoryA, ds_RemoveDirectoryA);
IMP(RemoveDirectoryW, ds_RemoveDirectoryW);
IMP(ResetEvent, ds_not_impl);
IMP(SetFileAttributesA, ds_SetFileAttributesA);
IMP(SetFileAttributesW, ds_SetFileAttributesW);
/* ── `SleepEx` · DORMIR, Y DEJAR QUE CORRAN LAS APCs ─────────────────────
 *
 * Con `alertable` en TRUE no es un sueño: es el sitio por donde el programa
 * le da permiso al sistema para correrle las APCs que tenga encoladas.  Es la
 * mitad final de toda E/S superpuesta con APC, y NT lo dice devolviendo
 * `WAIT_IO_COMPLETION` (192) en vez de 0.
 *
 * `STATUS_USER_APC` interrumpe la espera, asi que se REINTENTA hasta que no
 * quede ninguna — que es lo que hace kernel32.  Contestar a la primera
 * dejaria las demas sin correr y el programa esperandolas. */
static DWORD WINAPI ds_SleepEx(DWORD ms, BOOL alertable)
{
    LARGE_INTEGER t;
    t.QuadPart = -((LONGLONG)ms * 10000);
    NTSTATUS st = NtDelayExecution(alertable ? TRUE : FALSE, &t);
    if (st != 0x000000C0 /*STATUS_USER_APC*/) return 0;
    /* Hubo al menos una · se sigue vaciando la cola con esperas de cero. */
    t.QuadPart = 0;
    while (NtDelayExecution(TRUE, &t) == 0x000000C0) { }
    return 192 /*WAIT_IO_COMPLETION*/;
}
IMP(SleepEx, ds_SleepEx);

/* ── cadenas anchas · CRT PURA, no respuestas del sistema ────────────────
 *
 * Implementarlas no decide ningun resultado: operan sobre la memoria del
 * propio test.  Dejarlas fuera deja el archivo entero sin compilar, que si
 * decide uno — el de no medir nada. */
unsigned short *wcscpy(unsigned short *d, const unsigned short *s)
{ unsigned short *r = d; while ((*d++ = *s++)) {} return r; }

unsigned short *wcscat(unsigned short *d, const unsigned short *s)
{ unsigned short *r = d; while (*d) ++d; while ((*d++ = *s++)) {} return r; }

unsigned short *wcsrchr(const unsigned short *s, unsigned short c)
{
    const unsigned short *last = 0;
    for (; ; ++s) { if (*s == c) last = s; if (!*s) break; }
    return (unsigned short *)last;
}

static unsigned short ds_lower_w(unsigned short c)
{ return (c >= 'A' && c <= 'Z') ? (unsigned short)(c + 32) : c; }

int wcsnicmp(const unsigned short *a, const unsigned short *b, size_t n)
{
    for (; n--; ++a, ++b) {
        unsigned short x = ds_lower_w(*a), y = ds_lower_w(*b);
        if (x != y) return (int)x - (int)y;
        if (!x) return 0;
    }
    return 0;
}

/* swprintf MINIMO · om.c solo usa %u y %s (ancho), y el bucle de RtlFormatMessage de rtlstr.c usa %c.  Cualquier otra conversion
 * se copia TAL CUAL en vez de inventarse un formato: una cadena con un `%d`
 * literal es rara y visible; una conversion adivinada produce texto plausible
 * y equivocado, que es peor.
 *
 * El mingw de Debian/Ubuntu define `swprintf` como `__mingw_swprintf` via
 * __USE_MINGW_ANSI_STDIO, y en modo freestanding (-nostdlib) libmingwex no se
 * enlaza, asi que ese nombre interno queda sin definir.  Por eso hay DOS
 * nombres publicos sobre el MISMO cuerpo. */
static int ds_swprintf_v(unsigned short *out, size_t cap, const unsigned short *fmt,
                         __builtin_va_list ap)
{
    size_t o = 0;
    for (size_t i = 0; fmt[i] && o + 1 < cap; ++i) {
        if (fmt[i] != '%') { out[o++] = fmt[i]; continue; }
        unsigned short c = fmt[i + 1];
        if (c == 'u' || c == 'd') {
            unsigned v = __builtin_va_arg(ap, unsigned);
            unsigned short tmp[12]; int n = 0;
            if (!v) tmp[n++] = '0';
            while (v) { tmp[n++] = (unsigned short)('0' + v % 10); v /= 10; }
            while (n-- && o + 1 < cap) out[o++] = tmp[n];
            ++i;
        } else if (c == 's') {
            const unsigned short *p = __builtin_va_arg(ap, const unsigned short *);
            while (p && *p && o + 1 < cap) out[o++] = *p++;
            ++i;
        } else if (c == 'c') {                       /* rtlstr.c arma las respuestas esperadas del bucle de RtlFormatMessage con `%c` */
            unsigned v = __builtin_va_arg(ap, unsigned);
            out[o++] = (unsigned short)v; ++i;
        } else if (c == '%') {
            out[o++] = '%'; ++i;
        } else {
            out[o++] = '%';   /* sin adivinar · ver arriba */
        }
    }
    out[o] = 0;
    return (int)o;
}

int swprintf(unsigned short *out, size_t cap, const unsigned short *fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int r = ds_swprintf_v(out, cap, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

int __mingw_swprintf(unsigned short *out, size_t cap, const unsigned short *fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int r = ds_swprintf_v(out, cap, fmt, ap);
    __builtin_va_end(ap);
    return r;
}

#define K32(n) { #n, &__imp_##n }
static const struct { const char *name; void **fn; } DS_K32[] = {
    K32(GetVolumePathNameW),
    K32(GetSystemInfo),
    K32(GetLastError), K32(SetLastError),
    K32(GetProcessHeap), K32(HeapAlloc), K32(HeapFree), K32(HeapReAlloc),
    K32(CloseHandle), K32(GetTickCount), K32(Sleep),
    K32(WaitForSingleObject), K32(WaitForMultipleObjects),
    K32(GetModuleHandleA), K32(GetProcAddress), K32(FreeLibrary),
};
#undef K32

static void *ds_kernel32_by_name(const char *n)
{
    if (!n) return 0;
    for (unsigned i = 0; i < sizeof(DS_K32) / sizeof(DS_K32[0]); ++i)
        if (ds_streq_i(DS_K32[i].name, n)) return *DS_K32[i].fn;
    return 0;
}

/* ── LOS THUNKS · ver el comentario de `THUNK`, arriba ────────────────────
 *
 * Faltan DOS a proposito —`__acrt_iob_func` y `_get_osfhandle`— porque su
 * simbolo real ya lo define este mismo archivo.  Un thunk ahi seria una
 * SEGUNDA definicion del mismo nombre, y el ensamblador la rechaza: asi se
 * descubrio, de paso, que `build.sh` se tragaba los errores del ENSAMBLADOR
 * (los escribe con `Error:`, no `error:`) y reportaba «ok» sobre el .exe de
 * la compilada anterior. */
__asm__(".text\n"
        THUNK(GetModuleHandleA)
        THUNK(GetProcAddress)
        THUNK(FreeLibrary)
        THUNK(GetLastError)
        THUNK(SetLastError)
        THUNK(GetProcessHeap)
        THUNK(HeapAlloc)
        THUNK(HeapFree)
        THUNK(HeapReAlloc)
        THUNK(CloseHandle)
        THUNK(ExitProcess)
        THUNK(GetTickCount)
        THUNK(Sleep)
        THUNK(WaitForSingleObject)
        THUNK(WaitForMultipleObjects)
        THUNK(CreateEventA)
        THUNK(SetEvent)
        THUNK(CreateMutexA)
        THUNK(ReleaseMutex)
        THUNK(GetCurrentProcessId)
        THUNK(GetProcessId)
        THUNK(GetConsoleMode)
        THUNK(SetConsoleMode)
        THUNK(SetErrorMode)
        THUNK(SetUnhandledExceptionFilter)
        THUNK(GetEnvironmentVariableA)
        THUNK(TlsAlloc)
        THUNK(TlsGetValue)
        THUNK(TlsSetValue)
        THUNK(CreateThread)
        THUNK(CreateProcessA)
        THUNK(GetExitCodeProcess)
        THUNK(SignalObjectAndWait)
        THUNK(GetQueuedCompletionStatus)
        THUNK(GetQueuedCompletionStatusEx)
        THUNK(PostQueuedCompletionStatus)
        THUNK(LoadLibraryA)
        THUNK(GetModuleHandleW)
        THUNK(GetModuleFileNameW)
        THUNK(GetSystemInfo)
        THUNK(IsBadStringPtrW)
        THUNK(IsBadStringPtrA)
        THUNK(IsBadReadPtr)
        THUNK(IsBadWritePtr)
        THUNK(VirtualAlloc)
        THUNK(VirtualFree)
        THUNK(VirtualProtect)
        THUNK(VirtualQuery)
        THUNK(ReadProcessMemory)
        THUNK(TerminateProcess)
        THUNK(ExitThread)
        THUNK(CreateEventW)
        THUNK(CreateFileA)
        THUNK(CreateFileW)
        THUNK(CreateFileMappingA)
        THUNK(CreateFileMappingW)
        THUNK(MapViewOfFile)
        THUNK(UnmapViewOfFile)
        THUNK(SetEndOfFile)
        THUNK(SetFilePointer)
        THUNK(DeleteFileA)
        THUNK(WriteFile)
        THUNK(OpenProcess)
        THUNK(IsWow64Process)
        THUNK(FileTimeToSystemTime)
        THUNK(SystemTimeToTzSpecificLocalTime)
        THUNK(AddAccessAllowedAce)
        THUNK(ContinueDebugEvent)
        THUNK(DebugActiveProcess)
        THUNK(DebugActiveProcessStop)
        THUNK(WaitForDebugEvent)
        THUNK(DuplicateTokenEx)
        THUNK(GetTokenInformation)
        THUNK(OpenProcessToken)
        THUNK(InitializeAcl)
        THUNK(InitializeSecurityDescriptor)
        THUNK(SetSecurityDescriptorDacl)
        THUNK(SetHandleInformation)
        THUNK(GetPriorityClass)
        THUNK(SetPriorityClass)
        THUNK(SuspendThread)
        THUNK(ResumeThread)
        THUNK(K32EnumProcesses)
        THUNK(DeleteFileW)
        THUNK(GetTempPathW)
        THUNK(GetTempFileNameW)
        THUNK(RegSetKeyValueW)
        THUNK(RegSaveKeyW)
        THUNK(RegDeleteTreeW)
        THUNK(RegDeleteKeyValueW)
        THUNK(LookupPrivilegeValueA)
        THUNK(AdjustTokenPrivileges)
        THUNK(CloseDesktop)
        THUNK(CloseWindowStation)
        THUNK(CreateDesktopA)
        THUNK(CreateMailslotA)
        THUNK(CreateMutexW)
        THUNK(CreateNamedPipeA)
        THUNK(CreateNamedPipeW)
        THUNK(CreateSemaphoreA)
        THUNK(CreateWaitableTimerA)
        THUNK(CreateWindowStationA)
        THUNK(GetProcessWindowStation)
        THUNK(GetTempFileNameA)
        THUNK(GetTempPathA)
        THUNK(GetThreadDesktop)
        THUNK(GetThreadId)
        THUNK(GetWindowsDirectoryA)
        THUNK(OpenDesktopA)
        THUNK(OpenInputDesktop)
        THUNK(OpenWindowStationA)
        THUNK(ReadFile)
        THUNK(CharLowerW)
        THUNK(CreateDirectoryA)
        THUNK(CreateDirectoryW)
        THUNK(CreateIoCompletionPort)
        THUNK(DuplicateHandle)
        THUNK(FindClose)
        THUNK(FindFirstFileW)
        THUNK(GetCurrentDirectoryW)
        THUNK(GetCurrentDirectoryA)
        THUNK(GetFileAttributesA)
        THUNK(GetFileAttributesW)
        THUNK(GetFileInformationByHandle)
        THUNK(GetOverlappedResult)
        THUNK(GetSystemDirectoryW)
        THUNK(GetTempFileNameW2)
        THUNK(GetWindowsDirectoryW)
        THUNK(lstrcmpiW)
        THUNK(lstrcmpW)
        THUNK(MultiByteToWideChar)
        THUNK(WideCharToMultiByte)
        THUNK(QueueUserAPC)
        THUNK(RemoveDirectoryA)
        THUNK(RemoveDirectoryW)
        THUNK(ResetEvent)
        THUNK(SetFileAttributesA)
        THUNK(SetFileAttributesW)
        THUNK(SleepEx)
);
