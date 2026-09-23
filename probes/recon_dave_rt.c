/*
 * sotOs · recon (daVE) · el runtime minimo para correr SIN CRT.
 *
 * `probes/recon_dave_nt.c` explica el porque (Nt/Zw directo, nada de
 * kernel32).  Este archivo es la otra mitad: lo que hace falta para que
 * `probes/recon.c` COMPILE Y ARRANQUE sin ninguna CRT — arranque, cadenas,
 * `printf`.
 *
 * SE PENSO EN REUSAR `src/test/dave-ntdll/winshim.c` ENTERO Y SE DESCARTO
 *
 * winshim.c YA es un runtime freestanding contra Nt directo — pero es el de
 * la suite de conformidad ntdll, y esa suite necesita cosas que recon NO usa:
 * hilos (`ds_CreateThread`), eventos, secciones.  Enlazarlo completo trae
 * esas funciones al binario aunque nada las llame, y el enlazador no las
 * descarta: son simbolos GLOBALES (`IMP(name, fn)` es `void *__imp_name`,
 * sin `static`) y el bloque `THUNK` que las hace invocables es UN SOLO
 * `__asm__` (winshim.c lo dice: "un bloque UNICO" por como el ensamblador de
 * COFF de mingw maneja las secciones), asi que `--gc-sections` no puede
 * tirar una parte y dejar el resto.
 *
 * La consecuencia medida: `recon_dave.exe` enlazado contra winshim.c entero
 * importaba `RtlCreateUserThread`, `RtlExitUserThread` y
 * `RtlNtStatusToDosError` — CERO de las tres en dave/nt_table.c (que no
 * tiene ninguna Rtl*, por diseño).  Si daVE resuelve la tabla de import
 * entera al cargar el PE —que es lo que hace un cargador real— un import sin
 * resolver tira abajo el binario ENTERO, aunque el codigo que lo pide nunca
 * se ejecute.  Import fantasma, probe que no arranca.
 *
 * Asi que esto es deliberadamente CHICO: lo que `recon.c` de verdad usa, y
 * nada mas.  `objdump -p` sobre el resultado es la prueba: solo entran
 * simbolos de ntdll.dll que estan en dave/nt_table.c. */
#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winternl.h>
#include <stdarg.h>

/* ___chkstk_ms · la sonda de pila que gcc emite para marcos grandes (los
 * buffers de `dominio_archivos`, por ejemplo).  En Windows real toca pagina
 * por pagina para que la PAGE_GUARD del stack la haga crecer; la pila de una
 * caja daVE esta mapeada entera de antemano, asi que no hay nada que tocar y
 * un `ret` es la implementacion correcta, no un stub que finge. */
__asm__(".globl ___chkstk_ms\n___chkstk_ms:\n\tret\n");

/* ── cadenas y memoria · nada de esto llama a Nt* ni se pierde en el
 * enlazador: son simbolos comunes de C, y solo quedan en el binario final
 * las que `recon.c`/`recon_dave_nt.c` de verdad invocan. */
void *memcpy(void *d, const void *s, size_t n)
{ char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n)
{ char *a = d; while (n--) *a++ = (char)c; return d; }
size_t strlen(const char *s) { const char *p = s; while (*p) ++p; return (size_t)(p - s); }
int strcmp(const char *a, const char *b)
{ while (*a && *a == *b) { ++a; ++b; } return (unsigned char)*a - (unsigned char)*b; }
size_t wcslen(const unsigned short *s)
{ const unsigned short *p = s; while (*p) ++p; return (size_t)(p - s); }

/* ── printf, contra NtWriteFile · el mismo canal que mide el arnes ───────
 * Un vsnprintf compacto: cubre %s %c %d %u %lld/%llu (los unicos formatos
 * que obs()/cross() y los seis dominios usan), con ancho y relleno para que
 * `obs   %-10s %-22s %s` de recon.c se vea igual que en las otras dos
 * mitades.  Un especificador no cubierto se copia literal, no desaparece. */
static int u_to_buf(char *b, unsigned long long v, unsigned base)
{
    static const char *dig = "0123456789abcdef";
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
            else break;
        }
        while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
        while (*f == 'l') { lng++; ++f; }

        char buf[32]; int n = 0; const char *src = buf;
        switch (*f) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            src = s; n = (int)strlen(s);
            break;
        }
        case 'd': case 'i': {
            long long v = lng >= 2 ? va_arg(ap, long long)
                        : lng == 1 ? va_arg(ap, long) : va_arg(ap, int);
            if (v < 0) { buf[n++] = '-'; n += u_to_buf(buf + n, (unsigned long long)(-v), 10); }
            else n = u_to_buf(buf, (unsigned long long)v, 10);
            break;
        }
        case 'u': {
            unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long)
                                 : lng == 1 ? va_arg(ap, unsigned long)
                                            : va_arg(ap, unsigned int);
            n = u_to_buf(buf, v, 10);
            break;
        }
        case '%': buf[0] = '%'; n = 1; break;
        default:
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

static HANDLE g_stdout;
static int ds_write(const char *s, int n)
{
    if (!g_stdout || n <= 0) return 0;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER off; off.QuadPart = 0;
    if (NtWriteFile(g_stdout, 0, 0, 0, &iosb, (PVOID)s, (ULONG)n, &off, 0) < 0)
        return 0;
    return n;
}

int printf(const char *f, ...)
{
    static char line[2048];
    va_list ap; va_start(ap, f);
    int n = vsnprintf(line, sizeof line, f, ap);
    va_end(ap);
    if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
    return ds_write(line, n);
}

/* ── el arranque · CONVENCION DE daVE (ver src/orch/dave_box.c): al entrar,
 * rcx trae el HANDLE de la consola.  recon bajo daVE no recibe argv todavia
 * (ver el comentario de dominio_archivos en recon_dave_nt.c sobre el
 * señuelo) asi que main() se llama con argc=1, igual que hace
 * mainCRTStartup en winshim.c para la suite ntdll. */
int main(int argc, char **argv);

/* GCC para mingw inserta una llamada a `__main()` al principio de CUALQUIER
 * funcion literalmente llamada `main` (es lo que en un binario con CRT
 * normal corre los constructores de `.ctors`).  Sin CRT ese simbolo no
 * existe · no hay constructores globales que correr aca, asi que un cuerpo
 * vacio es la implementacion correcta, no un stub que finge. */
void __main(void) {}

void mainCRTStartup(void)
{
    HANDLE con;
    __asm__ __volatile__ ("movq %%rcx, %0" : "=r"(con));
    g_stdout = con;

    static char arg0[] = "recon.exe";
    static char *argv[2] = { arg0, 0 };
    int rc = main(1, argv);
    NtTerminateProcess((HANDLE)(LONG_PTR)-1, rc);
    for (;;) { }   /* NtTerminateProcess no vuelve · esto es solo cinturon. */
}
