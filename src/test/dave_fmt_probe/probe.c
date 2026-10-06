/* Sonda diferencial de RtlFormatMessage: lee casos de stdin, llama a la funcion y escribe el resultado.
 * Se compila dos veces: para Windows (mingw, corre bajo wine contra el ntdll de Wine) y para el host (contra ntdll_native.c). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
typedef LONG (WINAPI *fmt_fn)(const WCHAR *, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, WCHAR *, ULONG, ULONG *);
static fmt_fn RtlFormatMessage_;
#define CALL(...) RtlFormatMessage_(__VA_ARGS__)
#else
#define MS __attribute__((ms_abi))
extern MS int32_t RtlFormatMessage(const uint16_t *, uint32_t, uint8_t, uint8_t, uint8_t, void *, uint16_t *, uint32_t, uint32_t *);
#define CALL(...) RtlFormatMessage(__VA_ARGS__)
typedef uint16_t WCHAR; typedef uint32_t ULONG; typedef uint8_t BOOLEAN; typedef int32_t LONG;
#endif

#ifdef _WIN32
struct job { const WCHAR *fmt; ULONG width; BOOLEAN ig, an, ar; void *args; WCHAR *buf; ULONG size; ULONG *ret; LONG st; };
static volatile LONG crashed;
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)
{
    (void)e;
    InterlockedExchange(&crashed, 1);
    ExitThread(2);                                /* Wine abriria winedbg y esperaria: se corta solo el hilo de la llamada */
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI jobthread(void *p)
{
    struct job *j = p;
    j->st = RtlFormatMessage_(j->fmt, j->width, j->ig, j->an, j->ar, j->args, j->buf, j->size, j->ret);
    return 0;
}
#endif
static int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static size_t unhex_w(const char *h, WCHAR *out)
{
    size_t n = 0;
    if (!strcmp(h, "_")) { out[0] = 0; return 0; }
    for (; h[0] && h[1] && h[2] && h[3]; h += 4) out[n++] = (WCHAR)((hexval(h[0]) << 12) | (hexval(h[1]) << 8) | (hexval(h[2]) << 4) | hexval(h[3]));
    out[n] = 0;
    return n;
}
static size_t unhex_b(const char *h, unsigned char *out)
{
    size_t n = 0;
    if (!strcmp(h, "_")) { out[0] = 0; return 0; }
    for (; h[0] && h[1]; h += 2) out[n++] = (unsigned char)((hexval(h[0]) << 4) | hexval(h[1]));
    out[n] = 0;
    return n;
}

int main(void)
{
#ifdef _WIN32
    RtlFormatMessage_ = (fmt_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFormatMessage");
    AddVectoredExceptionHandler(1, on_fault);
    if (!RtlFormatMessage_) { printf("sin RtlFormatMessage\n"); return 2; }
#endif
    static char line[8192];
    while (fgets(line, sizeof line, stdin)) {
        char *tok[64]; int nt = 0;
        for (char *p = strtok(line, " \r\n"); p && nt < 64; p = strtok(0, " \r\n")) tok[nt++] = p;
        if (nt < 8 || tok[0][0] != 'F') continue;
        ULONG width = (ULONG)strtoul(tok[1], 0, 0);
        int ignore = atoi(tok[2]), ansi = atoi(tok[3]), array = atoi(tok[4]);
        ULONG size = (ULONG)strtoul(tok[5], 0, 0);
        static WCHAR fmt[4096];
        unhex_w(tok[6], fmt);
        int nargs = atoi(tok[7]);
        static uint64_t slots[64];
        static unsigned char store[64][1024];
        memset(slots, 0, sizeof slots);
        for (int i = 0; i < nargs && 8 + i < nt; ++i) {
            const char *a = tok[8 + i];
            if (a[0] == 'i') slots[i] = strtoull(a + 2, 0, 16);
            else if (a[0] == 'w') { unhex_w(a + 2, (WCHAR *)store[i]); slots[i] = (uint64_t)(uintptr_t)store[i]; }
            else if (a[0] == 'a') { unhex_b(a + 2, store[i]); slots[i] = (uint64_t)(uintptr_t)store[i]; }
            else slots[i] = 0;
        }
        WCHAR *buf = malloc(size + 64);
        memset(buf, 0xCC, size + 64);
        ULONG retsize = 0xdeadbeef;
        char *cursor = (char *)slots;
        void *args = array ? (void *)slots : (void *)&cursor;
#ifdef _WIN32
        struct job job =
            { fmt, width, (BOOLEAN)ignore, (BOOLEAN)ansi, (BOOLEAN)array, nargs < 0 ? 0 : args, buf, size, &retsize, 0 };
        HANDLE th = CreateThread(0, 0, jobthread, &job, 0, 0);
        if (WaitForSingleObject(th, 400) != WAIT_OBJECT_0) { TerminateThread(th, 1); CloseHandle(th); printf("R HANG\n"); fflush(stdout); free(buf); continue; }
        CloseHandle(th);
        if (crashed) { crashed = 0; printf("R CRASH\n"); fflush(stdout); free(buf); continue; }
        LONG st = job.st;
#else
        LONG st = CALL(fmt, width, (BOOLEAN)ignore, (BOOLEAN)ansi, (BOOLEAN)array, nargs < 0 ? 0 : args, buf, size, &retsize);
#endif
        int guard = 1;
        for (unsigned i = size; i < size + 64; ++i) if (((unsigned char *)buf)[i] != 0xCC) guard = 0;
        /* R estado guarda argumentos-consumidos retsize buffer (los 0xCCCC finales colapsados en «~») */
        printf("R %08x %d %d ", (unsigned)st, guard, array ? 0 : (int)((cursor - (char *)slots) / 8));
        if (retsize != 0xdeadbeef) printf("%u ", retsize); else printf("- ");
        unsigned units = size / 2, last = units;
        while (last > 0 && buf[last - 1] == 0xCCCC) --last;
        if (!units) printf("_");
        for (unsigned i = 0; i < last; ++i) printf("%04x", buf[i]);
        if (last < units) printf("~%u", units - last);
        printf("\n");
        free(buf);
    }
    return 0;
}
