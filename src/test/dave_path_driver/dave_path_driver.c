/*
 * daVE · el conductor de HOST para las funciones de RUTA del ntdll nativo (lo usa tools/dave-path-oracle.py).
 *
 * Se enlaza con dave/nt/native/ntdll_native.c compilado para el host —el MISMO codigo que va al blob— y le da lo unico que necesita del
 * proceso: un TEB falso en `gs` con un PEB, unos ProcessParameters con el directorio actual `C:\windows\`, y un NtAllocateVirtualMemory
 * (un mmap).  Habla por stdin/stdout, una linea por consulta, con las cadenas en UTF-16LE hexadecimal:
 *
 *   T <hex>      RtlDetermineDosPathNameType_U           → T <tipo>
 *   V <hex>      RtlIsDosDeviceName_U                    → V <valor>
 *   F <hex>      RtlGetFullPathName_U(.., 1040, buf, &fp)→ F <retorno> <hex del resultado> <desplazamiento de file_part o -1>
 *   N <hex>      RtlDosPathNameToNtPathName_U            → N <ret 0/1> <hex del nombre NT> <desplazamiento o -1>
 *   S <hex>      …_WithStatus                            → S <status en hex>
 *   E <ascii>    RtlIsNameLegalDOS8Dot3 (nombre OEM)     → E <ret> <spaces> <oem en ascii>
 *   "-" en lugar del hex = puntero NULL.
 *
 * El MISMO conductor se compila tambien para Windows (mingw, corre bajo wine) y llama al ntdll de Wine: asi tools/dave-path-fuzz.py compara las dos
 * implementaciones con rutas inventadas, no solo con las que escribio la suite.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <asm/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#define MS __attribute__((ms_abi))
typedef uint16_t u16;
typedef struct { u16 Length, MaximumLength; u16 *Buffer; } UNICODE_STRING_;
typedef struct { u16 Length, MaximumLength; char *Buffer; } ANSI_STRING_;
#define UNICODE_STRING UNICODE_STRING_
#define ANSI_STRING ANSI_STRING_

#ifdef _WIN32
static uint32_t (WINAPI *RtlDetermineDosPathNameType_U)(const u16 *);
static uint32_t (WINAPI *RtlIsDosDeviceName_U)(const u16 *);
static uint32_t (WINAPI *RtlGetFullPathName_U)(const u16 *, uint32_t, u16 *, u16 **);
static uint8_t (WINAPI *RtlDosPathNameToNtPathName_U)(const u16 *, UNICODE_STRING *, u16 **, void *);
static int32_t (WINAPI *RtlDosPathNameToNtPathName_U_WithStatus)(const u16 *, UNICODE_STRING *, u16 **, void *);
static uint8_t (WINAPI *RtlIsNameLegalDOS8Dot3)(const UNICODE_STRING *, ANSI_STRING *, uint8_t *);
static int32_t (WINAPI *RtlOemStringToUnicodeString)(UNICODE_STRING *, const ANSI_STRING *, uint8_t);
static int32_t (WINAPI *RtlSetCurrentDirectory_U)(const UNICODE_STRING *);
#else
extern volatile void *dave_native_imports[];
extern MS uint32_t RtlDetermineDosPathNameType_U(const u16 *);
extern MS uint32_t RtlIsDosDeviceName_U(const u16 *);
extern MS uint32_t RtlGetFullPathName_U(const u16 *, uint32_t, u16 *, u16 **);
extern MS uint8_t RtlDosPathNameToNtPathName_U(const u16 *, UNICODE_STRING *, u16 **, void *);
extern MS int32_t RtlDosPathNameToNtPathName_U_WithStatus(const u16 *, UNICODE_STRING *, u16 **, void *);
extern MS uint8_t RtlIsNameLegalDOS8Dot3(const UNICODE_STRING *, ANSI_STRING *, uint8_t *);
extern MS int32_t RtlOemStringToUnicodeString(UNICODE_STRING *, const ANSI_STRING *, uint8_t);

/* NtAllocateVirtualMemory(process, &base, zero_bits, &size, type, protect) */
static MS int32_t host_alloc_vm(void *proc, void **base, uint64_t zb, uint64_t *size, uint32_t type, uint32_t prot)
{
    (void)proc; (void)zb; (void)type; (void)prot;
    void *p = mmap(0, (*size + 4095) & ~4095ull, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return (int32_t)0xC0000017;
    *base = p;
    return 0;
}
#endif

static u16 *hex_to_w(const char *h, size_t *n_out)
{
    size_t n = strlen(h) / 4;
    u16 *w = calloc(n + 2, 2);
    for (size_t i = 0; i < n; ++i) { unsigned v; sscanf(h + i * 4, "%4x", &v); w[i] = (u16)v; }   /* hex por unidad, 4 digitos */
    if (n_out) *n_out = n;
    return w;
}
static void put_w(const u16 *w, size_t n)
{
    if (!n) { fputs("-", stdout); return; }
    for (size_t i = 0; i < n; ++i) printf("%04x", w[i]);
}

static void handle(char cmd, const char *arg, u16 *w)
{
    if (cmd == 'T') {
        printf("T %u\n", RtlDetermineDosPathNameType_U(w));
    } else if (cmd == 'V') {
        printf("V %u\n", RtlIsDosDeviceName_U(w));
    } else if (cmd == 'F') {
        u16 buf[1040]; u16 *fp = (u16 *)(uintptr_t)0xdeadbeef;
        memset(buf, 0, sizeof buf);
        uint32_t r = RtlGetFullPathName_U(w, 2000, buf, &fp);
        size_t m = 0; while (buf[m] && m < 1039) ++m;
        printf("F %u ", r); put_w(buf, r ? m : 0);
        printf(" %ld\n", (fp == (u16 *)(uintptr_t)0xdeadbeef) ? -2 : (fp ? (long)(fp - buf) : -1));
    } else if (cmd == 'N') {
        UNICODE_STRING us = {0, 0, 0}; u16 *fp = (u16 *)(uintptr_t)0xdeadbeef;
        uint8_t r = RtlDosPathNameToNtPathName_U(w, &us, &fp, 0);
        printf("N %u ", r); put_w(us.Buffer, r ? us.Length / 2 : 0);
        printf(" %ld\n", r ? (fp ? (long)(fp - us.Buffer) : -1) : -2);
    } else if (cmd == 'S') {
        UNICODE_STRING us = {0, 0, 0}; u16 *fp = 0;
        printf("S %08x\n", (unsigned)RtlDosPathNameToNtPathName_U_WithStatus(w, &us, &fp, 0));
    } else if (cmd == 'E') {
        char oemb[256]; snprintf(oemb, sizeof oemb, "%s", arg);
        ANSI_STRING oem = { (u16)strlen(oemb), (u16)(strlen(oemb) + 1), oemb };
        u16 ub[256]; UNICODE_STRING us = { 0, sizeof ub, ub };
        RtlOemStringToUnicodeString(&us, &oem, 0);
        char out[12]; ANSI_STRING oret = { sizeof out, sizeof out, out };
        memset(out, 0, sizeof out);
        uint8_t sp = 2;
        uint8_t r = RtlIsNameLegalDOS8Dot3(&us, &oret, &sp);
        printf("E %u %u ", r, sp);
        for (int i = 0; i < oret.Length; ++i) putchar(out[i]);
        putchar('\n');
    } else {
        printf("? %s\n", arg);
    }
}

#ifdef _WIN32
struct job { char cmd; const char *arg; u16 *w; };
static volatile LONG crashed;
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e) { (void)e; InterlockedExchange(&crashed, 1); ExitThread(2); return EXCEPTION_CONTINUE_SEARCH; }
static DWORD WINAPI jobthread(void *p) { struct job *j = p; handle(j->cmd, j->arg, j->w); return 0; }
#endif

int main(void)
{
#ifdef _WIN32
    HMODULE nt = GetModuleHandleA("ntdll.dll");
#define LOAD(n) *(void **)&n = (void *)GetProcAddress(nt, #n)
    LOAD(RtlDetermineDosPathNameType_U); LOAD(RtlIsDosDeviceName_U); LOAD(RtlGetFullPathName_U); LOAD(RtlDosPathNameToNtPathName_U);
    LOAD(RtlDosPathNameToNtPathName_U_WithStatus); LOAD(RtlIsNameLegalDOS8Dot3); LOAD(RtlOemStringToUnicodeString); LOAD(RtlSetCurrentDirectory_U);
    {
        static u16 cwd0[] = { 'C', ':', '\\', 'w', 'i', 'n', 'd', 'o', 'w', 's', '\\', 0 };
        UNICODE_STRING us = { (u16)(sizeof(cwd0) - 2), (u16)sizeof(cwd0), cwd0 };
        int32_t st = RtlSetCurrentDirectory_U(&us);
        if (st) { fprintf(stderr, "RtlSetCurrentDirectory_U: 0x%x\n", (unsigned)st); return 2; }
    }
#else
    /* TEB/PEB/ProcessParameters falsos · gs:[0x30] = TEB, TEB+0x60 = PEB, PEB+0x20 = ProcessParameters, +0x38 = CurrentDirectory.DosPath */
    static uint8_t teb[0x1000], peb[0x1000], par[0x1000];
    static u16 cwd[] = { 'C', ':', '\\', 'w', 'i', 'n', 'd', 'o', 'w', 's', '\\', 0 };
    *(void **)(teb + 0x30) = teb;
    *(void **)(teb + 0x60) = peb;
    *(void **)(peb + 0x20) = par;
    *(u16 *)(par + 0x38) = (u16)(sizeof(cwd) - 2);
    *(u16 *)(par + 0x3A) = (u16)sizeof(cwd);
    *(void **)(par + 0x38 + 8) = cwd;
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0) { perror("arch_prctl(ARCH_SET_GS)"); return 2; }
    dave_native_imports[0] = (void *)host_alloc_vm;
#endif

    char line[8192];
#ifdef _WIN32
    AddVectoredExceptionHandler(1, on_fault);
#endif
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        char cmd = line[0];
        const char *arg = line[1] == ' ' ? line + 2 : "";
        int null = !strcmp(arg, "-");
        size_t n = 0;
        u16 *w = null ? 0 : hex_to_w(arg, &n);
#ifdef _WIN32
        {   /* Wine se cuelga o cae con algunas rutas: cada consulta va en un hilo con plazo, y se cuenta como «H» / «X» */
            struct job j = { cmd, arg, w };
            fflush(stdout);
            HANDLE th = CreateThread(0, 0, jobthread, &j, 0, 0);
            if (WaitForSingleObject(th, 500) != WAIT_OBJECT_0) { TerminateThread(th, 1); printf("%c HANG\n", cmd); }
            else if (crashed) { crashed = 0; printf("%c CRASH\n", cmd); }
            CloseHandle(th);
        }
#else
        handle(cmd, arg, w);
#endif
        fflush(stdout);
        free(w);
    }
    return 0;
}
