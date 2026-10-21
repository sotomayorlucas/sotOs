/* dave_dll_unit · el cargador de DLL (src/orch/dave_dll.c) contra las DLL PE de Wine de verdad, en el host.
 *
 * El binstore sale de build/dave-windlls/ (tools/dave-stage-windlls.sh); el mapeador de la caja es un registro de corridas; ntdll
 * contesta con los nombres que el ntdll sintetizado exporta de verdad (blob + stubs de syscall + los NOT_IMPLEMENTED).  Mide la
 * clausura de whoami.exe: que DLL carga, en que orden, que importaciones quedan al stub.  Sin Wine escenificado da SKIP. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include "../../orch/dave_dll.h"
#include "../../../dave/nt/native/ntdll_native_blob.h"
#include "../../../dave/nt_syscalls.h"

/* El cargador reescribe el dominio fijo y el RID de advapi32 con los del token de la caja (dave/nt/token.c); aca no hay caja
 * y los valores no importan para la clausura. */
void dave_token_domain(uint32_t d[3]) { d[0] = d[1] = d[2] = 0; }
uint32_t dave_token_rid(void) { return 1001; }

static const char *g_dir = "build/dave-windlls";
long binstore_lookup(const char *name, uint64_t *off)
{
    char p[512]; snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    FILE *f = fopen(p, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END); long n = ftell(f); fclose(f);
    if (off) *off = 0;
    return n;
}
long binstore_read(const char *name, void *buf, size_t cap)
{
    char p[512]; snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    FILE *f = fopen(p, "rb"); if (!f) return -1;
    long n = (long)fread(buf, 1, cap, f); fclose(f); return n;
}

static uint64_t g_pages; static int g_runs;
static int fk_map_run(void *u, uint64_t va, uint64_t n, int prot) { (void)u; (void)va; (void)prot; g_pages += n; g_runs++; return 0; }
static int fk_copy_in(void *u, uint64_t va, const void *src, uint64_t n) { (void)u; (void)va; (void)src; (void)n; return 0; }
static void fk_unmap(void *u, uint64_t va, uint64_t n) { (void)u; (void)va; (void)n; }

/* los nombres de ntdll · blob + los stubs de syscall del build 26100 (la tabla de daVE, no una copia) */
static uint64_t nt_lookup(void *u, const char *name)
{
    (void)u;
    for (size_t i = 0; i < sizeof(DAVE_NATIVE_EXPORTS) / sizeof(DAVE_NATIVE_EXPORTS[0]); ++i)
        if (!strcmp(DAVE_NATIVE_EXPORTS[i].name, name)) return 0x7FFE00020000ull + DAVE_NATIVE_EXPORTS[i].off;
    const dave_syscall_build_t *b = dave_syscalls_for_build(26100);
    for (size_t i = 0; b && i < b->n; ++i) if (!strcmp(b->rows[i].name, name)) return 0x7FFE00001000ull + (uint64_t)i * 16;
    return 0;
}

static void on_alarm(int s) { (void)s; fprintf(stderr, "dave_dll_unit · COLGADO (>20 s) · el cargador no termina\n"); _exit(3); }

int main(int argc, char **argv)
{
    const char *exe = argc > 1 ? argv[1] : "build/dave-winbins/whoami.exe";   /* fuera del repo · tools/dave-stage-winbins.sh */
    uint64_t off;
    if (binstore_lookup("kernelbase.dll", &off) <= 0) { printf("dave_dll_unit · SKIP · no hay %s/kernelbase.dll (tools/dave-stage-windlls.sh)\n", g_dir); return 0; }
    signal(SIGALRM, on_alarm); alarm(20);
    FILE *f = fopen(exe, "rb"); if (!f) { perror(exe); return 2; }
    static uint8_t pe[4 << 20]; size_t len = fread(pe, 1, sizeof(pe), f); fclose(f);
    dave_pe_image_t img; if (dave_pe_parse(pe, len, &img) != DAVE_PE_OK) { printf("no parsea %s\n", exe); return 2; }

    static dave_dll_loader_t L; memset(&L, 0, sizeof(L));
    static dave_map_backend_t be; memset(&be, 0, sizeof(be));
    be.map_run = fk_map_run; be.copy_in = fk_copy_in; be.unmap_run = fk_unmap;
    L.be = &be; L.ntdll_lookup = nt_lookup; L.notimpl = 0x7FFE00000FF0ull;
    L.stage_len = 28u << 20; L.stage = malloc(L.stage_len);
    L.next_base = 0x7FFE00000000ull - 0x10000;
    int n = dave_dll_load_closure(&L, pe, len, &img);
    int fails = 0;
    printf("dave_dll_unit · %s · %d DLL cargadas · %d corridas, %llu paginas\n", exe, n, g_runs, (unsigned long long)g_pages);
    uint32_t miss = 0;
    for (uint32_t i = 0; i < L.n_mod; ++i) miss += L.mod[i].missing;
    if (n < 6) { printf("  FALLA · se esperaban al menos kernelbase, kernel32, msvcrt, advapi32, sechost, ucrtbase\n"); fails++; }
    /* lo que whoami pide de las DLL cargadas, resuelto */
    static const struct { const char *dll, *fn; } W[] = {
        { "kernel32.dll", "GetStdHandle" }, { "KERNEL32.dll", "WriteConsoleW" }, { "kernel32", "HeapAlloc" },
        { "msvcrt.dll", "wcslen" }, { "ADVAPI32.dll", "LookupAccountSidW" }, { "kernel32.dll", "AcquireSRWLockExclusive" },
    };
    for (size_t i = 0; i < sizeof(W) / sizeof(W[0]); ++i) {
        uint64_t a = dave_dll_resolve(&L, W[i].dll, W[i].fn, 0);
        printf("  %-14s %-26s → 0x%llx\n", W[i].dll, W[i].fn, (unsigned long long)a);
        if (!a) fails++;
    }
    printf("dave_dll_unit · %u importaciones de DLL al stub en total · %d fallos\n", miss, fails);
    return fails ? 1 : 0;
}
