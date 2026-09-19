/*
 * daVE · que le pide la suite de Wine a daVE, y cuanto de eso existe.
 *
 * LA PRIMERA MEDICION QUE UN ORACULO DA, ANTES DE PODER CORRERLO
 *
 * Los .exe de `wine/dlls/ntdll/tests` no van a correr sobre daVE hasta que
 * haya resolucion de importaciones y un ntdll que las respalde.  Pero el
 * oraculo ya dice algo hoy: QUE funciones pide, cuantas de ellas daVE tiene, y
 * cuales son las siguientes por orden de cuantos archivos las necesitan.
 *
 * Eso convierte 78.000 lineas de tests escritos por gente que lleva 25 años
 * desarmando NT en una hoja de ruta ORDENADA POR DEMANDA REAL, en vez de por
 * lo que a uno le parece que sigue.
 *
 * Es exactamente lo que el frente de gVisor hizo en su primera corrida: fr44
 * dio 500 de 625 y las 115 divergencias eran la lista de trabajo.  Aqui la
 * primera corrida es estatica y la lista sale igual.
 */
#include "../../../dave/pe/pe.h"
#include "../../../dave/nt_table.h"
#include "../../../dave/nt_syscalls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FN 2048
#define NAMELEN 64

static struct {
    char     dll[NAMELEN];
    char     fn[NAMELEN];
    uint32_t n_files;      /* cuantos .exe la piden */
    int      in_dave;      /* esta en la tabla Nt* de daVE */
    int      impl;         /* y ademas implementada */
    int      is_syscall;   /* es una syscall de verdad en el build 26100 */
} g[MAX_FN];
static int gn;
static int seen_this_file[MAX_FN];

static int find(const char *dll, const char *fn)
{
    for (int i = 0; i < gn; ++i)
        if (strcmp(g[i].dll, dll) == 0 && strcmp(g[i].fn, fn) == 0) return i;
    return -1;
}

static int bind_cb(void *u, const char *dll, const char *name, uint16_t ord,
                   uint32_t iat)
{
    (void)u; (void)iat;
    if (!name) return 0;          /* por ordinal · no aporta a la hoja de ruta */
    (void)ord;
    char d[NAMELEN];
    snprintf(d, sizeof(d), "%s", dll ? dll : "?");
    for (char *p = d; *p; ++p) if (*p >= 'A' && *p <= 'Z') *p += 32;

    int i = find(d, name);
    if (i < 0) {
        if (gn >= MAX_FN) return 0;
        i = gn++;
        snprintf(g[i].dll, NAMELEN, "%s", d);
        snprintf(g[i].fn, NAMELEN, "%s", name);
        const dave_nt_entry_t *e = dave_nt_by_name(name);
        g[i].in_dave = e != NULL;
        g[i].impl = e && e->status == DAVE_NT_IMPL;
        /* Una funcion puede estar en ntdll y NO ser syscall · es el hallazgo
         * F1 (NtGetTickCount, NtQuerySystemTime).  Distinguirlo importa: esas
         * no se arreglan implementando una Nt*. */
        g[i].is_syscall = 0;
        const dave_syscall_build_t *b = dave_syscalls_for_build(26100);
        if (b) for (size_t k = 0; k < b->n; ++k)
            if (strcmp(b->rows[k].name, name) == 0) { g[i].is_syscall = 1; break; }
    }
    if (!seen_this_file[i]) { seen_this_file[i] = 1; g[i].n_files++; }
    return 0;
}

static int cmp(const void *a, const void *b)
{
    const int ia = *(const int *)a, ib = *(const int *)b;
    if (g[ia].n_files != g[ib].n_files) return (int)g[ib].n_files - (int)g[ia].n_files;
    return strcmp(g[ia].fn, g[ib].fn);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("uso: dave_ntdll_survey <exe...>\n");
        return 2;
    }
    int files = 0, unreadable = 0;
    for (int a = 1; a < argc; ++a) {
        FILE *f = fopen(argv[a], "rb");
        if (!f) { unreadable++; continue; }
        static uint8_t buf[4u << 20];
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        dave_pe_image_t img;
        if (dave_pe_parse(buf, n, &img) != DAVE_PE_OK) { unreadable++; continue; }
        memset(seen_this_file, 0, sizeof(seen_this_file));
        int r = dave_pe_imports_foreach(buf, n, &img, bind_cb, NULL);
        if (r < 0) { unreadable++; continue; }
        files++;
    }

    printf("daVE · lo que la suite ntdll de Wine le pide a daVE\n");
    printf("  %d binarios leidos%s\n", files,
           unreadable ? " · ALGUNO NO SE PUDO LEER" : "");
    if (unreadable) printf("  %d ilegibles · las cifras de abajo son un PISO\n", unreadable);

    int idx[MAX_FN]; for (int i = 0; i < gn; ++i) idx[i] = i;
    qsort(idx, gn, sizeof(int), cmp);

    int nt_total = 0, nt_in = 0, nt_impl = 0, other = 0;
    for (int i = 0; i < gn; ++i) {
        if (strncmp(g[i].fn, "Nt", 2) == 0 || strncmp(g[i].fn, "Zw", 2) == 0) {
            nt_total++;
            if (g[i].in_dave) nt_in++;
            if (g[i].impl) nt_impl++;
        } else other++;
    }
    printf("\n  funciones distintas pedidas · %d\n", gn);
    printf("    Nt*/Zw*          %4d · %d en la tabla de daVE · %d IMPLEMENTADAS\n",
           nt_total, nt_in, nt_impl);
    printf("    el resto         %4d · Rtl*, kernel32, msvcrt · la capa Win32\n", other);

    printf("\n  LAS Nt* QUE MAS ARCHIVOS PIDEN Y daVE NO IMPLEMENTA\n");
    printf("  (ordenadas por demanda real de la suite, no por lo que parezca)\n");
    int shown = 0;
    for (int k = 0; k < gn && shown < 30; ++k) {
        int i = idx[k];
        if (strncmp(g[i].fn, "Nt", 2) && strncmp(g[i].fn, "Zw", 2)) continue;
        if (g[i].impl) continue;
        printf("    %2u archivos · %-40s %s%s\n", g[i].n_files, g[i].fn,
               g[i].in_dave ? "en la tabla" : "NI EN LA TABLA",
               g[i].is_syscall ? "" : " · NO es syscall (ver F1)");
        shown++;
    }

    printf("\n  LO QUE MAS PIDE FUERA DE Nt* · la superficie que falta entera\n");
    shown = 0;
    for (int k = 0; k < gn && shown < 15; ++k) {
        int i = idx[k];
        if (!strncmp(g[i].fn, "Nt", 2) || !strncmp(g[i].fn, "Zw", 2)) continue;
        printf("    %2u archivos · %-32s (%s)\n", g[i].n_files, g[i].fn, g[i].dll);
        shown++;
    }
    return 0;
}
