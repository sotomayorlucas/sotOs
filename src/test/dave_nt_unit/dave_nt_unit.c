/*
 * daVE · prueba de host de la tabla Nt* y su despachador.
 *
 * Lo que se prueba son las TRES REGLAS del goal, que sin un test son una
 * aspiracion:
 *
 *   1. cero stubs silenciosos  · lo no implementado NO devuelve exito
 *   2. todo Nt* traza          · y la ENTRADA se traza antes de ejecutar
 *   3. todo Nt* tiene hook     · la cadena F_n existe desde el dia uno
 *
 * Y una cuarta que es del propio proyecto: la tabla no puede tener entradas
 * duplicadas ni incoherentes, porque es el mapa de cobertura y un mapa con dos
 * "NtClose" no responde "cuanto falta".
 */
#include "../../../dave/nt_table.h"
#include "../../../dave/nt_syscalls.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* ── espias ───────────────────────────────────────────────────────────── */
static struct {
    int n_enter, n_exit;
    uint16_t last_id;
    char last_name[64];
    uint32_t last_status;
    int enter_before_exit;   /* 1 si toda salida vino despues de su entrada */
    int pending;
} TR;

static void trace_spy(void *sink, int phase, uint16_t id, const char *name,
                      const uint64_t *args, uint32_t st)
{
    (void)sink; (void)args;
    if (phase == 0) { TR.n_enter++; TR.pending++; }
    else {
        TR.n_exit++;
        if (TR.pending <= 0) TR.enter_before_exit = 0;
        TR.pending--;
        TR.last_status = st;
    }
    TR.last_id = id;
    snprintf(TR.last_name, sizeof(TR.last_name), "%s", name ? name : "?");
}

static struct { int n; dave_hook_cat_t last_cat; uint32_t forced; int force; } HK;
static uint32_t hook_spy(void *pol, void *call_ctx, dave_hook_cat_t cat,
                         uint16_t id, uint32_t st, const uint64_t *args,
                         uint64_t *out)
{
    (void)pol; (void)call_ctx; (void)id; (void)args; (void)out;
    HK.n++; HK.last_cat = cat;
    return HK.force ? HK.forced : st;
}

static int impl_called;
static uint32_t impl_ok(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)ctx; (void)a; if (o) *o = 0x1234; impl_called++; return DAVE_NT_STATUS_SUCCESS; }

int main(void)
{
    printf("dave_nt_unit\n");
    size_t n = 0;
    const dave_nt_entry_t *t = dave_nt_table(&n);

    grp("1 · la tabla es un MAPA · sin duplicados ni entradas incoherentes");
    chk(n >= 90, "estan las ~95 funciones de los Hitos 2 y 4");
    int bad = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!t[i].name || !t[i].name[0]) bad++;
        if (strncmp(t[i].name, "Nt", 2) != 0) bad++;
        if (t[i].argc > DAVE_NT_MAX_ARGS) bad++;
        if ((int)t[i].hook >= DAVE_HOOK_MAX) bad++;
        if (t[i].id != (uint16_t)(i + 1)) bad++;
    }
    chk(bad == 0, "toda entrada tiene nombre Nt*, argc y hook validos, e ID = indice+1");
    int dup = 0;
    for (size_t i = 0; i < n; ++i)
        for (size_t j = i + 1; j < n; ++j)
            if (strcmp(t[i].name, t[j].name) == 0) dup++;
    chk(dup == 0, "ningun nombre duplicado");

    grp("2 · la cobertura se DERIVA, no se declara");
    {
        size_t cov[4];
        dave_nt_coverage(cov);
        chk(cov[0]+cov[1]+cov[2]+cov[3] == n, "los cuatro estados suman el total");
        printf("      cobertura · sin soporte=%zu stub=%zu parcial=%zu impl=%zu\n",
               cov[0], cov[1], cov[2], cov[3]);
    }

    grp("3 · REGLA 1 · cero stubs silenciosos");
    dave_nt_stats_reset();
    memset(&TR, 0, sizeof(TR)); TR.enter_before_exit = 1;
    dave_nt_set_trace(trace_spy, NULL);
    dave_nt_set_hook(NULL, NULL);
    {
        const dave_nt_entry_t *w = dave_nt_by_name("NtWriteFile");
        chk(w != NULL, "NtWriteFile esta en la tabla");
        uint64_t args[9] = {0}, out = 0;
        uint32_t st = dave_nt_dispatch(NULL, w->id, args, &out);
        chk(st == DAVE_NT_STATUS_NOT_IMPLEMENTED,
            "una Nt* sin implementar devuelve NOT_IMPLEMENTED, NO exito");
        chk(dave_nt_stats()->not_implemented == 1, "y queda CONTADA");
    }

    grp("4 · REGLA 2 · se traza, y la ENTRADA va antes de ejecutar");
    chk(TR.n_enter == 1, "una entrada");
    chk(TR.n_exit == 1,  "una salida");
    chk(TR.enter_before_exit, "toda salida vino despues de su entrada");
    chk(strcmp(TR.last_name, "NtWriteFile") == 0, "con el nombre correcto");
    chk(TR.last_status == DAVE_NT_STATUS_NOT_IMPLEMENTED, "y el status real");

    grp("5 · REGLA 3 · el hook F_n se aplica SIEMPRE, tambien sobre lo no implementado");
    memset(&HK, 0, sizeof(HK));
    dave_nt_set_hook(hook_spy, NULL);
    {
        const dave_nt_entry_t *q = dave_nt_by_name("NtQueryPerformanceCounter");
        chk(q != NULL, "NtQueryPerformanceCounter esta");
        uint64_t args[2] = {0}, out = 0;
        (void)dave_nt_dispatch(NULL, q->id, args, &out);
        chk(HK.n == 1, "el hook se llamo");
        chk(HK.last_cat == DAVE_HOOK_TIMING, "con la categoria TIMING");
    }
    {
        /* Una politica puede convertir NOT_IMPLEMENTED en otra cosa · eso es
         * deception, no despacho, y por eso el hook va DESPUES. */
        HK.force = 1; HK.forced = DAVE_NT_STATUS_SUCCESS;
        const dave_nt_entry_t *q = dave_nt_by_name("NtGetTickCount");
        uint64_t out = 0;
        uint32_t st = dave_nt_dispatch(NULL, q->id, NULL, &out);
        chk(st == DAVE_NT_STATUS_SUCCESS, "el hook puede transformar el resultado");
        HK.force = 0;
    }

    grp("6 · las categorias de hook cubren los ejes de deception del Hito 5");
    {
        int seen[DAVE_HOOK_MAX]; memset(seen, 0, sizeof(seen));
        for (size_t i = 0; i < n; ++i) seen[t[i].hook] = 1;
        chk(seen[DAVE_HOOK_TIMING],   "hay Nt* de TIMING");
        chk(seen[DAVE_HOOK_SYSINFO],  "hay Nt* de SYSINFO");
        chk(seen[DAVE_HOOK_PROCINFO], "hay Nt* de PROCINFO");
        chk(seen[DAVE_HOOK_HANDLES],  "hay Nt* de HANDLES");
        chk(seen[DAVE_HOOK_REGISTRY], "hay Nt* de REGISTRY");
        /* Las que mas usa un binario evasivo tienen que estar categorizadas. */
        chk(dave_nt_by_name("NtQuerySystemInformation")->hook == DAVE_HOOK_SYSINFO,
            "QuerySystemInformation → SYSINFO");
        chk(dave_nt_by_name("NtQueryInformationProcess")->hook == DAVE_HOOK_PROCINFO,
            "QueryInformationProcess → PROCINFO (PEB flags, BeingDebugged)");
        chk(dave_nt_by_name("NtDelayExecution")->hook == DAVE_HOOK_TIMING,
            "DelayExecution → TIMING (el sleep que no duerme)");
    }

    grp("7 · registrar una implementacion la marca IMPL · el estado se DERIVA");
    {
        const dave_nt_entry_t *c = dave_nt_by_name("NtClose");
        uint16_t id = c->id;
        chk(c->status == DAVE_NT_STUB, "arranca como STUB");
        chk(dave_nt_register(id, impl_ok) == 1, "registra");
        chk(dave_nt_by_id(id)->status == DAVE_NT_IMPL, "pasa a IMPL sola");
        impl_called = 0;
        dave_nt_set_hook(NULL, NULL);
        uint64_t out = 0;
        chk(dave_nt_dispatch(NULL, id, NULL, &out) == DAVE_NT_STATUS_SUCCESS, "despacha");
        chk(impl_called == 1, "llamo a la implementacion");
        chk(out == 0x1234, "y devolvio su salida");
        chk(dave_nt_register(id, NULL) == 1, "desregistra");
        chk(dave_nt_by_id(id)->status == DAVE_NT_STUB, "vuelve a STUB");
    }

    grp("8 · un ID desconocido no se despacha · y se TRAZA, porque es una señal");
    dave_nt_stats_reset();
    memset(&TR, 0, sizeof(TR)); TR.enter_before_exit = 1;
    {
        uint64_t out = 0;
        chk(dave_nt_dispatch(NULL, 60000, NULL, &out) == DAVE_NT_STATUS_INVALID_SYSCALL,
            "ID inexistente → INVALID_SYSCALL");
        chk(dave_nt_stats()->unknown_id == 1, "contado");
        chk(TR.n_enter == 1, "y trazado · un binario probando la superficie es señal");
        chk(dave_nt_dispatch(NULL, 0, NULL, &out) == DAVE_NT_STATUS_INVALID_SYSCALL,
            "el ID 0 tampoco existe");
    }

    grp("9 · una syscall CRUDA cae en la MISMA tabla · y los tres desenlaces se separan");
    {
        uint64_t out = 0;
        const dave_syscall_build_t *b = dave_syscalls_for_build(26100);
        chk(b != NULL, "hay tabla para el build 26100");
        chk(b && b->n > 400, "extraida de un ntdll real · cientos de stubs");
        chk(b && b->sha256 && b->sha256[0],
            "y lleva el sha256 del archivo de origen · un numero sin procedencia "
            "no se puede auditar");

        /* NtWriteFile es el numero 8 en 26100.  Sale del ntdll del disco, no
         * de la memoria de nadie: ver tools/dave-extract-syscalls.py. */
        chk(dave_nt_raw_syscall_name(26100, 8) &&
            strcmp(dave_nt_raw_syscall_name(26100, 8), "NtWriteFile") == 0,
            "el numero 8 es NtWriteFile en ese build");
        chk(dave_nt_id_from_raw_syscall(26100, 8) ==
            dave_nt_by_name("NtWriteFile")->id,
            "y una cruda llega al MISMO ID interno que usa ntdll · un solo camino");

        dave_nt_stats_reset();
        chk(dave_nt_dispatch_raw(NULL, 26100, 8, NULL, &out)
            == DAVE_NT_STATUS_NOT_IMPLEMENTED,
            "despacha de verdad · responde lo que responderia por el otro camino");
        chk(dave_nt_stats()->not_implemented == 1, "contada como stub, no como cruda");

        /* Desenlace 1 · no hay tabla para ese build. */
        dave_nt_stats_reset();
        chk(dave_nt_dispatch_raw(NULL, 22621, 8, NULL, &out)
            == DAVE_NT_STATUS_INVALID_SYSCALL,
            "un build sin tabla NO se despacha con los numeros de otro");
        chk(dave_nt_stats()->unknown_build == 1, "contado como build desconocido");
        chk(dave_nt_stats()->unmapped_raw == 0,
            "y no se confunde con un numero inexistente · son hechos distintos");

        /* Desenlace 2 · el numero no existe en ese build. */
        dave_nt_stats_reset();
        chk(dave_nt_dispatch_raw(NULL, 26100, 60000, NULL, &out)
            == DAVE_NT_STATUS_INVALID_SYSCALL, "numero inexistente → INVALID_SYSCALL");
        chk(dave_nt_stats()->unmapped_raw == 1, "contado como no mapeado");

        /* Desenlace 3 · existe en Windows y daVE no la modela.  Se sabe QUE
         * pidio, que es una entrada de hoja de ruta y no un fallo generico. */
        dave_nt_stats_reset();
        /* el 2 es NtAcceptConnectPort (LPC) · era el 0, NtAccessCheck, hasta que tuvo fila (dave/nt/token.c): el ejemplo tiene
         * que ser una que daVE de verdad no modela */
        chk(dave_nt_dispatch_raw(NULL, 26100, 2, NULL, &out)
            == DAVE_NT_STATUS_INVALID_SYSCALL, "sin modelar → INVALID_SYSCALL");
        chk(dave_nt_stats()->unmodeled_raw == 1, "contado aparte");
        chk(dave_nt_last_unmodeled() &&
            strcmp(dave_nt_last_unmodeled(), "NtAcceptConnectPort") == 0,
            "y se sabe QUE pidio · NtAcceptConnectPort");
        chk(dave_nt_stats()->not_implemented == 0,
            "nada de esto se confunde con una Nt* declarada sin implementar");
    }
    {
        /* El registro de builds no puede mentir sobre que build es cada tabla:
         * un indice que no coincide con el contenido despacha con la tabla
         * equivocada, y eso no se nota. */
        size_t n = 0;
        const dave_syscall_build_t *const *bs = dave_syscall_builds(&n);
        chk(n >= 1, "hay al menos un build registrado");
        int coherent = 1, sorted_rows = 1;
        for (size_t i = 0; i < n; ++i) {
            if (dave_syscalls_for_build(bs[i]->build) != bs[i]) coherent = 0;
            for (size_t j = 1; j < bs[i]->n; ++j)
                if (bs[i]->rows[j].sysno <= bs[i]->rows[j-1].sysno) sorted_rows = 0;
        }
        chk(coherent, "cada tabla se encuentra por SU propio build");
        chk(sorted_rows,
            "y las filas estan ordenadas · la busqueda binaria lo da por hecho");
    }

    grp("10 · los argc declarados coinciden con la firma real de NT");
    /* Muestreo contra valores conocidos · si estos se tocan sin querer, la
     * validacion de argumentos del despacho valida otra cosa. */
    chk(dave_nt_by_name("NtClose")->argc == 1,                 "NtClose(1)");
    chk(dave_nt_by_name("NtWriteFile")->argc == 9,             "NtWriteFile(9)");
    chk(dave_nt_by_name("NtReadFile")->argc == 9,              "NtReadFile(9)");
    chk(dave_nt_by_name("NtCreateFile")->argc == 11,           "NtCreateFile(11)");
    chk(dave_nt_by_name("NtDuplicateObject")->argc == 7,       "NtDuplicateObject(7)");
    chk(dave_nt_by_name("NtAllocateVirtualMemory")->argc == 6, "NtAllocateVirtualMemory(6)");
    chk(dave_nt_by_name("NtMapViewOfSection")->argc == 10,     "NtMapViewOfSection(10)");
    chk(dave_nt_by_name("NtWaitForMultipleObjects")->argc == 5,"NtWaitForMultipleObjects(5)");

    printf("dave_nt_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}
