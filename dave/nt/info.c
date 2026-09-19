/*
 * daVE · Nt*Query*Information · Hito 2, y LA SUPERFICIE DEL HITO 5
 *
 * Estas son las funciones que un binario usa para preguntarle a la maquina
 * como es.  Un analista las llama «anti-VM» o «anti-debug»; desde aqui son
 * simplemente las preguntas, y la cadena de deception es la que decide las
 * respuestas.
 *
 * POR QUE ESTA CAPA NO MIENTE
 *
 * Aqui se contesta LA VERDAD de lo que daVE es.  La mentira la aplica el hook
 * F_n del despachador, por categoria (DAVE_HOOK_PROCINFO, DAVE_HOOK_SYSINFO,
 * DAVE_HOOK_TIMING), sobre el resultado.
 *
 * La separacion no es estetica: si cada Nt* decidiera su propia mentira,
 * «cambiar de politica» seria editar veinte funciones y la politica limpia y
 * la honey podrian contradecirse sin que nadie lo note.  Es la misma forma que
 * `truth_get_machine(st, ...)` tomo en lucAs — un unico punto de despacho, y
 * los renderers no se tocan.
 *
 * LAS CLASES SALEN DE um/winternl.h
 *
 *   ProcessBasicInformation = 0 · ProcessDebugPort = 7 ·
 *   ProcessWow64Information = 26 · SystemBasicInformation = 0 ·
 *   SystemTimeOfDayInformation = 3
 *
 * ProcessDebugObjectHandle (30) y ProcessDebugFlags (31) NO estan en esa
 * cabecera: se marcan SIN VERIFICAR donde se declaran (deception/policy.h).
 */
#include "peb.h"
#include "io.h"
#include "../nt_table.h"
#include "../deception/policy.h"
#include <string.h>

/* um/winternl.h:353 */
#define DAVE_ProcessBasicInformation   0
#define DAVE_ProcessWow64Information  26
/* um/winternl.h:391 */
#define DAVE_SystemBasicInformation    0
#define DAVE_SystemTimeOfDayInformation 3

#define DAVE_CURRENT_PROCESS ((uint64_t)0xFFFFFFFFFFFFFFFFull)
#define DAVE_CURRENT_THREAD  ((uint64_t)0xFFFFFFFFFFFFFFFEull)

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static int proc_is_self(dave_io_ctx_t *c, uint64_t h)
{
    if (h == 0 || h == DAVE_CURRENT_PROCESS) return 1;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    return e && e->type == DAVE_OBJ_PROCESS && e->obj_id == c->self_process_id;
}

/* `fixed` = la clase tiene un tamaño FIJO.
 *
 * Para esas, NT exige que el largo sea EXACTO: un buffer mas grande tambien
 * devuelve STATUS_INFO_LENGTH_MISMATCH.  daVE solo rechazaba los cortos, asi
 * que un programa que pasa de mas recibia exito donde Windows le da un error —
 * lo marco el oraculo (info.c:163).
 *
 * Para las clases de tamaño variable (listas de procesos, de handles) un
 * buffer mas grande SI es valido, y tratarlas igual romperia justo las que
 * mas se usan. */
static uint32_t put_out_ex(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                           const void *src, uint64_t n, uint64_t retlen_ptr,
                           int fixed)
{
    /* El largo se comprueba ANTES de escribir · escribir lo que quepa y
     * devolver error dejaria al programa con media estructura y un codigo de
     * error que dice "pasame un buffer mas grande", o sea con basura que el
     * cree descartada. */
    if (DAVE_ARG_U32(buflen) < n || (fixed && DAVE_ARG_U32(buflen) != n)) {
        if (retlen_ptr) c->mem.write(c->mem.user, retlen_ptr, &n, 8);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    if (c->mem.write(c->mem.user, buf, src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* Las clases que daVE contesta hoy son TODAS de tamaño fijo. */
static uint32_t put_out(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                        const void *src, uint64_t n, uint64_t retlen_ptr)
{ return put_out_ex(c, buf, buflen, src, n, retlen_ptr, 1); }

/* NtQueryInformationProcess(ProcessHandle, Class, Buffer, Length, *ReturnLength)
 *
 * PROCESS_BASIC_INFORMATION en x64 · um/winternl.h:243:
 *   Reserved1(8) PebBaseAddress(8) Reserved2[2](16) UniqueProcessId(8)
 *   Reserved3(8)  = 48 bytes · PebBaseAddress en 8, UniqueProcessId en 32. */
static uint32_t nt_qip(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!proc_is_self(c, args[0])) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_ProcessBasicInformation: {
        uint8_t pbi[48];
        memset(pbi, 0, sizeof(pbi));
        memcpy(pbi + 8,  &c->peb_base, 8);
        { uint64_t pid = c->pid; memcpy(pbi + 32, &pid, 8); }
        return put_out(c, args[2], args[3], pbi, sizeof(pbi), args[4]);
    }
    case DAVE_PROCESS_DEBUG_PORT: {
        /* LA VERDAD · daVE no es un depurador de NT, asi que no hay puerto.
         * Que eso coincida con lo que quiere ver una muestra es una
         * casualidad afortunada, no una mentira: la mentira, si hace falta,
         * la pone la politica honey. */
        uint64_t port = c->debug_port;
        return put_out(c, args[2], args[3], &port, 8, args[4]);
    }
    case DAVE_PROCESS_DEBUG_OBJECT_HANDLE: {
        uint64_t h = c->debug_object;
        if (h == 0) {
            /* NT devuelve PORT_NOT_SET cuando no hay depurador · un proceso
             * sin depurar NO devuelve exito con handle 0, y el malware
             * comprueba el NTSTATUS, no el valor. */
            if (args[4]) { uint64_t z = 8; c->mem.write(c->mem.user, args[4], &z, 8); }
            return DAVE_STATUS_PORT_NOT_SET;
        }
        return put_out(c, args[2], args[3], &h, 8, args[4]);
    }
    case DAVE_PROCESS_DEBUG_FLAGS: {
        /* El bit 0 significa "NO heredar el depurador al salir" · un proceso
         * normal lo tiene a 1.  Devolver 0 es justo lo que hace un proceso
         * con PROCESS_DEBUG_INHERIT, o sea que el 0 es el tell. */
        uint32_t f = c->debug_flags;
        return put_out(c, args[2], args[3], &f, 4, args[4]);
    }
    case DAVE_ProcessWow64Information: {
        /* Un proceso x64 nativo devuelve 0 · un WoW64 devuelve el PEB de 32
         * bits.  El Hito 7 lo cambia; hasta entonces la respuesta verdadera
         * es 0 y lo es de verdad. */
        uint64_t z = 0;
        return put_out(c, args[2], args[3], &z, 8, args[4]);
    }
    default:
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQuerySystemInformation(Class, Buffer, Length, *ReturnLength)
 *
 * SYSTEM_BASIC_INFORMATION en x64 · um/winternl.h:318:
 *   Reserved1[24] Reserved2[4] (PVOID) NumberOfProcessors(CCHAR)
 *   → NumberOfProcessors en el offset 24 + 4*8 = 56. */
#define DAVE_SBI_SIZE 64
#define DAVE_SBI_NPROC_OFF 56
static uint32_t nt_qsi(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    switch (DAVE_ARG_U32(args[0])) {
    case DAVE_SystemBasicInformation: {
        uint8_t sbi[DAVE_SBI_SIZE];
        memset(sbi, 0, sizeof(sbi));
        /* La VERDAD: cuantos procesadores tiene esta caja.  «Menos de dos
         * nucleos» es una de las comprobaciones anti-sandbox mas comunes, y
         * es la politica —no esta funcion— la que decide que numero mostrar. */
        sbi[DAVE_SBI_NPROC_OFF] = (uint8_t)c->n_processors;
        { uint32_t pg = 0x1000; memcpy(sbi + 0, &pg, 4); }   /* PageSize */
        return put_out(c, args[1], args[2], sbi, sizeof(sbi), args[3]);
    }
    case DAVE_SystemTimeOfDayInformation: {
        uint8_t tod[48];
        memset(tod, 0, sizeof(tod));
        /* BootTime y CurrentTime, en unidades de 100 ns · un uptime ridiculo
         * («la maquina lleva encendida 40 segundos») es otro tell clasico. */
        uint64_t boot = c->boot_time_100ns;
        uint64_t now  = boot + (uint64_t)c->uptime_100ns;
        memcpy(tod + 0, &boot, 8);
        memcpy(tod + 8, &now, 8);
        return put_out(c, args[1], args[2], tod, sizeof(tod), args[3]);
    }
    default:
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQueryPerformanceCounter(*PerformanceCounter, *PerformanceFrequency) */
static uint32_t nt_qpc(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* El contador AVANZA en cada llamada.  Uno que no avanza es la huella mas
     * barata que existe: dos QPC seguidos con el mismo valor dicen «aqui el
     * tiempo no corre», y media familia de packers mide justo eso.
     * Cuanto avanza es decision de la politica de timing; que avance, no. */
    c->qpc += c->qpc_step ? c->qpc_step : 1000;
    if (c->mem.write(c->mem.user, args[0], &c->qpc, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[1]) {
        uint64_t f = c->qpc_freq ? c->qpc_freq : 10000000ull;
        if (c->mem.write(c->mem.user, args[1], &f, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength)
 *
 * THREAD_BASIC_INFORMATION no esta en winternl.h · solo se implementa lo que
 * se puede fundamentar, y el resto dice INVALID_INFO_CLASS en vez de
 * devolver ceros con pinta de dato. */
static uint32_t nt_qit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    c->n_info_unmodeled++;
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

/* NtSetInformationThread(ThreadHandle, Class, Buffer, Length)
 *
 * ThreadHideFromDebugger (17) es una tecnica anti-debug: el binario le pide al
 * kernel que deje de notificar al depurador.  daVE no tiene depurador que
 * ocultar, asi que la operacion es un exito trivial — pero se CUENTA, porque
 * pedirla es en si misma la señal. */
#define DAVE_ThreadHideFromDebugger 17   /* SIN VERIFICAR · no esta en winternl.h */
static uint32_t nt_sit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (DAVE_ARG_U32(args[1]) == DAVE_ThreadHideFromDebugger) {
        c->n_hide_from_debugger++;
        if (c->prov) {
            dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.subj_pid = c->pid; ev.subj_tid = c->tid;
            ev.nt_id = id_of("NtSetInformationThread");
            ev.pred = DAVE_PRED_DECEIVED;
            ev.objkind = DAVE_OBJK_PROCESS;
            ev.object = c->self_process_id;
            ev.extra = DAVE_ThreadHideFromDebugger;
            ev.timestamp = c->prov->next_seq;
            dave_prov_emit(c->prov, &ev);
        }
        return DAVE_STATUS_SUCCESS;
    }
    c->n_info_unmodeled++;
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

int dave_info_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtQueryInformationProcess", nt_qip },
        { "NtQuerySystemInformation",  nt_qsi },
        { "NtQueryPerformanceCounter", nt_qpc },
        { "NtQueryInformationThread",  nt_qit },
        { "NtSetInformationThread",    nt_sit },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
