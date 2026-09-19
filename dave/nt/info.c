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
#define DAVE_SystemHandleInformation   16
#define DAVE_SystemFileCacheInformation 21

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
    case DAVE_SystemFileCacheInformation: {
        /* SYSTEM_CACHE_INFORMATION · winternl.h:2870 · 64 bytes en x64.
         *
         * Los 64 salen del relleno tanto como de los campos: PageFaultCount
         * es un ULONG entre dos SIZE_T, asi que arrastra 4 bytes de relleno
         * detras.  El oraculo lo dice sin rodeos — «expected 64» — y son 65
         * aserciones de un solo bucle, porque recorre todos los tamaños de
         * buffer de 128 hasta 64.
         *
         * Ese bucle dice ademas COMO es la clase: acepta un buffer mas
         * grande, pero ReturnLength es SIEMPRE 64.  O sea que no es de las
         * «fijas» (que exigen largo exacto) ni de las variables de verdad
         * (cuyo largo depende del contenido).
         *
         * daVE no modela cache de archivos, y aqui contesta con ceros: es la
         * VERDAD de esta caja, no un relleno.  El sitio donde ese numero se
         * convierte en otro es el hook de deception, igual que con el numero
         * de nucleos — inventarlo aqui pondria la mentira fuera de la
         * politica, que es justo lo que el goal no quiere. */
        uint8_t sci[64];
        memset(sci, 0, sizeof(sci));
        return put_out_ex(c, args[1], args[2], sci, sizeof(sci), args[3], 0);
    }
    case DAVE_SystemHandleInformation: {
        /* LA TABLA DE HANDLES DEL SISTEMA.
         *
         * daVE puede contestarla de verdad —tiene la tabla— y ademas TIENE
         * que contestarla: era la que mataba la corrida del oraculo.  Al
         * devolver INVALID_INFO_CLASS sin poner ReturnLength, info.c se
         * quedaba con el 0xDEADBEEF que habia dejado de centinela, lo tomaba
         * por un tamaño y pedia 3,7 GiB.
         *
         * SYSTEM_HANDLE_ENTRY en x64 · winternl.h:2935.  24 bytes, y los 24
         * importan: el campo `ObjectPointer` es un puntero, asi que el
         * compilador mete 0 de relleno tras los 8 primeros bytes y otros 4
         * al final.  Contar 20 aqui haria que el test leyera cada entrada
         * corrida — y como la primera saldria bien, el sintoma seria «a
         * partir de la segunda los datos son basura».
         *
         *   +0  ULONG  OwnerPid
         *   +4  BYTE   ObjectType
         *   +5  BYTE   HandleFlags
         *   +6  USHORT HandleValue
         *   +8  PVOID  ObjectPointer
         *   +16 ULONG  AccessMask
         *   +20 relleno
         *
         * Y la cabecera: ULONG Count en +0, el vector en +8 · el mismo
         * relleno, por el mismo motivo. */
        enum { HDR = 8, ENT = 24 };
        uint32_t n = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
            if (c->ht && c->ht->e[i].in_use) n++;

        uint64_t need = (uint64_t)HDR + (uint64_t)n * ENT;
        /* El LARGO PRIMERO · es la mitad util de la respuesta cuando no cabe,
         * y es exactamente lo que faltaba.  Un INFO_LENGTH_MISMATCH sin
         * ReturnLength no es un error: es un error que ademas miente, porque
         * el que llama usa lo que haya en la variable. */
        if (DAVE_ARG_U32(args[2]) < need) {
            if (args[3]) c->mem.write(c->mem.user, args[3], &need, 8);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        if (c->mem.write(c->mem.user, args[1], &n, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        { uint32_t pad = 0;
          if (c->mem.write(c->mem.user, args[1] + 4, &pad, 4) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }

        uint32_t k = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX && k < n; ++i) {
            if (!c->ht->e[i].in_use) continue;
            const dave_handle_entry_t *e = &c->ht->e[i];
            uint8_t ent[ENT];
            memset(ent, 0, sizeof(ent));
            uint32_t pid = c->self_process_id;
            memcpy(ent + 0, &pid, 4);
            ent[4] = (uint8_t)e->type;
            /* Las banderas se dan tal cual las guarda la tabla · OBJ_INHERIT
             * y OBJ_PROTECT_CLOSE tienen aqui los mismos bits que en NT, y
             * traducirlos «por si acaso» es como se pierde el unico dato que
             * el test comprueba de esta estructura. */
            ent[5] = (uint8_t)e->attrs;
            { uint16_t hv = (uint16_t)dave_ht_index_to_handle(i);
              memcpy(ent + 6, &hv, 2); }
            /* ObjectPointer · la identidad del STO, no una direccion.  Es lo
             * que permite ver que dos handles apuntan al MISMO objeto, que es
             * la arista que el grafo de procedencia necesita.  Inventar un
             * puntero de kernel seria ademas regalar una direccion que no
             * existe. */
            { uint64_t op = e->obj_id;
              memcpy(ent + 8, &op, 8); }
            { uint32_t am = e->access;
              memcpy(ent + 16, &am, 4); }
            if (c->mem.write(c->mem.user, args[1] + HDR + (uint64_t)k * ENT,
                             ent, ENT) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            k++;
        }
        if (args[3] && c->mem.write(c->mem.user, args[3], &need, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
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
