/*
 * daVE · los JOBS · NtIsProcessInJob, NtAssignProcessToJobObject, NtQueryInformationJobObject, NtSetInformationJobObject y
 * NtTerminateJobObject (crear y abrir ya estaban, om.c).
 *
 * Un job es un grupo de procesos con limites y contabilidad.  Una muestra los usa de dos maneras: para saber si la metieron en uno
 * (las sandboxes encierran la detonacion en un job: IsProcessInJob es una comprobacion de evasion) y para encerrar a sus propios
 * hijos.  Eran el stub de la tabla 26100 —NOT_IMPLEMENTED, que ningun Windows contesta—.
 *
 * daVE corre UN proceso por caja: el job sabe si ese proceso esta adentro, cuenta los que pasaron, guarda los limites que se le
 * fijan y terminarlo termina al proceso si esta adentro.  El proceso NO arranca en un job (un .exe lanzado desde el Explorador de
 * Windows 11 no lo esta), asi que IsProcessInJob dice que no: decir que si seria el delator.
 */
#include "io.h"
#include "object.h"
#include "../nt_table.h"
#include <string.h>

#define DAVE_STATUS_PROCESS_NOT_IN_JOB 0x00000123u
#define DAVE_STATUS_PROCESS_IN_JOB     0x00000124u
#define DAVE_JOB_QUERY                 0x0004u
#define DAVE_JOB_ASSIGN_PROCESS        0x0001u
#define DAVE_JOB_SET_ATTRIBUTES        0x0002u
#define DAVE_JOB_TERMINATE             0x0008u

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static uint32_t job_of(dave_io_ctx_t *c, uint64_t h, dave_access_t want, dave_nt_obj_t **out)
{
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_JOB) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (want) { uint32_t st = dave_ht_check_access(c->ht, (dave_handle_t)h, want); if (st != DAVE_STATUS_SUCCESS) return st; }
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) return DAVE_STATUS_INVALID_HANDLE;
    *out = o;
    return DAVE_STATUS_SUCCESS;
}

/* NtIsProcessInJob(Process, Job) · Job NULO = «¿en ALGUNO?».  Contesta con un exito informativo: IN_JOB o NOT_IN_JOB. */
static uint32_t nt_is_process_in_job(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who != 1) return DAVE_STATUS_PROCESS_NOT_IN_JOB;               /* el hijo y los ajenos no se meten en jobs aca */
    if (!args[1]) return c->job_obj_id ? DAVE_STATUS_PROCESS_IN_JOB : DAVE_STATUS_PROCESS_NOT_IN_JOB;
    dave_nt_obj_t *j = NULL;
    uint32_t st = job_of(c, args[1], DAVE_JOB_QUERY, &j);
    if (st != DAVE_STATUS_SUCCESS) return st;
    return (c->job_obj_id == j->obj_id) ? DAVE_STATUS_PROCESS_IN_JOB : DAVE_STATUS_PROCESS_NOT_IN_JOB;
}

/* NtAssignProcessToJobObject(Job, Process) · un proceso que ya esta en otro job solo entra si el nuevo lo anida (Windows 8+); aca, con
 * un solo proceso, entrar en el mismo es un exito y en otro anida. */
static uint32_t nt_assign_process(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *j = NULL;
    uint32_t st = job_of(c, args[0], DAVE_JOB_ASSIGN_PROCESS, &j);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int who = dave_nt_process_self(c, args[1]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who != 1) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    if (c->job_obj_id != j->obj_id) { c->job_obj_id = j->obj_id; j->job_procs_total++; }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t put_info(dave_io_ctx_t *c, const uint64_t *args, const void *src, uint32_t n)
{
    if (args[4] && c->mem.write(c->mem.user, args[4], &n, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (DAVE_ARG_U32(args[3]) < n) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    return c->mem.write(c->mem.user, args[2], src, n) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* NtQueryInformationJobObject(Job, Class, Info, Length, ReturnLength) · Job NULO = el del proceso.  Clases: 1 contabilidad basica,
 * 2 limites basicos, 3 lista de procesos, 9 limites extendidos.  Los tiempos de la contabilidad son los del modelo. */
static uint32_t nt_query_job(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *j = NULL;
    if (!args[0]) {
        if (!c->job_obj_id) return DAVE_STATUS_ACCESS_DENIED;        /* «el job del proceso» sin estar en uno (Windows: ERROR_ACCESS_DENIED) */
        j = dave_objs_by_id(c->objs, c->job_obj_id);
        if (!j) return DAVE_STATUS_INVALID_HANDLE;
    } else {
        uint32_t st = job_of(c, args[0], DAVE_JOB_QUERY, &j);
        if (st != DAVE_STATUS_SUCCESS) return st;
    }
    int inside = (c->job_obj_id == j->obj_id);
    switch (DAVE_ARG_U32(args[1])) {
    case 1: {                                                       /* JOBOBJECT_BASIC_ACCOUNTING_INFORMATION · 48 B */
        uint8_t b[48]; memset(b, 0, sizeof b);
        uint64_t user = inside ? c->uptime_100ns / 3 : 0;            /* un tercio del tiempo encendido en usuario: un proceso que trabaja */
        memcpy(b, &user, 8); memcpy(b + 16, &user, 8);
        uint32_t tot = j->job_procs_total, act = inside ? 1u : 0u, term = tot > act ? tot - act : 0;
        memcpy(b + 36, &tot, 4); memcpy(b + 40, &act, 4); memcpy(b + 44, &term, 4);
        return put_info(c, args, b, 48); }
    case 2: case 9: {                                               /* BASIC (64 B) / EXTENDED (144 B) LIMIT_INFORMATION */
        uint8_t b[144]; memset(b, 0, sizeof b);
        memcpy(b + 16, &j->job_limit_flags, 4);
        memcpy(b + 40, &j->job_active_limit, 4);
        uint32_t pc = j->job_priority_class; memcpy(b + 56, &pc, 4);
        uint32_t sc = 5; memcpy(b + 60, &sc, 4);                     /* SchedulingClass por omision */
        return put_info(c, args, b, DAVE_ARG_U32(args[1]) == 2 ? 64u : 144u); }
    case 3: {                                                       /* JOBOBJECT_BASIC_PROCESS_ID_LIST */
        uint8_t b[16]; memset(b, 0, sizeof b);
        uint32_t n = inside ? 1u : 0u; memcpy(b, &n, 4); memcpy(b + 4, &n, 4);
        uint64_t pid = c->pid; if (n) memcpy(b + 8, &pid, 8);
        return put_info(c, args, b, n ? 16u : 8u); }
    default:
        dave_nt_unmodeled(c, "NtQueryInformationJobObject", DAVE_ARG_U32(args[1]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtSetInformationJobObject(Job, Class, Info, Length) · se guardan los limites (2/9) · el puerto de terminacion (7) y el fin de tiempo
 * (6) se aceptan.  DIVERGENCIA ANOTADA: los limites se recuerdan y se informan, no se hacen cumplir (un proceso por caja). */
static uint32_t nt_set_job(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *j = NULL;
    uint32_t st = job_of(c, args[0], DAVE_JOB_SET_ATTRIBUTES, &j);
    if (st != DAVE_STATUS_SUCCESS) return st;
    uint32_t cls = DAVE_ARG_U32(args[1]), len = DAVE_ARG_U32(args[3]);
    switch (cls) {
    case 2: case 9: {
        if (len != (cls == 2 ? 64u : 144u)) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint8_t b[64];
        if (c->mem.read(c->mem.user, args[2], b, 64) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        memcpy(&j->job_limit_flags, b + 16, 4);
        memcpy(&j->job_active_limit, b + 40, 4);
        memcpy(&j->job_priority_class, b + 56, 4);
        return DAVE_STATUS_SUCCESS; }
    case 6: case 7: case 11:
        return DAVE_STATUS_SUCCESS;
    default:
        dave_nt_unmodeled(c, "NtSetInformationJobObject", cls);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtTerminateJobObject(Job, ExitStatus) · termina a todos los procesos del job: si este proceso esta adentro, este proceso. */
static uint32_t nt_terminate_job(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *j = NULL;
    uint32_t st = job_of(c, args[0], DAVE_JOB_TERMINATE, &j);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->job_obj_id == j->obj_id && !c->exit_requested) { c->exit_requested = 1; c->exit_status = (uint32_t)args[1]; }
    return DAVE_STATUS_SUCCESS;
}

int dave_job_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtIsProcessInJob",              nt_is_process_in_job },
        { "NtAssignProcessToJobObject",    nt_assign_process },
        { "NtQueryInformationJobObject",   nt_query_job },
        { "NtSetInformationJobObject",     nt_set_job },
        { "NtTerminateJobObject",          nt_terminate_job },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
