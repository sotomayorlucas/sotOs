/*
 * daVE · las Nt* sueltas que kernelbase importa y eran el stub de la tabla 26100 (etapa 4): archivos (bloqueos, cancelacion,
 * notificacion de cambios, E/S dispersa), registro (cargar, guardar, descargar colmenas), energia, estado de ejecucion y las de arranque.
 *
 * El criterio es el de siempre: contestar lo que un Windows contestaria a un usuario estandar, no «exito» por defecto.  Cargar una colmena
 * exige SeRestorePrivilege y un usuario estandar no lo tiene: PRIVILEGE_NOT_HELD es la respuesta fiel, y NOT_IMPLEMENTED no lo era.
 */
#include "io.h"
#include "object.h"
#include "../nt_table.h"
#include "../deception/hw_persona.h"
#include "except.h"
#include <string.h>

#define DAVE_STATUS_PRIVILEGE_NOT_HELD 0xC0000061u
#define DAVE_STATUS_NOT_FOUND          0xC0000225u

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static uint32_t iosb_put(dave_io_ctx_t *c, uint64_t at, uint32_t status, uint64_t info)
{
    if (!at) return DAVE_STATUS_SUCCESS;
    uint64_t b[2] = { status, info };
    return c->mem.write(c->mem.user, at, b, 16) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}
static const dave_handle_entry_t *file_handle(dave_io_ctx_t *c, uint64_t h)
{
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    return (e && e->type == DAVE_OBJ_FILE) ? e : NULL;
}
static void signal_event(dave_io_ctx_t *c, uint64_t h)
{
    if (!h) return;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e || e->type != DAVE_OBJ_EVENT) return;
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (o) (void)dave_event_set(o, NULL);
}

/* ── archivos ── */
/* NtLockFile(File, Event, Apc, ApcCtx, IOSB, ByteOffset*, Length*, Key, FailImmediately, Exclusive) · un solo proceso por caja: nadie
 * mas tiene el rango, asi que el bloqueo se concede siempre.  DIVERGENCIA ANOTADA: no se recuerda (UnlockFile de un rango nunca
 * bloqueado contesta exito, Windows diria STATUS_RANGE_NOT_LOCKED). */
static uint32_t nt_lock_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    if (!args[5] || !args[6]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = iosb_put(c, args[4], DAVE_STATUS_SUCCESS, 0);
    if (st) return st;
    signal_event(c, args[1]);
    return DAVE_STATUS_SUCCESS;
}
/* NtUnlockFile(File, IOSB, ByteOffset*, Length*, Key) */
static uint32_t nt_unlock_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    return iosb_put(c, args[1], DAVE_STATUS_SUCCESS, 0);
}
/* NtCancelIoFile(File, IOSB) · cancela la E/S de ESTE hilo sobre el archivo: en daVE la E/S termina antes de volver, no queda nada. */
static uint32_t nt_cancel_io(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    return iosb_put(c, args[1], DAVE_STATUS_SUCCESS, 0);
}
/* NtCancelIoFileEx(File, IoRequestToCancel, IOSB) · sin una E/S pendiente que cancelar: STATUS_NOT_FOUND (CancelIoEx → ERROR_NOT_FOUND). */
static uint32_t nt_cancel_io_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    (void)iosb_put(c, args[2], DAVE_STATUS_NOT_FOUND, 0);
    return DAVE_STATUS_NOT_FOUND;
}
/* NtCancelSynchronousIoFile(Thread, IoRequestToCancel, IOSB) · ningun hilo esta bloqueado en una E/S sincrona (en daVE no las hay). */
static uint32_t nt_cancel_sync_io(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (args[0] != (uint64_t)-2 && (!e || e->type != DAVE_OBJ_THREAD)) return DAVE_STATUS_INVALID_HANDLE;
    (void)iosb_put(c, args[2], DAVE_STATUS_NOT_FOUND, 0);
    return DAVE_STATUS_NOT_FOUND;
}
/* NtNotifyChangeDirectoryFile(Dir, Event, Apc, ApcCtx, IOSB, Buffer, Length, Filter, WatchTree) · la vigilancia queda PENDIENTE: nadie
 * mas toca el directorio, asi que no hay cambio que informar.  DIVERGENCIA ANOTADA: los cambios que hace el propio proceso tampoco se
 * informan (ReadDirectoryChangesW no vuelve). */
static uint32_t nt_notify_dir(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    if (!args[5] && DAVE_ARG_U32(args[6])) return DAVE_STATUS_INVALID_PARAMETER;
    if (!DAVE_ARG_U32(args[7]) || (DAVE_ARG_U32(args[7]) & ~0xFFFu)) return DAVE_STATUS_INVALID_PARAMETER;
    return 0x00000103u;                                             /* STATUS_PENDING */
}
/* NtNotifyChangeKey(Key, Event, Apc, ApcCtx, IOSB, Filter, WatchTree, Buffer, Length, Asynchronous) · lo mismo para el registro */
static uint32_t nt_notify_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_KEY) return DAVE_STATUS_INVALID_HANDLE;
    if (!DAVE_ARG_U32(args[5]) || (DAVE_ARG_U32(args[5]) & ~0x1Fu)) return DAVE_STATUS_INVALID_PARAMETER;
    return 0x00000103u;
}

/* NtReadFileScatter / NtWriteFileGather(File, Event, Apc, ApcCtx, IOSB, Segments, Length, ByteOffset*, Key*) · la E/S de paginas sueltas
 * (FILE_SEGMENT_ELEMENT, una pagina cada uno) es la misma lectura/escritura pagina por pagina: se llama al MISMO manejador de
 * NtReadFile/NtWriteFile, con el desplazamiento avanzando (se escribe en el ByteOffset del llamador y se restaura). */
static uint32_t scatter(dave_io_ctx_t *c, const uint64_t *args, uint64_t *out, const char *base_call)
{
    dave_nt_handler_t h = dave_nt_handler_of(id_of(base_call));
    if (!h) return DAVE_STATUS_NOT_IMPLEMENTED;
    if (!file_handle(c, args[0])) return DAVE_STATUS_INVALID_HANDLE;
    uint32_t len = DAVE_ARG_U32(args[6]);
    if (!args[5] || (len & 4095u)) return DAVE_STATUS_INVALID_PARAMETER;
    int64_t off0 = 0; int have_off = 0;
    if (args[7] && c->mem.read(c->mem.user, args[7], &off0, 8) == 0) have_off = 1;
    uint64_t total = 0; uint32_t st = DAVE_STATUS_SUCCESS;
    for (uint32_t done = 0; done < len; done += 4096u) {
        uint64_t page = 0;
        if (c->mem.read(c->mem.user, args[5] + (done / 4096u) * 8u, &page, 8) != 0) { st = DAVE_STATUS_ACCESS_VIOLATION; break; }
        if (have_off) { int64_t o = off0 + (int64_t)done; (void)c->mem.write(c->mem.user, args[7], &o, 8); }
        uint64_t a[9] = { args[0], 0, 0, 0, args[4], page, 4096u, have_off ? args[7] : 0, args[8] };
        st = h(c, a, out);
        uint64_t got[2] = { 0, 0 };
        if (args[4]) (void)c->mem.read(c->mem.user, args[4], got, 16);
        total += got[1];
        if (st != DAVE_STATUS_SUCCESS || got[1] < 4096u) break;
    }
    if (have_off) (void)c->mem.write(c->mem.user, args[7], &off0, 8);
    if (st == DAVE_STATUS_SUCCESS || total) { (void)iosb_put(c, args[4], st, total); signal_event(c, args[1]); }
    return st;
}
static uint32_t nt_read_scatter(void *ctx, const uint64_t *a, uint64_t *o)
{ dave_io_ctx_t *c = ctx; if (!c || !a) return DAVE_STATUS_INVALID_PARAMETER; return scatter(c, a, o, "NtReadFile"); }
static uint32_t nt_write_gather(void *ctx, const uint64_t *a, uint64_t *o)
{ dave_io_ctx_t *c = ctx; if (!c || !a) return DAVE_STATUS_INVALID_PARAMETER; return scatter(c, a, o, "NtWriteFile"); }

/* NtUnmapViewOfSectionEx(Process, Base, Flags) · la misma desproyeccion que NtUnmapViewOfSection (las banderas son de memoria
 * protegida/CET, que daVE no modela). */
static uint32_t nt_unmap_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_nt_handler_t h = dave_nt_handler_of(id_of("NtUnmapViewOfSection"));
    if (!h) return DAVE_STATUS_NOT_IMPLEMENTED;
    if (DAVE_ARG_U32(args[2]) & ~0x3u) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t a[2] = { args[0], args[1] };
    return h(ctx, a, out);
}

/* NtFlushWriteBuffer() · vaciar el buffer de escritura de la placa: en x64 no hay nada que hacer y Windows contesta exito. */
static uint32_t nt_flush_write_buffer(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_SUCCESS; }

/* ── registro · cargar, guardar y descargar colmenas ── */
/* RegLoadKey/RegSaveKey/RegUnLoadKey exigen SeRestorePrivilege / SeBackupPrivilege; un usuario estandar no los tiene (ver TokenPrivileges)
 * y Windows contesta PRIVILEGE_NOT_HELD (ERROR_PRIVILEGE_NOT_HELD, 1314). */
static uint32_t nt_load_key(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_PRIVILEGE_NOT_HELD; }
static uint32_t nt_save_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_KEY) return DAVE_STATUS_INVALID_HANDLE;
    return DAVE_STATUS_PRIVILEGE_NOT_HELD;
}
static uint32_t nt_unload_key(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_PRIVILEGE_NOT_HELD; }

/* ── energia y ejecucion ── */
/* NtSetThreadExecutionState(NewFlags, PreviousFlags*) · el estado del hilo (ES_SYSTEM_REQUIRED, ES_DISPLAY_REQUIRED, ES_CONTINUOUS);
 * se devuelve el anterior.  Un flag desconocido es INVALID_PARAMETER. */
static uint32_t g_exec_state;
static uint32_t nt_set_exec_state(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t f = DAVE_ARG_U32(args[0]);
    if (f & ~0x80000047u) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t prev = g_exec_state;
    if (f & 0x80000000u) g_exec_state = f; else g_exec_state = prev;   /* sin ES_CONTINUOUS el pedido es de una vez: el estado no cambia */
    return c->mem.write(c->mem.user, args[1], &prev, 4) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}
/* NtPowerInformation(Level, In, InLen, Out, OutLen) · lo que una muestra mira para saber si es una VM de laboratorio: ¿hay bateria?
 * (un escritorio no tiene, y lo dice: AcOnLine, sin bateria) y cuantos MHz da cada procesador (los de la persona de hardware, por
 * procesador, la MISMA cuenta que NumberOfProcessors). */
static uint32_t nt_power_information(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t lvl = DAVE_ARG_U32(args[0]), olen = DAVE_ARG_U32(args[4]);
    switch (lvl) {
    case 5: {                                                       /* SystemBatteryState · 32 B */
        uint8_t b[32]; memset(b, 0, sizeof b);
        b[0] = 1;                                                   /* AcOnLine */
        if (olen < sizeof b) return DAVE_STATUS_BUFFER_TOO_SMALL;
        return c->mem.write(c->mem.user, args[3], b, sizeof b) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION; }
    case 11: {                                                      /* ProcessorInformation · PROCESSOR_POWER_INFORMATION[n] de 24 B */
        uint32_t n = c->n_processors ? c->n_processors : 1;
        if (olen < 24u * n) return DAVE_STATUS_BUFFER_TOO_SMALL;
        for (uint32_t i = 0; i < n; ++i) {
            uint32_t p[6] = { i, DHW_CPU_MHZ, DHW_CPU_MHZ, DHW_CPU_MHZ, 2, 0 };
            if (c->mem.write(c->mem.user, args[3] + 24u * i, p, 24) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        }
        return DAVE_STATUS_SUCCESS; }
    default:
        dave_nt_unmodeled(c, "NtPowerInformation", lvl);
        return DAVE_STATUS_INVALID_PARAMETER;
    }
}

/* ── las de arranque ── */
/* NtSerializeBoot y NtDrawText son del arranque (los usa el administrador de sesiones): un proceso de usuario no tiene SeTcbPrivilege. */
static uint32_t nt_serialize_boot(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_PRIVILEGE_NOT_HELD; }
static uint32_t nt_draw_text(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_PRIVILEGE_NOT_HELD; }
/* NtIsUILanguageComitted() · el idioma de la interfaz ya esta fijado desde el arranque: exito. */
static uint32_t nt_ui_language_committed(void *ctx, const uint64_t *args, uint64_t *out) { (void)ctx; (void)args; (void)out; return DAVE_STATUS_SUCCESS; }

/* NtSignalAndWaitForSingleObject(ToSignal, ToWait, Alertable, Timeout*) · señalar (un evento se pone, un semaforo suma uno, un mutex
 * se suelta) y esperar el otro: el MISMO manejador de cada operacion, en ese orden. */
static uint32_t nt_signal_and_wait(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    uint32_t st;
    if (e->type == DAVE_OBJ_EVENT) {
        dave_nt_handler_t h = dave_nt_handler_of(id_of("NtSetEvent")); uint64_t a[2] = { args[0], 0 };
        st = h ? h(c, a, out) : DAVE_STATUS_NOT_IMPLEMENTED;
    } else if (e->type == DAVE_OBJ_SEMAPHORE) {
        dave_nt_handler_t h = dave_nt_handler_of(id_of("NtReleaseSemaphore")); uint64_t a[3] = { args[0], 1, 0 };
        st = h ? h(c, a, out) : DAVE_STATUS_NOT_IMPLEMENTED;
    } else if (e->type == DAVE_OBJ_MUTANT) {
        dave_nt_handler_t h = dave_nt_handler_of(id_of("NtReleaseMutant")); uint64_t a[2] = { args[0], 0 };
        st = h ? h(c, a, out) : DAVE_STATUS_NOT_IMPLEMENTED;
    } else return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_nt_handler_t w = dave_nt_handler_of(id_of("NtWaitForSingleObject"));
    if (!w) return DAVE_STATUS_NOT_IMPLEMENTED;
    uint64_t a[3] = { args[1], args[2], args[3] };
    return w(c, a, out);
}

/* NtSetSystemInformation(Class, Info, Length) · casi todo exige un privilegio que un usuario estandar no tiene (la cache de archivos,
 * los parametros del kernel, cargar un controlador).  Se contesta eso en vez de fingir que se cambio la maquina. */
static uint32_t nt_set_system_information(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_unmodeled(c, "NtSetSystemInformation", DAVE_ARG_U32(args[0]));
    return DAVE_STATUS_PRIVILEGE_NOT_HELD;
}

/* ── el contexto de un hilo (GetThreadContext / SetThreadContext) ──
 * CONTEXT x64: ContextFlags +0x30, MxCsr +0x34, SegCs..SegSs +0x38.., EFlags +0x44, Dr0..Dr3 +0x48, Dr6 +0x68, Dr7 +0x70, Rax..R15 +0x78,
 * Rip +0xF8, FltSave (XSAVE_FORMAT) +0x100.  Las partes van por banderas: CONTROL (1), INTEGER (2), SEGMENTS (4), FLOATING_POINT (8),
 * DEBUG_REGISTERS (0x10), sobre CONTEXT_AMD64 (0x100000).  Era el stub: GetThreadContext fallaba, que es justo lo que la deteccion
 * de breakpoints por hardware convierte en «aca hay algo raro». */
#define CTX_AMD64 0x00100000u
static int thread_tid_of(dave_io_ctx_t *c, uint64_t h, uint32_t *tid)
{
    if (h == (uint64_t)-2) { *tid = c->tid; return 0; }
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e || e->type != DAVE_OBJ_THREAD) return -1;
    *tid = e->cap ? (uint32_t)((const dave_nt_obj_t *)(uintptr_t)e->cap)->thr_tid : (uint32_t)e->obj_id;
    return 0;
}
static int dbg_slot(dave_io_ctx_t *c, uint32_t tid, int make)
{
    for (int i = 0; i < 16; ++i) if (c->dbgregs[i].tid == tid) return i;
    if (!make) return -1;
    for (int i = 0; i < 16; ++i) if (!c->dbgregs[i].tid) { c->dbgregs[i].tid = tid; memset(c->dbgregs[i].dr, 0, sizeof c->dbgregs[i].dr); return i; }
    return -1;
}
/* NtGetContextThread(Thread, CONTEXT*) */
static uint32_t nt_get_context(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t tid;
    if (thread_tid_of(c, args[0], &tid) < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t fl = 0;
    if (c->mem.read(c->mem.user, args[1] + 0x30, &fl, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (!(fl & CTX_AMD64)) return DAVE_STATUS_INVALID_PARAMETER;
    dave_exc_regs_t r; memset(&r, 0, sizeof r);
    if (!c->thr_regs || c->thr_regs(c->thr_regs_user, tid, 0, &r) != 0) return 0xC0000001u;   /* STATUS_UNSUCCESSFUL */
    uint8_t b[0x100]; memset(b, 0, sizeof b);
    if (c->mem.read(c->mem.user, args[1], b, sizeof b) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (fl & 0x1u) {                                                 /* CONTROL */
        uint16_t cs = 0x33, ss = 0x2b; memcpy(b + 0x38, &cs, 2); memcpy(b + 0x42, &ss, 2);
        memcpy(b + 0x44, &r.eflags, 4); memcpy(b + 0x98, &r.rsp, 8); memcpy(b + 0xF8, &r.rip, 8);
    }
    if (fl & 0x2u) {                                                 /* INTEGER (todo menos rsp) */
        uint64_t v[16] = { r.rax, r.rcx, r.rdx, r.rbx, 0, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15 };
        for (int i = 0; i < 16; ++i) if (i != 4) memcpy(b + 0x78 + 8 * i, &v[i], 8);
    }
    if (fl & 0x4u) {                                                 /* SEGMENTS */
        uint16_t ds = 0x2b, fs = 0x53; memcpy(b + 0x3a, &ds, 2); memcpy(b + 0x3c, &ds, 2); memcpy(b + 0x3e, &fs, 2); memcpy(b + 0x40, &ds, 2);
    }
    if (fl & 0x8u) { uint32_t mx = 0x1F80; memcpy(b + 0x34, &mx, 4); }
    if (fl & 0x10u) {                                                /* DEBUG_REGISTERS · los virtuales del hilo */
        int k = dbg_slot(c, tid, 0);
        uint64_t dr[6] = { 0, 0, 0, 0, 0, 0 };
        if (k >= 0) memcpy(dr, c->dbgregs[k].dr, sizeof dr);
        memcpy(b + 0x48, dr, 32); memcpy(b + 0x68, &dr[4], 8); memcpy(b + 0x70, &dr[5], 8);
    }
    if (c->mem.write(c->mem.user, args[1], b, sizeof b) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (fl & 0x8u) {                                                 /* FltSave: el estado del FPU recien inicializado (FNINIT + LDMXCSR) */
        uint8_t fx[32]; memset(fx, 0, sizeof fx);
        uint16_t cw = 0x027F; memcpy(fx, &cw, 2);
        uint32_t mx = 0x1F80, mm = 0xFFFF; memcpy(fx + 24, &mx, 4); memcpy(fx + 28, &mm, 4);
        if (c->mem.write(c->mem.user, args[1] + 0x100, fx, sizeof fx) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}
/* NtSetContextThread(Thread, CONTEXT*) · los DR se guardan (virtuales); CONTROL/INTEGER del propio hilo vuelven por el camino de
 * NtContinue (el hilo sigue donde diga el contexto); los de otro hilo se escriben en su TCB. */
static uint32_t nt_set_context(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t tid;
    if (thread_tid_of(c, args[0], &tid) < 0) return DAVE_STATUS_INVALID_HANDLE;
    uint8_t b[0x100];
    if (!args[1] || c->mem.read(c->mem.user, args[1], b, sizeof b) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t fl; memcpy(&fl, b + 0x30, 4);
    if (!(fl & CTX_AMD64)) return DAVE_STATUS_INVALID_PARAMETER;
    if (fl & 0x10u) {
        int k = dbg_slot(c, tid, 1);
        if (k < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        memcpy(c->dbgregs[k].dr, b + 0x48, 32); memcpy(&c->dbgregs[k].dr[4], b + 0x68, 8); memcpy(&c->dbgregs[k].dr[5], b + 0x70, 8);
    }
    if (!(fl & 0x3u)) return DAVE_STATUS_SUCCESS;
    dave_exc_regs_t r; memset(&r, 0, sizeof r);
    if (!c->thr_regs || c->thr_regs(c->thr_regs_user, tid, 0, &r) != 0) return 0xC0000001u;
    if (fl & 0x1u) { memcpy(&r.eflags, b + 0x44, 4); memcpy(&r.rsp, b + 0x98, 8); memcpy(&r.rip, b + 0xF8, 8); }
    if (fl & 0x2u) {
        uint64_t v[16]; memcpy(v, b + 0x78, sizeof v);
        r.rax = v[0]; r.rcx = v[1]; r.rdx = v[2]; r.rbx = v[3]; r.rbp = v[5]; r.rsi = v[6]; r.rdi = v[7];
        r.r8 = v[8]; r.r9 = v[9]; r.r10 = v[10]; r.r11 = v[11]; r.r12 = v[12]; r.r13 = v[13]; r.r14 = v[14]; r.r15 = v[15];
    }
    if (tid == c->tid) {
        if (!c->cont_regs) return DAVE_STATUS_NOT_IMPLEMENTED;
        *(dave_exc_regs_t *)c->cont_regs = r;
        c->continue_requested = 1;
        return DAVE_STATUS_SUCCESS;
    }
    return c->thr_regs(c->thr_regs_user, tid, 1, &r) == 0 ? DAVE_STATUS_SUCCESS : 0xC0000001u;
}

int dave_misc_nt_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtLockFile",                  nt_lock_file },
        { "NtUnlockFile",                nt_unlock_file },
        { "NtCancelIoFile",              nt_cancel_io },
        { "NtCancelIoFileEx",            nt_cancel_io_ex },
        { "NtCancelSynchronousIoFile",   nt_cancel_sync_io },
        { "NtNotifyChangeDirectoryFile", nt_notify_dir },
        { "NtNotifyChangeKey",           nt_notify_key },
        { "NtReadFileScatter",           nt_read_scatter },
        { "NtWriteFileGather",           nt_write_gather },
        { "NtUnmapViewOfSectionEx",      nt_unmap_ex },
        { "NtFlushWriteBuffer",          nt_flush_write_buffer },
        { "NtLoadKey",                   nt_load_key },
        { "NtSaveKey",                   nt_save_key },
        { "NtUnloadKey",                 nt_unload_key },
        { "NtSetThreadExecutionState",   nt_set_exec_state },
        { "NtPowerInformation",          nt_power_information },
        { "NtSerializeBoot",             nt_serialize_boot },
        { "NtDrawText",                  nt_draw_text },
        { "NtIsUILanguageComitted",      nt_ui_language_committed },
        { "NtSignalAndWaitForSingleObject", nt_signal_and_wait },
        { "NtSetSystemInformation",      nt_set_system_information },
        { "NtGetContextThread",          nt_get_context },
        { "NtSetContextThread",          nt_set_context },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
