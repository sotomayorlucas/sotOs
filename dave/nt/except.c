/*
 * daVE · excepciones · el porque esta en except.h.
 */
#include "except.h"
#include "../nt_table.h"
#include <string.h>

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

void dave_exc_init(dave_exc_t *e) { if (e) memset(e, 0, sizeof(*e)); }

uint64_t dave_exc_add_veh(dave_exc_t *e, int first, uint64_t handler)
{
    if (!e || !handler || e->n_veh >= DAVE_VEH_MAX) return 0;
    if (first) {
        /* AL PRINCIPIO significa al principio · un manejador registrado con
         * `first` que acabe al final ve las excepciones DESPUES que los
         * demas, y el que registra con first suele ser justamente el que
         * quiere verlas antes que nadie (un packer, un depurador propio). */
        for (uint32_t i = e->n_veh; i > 0; --i) e->veh[i] = e->veh[i - 1];
        e->veh[0] = handler;
    } else {
        e->veh[e->n_veh] = handler;
    }
    e->n_veh++;
    return handler;
}

int dave_exc_remove_veh(dave_exc_t *e, uint64_t handle)
{
    if (!e || !handle) return 0;
    for (uint32_t i = 0; i < e->n_veh; ++i) {
        if (e->veh[i] != handle) continue;
        for (uint32_t j = i; j + 1 < e->n_veh; ++j) e->veh[j] = e->veh[j + 1];
        e->n_veh--;
        return 1;
    }
    return 0;
}

/* Escribe el CONTEXT · solo los campos que daVE conoce.  El resto queda en
 * CERO y esta dicho en except.h: un programa que lea XMM de aqui lee ceros. */
static int put_context(dave_io_ctx_t *c, uint64_t at, const dave_exc_regs_t *r)
{
    uint8_t ctx[DAVE_CONTEXT_SIZE];
    memset(ctx, 0, sizeof(ctx));
    { uint32_t f = DAVE_CONTEXT_FULL; memcpy(ctx + DAVE_CTX_FLAGS_OFF, &f, 4); }
    { uint16_t cs = 0x33; memcpy(ctx + DAVE_CTX_SEGCS_OFF, &cs, 2); }
    { uint16_t ss = 0x2B; memcpy(ctx + DAVE_CTX_SEGCS_OFF + 10, &ss, 2); }
    memcpy(ctx + DAVE_CTX_EFLAGS_OFF, &r->eflags, 4);
    /* Los 16 enteros van SEGUIDOS desde +0x78, en el orden de Microsoft.
     * Copiarlos de un golpe funciona porque dave_exc_regs_t los declara en
     * ESE orden — y por eso su comentario dice que no es el de x86. */
    memcpy(ctx + DAVE_CTX_RAX_OFF, &r->rax, 16 * 8);
    memcpy(ctx + DAVE_CTX_RIP_OFF, &r->rip, 8);
    return c->mem.write(c->mem.user, at, ctx, sizeof(ctx));
}

int dave_exc_put_context(dave_io_ctx_t *c, uint64_t at, const dave_exc_regs_t *r)
{ return put_context(c, at, r); }

static int get_context(dave_io_ctx_t *c, uint64_t at, dave_exc_regs_t *r)
{
    uint8_t ctx[DAVE_CONTEXT_SIZE];
    if (c->mem.read(c->mem.user, at, ctx, sizeof(ctx)) != 0) return -1;
    memcpy(&r->rax, ctx + DAVE_CTX_RAX_OFF, 16 * 8);
    memcpy(&r->rip, ctx + DAVE_CTX_RIP_OFF, 8);
    memcpy(&r->eflags, ctx + DAVE_CTX_EFLAGS_OFF, 4);
    return 0;
}

int dave_exc_raise(dave_io_ctx_t *c, dave_exc_t *e, uint32_t code,
                   uint64_t addr, const dave_exc_regs_t *in,
                   uint64_t dispatcher, dave_exc_regs_t *out)
{
    if (!c || !e || !in || !out) return 0;
    e->n_raised++;
    if (code == DAVE_EXC_BREAKPOINT) e->n_breakpoint++;

    /* SIN MANEJADOR NO SE DESPACHA · construir el registro y saltar a un
     * despachador que no tiene a quien llamar deja al binario corriendo
     * codigo de ntdll que va a terminar matandolo igual, pero DESPUES de
     * pisar su pila.  La caja muere mas limpia si muere aqui. */
    if ((e->n_veh == 0 && !e->seh_frames) || !dispatcher) return 0;

    /* La pila: se baja, se alinea a 16, y se dejan el CONTEXT y el
     * EXCEPTION_RECORD.  El orden es el de NT (el CONTEXT mas abajo) y no da
     * igual: el despachador los recibe por rcx/rdx pero el codigo que
     * desenrolla despues espera encontrarlos contiguos y en ese orden. */
    uint64_t sp = in->rsp;
    sp &= ~(uint64_t)0xF;
    sp -= DAVE_CONTEXT_SIZE;
    uint64_t ctx_at = sp;
    sp -= DAVE_EXCREC_SIZE;
    uint64_t rec_at = sp;
    /* Y un hueco de sombra de 32 bytes + alineacion · el despachador es
     * codigo ms_abi y va a escribir ahi sus argumentos. */
    sp -= 0x20;
    sp &= ~(uint64_t)0xF;
    sp -= 8;             /* como si un `call` hubiera empujado el retorno */

    uint8_t rec[DAVE_EXCREC_SIZE];
    memset(rec, 0, sizeof(rec));
    memcpy(rec + 0x00, &code, 4);
    memcpy(rec + 0x10, &addr, 8);
    if (code == DAVE_EXC_ACCESS_VIOLATION) {
        /* ACCESS_VIOLATION lleva DOS parametros: si fue lectura(0),
         * escritura(1) o ejecucion(8), y la direccion.  Un manejador que
         * decide por el tipo de acceso los necesita, y dejarlos en cero le
         * dice «lectura de la direccion 0» siempre. */
        uint32_t np = 2; memcpy(rec + 0x18, &np, 4);
        uint64_t kind = 0; memcpy(rec + 0x20, &kind, 8);
        memcpy(rec + 0x28, &addr, 8);
    }
    if (c->mem.write(c->mem.user, rec_at, rec, sizeof(rec)) != 0) return 0;
    if (put_context(c, ctx_at, in) != 0) return 0;

    /* Y los registros con los que se reanuda · el despachador recibe el
     * registro en rcx y el contexto en rdx, que es la firma de
     * KiUserExceptionDispatcher. */
    *out = *in;
    out->rip = dispatcher;
    out->rcx = rec_at;
    out->rdx = ctx_at;
    out->rsp = sp;

    if (c->prov) {
        dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.subj_pid = c->pid; ev.subj_tid = c->tid;
        ev.nt_id = id_of("NtRaiseException");
        ev.pred = DAVE_PRED_CALL;
        ev.objkind = DAVE_OBJK_ADDRESS;
        ev.object = addr;
        ev.status = code;
        ev.extra = e->n_veh;
        ev.timestamp = c->prov->next_seq;
        dave_prov_emit(c->prov, &ev);
    }
    return 1;
}

int dave_apc_queue(dave_exc_t *e, uint64_t tid, uint64_t routine,
                   uint64_t a1, uint64_t a2, uint64_t a3)
{
    if (!e || !tid || !routine || e->n_apc >= DAVE_APC_MAX) return 0;
    dave_apc_t *s = &e->apc[e->n_apc++];
    s->tid = tid; s->routine = routine;
    s->arg1 = a1; s->arg2 = a2; s->arg3 = a3;
    return 1;
}

int dave_apc_take(dave_exc_t *e, uint64_t tid, dave_apc_t *out)
{
    if (!e || !out) return 0;
    for (uint32_t i = 0; i < e->n_apc; ++i) {
        if (e->apc[i].tid != tid) continue;
        *out = e->apc[i];
        /* FIFO · se cierra el hueco corriendo los de atras.  Cambiarlo por
         * «pongo el ultimo aqui» seria LIFO y mas barato, y rompe al que
         * encola dos APCs contando con el orden: uno que prepara y otro que
         * ejecuta. */
        for (uint32_t j = i; j + 1 < e->n_apc; ++j) e->apc[j] = e->apc[j + 1];
        e->n_apc--;
        return 1;
    }
    return 0;
}

int dave_apc_deliver(dave_io_ctx_t *c, dave_exc_t *e, const dave_apc_t *a,
                     const dave_exc_regs_t *in, uint64_t dispatcher,
                     dave_exc_regs_t *out)
{
    if (!c || !e || !a || !in || !out || !dispatcher) return 0;

    /* El CONTEXT de VUELTA · el APC no reemplaza al hilo, lo interrumpe.  Sin
     * guardarlo no hay a donde volver, y un APC que no vuelve convierte una
     * interrupcion en un secuestro — que es lo que hace un inyector, pero no
     * lo que hace el sistema. */
    uint64_t sp = in->rsp;
    sp &= ~(uint64_t)0xF;
    sp -= DAVE_CONTEXT_SIZE;
    uint64_t ctx_at = sp;
    sp -= 0x20;
    sp &= ~(uint64_t)0xF;
    sp -= 8;
    if (put_context(c, ctx_at, in) != 0) return 0;

    *out = *in;
    out->rip = dispatcher;
    out->rcx = a->routine;
    out->rdx = a->arg1;
    out->r8  = a->arg2;
    out->r9  = a->arg3;
    out->rsp = sp;
    /* El CONTEXT va en el quinto argumento · en la pila, a [rsp+0x20], que es
     * donde el ABI de Windows pone el quinto. */
    if (c->mem.write(c->mem.user, sp + 0x28, &ctx_at, 8) != 0) return 0;
    e->n_apc_delivered++;

    if (c->prov) {
        dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.subj_pid = c->pid; ev.subj_tid = c->tid;
        ev.nt_id = id_of("NtQueueApcThread");
        ev.pred = DAVE_PRED_CALL;
        ev.objkind = DAVE_OBJK_ADDRESS;
        ev.object = a->routine;
        ev.extra = a->tid;
        ev.timestamp = c->prov->next_seq;
        dave_prov_emit(c->prov, &ev);
    }
    return 1;
}

/* NtContinue(Context, TestAlert) · vuelve a donde diga el CONTEXT.
 *
 * Es la otra mitad: sin ella un manejador que decide continuar no tiene como
 * volver, y el despachador se queda sin salida.
 *
 * El contexto viene DEL CLIENTE, asi que se lee y se usa tal cual — incluido
 * el rip.  Eso es lo que hace NT y es lo que permite que un manejador salte a
 * donde quiera, que es justo la tecnica de ofuscacion que hay que poder ver.
 * daVE no lo impide: lo CUENTA. */
static uint32_t nt_continue(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    if (!c->exc || !c->cont_regs) return DAVE_STATUS_NOT_IMPLEMENTED;
    if (get_context(c, args[0], (dave_exc_regs_t *)c->cont_regs) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    ((dave_exc_t *)c->exc)->n_handled++;
    /* La señal para el llamador · el despacho no vuelve por el camino normal
     * de una syscall: hay que REESCRIBIR los registros del hilo. */
    c->continue_requested = 1;
    return DAVE_STATUS_SUCCESS;
}

/* NtRaiseException(Record, Context, FirstChance) · el binario levanta una.
 *
 * `RaiseException` de kernel32 termina aqui, y tambien el despachador cuando
 * ningun manejador quiso la excepcion (con FirstChance en 0, que significa
 * «ya la ofreci a todos»). */
static uint32_t nt_raise_exception(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t code = 0;
    if (c->mem.read(c->mem.user, args[0], &code, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->exc) ((dave_exc_t *)c->exc)->n_raised++;

    /* SEGUNDA OPORTUNIDAD = no hay mas · el proceso muere.  Contestar exito
     * haria que el despachador vuelva y siga ejecutando codigo despues de una
     * excepcion que nadie quiso. */
    if (!DAVE_ARG_BOOL(args[2])) {
        c->exit_requested = 1;
        c->exit_status = code;
        return DAVE_STATUS_SUCCESS;
    }
    return DAVE_STATUS_NOT_IMPLEMENTED;
}

int dave_except_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtContinue",       nt_continue },
        { "NtRaiseException", nt_raise_exception },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
