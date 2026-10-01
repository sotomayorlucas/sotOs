/*
 * daVE · HILOS · Hito 2/3.
 *
 * POR QUE UN HILO NO ES «UN OBJETO MAS»
 *
 * Tres cosas que solo existen porque existen los hilos, y las tres importan
 * para lo que daVE esta hecho de observar:
 *
 *   · EL MUTANT ABANDONADO.  Si el dueño de un mutex muere sin soltarlo, el
 *     siguiente lo consigue con STATUS_ABANDONED_WAIT_0.  El mutex con nombre
 *     es EL patron del ransomware commodity —«¿ya estoy corriendo aqui?»— y
 *     una muestra que encuentra uno abandonado se comporta distinto que una
 *     que lo encuentra libre.  Sin hilos que mueran, daVE no puede producir
 *     esa diferencia y por lo tanto no puede observarla.
 *
 *   · LA INYECCION.  Un hilo cuya direccion de inicio cae FUERA de todo
 *     modulo mapeado no esta ejecutando codigo de nadie: esta ejecutando
 *     codigo que alguien escribio ahi.  Es la firma mas limpia que hay, y es
 *     la razon por la que el hito anterior monto la atribucion
 *     direccion → modulo.  Aqui se cobra.
 *
 *   · ESPERAR UN HILO.  Un hilo esta señalado cuando TERMINO.  Decir que si
 *     mientras corre hace que el que espera siga como si el trabajo estuviera
 *     hecho — un defecto que solo aparece bajo carga.
 *
 * LO QUE EL MODELO HACE Y LO QUE HACE EL RESPALDO
 *
 * Aqui vive la semantica NT: el objeto, el tid, la pila, la suspension, la
 * muerte y sus consecuencias.  Poner un hilo A CORRER es del respaldo
 * (`c->thrback`), igual que las paginas lo son de `vmback`.  Asi la semantica
 * se prueba en el host y sotKernel es la traduccion — que es como este arbol tiene
 * probado todo lo demas.
 */
#include "io.h"
#include "object.h"
#include "../vm/vad.h"
#include "../nt_table.h"
#include "except.h"
#include <string.h>

/* Banderas de NtCreateThreadEx · um/winnt.h y ntddk. */
#define DAVE_THREAD_CREATE_SUSPENDED   0x00000001u

#define DAVE_STATUS_THREAD_IS_TERMINATING 0xC000004Bu
#define DAVE_STATUS_SUSPEND_COUNT_EXCEEDED 0xC000004Au

/* Una pila por hilo · 64 KiB reservados, que es la granularidad y ademas lo
 * que NT usa por defecto cuando no se pide otra cosa. */
#define DAVE_THREAD_STACK_DEFAULT  0x10000ull

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static void thr_prov(dave_io_ctx_t *c, uint8_t pred, const char *nt,
                     uint64_t obj, uint32_t st, uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid; ev.subj_tid = c->tid;
    ev.nt_id = id_of(nt);
    ev.pred = pred;
    ev.objkind = DAVE_OBJK_THREAD;
    ev.object = obj;
    ev.status = st;
    ev.extra = extra;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

/* ¿La direccion cae dentro de algun modulo mapeado?
 *
 * Es la pregunta entera de la deteccion de inyeccion, y esta escrita una vez.
 * La tabla la llena la caja (`c->mod`), la misma que usa
 * MemoryMappedFilenameInformation — un solo registro del hecho. */
static int addr_in_module(const dave_io_ctx_t *c, uint64_t a)
{
    for (uint32_t i = 0; i < c->n_mod; ++i)
        if (a >= c->mod[i].base && a < c->mod[i].base + c->mod[i].size) return 1;
    return 0;
}

static dave_nt_obj_t *thread_of(dave_io_ctx_t *c, uint64_t h, uint32_t *st)
{
    if (h == 0) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    if (h == DAVE_CURRENT_THREAD) {
        /* El hilo propio no tiene objeto hasta que alguien lo nombre · para
         * las operaciones que lo aceptan se resuelve por tid. */
        for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
            dave_nt_obj_t *o = &c->objs->o[i];
            if (o->in_use && o->type == DAVE_OBJ_THREAD &&
                o->thr_tid == c->tid && o->thr_owner_proc_id == c->self_process_id)
            { *st = DAVE_STATUS_SUCCESS; return o; }
        }
        *st = DAVE_STATUS_INVALID_HANDLE;
        return 0;
    }
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    if (e->type != DAVE_OBJ_THREAD) { *st = DAVE_STATUS_OBJECT_TYPE_MISMATCH; return 0; }
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    *st = DAVE_STATUS_SUCCESS;
    return o;
}

/* NtCreateThreadEx(*Thread, Access, OA, Process, Start, Param, Flags,
 *                  ZeroBits, StackSize, MaxStack, AttrList) */
static uint32_t nt_create_thread_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;

    int who = dave_nt_process_self(c, args[3]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) {
        /* UN HILO EN OTRO PROCESO · es la mitad final de la inyeccion
         * clasica (Alloc + Write + CreateThread sobre un proceso ajeno).
         * daVE no tiene modelo de procesos todavia, asi que dice que no y lo
         * CUENTA — decir que si sin crear nada haria que el analisis reporte
         * una inyeccion que no ocurrio. */
        c->n_cross_process++;
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }
    if (!args[0] || !args[4]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* LA PILA.  Sale del mismo modelo de VADs que todo lo demas: un hilo que
     * no tiene pila no arranca, y reservarla por fuera haria que
     * VirtualQuery no la vea — y la pila de un hilo es justo lo que mira
     * quien busca de donde salio una llamada. */
    /* SON DOS NUMEROS, NO UNO · `StackSize` es lo que se COMPROMETE y
     * `MaximumStackSize` lo que se RESERVA.  Quedarse solo con el primero
     * daba un hilo con la pila del tamaño del compromiso: crece dos paginas y
     * se acaba el mundo, justo lo que la reserva estaba ahi para evitar.
     *
     * LOS DEFAULT SALEN DE LA IMAGEN · `SizeOfStackReserve`/`SizeOfStackCommit`
     * del OptionalHeader son lo que el enlazador pidio (el oraculo los compara,
     * virtual.c:1264), y no un numero de la casa.  La reserva se redondea a la
     * GRANULARIDAD de asignacion (64 KiB), que es como NT la alinea. */
    uint64_t commit = args[8];
    uint64_t want   = args[9];
    if (want == 0) want = c->image_stack_reserve;
    if (commit == 0) commit = c->image_stack_commit;
    if (want == 0) want = DAVE_THREAD_STACK_DEFAULT;
    if (commit == 0) commit = 0x1000;
    /* Redondear la reserva · 0x3ff000 pasa a 0x400000, que es lo que NT
     * contesta.  Se redondea ANTES de comparar con el compromiso: el
     * compromiso cabe en la reserva redondeada, no en la pedida. */
    want = (want + DAVE_VM_GRANULARITY - 1) & ~(uint64_t)(DAVE_VM_GRANULARITY - 1);
    if (commit > want) want = commit;
    if (want < 0x1000) want = 0x1000;
    if (commit > want) commit = want;
    commit = (commit + 0xFFF) & ~0xFFFull;

    /* ── LA PILA SE RESERVA Y LUEGO SE COMPROMETE EL FINAL ───────────────
     *
     * Una pila crece HACIA ABAJO: se reserva todo el rango y se compromete
     * solo el final, con una guardia entre la parte comprometida y la
     * reservada.  `test_stack_size` mide exactamente eso — `committed` es
     * `StackBase - StackLimit` y `reserved` es `StackBase -
     * DeallocationStack` — y comprometer la reserva entera (lo que se hacia)
     * hacia que el hilo reportara un commit del tamaño de la reserva, que es
     * un tell.
     *
     * El modelo de VADs ya separa las dos cosas: RESERVE toma espacio de
     * direcciones (protect 0, sin respaldo) y COMMIT le pone paginas.  Aqui se
     * reserva `want` y se compromete `commit` AL FINAL del rango. */
    uint64_t sbase = 0, ssize = want;
    uint32_t st = dave_vm_alloc(c->vm, &sbase, &ssize, args[7],
                                DAVE_MEM_RESERVE, DAVE_PAGE_READWRITE);
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* El final de la reserva · donde vive la parte comprometida. */
    uint64_t cbase = sbase + ssize - commit;
    uint64_t csize = commit;
    st = dave_vm_alloc(c->vm, &cbase, &csize, 0,
                       DAVE_MEM_COMMIT, DAVE_PAGE_READWRITE);
    if (st != DAVE_STATUS_SUCCESS) {
        uint64_t fb = sbase, fs = 0;
        (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE);
        return st;
    }
    /* LA PAGINA DE GUARDIA · justo debajo de lo comprometido, y SOLO si queda
     * reserva para ponerla (commit == reserve no tiene sitio para crecer, y ahi
     * NT no guarda nada: la pila es todo compromiso).
     *
     * Se COMPROMETE en el modelo con PAGE_GUARD, pero NO se mapea en el
     * respaldo: una pagina de guardia existe para DETONAR — tocarla es el fault
     * que le dice al sistema «crece» — y mapearla legible la convertiria en una
     * pagina mas, con el hilo creyendo que tiene mas pila de la que puede usar.
     * El fault de la guardia es el que la compromete de verdad, mas abajo. */
    uint64_t guard = 0;
    if (commit + DAVE_VM_PAGE <= ssize) {
        guard = cbase - DAVE_VM_PAGE;
        uint64_t gsize = DAVE_VM_PAGE;
        st = dave_vm_alloc(c->vm, &guard, &gsize, 0,
                           DAVE_MEM_COMMIT, DAVE_PAGE_READWRITE | DAVE_PAGE_GUARD);
        if (st != DAVE_STATUS_SUCCESS) {
            uint64_t fb = sbase, fs = 0;
            (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE);
            return st;
        }
    }
    if (c->vmback.commit &&
        c->vmback.commit(c->vmback.user, cbase, csize / DAVE_VM_PAGE,
                         (int)dave_nt_backend_prot(c, DAVE_PAGE_READWRITE)) != 0) {
        uint64_t fb = sbase, fs = 0;
        (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE);
        c->n_vm_backend_refused++;
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    }

    dave_nt_obj_t *o = dave_objs_create(c->objs, DAVE_OBJ_THREAD, "", 0);
    if (!o) {
        uint64_t fb = sbase, fs = 0;
        if (c->vmback.decommit)
            c->vmback.decommit(c->vmback.user, cbase, csize / DAVE_VM_PAGE);
        (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE);
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    }
    o->thr_owner_proc_id = c->self_process_id;
    /* LOS TIDS VAN DE CUATRO EN CUATRO · son ids de cliente de NT, y NT los
     * reparte alineados (el oraculo lo comprueba con `!(tid & 3)`).
     *
     * No es cosmetica: `NtOpenThread` REDONDEA HACIA ABAJO el id que recibe,
     * asi que si daVE repartiera tids consecutivos, tres de cada cuatro
     * hilos serian inalcanzables — el redondeo los mandaria al vecino. */
    c->next_tid += DAVE_NT_ID_STRIDE;
    o->thr_tid    = c->next_tid;
    o->thr_start  = args[4];
    o->thr_param  = args[5];
    o->thr_stack  = sbase;
    o->thr_stack_top = sbase + ssize;
    o->thr_stack_limit = cbase;
    o->thr_guard   = guard;
    o->thr_exited = 0;
    o->thr_suspend = (DAVE_ARG_U32(args[6]) & DAVE_THREAD_CREATE_SUSPENDED) ? 1 : 0;

    /* LA SEÑAL.  Aqui se cobra la atribucion del hito anterior: un hilo que
     * arranca fuera de todo modulo mapeado no esta ejecutando codigo de
     * nadie, esta ejecutando codigo que alguien escribio ahi.
     *
     * Se CUENTA y se emite; no se impide.  daVE existe para detonar estas
     * muestras, no para pararlas. */
    if (!addr_in_module(c, o->thr_start)) c->n_thread_outside_module++;

    dave_handle_t h = 0;
    st = dave_ht_create(c->ht, DAVE_OBJ_THREAD, (uint64_t)(uintptr_t)o,
                        o->obj_id, (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* Y AHORA A CORRER · salvo que lo hayan pedido suspendido.  Si el
     * respaldo no puede, el hilo queda CREADO y suspendido en vez de
     * desaparecer: es lo que NT hace cuando no puede planificarlo todavia, y
     * ademas deja el handle valido, que es lo que el programa ya recibio. */
    if (!o->thr_suspend && c->thrback.start) {
        if (c->thrback.start(c->thrback.user, o->thr_tid, o->thr_start,
                             o->thr_param, sbase + ssize) != 0) {
            o->thr_suspend = 1;
            c->n_thread_start_refused++;
        }
    }
    thr_prov(c, DAVE_PRED_CREATE, "NtCreateThreadEx", o->obj_id,
             DAVE_STATUS_SUCCESS, o->thr_start);
    return DAVE_STATUS_SUCCESS;
}

/* Lo que pasa cuando un hilo MUERE · en un solo sitio, porque pasa por dos
 * caminos (NtTerminateThread y el hilo llegando a su final). */
uint32_t dave_thread_died(dave_io_ctx_t *c, dave_nt_obj_t *o, uint32_t status)
{
    if (o->thr_exited) return DAVE_STATUS_SUCCESS;
    o->thr_exited = 1;
    o->thr_exit_status = status;

    /* LOS MUTANTS QUE TENIA SE QUEDAN ABANDONADOS · no libres.  La
     * diferencia es todo el punto: el siguiente que lo tome recibe
     * STATUS_ABANDONED_WAIT_0 y sabe que el estado protegido puede estar a
     * medias.  Soltarlos como si nada haria que el siguiente crea que
     * hereda un estado consistente. */
    int n = dave_objs_abandon_by_tid(c->objs, o->thr_tid);
    if (n) c->n_mutant_abandoned += (uint32_t)n;

    if (c->thrback.stop && !o->thr_is_main)
        c->thrback.stop(c->thrback.user, o->thr_tid);

    /* La pila se devuelve · un hilo que muere y deja 64 KiB puestos es una
     * fuga que crece con cada worker, y el sintoma llega mucho despues. */
    if (o->thr_stack && c->vm) {
        uint64_t fb = o->thr_stack, fs = 0;
        /* Se desmapea TODO lo que pudo estar comprometido — de la base de la
         * reserva al tope — y no solo una region del modelo: la pila es una
         * reserva con un trozo comprometido y otro no, y desmapear solo la
         * parte reservada dejaria el compromiso puesto para siempre. */
        if (c->vmback.decommit && o->thr_stack_top > o->thr_stack)
            c->vmback.decommit(c->vmback.user, o->thr_stack,
                               (o->thr_stack_top - o->thr_stack) / DAVE_VM_PAGE);
        (void)dave_vm_free(c->vm, &fb, &fs, DAVE_MEM_RELEASE);
        o->thr_stack = 0;
    }
    thr_prov(c, DAVE_PRED_DELETE, "NtTerminateThread", o->obj_id, status,
             (uint64_t)n);
    return DAVE_STATUS_SUCCESS;
}

/* NtTerminateThread(Thread, ExitStatus) */
static uint32_t nt_terminate_thread(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = thread_of(c, args[0], &st);
    if (!o) return st;
    return dave_thread_died(c, o, DAVE_ARG_U32(args[1]));
}

/* NtResumeThread(Thread, *PrevCount) */
static uint32_t nt_resume_thread(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = thread_of(c, args[0], &st);
    if (!o) return st;
    if (o->thr_exited) return DAVE_STATUS_THREAD_IS_TERMINATING;

    uint32_t prev = o->thr_suspend;
    if (o->thr_suspend) o->thr_suspend--;
    /* Arranca cuando la cuenta llega a CERO, no en cada resume · dos
     * suspensiones piden dos resumes, y arrancar en el primero hace que el
     * hilo corra mientras alguien todavia lo cree parado. */
    if (prev == 1 && c->thrback.start) {
        if (c->thrback.start(c->thrback.user, o->thr_tid, o->thr_start,
                             o->thr_param, o->thr_stack_top) != 0) {
            o->thr_suspend = 1;
            c->n_thread_start_refused++;
        }
    }
    if (args[1] && c->mem.write(c->mem.user, args[1], &prev, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtSuspendThread(Thread, *PrevCount) */
static uint32_t nt_suspend_thread(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = thread_of(c, args[0], &st);
    if (!o) return st;
    if (o->thr_exited) return DAVE_STATUS_THREAD_IS_TERMINATING;
    if (o->thr_suspend >= 127) return DAVE_STATUS_SUSPEND_COUNT_EXCEEDED;

    uint32_t prev = o->thr_suspend++;
    if (prev == 0 && c->thrback.stop) c->thrback.stop(c->thrback.user, o->thr_tid);
    if (args[1] && c->mem.write(c->mem.user, args[1], &prev, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtOpenThread(*Thread, Access, OA, ClientId) */
static uint32_t nt_open_thread(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0] || !args[3]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* CLIENT_ID · UniqueProcess(8) UniqueThread(8).  Se busca por TID, que es
     * la identidad que NT expone; buscar por indice de ranura ataria el
     * handle a una posicion que se reusa. */
    uint64_t tid = 0;
    if (c->mem.read(c->mem.user, args[3] + 8, &tid, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (!tid) return DAVE_STATUS_INVALID_PARAMETER;
    /* EL ID DE CLIENTE SE REDONDEA HACIA ABAJO.
     *
     * Los ids de cliente de NT son indices en una tabla del kernel y van de
     * cuatro en cuatro; los dos bits bajos no forman parte de la identidad.
     * Por eso `NtOpenThread(GetCurrentThreadId() + 1)` abre EL MISMO hilo, y
     * el oraculo lo comprueba con +1, +2 y +3 (info.c:703).
     *
     * No es una curiosidad: es lo que hace que un id filtrado por un canal
     * que redondea siga sirviendo, y lo que explica la otra mitad de la regla
     * —que todos los ids que NT reporta tengan los dos bits bajos en cero—.
     * Las dos salen del mismo hecho y estaban a medias: daVE reportaba ids
     * alineados y despues no aceptaba los vecinos. */
    tid &= ~(uint64_t)(DAVE_NT_ID_STRIDE - 1);

    dave_nt_obj_t *o = 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        dave_nt_obj_t *q = &c->objs->o[i];
        /* Solo los del proceso propio · buscar en los de otro es exactamente
         * lo que NtOpenThread hace en Windows con los permisos adecuados, y
         * daVE no tiene modelo de procesos todavia: contestar que si seria
         * inventar un proceso ajeno. */
        if (q->in_use && q->type == DAVE_OBJ_THREAD && q->thr_tid == tid &&
            q->thr_owner_proc_id == c->self_process_id)
        { o = q; break; }
    }
    if (!o) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    o->refs++;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_THREAD, (uint64_t)(uintptr_t)o,
                                 o->obj_id, (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[0], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    thr_prov(c, DAVE_PRED_OPEN, "NtOpenThread", o->obj_id, st, tid);
    return DAVE_STATUS_SUCCESS;
}

/* EL PROCESO MUERE · sus hilos mueren con el.
 *
 * Es semantica de NT y ademas hace falta para que el almacen compartido no
 * mienta: los objetos con nombre son de la maquina, los hilos son del
 * proceso.  Arrastra lo mismo que una muerte individual — sobre todo los
 * mutants a ABANDONADO, que es como una muestra se entera de que la copia
 * anterior se murio a medias. */
int dave_threads_reap_process(dave_io_ctx_t *c)
{
    if (!c || !c->objs) return 0;
    int n = 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        dave_nt_obj_t *o = &c->objs->o[i];
        if (!o->in_use || o->type != DAVE_OBJ_THREAD) continue;
        if (o->thr_owner_proc_id != c->self_process_id) continue;
        dave_thread_died(c, o, 0);
        dave_objs_destroy(c->objs, o->obj_id);
        n++;
    }
    return n;
}

/* NtQueueApcThread(Thread, ApcRoutine, ApcContext, Arg1, Arg2)
 *
 * ENCOLA · no ejecuta.  Un APC corre cuando el hilo entra en una espera
 * ALERTABLE, y esa distincion ES el mecanismo: el atacante encola y espera a
 * que la victima se duerma.  Un modelo que lo ejecute al encolarlo contesta
 * «exito» igual y no puede mostrar el patron. */
static uint32_t nt_queue_apc(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[1]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = thread_of(c, args[0], &st);
    if (!o) return st;
    if (o->thr_exited) return DAVE_STATUS_THREAD_IS_TERMINATING;
    if (!c->exc) return DAVE_STATUS_NOT_IMPLEMENTED;

    dave_exc_t *e = (dave_exc_t *)c->exc;
    if (!dave_apc_queue(e, o->thr_tid, args[1], args[2], args[3], args[4]))
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;

    /* LA SEÑAL · una rutina de APC FUERA de todo modulo mapeado es codigo que
     * nadie cargo, igual que un hilo que arranca fuera.  Es la MISMA pregunta
     * y la contesta la MISMA tabla. */
    if (!addr_in_module(c, args[1])) e->n_apc_outside_module++;

    thr_prov(c, DAVE_PRED_CALL, "NtQueueApcThread", o->obj_id,
             DAVE_STATUS_SUCCESS, args[1]);
    return DAVE_STATUS_SUCCESS;
}

/* EL HILO PRINCIPAL TAMBIEN ES UN HILO.
 *
 * Parece obvio y no lo era: los objetos de hilo los creaba NtCreateThreadEx, o
 * sea que el hilo con el que arranca la caja no tenia ninguno.  Consecuencia:
 * `NtCurrentThread` no resolvia a nada, y todo lo que se le pregunta a «este
 * hilo» —su informacion basica, un APC para si mismo, abrirlo por su tid—
 * contestaba INVALID_HANDLE sobre el unico hilo que seguro existe.
 *
 * La llama la caja al arrancar, que es el unico sitio que sabe cuando el hilo
 * principal empieza a existir. */
int dave_thread_register_main(dave_io_ctx_t *c, uint64_t entry, uint64_t stack)
{
    if (!c || !c->objs) return 0;
    dave_nt_obj_t *o = dave_objs_create(c->objs, DAVE_OBJ_THREAD, "", 0);
    if (!o) return 0;
    o->thr_owner_proc_id = c->self_process_id;
    o->thr_tid    = c->tid;
    o->thr_start  = entry;
    o->thr_is_main = 1;
    o->thr_stack  = 0;     /* NO la libera al morir · la pila principal es de
                            * la caja, no del objeto: soltarla aqui la
                            * devolveria dos veces. */
    (void)stack;
    o->thr_exited = 0;
    /* El siguiente tid arranca DESPUES del principal, y alineado · ver el
     * comentario de `thr_tid` en nt_create_thread_ex. */
    if (c->next_tid < c->tid) c->next_tid = c->tid;
    c->next_tid &= ~(uint64_t)(DAVE_NT_ID_STRIDE - 1);
    return 1;
}

int dave_thread_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtQueueApcThread",   nt_queue_apc },
        { "NtCreateThreadEx",   nt_create_thread_ex },
        { "NtTerminateThread",  nt_terminate_thread },
        { "NtResumeThread",     nt_resume_thread },
        { "NtSuspendThread",    nt_suspend_thread },
        { "NtOpenThread",       nt_open_thread },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
