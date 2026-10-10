/*
 * daVE · Nt* de sincronizacion · Hito 2
 *
 * Event, Mutant, Semaphore y los dos Wait.  El estado vive en
 * dave/nt/object.c; esto es la traduccion de argumentos, la comprobacion de
 * derechos y los NTSTATUS.
 *
 * LAS CONSTANTES SALEN DE BINARIOS REALES, NO DE LA MEMORIA
 *
 * `EVENT_TYPE` y `WAIT_TYPE` no estan en las cabeceras publicas de Microsoft
 * que hay en este disco.  En vez de escribirlas de memoria se DECODIFICARON de
 * KernelBase.dll, que es quien las produce:
 *
 *   CreateEventW(attrs, bManualReset, bInitialState, name)   @0x180079af0
 *       test %edx,%edx  ; bManualReset
 *       setne %dil
 *       mov %edi,%r9d   ; r9 = 4o argumento de NtCreateEvent = EventType
 *       xor $0x1,%r9d   ; EventType = !bManualReset
 *     → NotificationEvent (manual) = 0 · SynchronizationEvent (auto) = 1
 *     (y de paso: mov $0x1f0003,%edx · EVENT_ALL_ACCESS, que es lo que
 *      DAVE_EVENT_ALL_ACCESS ya decia)
 *
 *   WaitForMultipleObjectsEx(n, handles, bWaitAll, ms, alertable) @0x180022650
 *       mov 0x38(%rsp),%r15d ; bWaitAll
 *       test %r15d,%r15d
 *       sete %r8b            ; r8 = 3er argumento = WaitType = (bWaitAll == 0)
 *     → WaitAll = 0 · WaitAny = 1
 *
 * Y el timeout, en la misma funcion:
 *       cmp $0xffffffff,%r15d ; INFINITE → puntero NULL
 *       imul $0x2710,%r15,%rcx ; ms * 10000
 *       neg %rcx               ; NEGATIVO = relativo, en unidades de 100 ns
 *
 * Invertir cualquiera de las dos no produce un fallo silencioso —WaitAll y
 * WaitAny se intercambiarian y el programa se colgaria enseguida— pero el
 * diagnostico apuntaria al planificador, no aqui.
 *
 * BLOQUEAR ES DEL BUCLE, NO DE ESTA CAPA
 *
 * Con timeout 0 el wait es un SONDEO y se contesta en el acto.  Cualquier otro
 * caso que no se pueda satisfacer devuelve STATUS_PENDING hacia arriba: el
 * modelo aprobado (§3.4) es el de parks de lucAs —guardar la reply cap y
 * contestar despues— y quien las guarda es el bucle de faults.
 */
#include "object.h"
#include "io.h"
#include "kuser.h"  /* el reloj vive en DOS sitios y avanzan juntos */
#include "../nt_table.h"
#include "except.h"
#include <string.h>

/* Decodificadas de KernelBase.dll · ver la nota de arriba. */
#define DAVE_EVENT_NOTIFICATION   0   /* manual reset */
#define DAVE_EVENT_SYNCHRONIZATION 1  /* auto reset */
#define DAVE_WAIT_ALL             0
#define DAVE_WAIT_ANY             1

/* Las mascaras de acceso viven en handle_table.h · tenerlas aqui tambien era
 * el mismo hecho en dos registros, y el de aqui estaba incompleto. */

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

/* ── OBJECT_ATTRIBUTES → nombre ───────────────────────────────────────────
 *
 * Layout verificado en um/winternl.h:213 y :70.  En x64:
 *   OBJECT_ATTRIBUTES  Length(4) pad(4) RootDirectory(8) ObjectName(8) ...
 *   UNICODE_STRING     Length(2) MaximumLength(2) pad(4) Buffer(8)
 *
 * El nombre es UTF-16.  Aqui se pasa a ASCII porque lo unico que daVE hace hoy
 * con el es COMPARARLO —el Object Manager de verdad es Hito 4— y un nombre con
 * caracteres fuera de ASCII se marca truncado en vez de convertirse a la
 * brava: dos nombres distintos que colapsan al mismo harian que una muestra
 * encuentre un mutex que no es el suyo. */
int dave_nt_read_oa_name(dave_io_ctx_t *c, uint64_t oa, char *out, size_t cap)
{
    out[0] = 0;
    if (!oa) return 0;                      /* sin atributos · anonimo */

    uint64_t us = 0;
    if (c->mem.read(c->mem.user, oa + 16, &us, 8) != 0) return -1;
    if (!us) return 0;                      /* ObjectName NULL · anonimo */

    uint16_t len = 0, maxlen = 0;
    uint64_t buf = 0;
    if (c->mem.read(c->mem.user, us, &len, 2) != 0) return -1;
    if (c->mem.read(c->mem.user, us + 2, &maxlen, 2) != 0) return -1;
    if (c->mem.read(c->mem.user, us + 8, &buf, 8) != 0) return -1;
    if (!buf || len == 0) return 0;

    /* `Length` es en BYTES, no en caracteres · confundirlo lee el doble o la
     * mitad del nombre, y las dos cosas producen un nombre que "casi" coincide. */
    size_t chars = len / 2;
    if (chars >= cap) chars = cap - 1;

    for (size_t i = 0; i < chars; ++i) {
        uint16_t wc = 0;
        if (c->mem.read(c->mem.user, buf + i * 2, &wc, 2) != 0) return -1;
        out[i] = (wc < 0x80) ? (char)wc : '?';
        if (wc >= 0x80) { /* marcado, no convertido a la brava */ }
    }
    out[chars] = 0;
    return (int)chars;
}

/* ── crear / abrir ────────────────────────────────────────────────────────
 *
 * Las dos son AHORA una sola linea cada una.  Lo que habia aqui —leer el
 * nombre, crear, atar el handle, emitir la procedencia— se mudo a
 * `dave/nt/om.c` sin cambiar de forma, y con ello se mudaron las once
 * comprobaciones que NO estaban y que el oraculo mide en cada llamada:
 * el tamaño declarado del OBJECT_ATTRIBUTES, la alineacion del Buffer, la
 * paridad del Length, el RootDirectory, el padre de la ruta.
 *
 * El defecto era estructural, no una omision: cada Nt* con nombre tenia su
 * propio lector, y catorce lectores parciales del mismo formato no suman uno
 * completo.  Mientras estuvieron separados, arreglar NtCreateEvent no
 * arreglaba NtCreateMutant — y los dos fallaban las mismas 102 aserciones. */
uint32_t dave_nt_create_named(dave_io_ctx_t *c, const uint64_t *args,
                              dave_obj_type_t type, const char *ntname,
                              dave_nt_obj_t **out_obj)
{
    return dave_om_create(c, args, type, ntname, out_obj);
}

static uint32_t open_common(dave_io_ctx_t *c, const uint64_t *args,
                            dave_obj_type_t type)
{
    return dave_om_open(c, args, type, NULL);
}

/* Resuelve un handle a su objeto, comprobando tipo y derechos. */
static uint32_t obj_from_handle(dave_io_ctx_t *c, uint64_t raw,
                                dave_obj_type_t type, dave_access_t want,
                                dave_nt_obj_t **out)
{
    dave_handle_t h = (dave_handle_t)raw;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != type) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (want) {
        uint32_t st = dave_ht_check_access(c->ht, h, want);
        if (st != DAVE_STATUS_SUCCESS) return st;
    }
    /* Por obj_id y no por el puntero guardado · si la ranura se reuso, el
     * puntero seguiria siendo valido y apuntaria a OTRO objeto.  La
     * generacion es lo que corta la cadena. */
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) return DAVE_STATUS_INVALID_HANDLE;
    *out = o;
    return DAVE_STATUS_SUCCESS;
}

/* ── eventos ──────────────────────────────────────────────────────────────*/
/* NtCreateEvent(EventHandle, DesiredAccess, ObjectAttributes, EventType,
 *               InitialState) */
static uint32_t nt_create_event(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* El EventType se valida ANTES de crear nada.
     *
     * Lo encontro la suite de Wine (sync.c:77): NT rechaza un tipo que no sea
     * NotificationEvent o SynchronizationEvent con STATUS_INVALID_PARAMETER, y
     * daVE lo ACEPTABA — la comparacion `== NOTIFICATION` convertia cualquier
     * valor raro en «automatico» en silencio.  Un objeto creado con un tipo
     * que el programa no pidio no falla: se comporta distinto. */
    uint32_t etype = DAVE_ARG_U32(args[3]);
    if (etype != DAVE_EVENT_NOTIFICATION && etype != DAVE_EVENT_SYNCHRONIZATION)
        return DAVE_STATUS_INVALID_PARAMETER;

    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_nt_create_named(c, args, DAVE_OBJ_EVENT, "NtCreateEvent", &o);
    if (o && st != DAVE_STATUS_OBJECT_NAME_EXISTS) {
        o->manual_reset = (etype == DAVE_EVENT_NOTIFICATION);
        o->signaled     = DAVE_ARG_BOOL(args[4]);
    }
    return st;
}

static uint32_t nt_open_event(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; dave_io_ctx_t *c = ctx;
  if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
  return open_common(c, args, DAVE_OBJ_EVENT); }

/* El estado anterior se escribe SIEMPRE que el puntero no sea nulo · un
 * programa que lo lee para decidir si el evento ya estaba señalado obtiene
 * basura si no se escribe, y el bug aparece como una condicion de carrera. */
static uint32_t event_op(dave_io_ctx_t *c, const uint64_t *args,
                         uint32_t (*fn)(dave_nt_obj_t *, int32_t *))
{
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_EVENT,
                                  DAVE_EVENT_MODIFY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int32_t prev = 0;
    st = fn(o, &prev);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (args[1] && c->mem.write(c->mem.user, args[1], &prev, sizeof(prev)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_set_event(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)o; return event_op(ctx, a, dave_event_set); }
static uint32_t nt_reset_event(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)o; return event_op(ctx, a, dave_event_reset); }
static uint32_t nt_pulse_event(void *ctx, const uint64_t *a, uint64_t *o)
{ (void)o; return event_op(ctx, a, dave_event_pulse); }

/* NtClearEvent(EventHandle) · es NtResetEvent sin el estado anterior.  Existe
 * aparte en NT porque es mas barata; aqui comparte la implementacion para que
 * no puedan divergir. */
static uint32_t nt_clear_event(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    uint64_t a[2] = { args[0], 0 };
    return event_op(ctx, a, dave_event_reset);
}

/* ── mutants ──────────────────────────────────────────────────────────────*/
/* NtCreateMutant(MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner) */
static uint32_t nt_create_mutant(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_nt_create_named(c, args, DAVE_OBJ_MUTANT, "NtCreateMutant", &o);
    if (o && st != DAVE_STATUS_OBJECT_NAME_EXISTS && DAVE_ARG_BOOL(args[3])) {
        o->owner_tid = c->tid;
        o->recursion = 1;
    }
    return st;
}

static uint32_t nt_open_mutant(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; dave_io_ctx_t *c = ctx;
  if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
  return open_common(c, args, DAVE_OBJ_MUTANT); }

static uint32_t nt_release_mutant(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    /* Soltar NO necesita derechos especiales en NT · solo ser el dueño.
     * Exigir MUTANT_QUERY_STATE haria fallar un unlock legitimo. */
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_MUTANT, 0, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int32_t prev = 0;
    st = dave_mutant_release(o, c->tid, &prev);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (args[1] && c->mem.write(c->mem.user, args[1], &prev, sizeof(prev)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── semaforos ────────────────────────────────────────────────────────────*/
/* NtCreateSemaphore(Handle, DesiredAccess, ObjectAttributes, InitialCount,
 *                   MaximumCount) */
static uint32_t nt_create_semaphore(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    int32_t init = DAVE_ARG_I32(args[3]), max = DAVE_ARG_I32(args[4]);
    /* Se valida ANTES de crear · un semaforo con limite 0 o cuenta inicial
     * mayor que el limite no es un objeto degradado, es un objeto imposible, y
     * crearlo dejaria un estado que ninguna operacion posterior puede arreglar. */
    if (max <= 0 || init < 0 || init > max) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_nt_create_named(c, args, DAVE_OBJ_SEMAPHORE, "NtCreateSemaphore", &o);
    if (o && st != DAVE_STATUS_OBJECT_NAME_EXISTS) { o->count = init; o->limit = max; }
    return st;
}

static uint32_t nt_open_semaphore(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; dave_io_ctx_t *c = ctx;
  if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
  return open_common(c, args, DAVE_OBJ_SEMAPHORE); }

static uint32_t nt_release_semaphore(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_SEMAPHORE,
                                  DAVE_SEMAPHORE_MODIFY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int32_t prev = 0;
    st = dave_semaphore_release(o, DAVE_ARG_I32(args[1]), &prev);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (args[2] && c->mem.write(c->mem.user, args[2], &prev, sizeof(prev)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── los waits ────────────────────────────────────────────────────────────*/

/* El Timeout es un PLARGE_INTEGER · NULL = infinito, NEGATIVO = relativo en
 * unidades de 100 ns, POSITIVO = absoluto.  Decodificado de
 * WaitForMultipleObjectsEx (imul 0x2710 · neg), no supuesto.
 *
 * Devuelve 1 si es un SONDEO (timeout relativo cero). */
static int timeout_is_poll(dave_io_ctx_t *c, uint64_t p, int *ok)
{
    *ok = 1;
    if (!p) return 0;                        /* NULL · infinito */
    int64_t t = 0;
    if (c->mem.read(c->mem.user, p, &t, 8) != 0) { *ok = 0; return 0; }
    return t == 0;
}

/* CUANDO SE ACABA LA ESPERA, en el reloj del modelo.
 *
 * El mismo puntero dice tres cosas: NULL es «para siempre», NEGATIVO es
 * relativo en unidades de 100 ns, y POSITIVO es una fecha absoluta desde el
 * epoch de NT.  Tratar los tres igual es el defecto de siempre —un campo con
 * varios significados— y aqui se paga caro: un timeout relativo leido como
 * absoluto queda en el pasado y la espera vuelve enseguida.
 *
 * Devuelve 0 si la espera es infinita. */
static int wait_deadline(dave_io_ctx_t *c, uint64_t p, uint64_t *out)
{
    *out = 0;
    if (!p) return 0;
    int64_t t = 0;
    if (c->mem.read(c->mem.user, p, &t, 8) != 0) return 0;
    if (t < 0) { *out = c->uptime_100ns + (uint64_t)(-t); return 1; }
    /* Absoluto · el reloj de pared es boot + uptime; lo que falta es la
     * diferencia, y si ya paso, cero. */
    uint64_t now = c->boot_time_100ns + c->uptime_100ns;
    *out = (uint64_t)t > now ? c->uptime_100ns + ((uint64_t)t - now)
                             : c->uptime_100ns;
    return 1;
}

/* El efecto de una espera satisfecha · sale aparte porque lo comparten el
 * camino directo y el DESPERTAR de un park, y si se separaran, el que se
 * separe es el que nadie ejercita. */
static uint32_t wait_satisfied(dave_io_ctx_t *c, dave_nt_obj_t **objs, int n,
                               int wait_all, int idx, int aband, uint16_t nt_id)
{
    dave_wait_acquire(c->objs, objs, n, wait_all, c->tid, idx);
    uint32_t st = dave_wait_status(idx, aband);
    if (c->prov) {
        dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.subj_pid = c->pid; ev.subj_tid = c->tid;
        ev.nt_id = nt_id; ev.pred = DAVE_PRED_CALL;
        ev.objkind = DAVE_OBJK_STO;
        ev.object = objs[wait_all ? 0 : idx]->obj_id;
        ev.status = st; ev.extra = (uint64_t)n;
        ev.timestamp = c->prov->next_seq;
        dave_prov_emit(c->prov, &ev);
    }
    return st;
}

/* ── LOS EVENTOS CON CLAVE · UNA CITA, NO UNA SEÑAL ──────────────────────
 *
 * Es el mecanismo que hay debajo de las secciones criticas de Windows cuando
 * hay contencion, y por eso importa: un programa con dos hilos y un lock pasa
 * por aqui, y sin modelo se queda colgado o —peor— sigue como si el lock
 * fuera suyo.
 *
 * No se «señala» nada.  Dos hilos llegan con la MISMA CLAVE por lados
 * opuestos: uno espera, el otro suelta.  El que llega primero se duerme; el
 * segundo los libera a los dos.  Si los dos llegan por el mismo lado NO se
 * citan — dos esperas con la misma clave se siguen esperando, y casarlas
 * seria inventar una cita que nadie pidio.
 *
 * LA CLAVE TIENE QUE ESTAR ALINEADA.  NT usa el bit de abajo para sus cosas,
 * asi que una clave impar es `INVALID_PARAMETER_1` — y se comprueba ANTES que
 * el handle (el oraculo lo separa en sync.c:247 contra :252: el mismo handle
 * invalido da un codigo u otro segun la clave).
 *
 * EL HANDLE NULO NO ES UN ERROR · es «el evento con clave del sistema», el
 * que usa el propio ntdll cuando no puede reservar uno.  Aqui se materializa
 * como un objeto con nombre, igual que en NT, para que no sea un caso aparte
 * que nadie ejercita. */
#define DAVE_KEYEDEVENT_WAIT  0x0001u
#define DAVE_KEYEDEVENT_WAKE  0x0002u
#define DAVE_STATUS_INVALID_PARAMETER_1 0xC00000EFu

static const char DAVE_KE_GLOBAL[] =
    "\\kernelobjects\\critsecoutofmemoryevent";

static uint32_t ke_object(dave_io_ctx_t *c, uint64_t raw, int release,
                          dave_nt_obj_t **out)
{
    if (!raw) {
        /* El del sistema · se busca por nombre y se crea la primera vez.
         * Crearlo al arrancar tambien valdria, pero entonces existiria en
         * cajas que nunca lo usan y el espacio de nombres mentiria. */
        int existed = 0;
        dave_nt_obj_t *o = dave_objs_create(c->objs, DAVE_OBJ_KEYEDEVENT,
                                            DAVE_KE_GLOBAL, &existed);
        if (!o) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        *out = o;
        return DAVE_STATUS_SUCCESS;
    }
    return obj_from_handle(c, raw, DAVE_OBJ_KEYEDEVENT,
                           release ? DAVE_KEYEDEVENT_WAKE
                                   : DAVE_KEYEDEVENT_WAIT, out);
}

/* Nt{WaitFor,Release}KeyedEvent(Handle, Key, Alertable, Timeout) */
static uint32_t ke_common(dave_io_ctx_t *c, const uint64_t *args, int release)
{
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* LA CLAVE PRIMERO · ver arriba: el oraculo distingue los dos codigos
     * sobre el mismo handle invalido, o sea que el orden es observable. */
    if (args[1] & 1u) return DAVE_STATUS_INVALID_PARAMETER_1;

    dave_nt_obj_t *o = NULL;
    uint32_t st = ke_object(c, args[0], release, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* ¿Ya hay alguien del otro lado con esta clave? */
    if (dave_ke_match(c->objs, o->obj_id, args[1], release)) {
        if (c->prov) {
            dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.subj_pid = c->pid; ev.subj_tid = c->tid;
            ev.nt_id = id_of(release ? "NtReleaseKeyedEvent"
                                     : "NtWaitForKeyedEvent");
            ev.pred = DAVE_PRED_CALL; ev.objkind = DAVE_OBJK_STO;
            ev.object = o->obj_id; ev.status = DAVE_STATUS_SUCCESS;
            ev.extra = args[1];
            ev.timestamp = c->prov->next_seq;
            dave_prov_emit(c->prov, &ev);
        }
        return DAVE_STATUS_SUCCESS;
    }

    /* No hay · un sondeo se rinde en el acto y NO deja cita puesta: dejarla
     * haria que el proximo que suelte se cite con un hilo que ya se fue. */
    int ok = 1;
    if (timeout_is_poll(c, args[3], &ok)) {
        c->objs->n_poll_miss++;
        return DAVE_STATUS_TIMEOUT;
    }
    if (!ok) return DAVE_STATUS_ACCESS_VIOLATION;

    if (!dave_ke_park(c->objs, o->obj_id, c->tid, args[1], release))
        return DAVE_STATUS_INSUFFICIENT_RESOURCES;

    c->park_req.active   = 1;
    c->park_req.n        = 1;
    c->park_req.wait_all = 0;
    c->park_req.nt_id    = id_of(release ? "NtReleaseKeyedEvent"
                                         : "NtWaitForKeyedEvent");
    c->park_req.obj_ids[0] = o->obj_id;
    c->park_req.has_deadline =
        wait_deadline(c, args[3], &c->park_req.deadline);
    return DAVE_STATUS_PENDING;
}

static uint32_t nt_wait_keyed(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return ke_common(ctx, args, 0); }
static uint32_t nt_release_keyed(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)out; return ke_common(ctx, args, 1); }

/* ── REEVALUAR UN PARK ────────────────────────────────────────────────────
 *
 * La caja la llama despues de cada syscall con la descripcion que el modelo
 * dejo cuando el hilo parkeo.  Devuelve 1 si la espera ya se puede
 * satisfacer, y entonces `*out` trae el estado con el que hay que despertar
 * al hilo.
 *
 * `tid` es el del hilo PARKEADO y no el que corre ahora: un mutex se le
 * entrega a quien lo espera, no a quien lo solto.  Usar el actual seria
 * darle el objeto al hilo equivocado, y eso no falla: anda mal. */
int dave_nt_park_ready(dave_io_ctx_t *c, uint64_t tid, int n, int wait_all,
                       const uint64_t *obj_ids, uint16_t nt_id, uint32_t *out)
{
    if (!c || !c->objs || n <= 0 || n > DAVE_NT_WAIT_MAX) return 0;
    (void)dave_timers_tick(c->objs, c->uptime_100ns);
    dave_nt_obj_t *objs[DAVE_NT_WAIT_MAX];
    for (int i = 0; i < n; ++i) {
        objs[i] = dave_objs_by_id(c->objs, obj_ids[i]);
        /* EL OBJETO SE FUE MIENTRAS ESPERABA · no es un exito.  Dejar al hilo
         * parkeado para siempre seria peor todavia: nadie lo va a soltar. */
        if (!objs[i]) { *out = DAVE_STATUS_INVALID_HANDLE; return 1; }
    }
    /* LA CITA VA PRIMERO · un evento con clave esta SIEMPRE señalado para
     * una espera normal, asi que si se mirara `dave_wait_check` antes, todo
     * park sobre uno despertaria en el acto sin haberse encontrado con
     * nadie. */
    if (n == 1 && objs[0]->type == DAVE_OBJ_KEYEDEVENT) {
        if (!dave_ke_take(c->objs, objs[0]->obj_id, tid)) return 0;
        *out = DAVE_STATUS_SUCCESS;
        return 1;
    }
    int idx = 0, aband = 0;
    if (!dave_wait_check(objs, n, wait_all, tid, &idx, &aband)) return 0;
    uint64_t save = c->tid;
    c->tid = tid;
    *out = wait_satisfied(c, objs, n, wait_all, idx, aband, nt_id);
    c->tid = save;
    return 1;
}

static uint32_t do_wait(dave_io_ctx_t *c, dave_nt_obj_t **objs, int n,
                        int wait_all, uint64_t timeout_ptr, uint16_t nt_id)
{
    int ok = 1;
    int poll = timeout_is_poll(c, timeout_ptr, &ok);
    if (!ok) return DAVE_STATUS_ACCESS_VIOLATION;

    (void)dave_timers_tick(c->objs, c->uptime_100ns);
    int idx = 0, aband = 0;
    if (dave_wait_check(objs, n, wait_all, c->tid, &idx, &aband)) {
        /* LA SEGUNDA FASE SOLO CORRE SI LA PRIMERA DIJO QUE SI · ver la nota
         * de object.h sobre por que un WaitAll no puede consumir a medias. */
        return wait_satisfied(c, objs, n, wait_all, idx, aband, nt_id);
    }

    if (poll) {
        /* Un sondeo que no se satisface NO es un error · es informacion, y se
         * cuenta: sondear en bucle es una tecnica de evasion por temporizacion
         * y el grafo tiene que poder verla. */
        c->objs->n_poll_miss++;
        return DAVE_STATUS_TIMEOUT;
    }

    /* SE PARKEA · el modelo describe la espera y la caja para el hilo.
     *
     * Antes se devolvia `STATUS_PENDING` al programa, que es una mentira con
     * forma de codigo de retorno: el programa sigue como si el objeto se
     * hubiera señalado. */
    if (n > (int)(sizeof(c->park_req.obj_ids) / sizeof(c->park_req.obj_ids[0])))
        return DAVE_STATUS_INVALID_PARAMETER;
    c->park_req.active   = 1;
    c->park_req.n        = n;
    c->park_req.wait_all = wait_all;
    c->park_req.nt_id    = nt_id;
    c->park_req.has_deadline =
        wait_deadline(c, timeout_ptr, &c->park_req.deadline);
    /* UNA ESPERA SOBRE UN TIMER ARMADO TIENE PLAZO · el del timer, si llega antes: sin esto, un hilo que espera un timer con INFINITE
     * no tendria nada que lo despierte cuando todos los demas esperan (el planificador solo adelanta el reloj hasta un plazo). */
    for (int i = 0; i < n; ++i)
        if (objs[i]->type == DAVE_OBJ_TIMER && objs[i]->tmr_due &&
            (!c->park_req.has_deadline || objs[i]->tmr_due < c->park_req.deadline)) {
            c->park_req.deadline = objs[i]->tmr_due; c->park_req.has_deadline = 1;
        }
    for (int i = 0; i < n; ++i) c->park_req.obj_ids[i] = objs[i]->obj_id;
    return DAVE_STATUS_PENDING;
}

/* NtWaitForSingleObject(Handle, Alertable, Timeout) */
static uint32_t nt_wait_single(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    /* Esperar necesita SYNCHRONIZE · es el derecho que un handle duplicado
     * con menos permisos pierde, y sin esta comprobacion un handle de solo
     * consulta podria bloquear sobre el objeto. */
    uint32_t st = dave_ht_check_access(c->ht, h, DAVE_SYNCHRONIZE);
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) return DAVE_STATUS_INVALID_HANDLE;

    /* ALERTABLE · aqui es donde un APC encolado se vuelve real.
     *
     * Esa es toda la mecanica: el que inyecta ENCOLA y espera a que la
     * victima se duerma en una espera alertable.  Si daVE ignora la
     * alertabilidad, el APC nunca corre y el patron no se puede observar —
     * que era exactamente el hueco que este contador dejaba anotado.
     *
     * STATUS_USER_APC no es un error: es «tu espera se interrumpio porque
     * habia un APC», y el que llama tiene que reintentar.  Devolver exito
     * haria que siga como si el objeto se hubiera señalado. */
    if (DAVE_ARG_BOOL(args[1]) && c->exc) {
        dave_apc_t a;
        if (dave_apc_take((dave_exc_t *)c->exc, c->tid, &a)) {
            c->pending_apc = a;
            c->apc_pending = 1;
            return DAVE_STATUS_USER_APC;
        }
        c->n_alertable_ignored++;   /* alertable, pero no habia nada */
    } else if (DAVE_ARG_BOOL(args[1])) {
        c->n_alertable_ignored++;
    }

    return do_wait(c, &o, 1, 0, args[2], id_of("NtWaitForSingleObject"));
}

/* NtWaitForMultipleObjects(Count, Handles, WaitType, Alertable, Timeout) */
static uint32_t nt_wait_multiple(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t n = DAVE_ARG_U32(args[0]);
    if (n == 0 || n > DAVE_NT_WAIT_MAX) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t wtype = DAVE_ARG_U32(args[2]);
    if (wtype != DAVE_WAIT_ALL && wtype != DAVE_WAIT_ANY)
        return DAVE_STATUS_INVALID_PARAMETER;

    dave_nt_obj_t *objs[DAVE_NT_WAIT_MAX];
    for (uint32_t i = 0; i < n; ++i) {
        /* Un HANDLE en x64 es del TAMAÑO DE UN PUNTERO · el array del cliente
         * tiene paso de 8, no de 4.  Leerlo de 4 en 4 tomaria la mitad alta
         * del primero como el segundo handle: en una maquina donde los handles
         * son pequeños eso da cero, o sea "handle invalido", y el fallo se
         * diagnostica como un handle mal creado.  daVE los guarda en 32 bits,
         * asi que se lee el ancho del ABI y se trunca aqui, no antes. */
        uint64_t hraw = 0;
        if (c->mem.read(c->mem.user, args[1] + i * 8, &hraw, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        dave_handle_t h = (dave_handle_t)hraw;
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        uint32_t st = dave_ht_check_access(c->ht, h, DAVE_SYNCHRONIZE);
        if (st != DAVE_STATUS_SUCCESS) return st;
        objs[i] = dave_objs_by_id(c->objs, e->obj_id);
        if (!objs[i]) return DAVE_STATUS_INVALID_HANDLE;
    }

    if (DAVE_ARG_BOOL(args[3])) c->n_alertable_ignored++;

    return do_wait(c, objs, (int)n, wtype == DAVE_WAIT_ALL, args[4],
                   id_of("NtWaitForMultipleObjects"));
}

/* NtYieldExecution() · ceder el procesador.  Con el despacho de un solo hilo
 * no hay a quien cederselo, asi que devuelve STATUS_NO_YIELD_PERFORMED, que es
 * lo que NT devuelve cuando no habia otro hilo listo.  NO es un stub: es la
 * respuesta correcta a la situacion real, y el 0 de "se cedio" seria la
 * mentira. */
#define DAVE_STATUS_NO_YIELD_PERFORMED 0x40000024u
static uint32_t nt_yield(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)ctx; (void)args; (void)out; return DAVE_STATUS_NO_YIELD_PERFORMED; }

/* ── las consultas ────────────────────────────────────────────────────────
 * Nt{Query}{Event,Mutant,Semaphore}(Handle, Class, Buffer, Length, ReturnLength)
 *
 * Los tres structs son `*_BASIC_INFORMATION` y NO estan en las cabeceras de
 * este disco · la forma sale de como los USA la suite de Wine, que para esto
 * es una fuente mejor que la memoria de nadie:
 *
 *   EVENT_BASIC_INFORMATION     { EVENT_TYPE EventType; LONG EventState; }
 *   MUTANT_BASIC_INFORMATION    { LONG CurrentCount; BOOLEAN OwnedByCaller;
 *                                 BOOLEAN AbandonedState; }
 *   SEMAPHORE_BASIC_INFORMATION { LONG CurrentCount; LONG MaximumCount; }
 *
 * Se marcan como derivados del oraculo, no verificados contra una cabecera. */
static uint32_t query_common(dave_io_ctx_t *c, const uint64_t *args,
                             dave_obj_type_t type, dave_access_t want,
                             const void *src, uint64_t n)
{
    if (DAVE_ARG_U32(args[1]) != 0) {   /* solo la clase 0 · Basic */
        dave_nt_unmodeled(c, "NtQueryEvent/Mutant/Semaphore", DAVE_ARG_U32(args[1]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
    /* ── `ReturnLength` ES UN `PULONG` · CUATRO BYTES, NO OCHO ───────────
     *
     * daVE escribia ocho, y eso no falla aqui: falla en el LLAMADOR.  El
     * oraculo declara `ULONG len;` en su pila y le pasa `&len`; los cuatro
     * bytes de mas pisan la variable de al lado — que resulto ser el HANDLE
     * del mutant.  El sintoma fue `WaitForSingleObject` devolviendo
     * WAIT_FAILED y las diez aserciones siguientes contestando
     * INVALID_HANDLE sobre un handle que se acababa de usar bien
     * (sync.c:396 pasa, :403 ya no).
     *
     * Es el defecto mas caro de la familia: escribir de mas en memoria
     * ajena no produce un error, produce OTRO programa.
     *
     * Y el largo se comprueba ANTES de escribir el buffer · NT devuelve
     * INFO_LENGTH_MISMATCH y no lo toca (sync.c:384). */
    if (DAVE_ARG_U32(args[3]) < n) {
        if (args[4]) { uint32_t r = (uint32_t)n;
                       c->mem.write(c->mem.user, args[4], &r, 4); }
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    (void)type; (void)want;
    if (c->mem.write(c->mem.user, args[2], src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[4]) {
        uint32_t r = (uint32_t)n;
        if (c->mem.write(c->mem.user, args[4], &r, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_query_event(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_EVENT,
                                  DAVE_EVENT_QUERY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    struct { int32_t type; int32_t state; } info;
    info.type  = o->manual_reset ? DAVE_EVENT_NOTIFICATION : DAVE_EVENT_SYNCHRONIZATION;
    info.state = o->signaled ? 1 : 0;
    return query_common(c, args, DAVE_OBJ_EVENT, 0, &info, sizeof(info));
}

static uint32_t nt_query_mutant(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_MUTANT,
                                  DAVE_MUTANT_QUERY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    struct { int32_t count; uint8_t owned; uint8_t abandoned; uint8_t pad[2]; } info;
    /* `CurrentCount` de un mutant es 1 cuando esta LIBRE y <= 0 cuando lo
     * tiene alguien · es al reves de lo que sugiere el nombre, y ponerlo al
     * derecho haria que un programa crea libre lo que esta tomado. */
    info.count = o->owner_tid ? (int32_t)(1 - o->recursion) : 1;
    info.owned = (uint8_t)(o->owner_tid == c->tid);
    info.abandoned = (uint8_t)(o->abandoned != 0);
    info.pad[0] = info.pad[1] = 0;
    return query_common(c, args, DAVE_OBJ_MUTANT, 0, &info, sizeof(info));
}

static uint32_t nt_query_semaphore(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_SEMAPHORE,
                                  DAVE_SEMAPHORE_QUERY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    struct { int32_t current; int32_t maximum; } info;
    info.current = o->count;
    info.maximum = o->limit;
    return query_common(c, args, DAVE_OBJ_SEMAPHORE, 0, &info, sizeof(info));
}

/* NtTestAlert() · «si hay un APC para mi, entregalo ahora».
 *
 * Es el punto de entrega EXPLICITO, y existe porque un hilo que no espera
 * nada igual quiere darles paso.  Un inyector que conoce a su victima a veces
 * cuenta con el. */
static uint32_t nt_test_alert(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)args; (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c) return DAVE_STATUS_INVALID_PARAMETER;
    if (!c->exc) return DAVE_STATUS_SUCCESS;
    dave_apc_t a;
    if (dave_apc_take((dave_exc_t *)c->exc, c->tid, &a)) {
        c->pending_apc = a;
        c->apc_pending = 1;
    }
    return DAVE_STATUS_SUCCESS;
}

/* ── `NtDelayExecution` · EL RELOJ DE LA CAJA SE ADELANTA, NO SE ESPERA ──
 *
 * Dormir es una de las evasiones mas viejas que hay: la muestra pide diez
 * minutos, el sandbox no puede permitirselos, y cuando el analisis se rinde la
 * muestra ejecuta.  La respuesta clasica —«acelerar el tiempo»— es
 * exactamente lo que daVE hace aqui, y no es un atajo: ES LA POLITICA.
 *
 * El reloj de la caja avanza por el intervalo pedido.  Todo lo que lo
 * consulta —`NtQuerySystemTime`, `KUSER_SHARED_DATA`, `ProcessTimes`,
 * `SystemInterruptInformation`— sale del MISMO campo, asi que la caja no se
 * contradice: una muestra que duerma y despues mida la diferencia la ve, y la
 * ve coherente por los cuatro caminos.
 *
 * Un reloj que NO avanzara seria la contradiccion opuesta y peor: dormir diez
 * minutos y que el reloj no se mueva ni un tick es una huella perfecta.
 *
 * Pasa por el gancho de TIEMPO porque ahi es donde una politica decide cuanto
 * adelantar · comprimir mil segundos en uno es una MENTIRA deliberada y tiene
 * que quedar auditada como tal, no escondida en un `if`.
 *
 * El intervalo NEGATIVO es relativo (unidades de 100 ns) y el positivo es una
 * hora absoluta · confundirlos hace que «duerme un segundo» se lea como «dormi
 * hasta el 1 de enero de 1601», que es dormir nada. */
static uint32_t nt_delay_execution(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* ── ALERTABLE · AQUI ES DONDE UNA APC ENCOLADA SE VUELVE REAL ──────
     *
     * `SleepEx(ms, TRUE)` no es un sueño: es el sitio por donde el programa
     * le da permiso al sistema para correrle una APC.  Es la mitad final de
     * toda E/S superpuesta con APC —el evento avisa que termino, la APC
     * corre en la siguiente espera alertable— y es tambien la mecanica
     * entera de la inyeccion por APC: el que inyecta ENCOLA y espera a que
     * la victima se duerma asi.
     *
     * `STATUS_USER_APC` no es un error: es «tu espera se interrumpio porque
     * habia una APC», y el que llama reintenta.  Devolver exito haria que el
     * programa crea que durmio lo que pidio.  Se mira ANTES de dormir,
     * porque NT entrega la APC en vez de empezar la espera.  */
    if (DAVE_ARG_BOOL(args[0]) && c->exc) {
        dave_apc_t a;
        if (dave_apc_take((dave_exc_t *)c->exc, c->tid, &a)) {
            c->pending_apc = a;
            c->apc_pending = 1;
            return DAVE_STATUS_USER_APC;
        }
        c->n_alertable_ignored++;   /* alertable, pero no habia nada */
    }

    uint64_t rel = 0;
    if (args[1]) {
        int64_t iv = 0;
        if (c->mem.read(c->mem.user, args[1], &iv, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (iv < 0) rel = (uint64_t)(-iv);
        else if ((uint64_t)iv > c->boot_time_100ns + c->uptime_100ns)
            rel = (uint64_t)iv - (c->boot_time_100ns + c->uptime_100ns);
        /* Una hora absoluta YA PASADA no duerme · y no es un error. */
    }
    /* Un intervalo NULO es «cede el procesador» · no duerme, pero tampoco
     * falla, y el reloj igual avanza un tick: dos llamadas seguidas que
     * devuelvan la misma hora son un reloj detenido. */
    c->uptime_100ns += rel ? rel : 1;
    c->n_sleeps++;
    c->slept_100ns += rel;

    /* ── Y LA PAGINA COMPARTIDA SE REESCRIBE ─────────────────────────────
     *
     * `KUSER_SHARED_DATA` lleva una COPIA del reloj, y en Windows la actualiza
     * el nucleo sin que nadie pregunte — por eso `NtQuerySystemTime` puede
     * leerla sin una syscall.  Si el campo del contexto avanza y la pagina no,
     * la caja se contradice a si misma, y esa contradiccion es MAS detectable
     * que cualquiera de las dos respuestas: basta restar una de la otra.
     *
     * Es el mismo argumento que el comentario de `dave_nt_apply_hook`, visto
     * desde el otro lado: no alcanza con mentir bien por un camino. */
    (void)dave_kuser_write(c, DAVE_KUSER_BASE);

    return dave_nt_apply_hook(c, DAVE_HOOK_TIMING, "NtDelayExecution",
                              DAVE_STATUS_SUCCESS, out);
}

/* ── LA RESOLUCION DEL RELOJ · UNA SEÑAL DE ENTORNO, NO UN AJUSTE ────────
 *
 * `NtQueryTimerResolution` dice cada cuanto tic-tac el reloj del sistema, en
 * unidades de 100 ns.  Los tres numeros son FIJOS en una maquina y no se
 * inventan: 156250 (un 64avo de segundo, que es el HPET) es la resolucion
 * MINIMA —la mas gruesa— y 5000 (medio milisegundo) la MAXIMA.  Que el
 * "minimo" sea el numero MAS GRANDE es exactamente el tipo de cosa que hay
 * que leer del oraculo y no deducir (time.c:259).
 *
 * Importa para lo que daVE hace: pedir una resolucion fina es de las primeras
 * cosas que hace un programa que va a medir tiempos —o sea, uno que va a
 * intentar detectar que lo estan observando— y un sistema que conteste
 * cualquier numero se delata con una resta.
 *
 * EL MODELO DE LA PETICION tiene tres estados y no dos.  Cada proceso puede
 * tener UNA peticion viva; `NtSetTimerResolution(x, TRUE, &cur)` la pone o la
 * reemplaza, y `(0, FALSE, &cur)` la retira.  Retirar cuando no hay ninguna
 * NO es un error cualquiera: es `STATUS_TIMER_RESOLUTION_NOT_SET`, y
 * ADEMAS devuelve la resolucion actual (time.c:284-286).  Contestar
 * INVALID_PARAMETER ahi haria que un programa que sondea no sepa en que
 * estado esta. */
#define DAVE_TIMERES_MIN   156250u   /* 1/64 s · la mas GRUESA */
#define DAVE_TIMERES_MAX     5000u   /* 0,5 ms · la mas FINA   */
#define DAVE_STATUS_TIMER_RESOLUTION_NOT_SET 0xC0000245u

static uint32_t nt_query_timer_res(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* LOS TRES PUNTEROS SON OBLIGATORIOS · el oraculo prueba los tres NULL
     * uno por uno y espera ACCESS_VIOLATION en los tres (time.c:245-252).
     * Aceptar un NULL «porque no lo necesito» seria decirle al llamador que
     * pregunto algo que no pregunto. */
    if (!args[0] || !args[1] || !args[2]) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t mn = DAVE_TIMERES_MIN, mx = DAVE_TIMERES_MAX;
    uint32_t cur = c->timer_res_set ? c->timer_res : DAVE_TIMERES_MIN;
    if (c->mem.write(c->mem.user, args[0], &mn, 4) != 0 ||
        c->mem.write(c->mem.user, args[1], &mx, 4) != 0 ||
        c->mem.write(c->mem.user, args[2], &cur, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return dave_nt_apply_hook(c, DAVE_HOOK_TIMING, "NtQueryTimerResolution",
                              DAVE_STATUS_SUCCESS, out);
}

static uint32_t nt_set_timer_res(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* El puntero de salida es obligatorio INCLUSO cuando la peticion no se va
     * a atender · el oraculo lo comprueba con `set` puesto (time.c:269). */
    if (!args[2]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t cur;
    uint32_t st = DAVE_STATUS_SUCCESS;
    if (DAVE_ARG_BOOL(args[1])) {
        uint32_t want = DAVE_ARG_U32(args[0]);
        /* SE RECORTA A LO QUE LA MAQUINA PUEDE · pedir mas fino que el
         * maximo no falla, da el maximo (time.c:290). */
        if (want < DAVE_TIMERES_MAX) want = DAVE_TIMERES_MAX;
        if (want > DAVE_TIMERES_MIN) want = DAVE_TIMERES_MIN;
        c->timer_res = want;
        c->timer_res_set = 1;
        c->n_timer_res_req++;          /* señal · quien mide tiempos lo pide */
        cur = want;
    } else if (c->timer_res_set) {
        c->timer_res_set = 0;
        cur = DAVE_TIMERES_MIN;
    } else {
        cur = DAVE_TIMERES_MIN;
        st = DAVE_STATUS_TIMER_RESOLUTION_NOT_SET;
    }
    if (c->mem.write(c->mem.user, args[2], &cur, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (st != DAVE_STATUS_SUCCESS) return st;
    return dave_nt_apply_hook(c, DAVE_HOOK_TIMING, "NtSetTimerResolution",
                              DAVE_STATUS_SUCCESS, out);
}

/* ── timers ───────────────────────────────────────────────────────────────
 *
 * SetWaitableTimer termina en NtSetTimer, y sin el un timer se creaba pero no se armaba: esperar uno era esperar para siempre.
 * El vencimiento sale del mismo LARGE_INTEGER que un timeout (negativo relativo, positivo absoluto) y vive en el reloj del modelo;
 * el periodo viene en milisegundos.  DIVERGENCIA ANOTADA: la rutina APC del timer no se encola (los que la piden con espera
 * alertable no la ven correr); casi todo uso real espera el handle. */
/* NtSetTimer(TimerHandle, DueTime*, ApcRoutine, ApcContext, ResumeTimer, Period, PreviousState*) */
static uint32_t nt_set_timer(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[1]) return DAVE_STATUS_INVALID_PARAMETER;
    int32_t period = (int32_t)DAVE_ARG_U32(args[5]);
    if (period < 0) return 0xC00000F4u;   /* STATUS_INVALID_PARAMETER_6 */
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_TIMER, DAVE_TIMER_MODIFY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    int64_t t = 0;
    if (c->mem.read(c->mem.user, args[1], &t, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint8_t prev = o->signaled ? 1 : 0;
    if (args[6] && c->mem.write(c->mem.user, args[6], &prev, 1) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint64_t due;
    if (t < 0) due = c->uptime_100ns + (uint64_t)(-t);
    else {
        uint64_t now = c->boot_time_100ns + c->uptime_100ns;
        due = (uint64_t)t > now ? c->uptime_100ns + ((uint64_t)t - now) : c->uptime_100ns;
    }
    o->signaled   = 0;                                  /* armar un timer lo desseñala */
    o->tmr_due    = due ? due : 1;
    o->tmr_period = (uint64_t)period * 10000ull;
    (void)dave_timers_tick(c->objs, c->uptime_100ns);   /* uno ya vencido queda señalado en el acto */
    /* ResumeTimer pide sacar al equipo de la suspension: un escritorio sin soporte lo ignora y lo DICE con un exito informativo */
    return DAVE_ARG_BOOL(args[4]) ? 0x40000025u /* STATUS_TIMER_RESUME_IGNORED */ : DAVE_STATUS_SUCCESS;
}

/* NtCancelTimer(TimerHandle, CurrentState*) */
static uint32_t nt_cancel_timer(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_TIMER, DAVE_TIMER_MODIFY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    (void)dave_timers_tick(c->objs, c->uptime_100ns);
    uint8_t cur = o->signaled ? 1 : 0;
    o->tmr_due = 0; o->tmr_period = 0;                   /* cancelar no cambia el estado: solo lo desarma */
    if (args[1] && c->mem.write(c->mem.user, args[1], &cur, 1) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryTimer(TimerHandle, TimerBasicInformation=0, Buffer, Length, ReturnLength*) · { LARGE_INTEGER RemainingTime; BOOLEAN TimerState } */
static uint32_t nt_query_timer(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = obj_from_handle(c, args[0], DAVE_OBJ_TIMER, DAVE_TIMER_QUERY_STATE, &o);
    if (st != DAVE_STATUS_SUCCESS) return st;
    (void)dave_timers_tick(c->objs, c->uptime_100ns);
    struct { int64_t remaining; uint8_t state; uint8_t pad[7]; } info = { 0, 0, { 0 } };
    info.remaining = o->tmr_due > c->uptime_100ns ? (int64_t)(o->tmr_due - c->uptime_100ns) : 0;
    info.state = o->signaled ? 1 : 0;
    return query_common(c, args, DAVE_OBJ_TIMER, 0, &info, 16);
}

int dave_sync_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtDelayExecution",         nt_delay_execution },
        { "NtCreateEvent",            nt_create_event },
        { "NtOpenEvent",              nt_open_event },
        { "NtSetEvent",               nt_set_event },
        { "NtResetEvent",             nt_reset_event },
        { "NtClearEvent",             nt_clear_event },
        { "NtPulseEvent",             nt_pulse_event },
        { "NtCreateMutant",           nt_create_mutant },
        { "NtOpenMutant",             nt_open_mutant },
        { "NtReleaseMutant",          nt_release_mutant },
        { "NtCreateSemaphore",        nt_create_semaphore },
        { "NtOpenSemaphore",          nt_open_semaphore },
        { "NtReleaseSemaphore",       nt_release_semaphore },
        { "NtQueryTimerResolution",   nt_query_timer_res },
        { "NtSetTimerResolution",     nt_set_timer_res },
        { "NtWaitForKeyedEvent",      nt_wait_keyed },
        { "NtReleaseKeyedEvent",      nt_release_keyed },
        { "NtWaitForSingleObject",    nt_wait_single },
        { "NtWaitForMultipleObjects", nt_wait_multiple },
        { "NtYieldExecution",         nt_yield },
        { "NtTestAlert",              nt_test_alert },
        { "NtQueryEvent",             nt_query_event },
        { "NtQueryMutant",            nt_query_mutant },
        { "NtQuerySemaphore",         nt_query_semaphore },
        { "NtSetTimer",               nt_set_timer },
        { "NtCancelTimer",            nt_cancel_timer },
        { "NtQueryTimer",             nt_query_timer },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
