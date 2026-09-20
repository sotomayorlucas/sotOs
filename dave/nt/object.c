/*
 * daVE · objetos NT sincronizables · el porque esta en object.h.
 */
#include "object.h"
#include "../nt_table.h"
#include <string.h>

void dave_objs_init(dave_nt_objstore_t *s)
{
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->next_obj_id = 1;    /* 0 queda reservado para "ningun objeto" */
}

/* El obj_id lleva la ranura Y la generacion, por la misma razon que el handle:
 * una ranura que se reusa no puede resolver a la referencia vieja.  Lo
 * encontro TLC sobre la tabla de handles y la leccion es del mismo tipo. */
static uint64_t pack_id(int slot, uint32_t gen)
{ return ((uint64_t)gen << 32) | (uint64_t)(slot + 1); }
static int id_slot(uint64_t id)  { return (int)((id & 0xFFFFFFFFu)) - 1; }
static uint32_t id_gen(uint64_t id) { return (uint32_t)(id >> 32); }

static int name_eq(const dave_nt_obj_t *o, const char *name)
{
    if (!name || !name[0]) return 0;      /* anonimo no colisiona con nada */
    return o->name[0] && strncmp(o->name, name, DAVE_NT_OBJ_NAME_MAX) == 0;
}

dave_nt_obj_t *dave_objs_open(dave_nt_objstore_t *s, dave_obj_type_t type,
                              const char *name)
{
    if (!s || !name || !name[0]) return NULL;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && s->o[i].type == type && name_eq(&s->o[i], name))
            return &s->o[i];
    return NULL;
}

dave_nt_obj_t *dave_objs_create(dave_nt_objstore_t *s, dave_obj_type_t type,
                                const char *name, int *existed)
{
    if (existed) *existed = 0;
    if (!s) return NULL;

    /* EL PATRON DEL RANSOMWARE.  Crear un objeto con nombre que ya existe no
     * crea otro: devuelve el que hay.  Es como una muestra sabe que ya hay
     * otra copia suya corriendo, y si daVE creara dos objetos distintos la
     * muestra se duplicaria — y el analisis veria un comportamiento que en una
     * maquina real no ocurre. */
    dave_nt_obj_t *have = dave_objs_open(s, type, name);
    if (have) { if (existed) *existed = 1; have->refs++; return have; }

    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        if (s->o[i].in_use) continue;
        uint32_t gen = ++s->gen[i];
        memset(&s->o[i], 0, sizeof(s->o[i]));
        s->o[i].in_use     = 1;
        s->o[i].type       = type;
        s->o[i].generation = gen;
        s->o[i].obj_id     = pack_id(i, gen);
        s->o[i].refs       = 1;
        if (name && name[0]) {
            size_t n = strlen(name);
            if (n >= DAVE_NT_OBJ_NAME_MAX) n = DAVE_NT_OBJ_NAME_MAX - 1;
            memcpy(s->o[i].name, name, n);
            s->o[i].name[n] = 0;
        }
        s->n_live++;
        return &s->o[i];
    }
    /* Se CUENTA el agotamiento · un recurso que se acaba en silencio se
     * diagnostica rio abajo como otra cosa. */
    s->n_exhausted++;
    return NULL;
}

/* Suelta una referencia · destruye al llegar a cero.
 *
 * Un objeto ANONIMO tambien se destruye: nadie puede volver a encontrarlo, asi
 * que dejarlo vivo es solo ocupar ranura hasta agotar el almacen. */
void dave_objs_release(dave_nt_objstore_t *s, uint64_t obj_id)
{
    dave_nt_obj_t *o = dave_objs_by_id(s, obj_id);
    if (!o) return;
    if (o->refs > 1) { o->refs--; return; }
    dave_objs_destroy(s, obj_id);
}

dave_nt_obj_t *dave_objs_by_id(dave_nt_objstore_t *s, uint64_t obj_id)
{
    if (!s || obj_id == 0) return NULL;
    int i = id_slot(obj_id);
    if (i < 0 || i >= DAVE_NT_OBJ_MAX) return NULL;
    if (!s->o[i].in_use) return NULL;
    if (s->o[i].generation != id_gen(obj_id)) return NULL;   /* ranura reusada */
    return &s->o[i];
}

void dave_objs_destroy(dave_nt_objstore_t *s, uint64_t obj_id)
{
    dave_nt_obj_t *o = dave_objs_by_id(s, obj_id);
    if (!o) return;
    /* Se cera ENTERO · una ranura libre no puede llevar el nombre ni la cuenta
     * del objeto anterior, o el proximo `open` por nombre encontraria un
     * fantasma. */
    memset(o, 0, sizeof(*o));
    if (s->n_live) s->n_live--;
}

int dave_obj_signaled_for(const dave_nt_obj_t *o, uint64_t tid)
{
    if (!o || !o->in_use) return 0;
    switch (o->type) {
    case DAVE_OBJ_SEMAPHORE:
        return o->count > 0;                 /* DERIVADO · no hay bandera */
    case DAVE_OBJ_MUTANT:
        /* Libre, o ya es MIO · un lock recursivo no se bloquea contra si
         * mismo, y olvidarlo produce un cuelgue que parece del scheduler. */
        return o->owner_tid == 0 || o->owner_tid == tid;
    case DAVE_OBJ_THREAD:
        /* Un hilo esta señalado cuando TERMINO · antes no.  Al reves —decir
         * que si mientras corre— hace que un `WaitForSingleObject(hilo)`
         * vuelva enseguida y el codigo siga como si el trabajo estuviera
         * hecho, que es un defecto que solo aparece bajo carga. */
        return o->thr_exited != 0;
    case DAVE_OBJ_EVENT:
    default:
        return o->signaled != 0;
    }
}

int dave_wait_check(dave_nt_obj_t *const *objs, int n, int wait_all,
                    uint64_t tid, int *out_index, int *out_abandoned)
{
    if (out_index) *out_index = 0;
    if (out_abandoned) *out_abandoned = 0;
    if (!objs || n <= 0 || n > DAVE_NT_WAIT_MAX) return 0;

    if (!wait_all) {
        for (int i = 0; i < n; ++i) {
            if (!objs[i]) return 0;
            if (dave_obj_signaled_for(objs[i], tid)) {
                if (out_index) *out_index = i;
                if (out_abandoned)
                    *out_abandoned = (objs[i]->type == DAVE_OBJ_MUTANT &&
                                      objs[i]->abandoned);
                return 1;
            }
        }
        return 0;
    }

    /* WaitAll · TODOS o NINGUNO.  Esta comprobacion existe entera y aparte de
     * la adquisicion justamente para que no haya forma de consumir a medias. */
    int aband = 0;
    for (int i = 0; i < n; ++i) {
        if (!objs[i] || !dave_obj_signaled_for(objs[i], tid)) return 0;
        if (objs[i]->type == DAVE_OBJ_MUTANT && objs[i]->abandoned) aband = 1;
    }
    if (out_abandoned) *out_abandoned = aband;
    return 1;
}

/* El efecto de adquirir UN objeto.  Sale aparte para que el bucle de WaitAll y
 * el caso de WaitAny no puedan divergir. */
static void acquire_one(dave_nt_objstore_t *s, dave_nt_obj_t *o, uint64_t tid)
{
    switch (o->type) {
    case DAVE_OBJ_SEMAPHORE:
        if (o->count > 0) o->count--;
        break;
    case DAVE_OBJ_MUTANT:
        if (o->abandoned) { if (s) s->n_abandoned++; o->abandoned = 0; }
        o->owner_tid = tid;
        o->recursion++;
        break;
    case DAVE_OBJ_EVENT:
    default:
        /* Solo el AUTOMATICO se limpia · un evento manual señalado libera a
         * todos los que esperan y se queda señalado.  Limpiarlo igual haria
         * que solo uno despierte, que es un cuelgue con otro nombre. */
        if (!o->manual_reset) o->signaled = 0;
        break;
    }
}

void dave_wait_acquire(dave_nt_objstore_t *s, dave_nt_obj_t *const *objs, int n,
                       int wait_all, uint64_t tid, int index)
{
    if (!objs || n <= 0) return;
    if (!wait_all) {
        if (index >= 0 && index < n && objs[index]) acquire_one(s, objs[index], tid);
        return;
    }
    for (int i = 0; i < n; ++i)
        if (objs[i]) acquire_one(s, objs[i], tid);
}

uint32_t dave_wait_status(int index, int abandoned)
{
    uint32_t base = abandoned ? DAVE_STATUS_ABANDONED_WAIT_0 : DAVE_STATUS_WAIT_0;
    return base + (uint32_t)index;
}

uint32_t dave_event_set(dave_nt_obj_t *o, int32_t *prev)
{
    if (!o || !o->in_use || o->type != DAVE_OBJ_EVENT)
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (prev) *prev = o->signaled;
    o->signaled = 1;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_event_reset(dave_nt_obj_t *o, int32_t *prev)
{
    if (!o || !o->in_use || o->type != DAVE_OBJ_EVENT)
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (prev) *prev = o->signaled;
    o->signaled = 0;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_event_pulse(dave_nt_obj_t *o, int32_t *prev)
{
    if (!o || !o->in_use || o->type != DAVE_OBJ_EVENT)
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (prev) *prev = o->signaled;
    /* Señalar y volver atras.  Sin nadie esperando NO deja rastro en el
     * estado, y eso es lo correcto: es la semantica de NT, y la razon
     * documentada por la que PulseEvent es inseguro. */
    o->signaled = 0;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_semaphore_release(dave_nt_obj_t *o, int32_t n, int32_t *prev)
{
    if (!o || !o->in_use || o->type != DAVE_OBJ_SEMAPHORE)
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    if (n <= 0) return DAVE_STATUS_INVALID_PARAMETER;
    if (prev) *prev = o->count;
    /* Pasarse del limite NO suma nada.  Sumar "hasta el tope" y devolver exito
     * haria que el programa crea que libero N recursos cuando libero menos, y
     * el desajuste aparece mucho despues como un interbloqueo. */
    if (o->count > o->limit - n) return DAVE_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    o->count += n;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_mutant_release(dave_nt_obj_t *o, uint64_t tid, int32_t *prev)
{
    if (!o || !o->in_use || o->type != DAVE_OBJ_MUTANT)
        return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    /* Solo el dueño.  Dejar que otro lo suelte convertiria el mutex en un
     * semaforo binario sin dueño, y el estado que protege dejaria de estarlo
     * sin que nadie lo note. */
    if (o->owner_tid != tid) return DAVE_STATUS_MUTANT_NOT_OWNED;
    if (prev) *prev = o->recursion;
    if (--o->recursion <= 0) { o->recursion = 0; o->owner_tid = 0; }
    return DAVE_STATUS_SUCCESS;
}

int dave_objs_abandon_by_tid(dave_nt_objstore_t *s, uint64_t tid)
{
    if (!s || tid == 0) return 0;
    int n = 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        dave_nt_obj_t *o = &s->o[i];
        if (!o->in_use || o->type != DAVE_OBJ_MUTANT) continue;
        if (o->owner_tid != tid) continue;
        o->owner_tid = 0;
        o->recursion = 0;
        o->abandoned = 1;
        n++;
    }
    return n;
}


/* ── NtQueryObject · «que es este handle» ─────────────────────────────────
 *
 * Es la llamada con la que se ENUMERA lo que un proceso tiene abierto, y por
 * eso importa para el goal: un analista —y una muestra— la usan para lo
 * mismo.  Combinada con SystemHandleInformation da el mapa completo.
 *
 * Dos clases:
 *   1 ObjectNameInformation · una UNICODE_STRING seguida de su texto.  Un
 *     objeto ANONIMO devuelve una cadena VACIA con exito, no un error: «no
 *     tiene nombre» es una respuesta.
 *   2 ObjectTypeInformation · empieza igual, con el nombre del TIPO.
 */
#define DAVE_OBJQ_NAME 1u
#define DAVE_OBJQ_TYPE 2u

static const char *dave_obj_type_name(dave_obj_type_t t)
{
    /* Los nombres son los que NT usa · un programa que compara con "Event"
     * tiene que ver "Event".  La tabla esta aqui, en un solo sitio. */
    switch (t) {
    case DAVE_OBJ_FILE:      return "File";
    case DAVE_OBJ_EVENT:     return "Event";
    case DAVE_OBJ_MUTANT:    return "Mutant";
    case DAVE_OBJ_SEMAPHORE: return "Semaphore";
    case DAVE_OBJ_SECTION:   return "Section";
    case DAVE_OBJ_KEY:       return "Key";
    case DAVE_OBJ_PROCESS:   return "Process";
    case DAVE_OBJ_THREAD:    return "Thread";
    case DAVE_OBJ_TOKEN:     return "Token";
    default:                 return "Unknown";
    }
}

static uint32_t nt_query_object(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;

    uint32_t cls = DAVE_ARG_U32(args[1]);
    if (cls == DAVE_OBJQ_TYPE) {
        return dave_nt_put_unicode_string(c, args[2], args[3], args[4],
                                          dave_obj_type_name(e->type), 4);
    }
    if (cls != DAVE_OBJQ_NAME) {
        c->n_info_unmodeled++;
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }

    /* El nombre sale del OBJETO, no del handle · dos handles al mismo objeto
     * dan el mismo nombre, que es justo lo que esta llamada sirve para
     * descubrir. */
    const char *name = "";
    if (c->objs) {
        dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
        if (o) name = o->name;
    }
    return dave_nt_put_unicode_string(c, args[2], args[3], args[4], name, 4);
}

int dave_object_register(void)
{
    uint16_t id = dave_nt_by_name("NtQueryObject")
                ? dave_nt_by_name("NtQueryObject")->id : DAVE_NT_ID_NONE;
    if (id == DAVE_NT_ID_NONE) return 0;
    return dave_nt_register(id, nt_query_object) ? 1 : 0;
}
