/*
 * daVE · tabla de handles · el porque y el contrato estan en handle_table.h.
 * Espejo ejecutable de docs/dave-tla/HandleTable.tla.
 */
#include "handle_table.h"
#include <string.h>

/* ── codificacion del HANDLE ───────────────────────────────────────────────
 *
 * NT deja los dos bits bajos del HANDLE libres para el usuario, asi que los
 * handles reales son multiplos de 4.  Se respeta: un binario que hace
 * `handle | 1` para marcar algo suyo —idioma real, lo usan los que evitan
 * notificaciones de depuracion— seguiria funcionando.
 *
 * El indice 0 NO se usa: el handle 0 es NULL en NT y nunca se asigna.  Por eso
 * el valor es (indice + 1) * 4, y la conversion inversa resta antes de
 * dividir.  Un esquema indice*4 dejaria que la entrada 0 devolviera NULL, que
 * el llamador leeria como "no hay handle" — el mismo error de un contador
 * 0-based en un campo donde el cero ya significa otra cosa, que en lucAs costo
 * el aliasing de todas las descripciones de archivo. */
dave_handle_t dave_ht_index_to_handle(int i) { return (dave_handle_t)((i + 1) * 4); }
static dave_handle_t idx_to_handle(int i) { return dave_ht_index_to_handle(i); }

static int handle_to_idx(dave_handle_t h)
{
    if (h == DAVE_HANDLE_NULL) return -1;
    uint32_t v = (uint32_t)h & ~3u;          /* se ignoran los bits de usuario */
    if (v == 0) return -1;
    uint32_t i = (v / 4u);
    if (i == 0) return -1;
    i -= 1u;
    if (i >= DAVE_HANDLE_MAX) return -1;
    return (int)i;
}

void dave_ht_init(dave_handle_table_t *t)
{
    if (!t) return;
    memset(t, 0, sizeof(*t));
    /* Cada inicializacion es UNA TABLA NUEVA: las ranuras vuelven a la generacion 0, asi que (direccion, handle, generacion) puede repetirse entre dos
     * tablas que ocuparon el mismo sitio.  Quien guarda estado atado a un handle (el listado de un directorio, en file.c) lo ata tambien a esta
     * epoca: sin ella heredaba la posicion de un listado de otra caja. */
    static uint32_t g_epoch;
    t->epoch = ++g_epoch;
}

/* El NOMBRE NT del tipo · vive JUNTO AL ENUM, que es de quien es propiedad.
 *
 * Estaba en dave/nt/object.c, y desde ahi no lo podia usar el mapeo generico
 * —que es de esta capa— sin invertir el orden de las capas.  El resultado era
 * que el mapeo se escribia a mano con un `switch` paralelo al de los nombres:
 * dos tablas indexadas por lo mismo, que es el defecto de siempre. */
const char *dave_obj_type_name(dave_obj_type_t t)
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
    case DAVE_OBJ_DIRECTORY: return "Directory";
    case DAVE_OBJ_SYMLINK:   return "SymbolicLink";
    case DAVE_OBJ_JOB:       return "Job";
    case DAVE_OBJ_COMPLETION:return "IoCompletion";
    case DAVE_OBJ_KEYEDEVENT:return "KeyedEvent";
    /* Un dispositivo se presenta como "File" · es lo que NT dice, y lo dice
     * porque el handle se usa con las mismas Nt* de archivo. */
    case DAVE_OBJ_DEVICE:    return "File";
    case DAVE_OBJ_WINSTA:    return "WindowStation";
    case DAVE_OBJ_DESKTOP:   return "Desktop";
    case DAVE_OBJ_TIMER:     return "Timer";
    case DAVE_OBJ_DEBUG:     return "DebugObject";
    /* NT los presenta como "File" · el tipo del modelo es otro (ver el enum)
     * pero el NOMBRE que ve el programa es el de NT.  El oraculo compara el
     * GENERIC_MAPPING de todo lo que se llame igual, asi que los tres tienen
     * que expandir igual — y lo hacen porque comparten el caso de FILE. */
    case DAVE_OBJ_NAMEDPIPE:
    case DAVE_OBJ_MAILSLOT:
    case DAVE_OBJ_NULLDEV:   return "File";
    case DAVE_OBJ_APC_RESERVE: return "UserApcReserve";
    case DAVE_OBJ_IOC_RESERVE: return "IoCompletionReserve";
    default:                 return "Unknown";
    }
}
/* La fila del GENERIC_MAPPING de un tipo, o NULL · la tabla la genera
 * tools/dave-gen-genmap.py y el nombre es la clave. */
const dave_genmap_t *dave_ht_genmap(dave_obj_type_t type)
{
    const char *n = dave_obj_type_name(type);
    for (size_t i = 0; i < sizeof(DAVE_GENMAP)/sizeof(DAVE_GENMAP[0]); ++i) {
        const char *a = DAVE_GENMAP[i].type, *b = n;
        while (*a && *a == *b) { a++; b++; }
        if (!*a && !*b) return &DAVE_GENMAP[i];
    }
    return 0;
}

dave_access_t dave_ht_expand_generic(dave_obj_type_t type, dave_access_t m)
{
    if ((m & DAVE_GENERIC_ANY) == 0) return m;   /* nada que expandir */

    dave_access_t out = m & ~DAVE_GENERIC_ANY;

    /* EL MAPEO SALE DE LA TABLA GENERADA, no de un `switch`.
     *
     * El `switch` cubria cinco tipos a ojo y mandaba el resto a un `default`
     * que solo daba derechos estandar — o sea que un handle abierto con
     * GENERIC_ALL sobre un timer, un job o un directorio no llevaba NINGUN
     * derecho especifico del tipo, y la primera operacion sobre el devolvia
     * ACCESS_DENIED sobre algo que en Windows funciona.  Ya habia pasado dos
     * veces (mutant y semaforo) y las dos se arreglaron agregando un caso; el
     * tercero es la señal de que el caso no era la forma.
     *
     * Ahora son los veintidos mapeos de Windows, generados, y el oraculo los
     * compara uno por uno (om.c:2365). */
    const dave_genmap_t *g = dave_ht_genmap(type);
    if (!g) {
        /* Un tipo sin fila NO recibe derechos inventados · solo los
         * estandar, y el hecho queda dicho aqui en vez de disfrazado. */
        if (m & DAVE_GENERIC_ALL) out |= DAVE_STANDARD_RIGHTS_ALL;
        if (m & (DAVE_GENERIC_READ | DAVE_GENERIC_EXECUTE))
            out |= DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
        if (m & DAVE_GENERIC_WRITE) out |= DAVE_READ_CONTROL;
        return out;
    }
    if (m & DAVE_GENERIC_READ)    out |= g->r;
    if (m & DAVE_GENERIC_WRITE)   out |= g->w;
    if (m & DAVE_GENERIC_EXECUTE) out |= g->x;
    if (m & DAVE_GENERIC_ALL)     out |= g->all;
    return out;
}

uint32_t dave_ht_create(dave_handle_table_t *t, dave_obj_type_t type,
                        uint64_t cap, uint64_t obj_id, dave_access_t access,
                        uint32_t attrs, dave_handle_t *out)
{
    if (!t || !out) return DAVE_STATUS_INVALID_PARAMETER;
    if (type == DAVE_OBJ_NONE) return DAVE_STATUS_INVALID_PARAMETER;

    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) {
        if (t->e[i].in_use) continue;
        /* La generacion se lee ANTES de limpiar y sube · una ranura reusada
         * nunca repite generacion, que es lo que corta las referencias
         * viejas.  Se guarda aparte porque dave_ht_close cera la entrada
         * entera (junk on free) y si viviera adentro se perderia. */
        uint32_t gen = t->gen[i] + 1u;
        t->gen[i] = gen;

        t->e[i].in_use       = 1;
        t->e[i].type         = type;
        t->e[i].cap          = cap;
        t->e[i].obj_id       = obj_id;
        t->e[i].access       = dave_ht_expand_generic(type, access);
        t->e[i].attrs        = attrs;
        t->e[i].generation   = gen;
        t->e[i].derived_from = DAVE_HANDLE_NULL;
        t->e[i].derived_from_gen = 0;
        t->n_open++;
        *out = idx_to_handle(i);
        return DAVE_STATUS_SUCCESS;
    }
    /* Se CUENTA el agotamiento.  Un recurso que se acaba en silencio se
     * diagnostica como otra cosa rio abajo — en lucAs, quedarse sin fds
     * abortaba una corrida entera y parecia un bug de otro sitio. */
    t->n_exhausted++;
    *out = DAVE_HANDLE_NULL;
    return DAVE_STATUS_INSUFFICIENT_RESOURCES;
}

const dave_handle_entry_t *dave_ht_lookup(const dave_handle_table_t *t,
                                          dave_handle_t h)
{
    if (!t) return NULL;
    int i = handle_to_idx(h);
    if (i < 0) return NULL;
    if (!t->e[i].in_use) return NULL;
    return &t->e[i];
}

uint32_t dave_ht_check_access(const dave_handle_table_t *t, dave_handle_t h,
                              dave_access_t want)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    /* SUBCONJUNTO, no igualdad · ver handle_table.h. */
    if ((e->access & want) != want) return DAVE_STATUS_ACCESS_DENIED;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_ht_close(dave_handle_table_t *t, dave_handle_t h)
{
    if (!t) return DAVE_STATUS_INVALID_PARAMETER;
    int i = handle_to_idx(h);
    if (i < 0 || !t->e[i].in_use) return DAVE_STATUS_INVALID_HANDLE;
    /* OBJ_PROTECT_CLOSE · NT lanza una excepcion si hay depurador y si no
     * devuelve STATUS_HANDLE_NOT_CLOSABLE.  Aca se rechaza; el handle sigue
     * valido, que es lo que el atributo promete. */
    if (t->e[i].attrs & DAVE_OBJ_PROTECT_CLOSE) return DAVE_STATUS_ACCESS_DENIED;

    /* Se borra la entrada ENTERA, no solo in_use · una cap o un obj_id que
     * sobreviven a su handle son exactamente lo que el libro de caps de lucAs
     * atrapo como doble-free.  (OBSD-: junk on free.) */
    memset(&t->e[i], 0, sizeof(t->e[i]));
    if (t->n_open > 0) t->n_open--;
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_ht_set_flags(dave_handle_table_t *t, dave_handle_t h,
                           int inherit, int protect_close)
{
    if (!t) return DAVE_STATUS_INVALID_PARAMETER;
    int i = handle_to_idx(h);
    if (i < 0 || !t->e[i].in_use) return DAVE_STATUS_INVALID_HANDLE;
    t->e[i].attrs = (t->e[i].attrs & ~(DAVE_OBJ_INHERIT | DAVE_OBJ_PROTECT_CLOSE))
                  | (inherit ? DAVE_OBJ_INHERIT : 0)
                  | (protect_close ? DAVE_OBJ_PROTECT_CLOSE : 0);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_ht_duplicate(dave_handle_table_t *src_t, dave_handle_t src,
                           dave_handle_table_t *dst_t, dave_access_t desired,
                           uint32_t options, uint32_t attrs,
                           dave_handle_t *out)
{
    if (!src_t || !dst_t || !out) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *s = dave_ht_lookup(src_t, src);
    if (!s) return DAVE_STATUS_INVALID_HANDLE;

    dave_access_t want;
    if (options & DAVE_DUP_SAME_ACCESS) {
        want = s->access;
    } else {
        want = dave_ht_expand_generic(s->type, desired);
        /* LA REGLA.  Interseccion, nunca union.  Si el binario pidio derechos
         * que el origen no tiene, se recortan y se CUENTA: un proceso que
         * intenta ampliar al duplicar es justo la arista que el grafo de
         * procedencia quiere registrar.  NT tambien recorta, asi que esto no
         * cambia el comportamiento observable — solo lo hace visible. */
        if ((want & ~s->access) != 0) src_t->n_escalation_att++;
        want &= s->access;
    }

    /* El tipo, la cap y el objeto se heredan sin tocar: duplicar da otro
     * NOMBRE para el mismo objeto, no otro objeto. */
    dave_handle_t nh = DAVE_HANDLE_NULL;
    uint32_t st = dave_ht_create(dst_t, s->type, s->cap, s->obj_id,
                                 want, attrs, &nh);
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* create() expande GENERIC_ otra vez · `want` ya esta expandido y
     * recortado, asi que la segunda pasada es identidad.  Se fija el acceso
     * exacto igual, para que no dependa de que expand sea idempotente. */
    {
        int i = handle_to_idx(nh);
        dst_t->e[i].access           = want;
        dst_t->e[i].derived_from     = src;
        dst_t->e[i].derived_from_gen = s->generation;
    }

    if (options & DAVE_DUP_CLOSE_SOURCE) {
        /* Se cierra DESPUES de crear el destino.  Al reves, un fallo al crear
         * dejaria al proceso sin ninguno de los dos handles. */
        (void)dave_ht_close(src_t, src);
    }

    *out = nh;
    return DAVE_STATUS_SUCCESS;
}

/* ── invariantes ───────────────────────────────────────────────────────── */

/* El padre VIVO de `e`, o NULL si se cerro o su ranura se reuso.
 *
 * La comparacion de generacion es lo que impide seguir una referencia a una
 * ranura reciclada · sin ella la cadena puede morderse la cola (lo encontro
 * TLC con una secuencia de cuatro pasos). */
static const dave_handle_entry_t *live_parent(const dave_handle_table_t *t,
                                              const dave_handle_entry_t *e)
{
    if (!e || e->derived_from == DAVE_HANDLE_NULL) return NULL;
    const dave_handle_entry_t *p = dave_ht_lookup(t, e->derived_from);
    if (!p) return NULL;
    if (p->generation != e->derived_from_gen) return NULL;   /* ranura reusada */
    return p;
}

int dave_ht_inv_no_escalation(const dave_handle_table_t *t)
{
    if (!t) return 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) {
        const dave_handle_entry_t *e = &t->e[i];
        if (!e->in_use) continue;
        const dave_handle_entry_t *p = live_parent(t, e);
        if (!p) continue;      /* origen cerrado o ranura reusada · el derecho
                                * quedo fijado al duplicar y no depende de eso */
        if ((e->access & ~p->access) != 0) return 0;
    }
    return 1;
}

int dave_ht_inv_no_escalation_transitive(const dave_handle_table_t *t)
{
    if (!t) return 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) {
        const dave_handle_entry_t *e = &t->e[i];
        if (!e->in_use) continue;
        const dave_handle_entry_t *cur = e;
        /* Cota = tamaño de la tabla · con generaciones no deberia haber
         * ciclos, pero una cota que nunca se alcanza no cuesta nada y una que
         * falta cuelga el supervisor sobre entrada hostil. */
        for (int hop = 0; hop < DAVE_HANDLE_MAX; ++hop) {
            const dave_handle_entry_t *p = live_parent(t, cur);
            if (!p) break;
            if ((e->access & ~p->access) != 0) return 0;
            cur = p;
        }
    }
    return 1;
}

int dave_ht_inv_no_generic(const dave_handle_table_t *t)
{
    if (!t) return 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
        if (t->e[i].in_use && (t->e[i].access & DAVE_GENERIC_ANY) != 0) return 0;
    return 1;
}

int dave_ht_inv_count(const dave_handle_table_t *t)
{
    if (!t) return 0;
    uint32_t n = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) if (t->e[i].in_use) n++;
    return n == t->n_open;
}

uint32_t dave_ht_get_cursor(const dave_handle_table_t *t, dave_handle_t h)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    return e ? e->dir_cursor : 0;
}

void dave_ht_set_cursor(dave_handle_table_t *t, dave_handle_t h, uint32_t v)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    if (!e) return;
    /* El const del lookup es para los llamadores; el cursor es estado del
     * handle y se escribe por el MISMO indice, no por otro camino. */
    ((dave_handle_entry_t *)e)->dir_cursor = v;
}

uint32_t dave_ht_count_obj(const dave_handle_table_t *t, dave_obj_type_t type,
                           uint64_t obj_id)
{
    if (!t) return 0;
    uint32_t n = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
        if (t->e[i].in_use && t->e[i].type == type && t->e[i].obj_id == obj_id)
            n++;
    return n;
}

void dave_ht_set_file_share(dave_handle_table_t *t, dave_handle_t h,
                            uint32_t share)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    if (!e) return;
    ((dave_handle_entry_t *)e)->file_share = share;
}

/* Los tres accesos que el compartir gobierna · el resto de los bits de
 * `DesiredAccess` (leer atributos, SYNCHRONIZE, READ_CONTROL…) no entra en el
 * contrato: NT solo arbitra datos y borrado. */
#define HT_SHARE_READ    0x00000001u   /* FILE_SHARE_READ   */
#define HT_SHARE_WRITE   0x00000002u   /* FILE_SHARE_WRITE  */
#define HT_SHARE_DELETE  0x00000004u   /* FILE_SHARE_DELETE */

/* Que bits de acceso cuentan como «leer», «escribir» y «borrar».  Salen de
 * winnt.h y no de la intuicion: `FILE_EXECUTE` cuenta como LECTURA —ejecutar
 * es leer el archivo— y `FILE_APPEND_DATA` como escritura. */
#define HT_ACC_READ   (0x0001u /*READ_DATA*/ | 0x0020u /*EXECUTE*/)
#define HT_ACC_WRITE  (0x0002u /*WRITE_DATA*/ | 0x0004u /*APPEND_DATA*/)
#define HT_ACC_DELETE (0x00010000u /*DELETE*/)

int dave_ht_share_ok(const dave_handle_table_t *t, dave_obj_type_t type,
                     uint64_t obj_id, uint32_t want, uint32_t share)
{
    if (!t) return 1;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i) {
        const dave_handle_entry_t *e = &t->e[i];
        if (!e->in_use || e->type != type || e->obj_id != obj_id) continue;

        /* LO QUE YO QUIERO, ¿LO COMPARTE EL? */
        if ((want & HT_ACC_READ)   && !(e->file_share & HT_SHARE_READ))   return 0;
        if ((want & HT_ACC_WRITE)  && !(e->file_share & HT_SHARE_WRITE))  return 0;
        if ((want & HT_ACC_DELETE) && !(e->file_share & HT_SHARE_DELETE)) return 0;
        /* Y LO QUE EL QUIERE, ¿LO COMPARTO YO? */
        if ((e->access & HT_ACC_READ)   && !(share & HT_SHARE_READ))   return 0;
        if ((e->access & HT_ACC_WRITE)  && !(share & HT_SHARE_WRITE))  return 0;
        if ((e->access & HT_ACC_DELETE) && !(share & HT_SHARE_DELETE)) return 0;
    }
    return 1;
}

uint64_t dave_ht_get_file_pos(const dave_handle_table_t *t, dave_handle_t h)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    return e ? e->file_pos : 0;
}

void dave_ht_set_file_pos(dave_handle_table_t *t, dave_handle_t h, uint64_t pos)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    if (!e) return;
    ((dave_handle_entry_t *)e)->file_pos = pos;
}

void dave_ht_set_file_mode(dave_handle_table_t *t, dave_handle_t h, uint32_t mode)
{
    const dave_handle_entry_t *e = dave_ht_lookup(t, h);
    if (!e) return;
    ((dave_handle_entry_t *)e)->file_mode = mode;
}
