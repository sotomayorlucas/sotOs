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
}

dave_access_t dave_ht_expand_generic(dave_obj_type_t type, dave_access_t m)
{
    if ((m & DAVE_GENERIC_ANY) == 0) return m;   /* nada que expandir */

    dave_access_t out = m & ~DAVE_GENERIC_ANY;

    /* El mapeo generico depende del TIPO · es lo que hace el Object Manager
     * con el GENERIC_MAPPING del tipo.  Guardar el GENERIC_ sin expandir haria
     * que dos handles con la misma mascara significaran cosas distintas segun
     * el tipo, y la comparacion de subconjunto perderia sentido. */
    switch (type) {
        case DAVE_OBJ_FILE:
            if (m & DAVE_GENERIC_READ)
                out |= DAVE_FILE_READ_DATA | DAVE_FILE_READ_ATTRIBUTES
                     | DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE)
                out |= DAVE_FILE_WRITE_DATA | DAVE_FILE_APPEND_DATA
                     | DAVE_FILE_WRITE_ATTRIBUTES | DAVE_READ_CONTROL
                     | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_EXECUTE)
                out |= DAVE_FILE_READ_ATTRIBUTES | DAVE_READ_CONTROL
                     | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_ALL)
                out |= DAVE_STANDARD_RIGHTS_ALL | DAVE_FILE_READ_DATA
                     | DAVE_FILE_WRITE_DATA | DAVE_FILE_APPEND_DATA
                     | DAVE_FILE_READ_ATTRIBUTES | DAVE_FILE_WRITE_ATTRIBUTES;
            break;
        case DAVE_OBJ_EVENT:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_EVENT_QUERY_STATE | DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_EVENT_MODIFY_STATE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_SYNCHRONIZE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_EVENT_ALL_ACCESS;
            break;
        /* Mutant, semaforo y timer CAIAN EN EL `default`, que solo da derechos
         * estandar.  O sea que un handle abierto con GENERIC_ALL no tenia
         * SEMAPHORE_MODIFY_STATE y `NtReleaseSemaphore` devolvia ACCESS_DENIED
         * sobre un handle que en Windows funciona.
         *
         * Lo encontro la suite de Wine (sync.c:515) · ninguna prueba propia lo
         * preguntaba, porque las propias abrian con la mascara exacta.
         * Mascaras verificadas en um/winnt.h:13921-13945. */
        case DAVE_OBJ_MUTANT:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_MUTANT_QUERY_STATE | DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_SYNCHRONIZE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_MUTANT_ALL_ACCESS;
            break;
        case DAVE_OBJ_SEMAPHORE:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_SEMAPHORE_QUERY_STATE | DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_SEMAPHORE_MODIFY_STATE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_SYNCHRONIZE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_SEMAPHORE_ALL_ACCESS;
            break;
        /* Timer, directorio y enlace · el mismo defecto que ya se pago con
         * mutant y semaforo (ver arriba): sin caso propio, un handle abierto
         * con GENERIC_ALL no llevaba el derecho ESPECIFICO del tipo, y la
         * primera operacion sobre el devolvia ACCESS_DENIED sobre algo que en
         * Windows funciona.  Se escriben al crear el tipo, no despues. */
        case DAVE_OBJ_TIMER:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_TIMER_QUERY_STATE | DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_TIMER_MODIFY_STATE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_SYNCHRONIZE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_TIMER_ALL_ACCESS;
            break;
        case DAVE_OBJ_DIRECTORY:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_DIRECTORY_QUERY | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_DIRECTORY_CREATE_OBJECT
                                              | DAVE_DIRECTORY_CREATE_SUBDIRECTORY | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_DIRECTORY_TRAVERSE | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_DIRECTORY_ALL_ACCESS;
            break;
        case DAVE_OBJ_SYMLINK:
            if (m & DAVE_GENERIC_READ)    out |= DAVE_SYMBOLIC_LINK_QUERY | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_WRITE)   out |= DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_EXECUTE) out |= DAVE_SYMBOLIC_LINK_QUERY | DAVE_READ_CONTROL;
            if (m & DAVE_GENERIC_ALL)     out |= DAVE_SYMBOLIC_LINK_ALL_ACCESS;
            break;
        default:
            /* Sin GENERIC_MAPPING conocido para el tipo, GENERIC_ALL da los
             * derechos estandar y nada mas.  Inventar derechos especificos de
             * un tipo que todavia no existe seria darle al binario permisos
             * sobre un objeto cuyo modelo no esta escrito. */
            if (m & DAVE_GENERIC_ALL) out |= DAVE_STANDARD_RIGHTS_ALL;
            if (m & (DAVE_GENERIC_READ | DAVE_GENERIC_EXECUTE))
                out |= DAVE_READ_CONTROL | DAVE_SYNCHRONIZE;
            if (m & DAVE_GENERIC_WRITE) out |= DAVE_READ_CONTROL;
            break;
    }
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
     * atrapo como doble-free.  (OBSD-ε: junk on free.) */
    memset(&t->e[i], 0, sizeof(t->e[i]));
    if (t->n_open > 0) t->n_open--;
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
