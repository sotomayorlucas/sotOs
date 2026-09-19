/*
 * daVE · almacen del registro · el porque esta en store.h.
 */
#include "store.h"
#include <string.h>

#define DAVE_REG_STATUS_SUCCESS              0x00000000u
#define DAVE_REG_STATUS_INVALID_PARAMETER    0xC000000Du
#define DAVE_REG_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define DAVE_REG_STATUS_INSUFFICIENT_RESOURCES 0xC000009Au
#define DAVE_REG_STATUS_CANNOT_DELETE        0xC0000121u

static char fold(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

void dave_reg_init(dave_reg_t *r)
{
    if (!r) return;
    memset(r, 0, sizeof(*r));
    r->next_obj_id = 1;
}

int dave_reg_normalize(const char *in, char *out, size_t cap)
{
    if (!in || !out || cap < 2) return -1;
    size_t o = 0;
    int last_sep = 0;
    for (size_t i = 0; in[i]; ++i) {
        char c = in[i];
        if (c == '/') c = '\\';
        if (c == '\\') {
            /* Barras repetidas colapsan · `\Run\\foo` y `\Run\foo` son LA
             * MISMA clave, y tratarlas distinto deja una persistencia
             * escondida detras de una barra de mas.
             *
             * REPETIDAS, no la primera.  La condicion decia ademas `o == 0`
             * y se comia la barra INICIAL, que en NT si significa algo: sin
             * ella `\registry\machine` quedaba en `registry\machine` y
             * ninguna ruta coincidia con la lista de arranque automatico —
             * o sea que la deteccion de persistencia no detectaba nada. */
            if (last_sep) continue;
            last_sep = 1;
        } else {
            last_sep = 0;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = fold(c);
    }
    /* La barra final sobra · `\Run` y `\Run\` son la misma. */
    while (o > 1 && out[o - 1] == '\\') o--;
    out[o] = 0;
    return (int)o;
}

static int slot_of(const dave_reg_t *r, const char *path)
{
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i)
        if (r->k[i].in_use && !strcmp(r->k[i].path, path)) return i;
    return -1;
}

dave_reg_key_t *dave_reg_open(dave_reg_t *r, const char *path)
{
    if (!r || !path) return 0;
    int i = slot_of(r, path);
    return i < 0 ? 0 : &r->k[i];
}

/* El padre de `path` en `out`, o 0 si es una raiz (sin barra interior). */
static int parent_of(const char *path, char *out, size_t cap)
{
    const char *last = 0;
    for (const char *p = path; *p; ++p) if (*p == '\\') last = p;
    if (!last || last == path) return 0;
    size_t n = (size_t)(last - path);
    if (n + 1 > cap) return 0;
    memcpy(out, path, n);
    out[n] = 0;
    return 1;
}

dave_reg_key_t *dave_reg_create(dave_reg_t *r, const char *path, int *created)
{
    if (!r || !path || !*path) return 0;
    if (created) *created = 0;

    int i = slot_of(r, path);
    if (i >= 0) return &r->k[i];

    /* EL PADRE TIENE QUE EXISTIR.  NtCreateKey no crea rutas intermedias, y
     * crearlas «por comodidad» haria que una ruta mal escrita produzca un
     * arbol que nadie pidio — y que el analisis reporte claves que el
     * programa nunca nombro. */
    char par[DAVE_REG_PATH_MAX];
    if (parent_of(path, par, sizeof(par)) && slot_of(r, par) < 0) return 0;

    for (int j = 0; j < DAVE_REG_MAX_KEYS; ++j) {
        if (r->k[j].in_use) continue;
        memset(&r->k[j], 0, sizeof(r->k[j]));
        size_t n = strlen(path);
        if (n + 1 > sizeof(r->k[j].path)) return 0;
        memcpy(r->k[j].path, path, n + 1);
        r->k[j].in_use = 1;
        r->k[j].generation = r->gen[j];
        r->k[j].obj_id = (r->next_obj_id++ << 8) | (uint64_t)r->gen[j];
        r->n_live++;
        if (created) *created = 1;
        return &r->k[j];
    }
    r->n_exhausted++;
    return 0;
}

dave_reg_key_t *dave_reg_by_id(dave_reg_t *r, uint64_t obj_id)
{
    if (!r) return 0;
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i)
        if (r->k[i].in_use && r->k[i].obj_id == obj_id) return &r->k[i];
    return 0;
}

/* ¿Es `child` hija DIRECTA de `path`?  Directa y no descendiente: la
 * enumeracion de NT devuelve un nivel, y devolver nietos haria que un
 * recorrido recursivo los visite dos veces. */
static int is_direct_child(const char *path, const char *child)
{
    size_t n = strlen(path);
    if (strncmp(child, path, n) != 0) return 0;
    if (child[n] != '\\') return 0;
    const char *rest = child + n + 1;
    if (!*rest) return 0;
    for (const char *p = rest; *p; ++p) if (*p == '\\') return 0;
    return 1;
}

int dave_reg_has_children(const dave_reg_t *r, const char *path)
{
    if (!r || !path) return 0;
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i)
        if (r->k[i].in_use && is_direct_child(path, r->k[i].path)) return 1;
    return 0;
}

const dave_reg_key_t *dave_reg_child_at(const dave_reg_t *r, const char *path,
                                        uint32_t index)
{
    if (!r || !path) return 0;
    uint32_t seen = 0;
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i) {
        if (!r->k[i].in_use || !is_direct_child(path, r->k[i].path)) continue;
        if (seen == index) return &r->k[i];
        seen++;
    }
    return 0;
}

uint32_t dave_reg_delete(dave_reg_t *r, const char *path)
{
    if (!r || !path) return DAVE_REG_STATUS_INVALID_PARAMETER;
    int i = slot_of(r, path);
    if (i < 0) return DAVE_REG_STATUS_OBJECT_NAME_NOT_FOUND;
    /* Con hijas NO se borra · NT dice CANNOT_DELETE.  Borrar en cascada
     * haria desaparecer un arbol entero por una llamada que el programa
     * creia acotada a una clave. */
    if (dave_reg_has_children(r, path)) return DAVE_REG_STATUS_CANNOT_DELETE;

    r->gen[i]++;                       /* la ranura se reusa · ver store.h */
    memset(&r->k[i], 0, sizeof(r->k[i]));
    if (r->n_live) r->n_live--;
    return DAVE_REG_STATUS_SUCCESS;
}

static int name_eq(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) if (fold(*a) != fold(*b)) return 0;
    return *a == *b;
}

dave_reg_value_t *dave_reg_value_get(dave_reg_key_t *k, const char *name)
{
    if (!k) return 0;
    const char *n = name ? name : "";
    for (int i = 0; i < DAVE_REG_MAX_VALUES; ++i)
        if (k->v[i].in_use && name_eq(k->v[i].name, n)) return &k->v[i];
    return 0;
}

uint32_t dave_reg_value_set(dave_reg_t *r, dave_reg_key_t *k, const char *name,
                            uint32_t type, const void *data, uint32_t size)
{
    if (!k) return DAVE_REG_STATUS_INVALID_PARAMETER;
    if (size > DAVE_REG_DATA_MAX) return DAVE_REG_STATUS_INSUFFICIENT_RESOURCES;
    const char *n = name ? name : "";
    if (strlen(n) + 1 > DAVE_REG_NAME_MAX) return DAVE_REG_STATUS_INVALID_PARAMETER;

    dave_reg_value_t *v = dave_reg_value_get(k, n);
    if (!v) {
        for (int i = 0; i < DAVE_REG_MAX_VALUES; ++i)
            if (!k->v[i].in_use) { v = &k->v[i]; break; }
        if (!v) return DAVE_REG_STATUS_INSUFFICIENT_RESOURCES;
        memset(v, 0, sizeof(*v));
        v->in_use = 1;
        memcpy(v->name, n, strlen(n) + 1);
        k->n_values++;
    }
    v->type = type;
    v->size = size;
    if (size && data) memcpy(v->data, data, size);
    k->n_writes++;
    /* LA PERSISTENCIA SE CUENTA APARTE · escribir en una clave de arranque
     * automatico no es «una escritura mas»: es, en un solo acto, «esto va a
     * volver a arrancar cuando reinicien». */
    if (r && dave_reg_is_autorun(k->path)) r->n_persistence++;
    return DAVE_REG_STATUS_SUCCESS;
}

uint32_t dave_reg_value_del(dave_reg_key_t *k, const char *name)
{
    dave_reg_value_t *v = dave_reg_value_get(k, name);
    if (!v) return DAVE_REG_STATUS_OBJECT_NAME_NOT_FOUND;
    memset(v, 0, sizeof(*v));
    if (k->n_values) k->n_values--;
    return DAVE_REG_STATUS_SUCCESS;
}

const dave_reg_value_t *dave_reg_value_at(const dave_reg_key_t *k, uint32_t index)
{
    if (!k) return 0;
    uint32_t seen = 0;
    for (int i = 0; i < DAVE_REG_MAX_VALUES; ++i) {
        if (!k->v[i].in_use) continue;
        if (seen == index) return &k->v[i];
        seen++;
    }
    return 0;
}

int dave_reg_is_autorun(const char *path)
{
    if (!path) return 0;
    /* Las rutas llegan NORMALIZADAS (minusculas), asi que se comparan en
     * minusculas.  La lista vive aqui y no repartida por los llamadores: una
     * segunda copia se quedaria sin la entrada que alguien agregue.
     *
     * No es exhaustiva y esta dicho.  Son las que un ransomware commodity
     * usa, que es el criterio global de este arbol. */
    static const char *const AUTORUN[] = {
        "\\registry\\machine\\software\\microsoft\\windows\\currentversion\\run",
        "\\registry\\machine\\software\\microsoft\\windows\\currentversion\\runonce",
        "\\registry\\user\\software\\microsoft\\windows\\currentversion\\run",
        "\\registry\\user\\software\\microsoft\\windows\\currentversion\\runonce",
        "\\registry\\machine\\system\\currentcontrolset\\services",
    };
    for (unsigned i = 0; i < sizeof(AUTORUN) / sizeof(AUTORUN[0]); ++i) {
        size_t n = strlen(AUTORUN[i]);
        if (!strncmp(path, AUTORUN[i], n) && (path[n] == 0 || path[n] == '\\'))
            return 1;
    }
    return 0;
}
