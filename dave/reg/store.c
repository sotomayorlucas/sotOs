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
#define DAVE_REG_STATUS_NAME_COLLISION       0xC0000035u

static char fold(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

void dave_reg_init(dave_reg_t *r)
{
    if (!r) return;
    memset(r, 0, sizeof(*r));
    r->next_obj_id = 1;
}

int dave_reg_normalize_n(const char *in, size_t in_len, char *out, size_t cap)
{
    if (!in || !out || cap < 2) return -1;
    size_t o = 0;
    int last_sep = 0;
    for (size_t i = 0; i < in_len; ++i) {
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

/* ── LA REDIRECCION DE WoW64 · el porque esta en store.h ──────────────────*/
int dave_reg_wow64(const char *in, size_t in_len, int view32,
                   char *out, size_t cap)
{
    static const char PRE[]  = "\\registry\\machine\\software";
    static const char CLS[]  = "\\registry\\machine\\software\\classes";
    static const char NODE[] = "\\wow6432node";
    const size_t PL0 = sizeof(PRE) - 1, CL = sizeof(CLS) - 1;
    const size_t NL = sizeof(NODE) - 1;
    size_t PL = PL0;

    if (!in || !out || in_len + 1 > cap) return -1;
    if (!view32) goto copy;                 /* vista nativa · nada que hacer */

    /* SOLO bajo `\registry\machine\software` · el resto del registro NO se
     * redirige, y redirigirlo entero seria inventar una vista que Windows no
     * tiene.  `\Registry\User` y `\Registry\Machine\System` son los mismos
     * para los dos anchos. */
    if (in_len < PL || memcmp(in, PRE, PL) != 0) goto copy;
    /* Y el siguiente caracter tiene que ser el final o una barra · si no,
     * `\software-de-otro` entraria por parecerse al prefijo. */
    if (in_len != PL && in[PL] != '\\') goto copy;

    /* `Classes` TIENE SU PROPIO PUNTO DE INSERCION.
     *
     * La vista de 32 bits de `\Software\Classes` es
     * `\Software\Classes\Wow6432Node`, NO `\Software\Wow6432Node\Classes`.
     * En Windows la segunda existe, pero como ENLACE a la primera — y el
     * oraculo las cuenta como la misma clave (reg.c:2006-2011, los mismos
     * `subkeys32` por los tres caminos).
     *
     * Un solo punto de insercion para todo `\Software` partia esa rama en dos
     * arboles distintos, y la mitad de `test_redirection` medias sobre claves
     * que no existian. */
    if (in_len >= CL && memcmp(in, CLS, CL) == 0 &&
        (in_len == CL || in[CL] == '\\'))
        PL = CL;

    /* YA REDIRIGIDA NO SE REDIRIGE OTRA VEZ · un `Wow6432Node\Wow6432Node` no
     * existe, y llegar ahi es el modo tipico de fallar de esta traduccion:
     * aplicarla dos veces sobre la misma ruta.
     *
     * Y NO ALCANZA CON MIRAR JUSTO DESPUES DE `\software`.
     *
     * `\Software\Classes\Wow6432Node` YA ES la vista de 32 bits —Windows la
     * tiene, y `\Software\Wow6432Node\Classes` es un enlace a ella— asi que
     * redirigirla produce `\Software\Wow6432Node\Classes\Wow6432Node`, que
     * no existe en ningun sitio.
     *
     * Costo una corrida entera del oraculo y de la peor manera: reg.c:2000
     * abria esa clave, fallaba con OBJECT_NAME_NOT_FOUND, y el test seguia
     * usando un `SubKeys` que nunca se escribio — basura de pila — como cota
     * de un bucle de enumeracion.  Setecientas setenta mil lineas de
     * «NtEnumerateKey failed» y la maquina muerta por tiempo agotado.  Una
     * clave que falta puede convertirse en un bucle infinito tres llamadas
     * despues.
     *
     * La regla es por COMPONENTE: si `wow6432node` aparece en cualquier nivel,
     * la ruta ya esta en la vista de 32 bits. */
    for (size_t i = PL; i + NL <= in_len; ++i) {
        if (in[i] != '\\') continue;
        if (memcmp(in + i, NODE, NL) != 0) continue;
        if (i + NL == in_len || in[i + NL] == '\\') goto copy;
    }

    if (in_len + NL + 1 > cap) return -1;
    memcpy(out, in, PL);
    memcpy(out + PL, NODE, NL);
    memcpy(out + PL + NL, in + PL, in_len - PL);
    out[in_len + NL] = 0;
    return (int)(in_len + NL);

copy:
    memcpy(out, in, in_len);
    out[in_len] = 0;
    return (int)in_len;
}

int dave_reg_normalize(const char *in, char *out, size_t cap)
{ return in ? dave_reg_normalize_n(in, strlen(in), out, cap) : -1; }

/* LA COMPARACION ES POR LARGO Y `memcmp`, NO POR `strcmp`.
 *
 * Con `strcmp`, `\software\wine` y `\software\wine\0test` son la misma
 * clave — y no falla: la segunda abre la primera, con exito.  Ver el
 * comentario de `path_len` en store.h. */
static int slot_of_n(const dave_reg_t *r, const char *path, size_t len)
{
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i)
        if (r->k[i].in_use && !r->k[i].deleted && r->k[i].path_len == len &&
            !memcmp(r->k[i].path, path, len)) return i;
    return -1;
}

dave_reg_key_t *dave_reg_open_n(dave_reg_t *r, const char *path, size_t len)
{
    if (!r || !path) return 0;
    int i = slot_of_n(r, path, len);
    return i < 0 ? 0 : &r->k[i];
}

dave_reg_key_t *dave_reg_open(dave_reg_t *r, const char *path)
{ return (r && path) ? dave_reg_open_n(r, path, strlen(path)) : 0; }

/* El padre de `path` en `out`, o 0 si es una raiz (sin barra interior).
 * `*out_len` recibe su largo · un padre tambien puede llevar un NUL adentro. */
static int parent_of(const char *path, size_t len, char *out, size_t cap,
                     size_t *out_len)
{
    const char *last = 0;
    for (size_t i = 0; i < len; ++i) if (path[i] == '\\') last = path + i;
    if (!last || last == path) return 0;
    size_t n = (size_t)(last - path);
    if (n + 1 > cap) return 0;
    memcpy(out, path, n);
    out[n] = 0;
    *out_len = n;
    return 1;
}

dave_reg_key_t *dave_reg_create_n(dave_reg_t *r, const char *path, size_t len,
                                  int *created)
{
    if (!r || !path || !len) return 0;
    if (created) *created = 0;

    int i = slot_of_n(r, path, len);
    if (i >= 0) return &r->k[i];

    /* EL PADRE TIENE QUE EXISTIR.  NtCreateKey no crea rutas intermedias, y
     * crearlas «por comodidad» haria que una ruta mal escrita produzca un
     * arbol que nadie pidio — y que el analisis reporte claves que el
     * programa nunca nombro. */
    char par[DAVE_REG_PATH_MAX];
    size_t parn = 0;
    if (parent_of(path, len, par, sizeof(par), &parn) &&
        slot_of_n(r, par, parn) < 0) return 0;

    for (int j = 0; j < DAVE_REG_MAX_KEYS; ++j) {
        if (r->k[j].in_use) continue;
        memset(&r->k[j], 0, sizeof(r->k[j]));
        size_t n = len;
        if (n + 1 > sizeof(r->k[j].path)) return 0;
        memcpy(r->k[j].path, path, n);
        r->k[j].path[n] = 0;       /* util para imprimir · NO para comparar */
        r->k[j].path_len = (uint16_t)n;
        r->k[j].in_use = 1;
        r->k[j].generation = r->gen[j];
        r->k[j].obj_id = (r->next_obj_id++ << 8) | (uint64_t)r->gen[j];
        r->n_live++;
        if (created) *created = 1;
        return &r->k[j];
    }

    /* SIN RANURA LIBRE · reciclar la lapida mas vieja antes de darse por
     * vencido.  Es el mismo trato que dave_fs_store le da a sus archivos
     * borrados (ver el comentario ahi): una clave borrada YA NO ES
     * observable por camino —`slot_of_n` la salta arriba— asi que su
     * ranura es la candidata correcta.  Sin esto, una suite que crea y
     * borra claves de sobra (exactamente lo que hace reg.c ahora que
     * NtDeleteKey deja lapida en vez de liberar de una) agota
     * DAVE_REG_MAX_KEYS a mitad de corrida y todo lo que sigue falla por
     * agotamiento, no por lo que se estaba probando.
     *
     * La de generacion MAS BAJA es la que lleva mas tiempo muerta · reusar
     * la primera que aparezca haria que el almacen se comporte distinto
     * segun el orden de creacion. */
    {
        int best = -1;
        for (int j = 0; j < DAVE_REG_MAX_KEYS; ++j)
            if (r->k[j].in_use && r->k[j].deleted &&
                (best < 0 || r->k[j].generation < r->k[best].generation))
                best = j;
        if (best >= 0) {
            uint32_t g = ++r->gen[best];
            memset(&r->k[best], 0, sizeof(r->k[best]));
            size_t n = len;
            if (n + 1 > sizeof(r->k[best].path)) return 0;
            memcpy(r->k[best].path, path, n);
            r->k[best].path[n] = 0;
            r->k[best].path_len = (uint16_t)n;
            r->k[best].in_use = 1;
            r->k[best].generation = g;
            r->k[best].obj_id = (r->next_obj_id++ << 8) | (uint64_t)g;
            if (r->n_deleted) r->n_deleted--;
            r->n_live++;
            if (created) *created = 1;
            return &r->k[best];
        }
    }

    r->n_exhausted++;
    return 0;
}

dave_reg_key_t *dave_reg_create(dave_reg_t *r, const char *path, int *created)
{ return (r && path) ? dave_reg_create_n(r, path, strlen(path), created) : 0; }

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
static int is_direct_child(const char *path, size_t n,
                           const char *child, size_t cn)
{
    if (cn <= n + 1) return 0;
    if (memcmp(child, path, n) != 0) return 0;
    if (child[n] != '\\') return 0;
    for (size_t i = n + 1; i < cn; ++i) if (child[i] == '\\') return 0;
    return 1;
}

int dave_reg_has_children_n(const dave_reg_t *r, const char *path, size_t len)
{
    if (!r || !path) return 0;
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i)
        if (r->k[i].in_use && !r->k[i].deleted &&
            is_direct_child(path, len, r->k[i].path, r->k[i].path_len))
            return 1;
    return 0;
}

int dave_reg_has_children(const dave_reg_t *r, const char *path)
{ return (r && path) ? dave_reg_has_children_n(r, path, strlen(path)) : 0; }

const dave_reg_key_t *dave_reg_child_at_n(const dave_reg_t *r, const char *path,
                                          size_t len, uint32_t index)
{
    if (!r || !path) return 0;
    uint32_t seen = 0;
    for (int i = 0; i < DAVE_REG_MAX_KEYS; ++i) {
        if (!r->k[i].in_use || r->k[i].deleted ||
            !is_direct_child(path, len, r->k[i].path, r->k[i].path_len))
            continue;
        if (seen == index) return &r->k[i];
        seen++;
    }
    return 0;
}

const dave_reg_key_t *dave_reg_child_at(const dave_reg_t *r, const char *path,
                                        uint32_t index)
{ return (r && path) ? dave_reg_child_at_n(r, path, strlen(path), index) : 0; }

uint32_t dave_reg_delete_key(dave_reg_t *r, dave_reg_key_t *k)
{
    if (!r || !k || !k->in_use) return DAVE_REG_STATUS_INVALID_PARAMETER;
    /* IDEMPOTENTE · borrar una clave YA borrada tiene EXITO en NT real
     * (dlls/ntdll/tests/reg.c, justo despues de la cadena de nueve
     * STATUS_KEY_DELETED sobre el mismo handle).  Sin esto, la ranura ya
     * no es alcanzable por camino y la segunda llamada volveria
     * OBJECT_NAME_NOT_FOUND en vez de EXITO. */
    if (k->deleted) return DAVE_REG_STATUS_SUCCESS;
    /* Con hijas NO se borra · NT dice CANNOT_DELETE.  Borrar en cascada
     * haria desaparecer un arbol entero por una llamada que el programa
     * creia acotada a una clave. */
    if (dave_reg_has_children_n(r, k->path, k->path_len))
        return DAVE_REG_STATUS_CANNOT_DELETE;

    /* LAPIDA, NO LIBERACION · el handle que ya estaba abierto tiene que
     * seguir resolviendo (dave_reg_by_id no mira `deleted`), y cualquier
     * operacion posterior sobre el la manda a contestar STATUS_KEY_DELETED
     * desde dave/nt/reg.c.  Los valores se limpian: una clave borrada no
     * puede seguir contestando lo que tenia. */
    k->deleted = 1;
    k->n_values = 0;
    memset(k->v, 0, sizeof(k->v));
    if (r->n_live) r->n_live--;
    r->n_deleted++;
    return DAVE_REG_STATUS_SUCCESS;
}

uint32_t dave_reg_delete_n(dave_reg_t *r, const char *path, size_t len)
{
    if (!r || !path) return DAVE_REG_STATUS_INVALID_PARAMETER;
    int i = slot_of_n(r, path, len);
    if (i < 0) return DAVE_REG_STATUS_OBJECT_NAME_NOT_FOUND;
    return dave_reg_delete_key(r, &r->k[i]);
}

uint32_t dave_reg_delete(dave_reg_t *r, const char *path)
{
    return (r && path) ? dave_reg_delete_n(r, path, strlen(path))
                       : DAVE_REG_STATUS_INVALID_PARAMETER;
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

int dave_reg_follow_link(dave_reg_t *r, char *path, size_t len, size_t cap)
{
    if (!r || !path) return (int)len;
    for (int round = 0; ; ++round) {
        if (round >= DAVE_REG_LINK_MAX) return -1;
        dave_reg_key_t *k = dave_reg_open_n(r, path, len);
        if (!k || !k->is_link) return (int)len;
        /* Un enlace SIN destino no lleva a ningun lado · el llamador lo ve
         * como «no existe», que es lo que NT contesta.  Devolver el propio
         * enlace haria que se abra la clave equivocada con exito. */
        if (!k->link_len) return -1;
        if (k->link_len > cap) return -1;
        memcpy(path, k->link_target, k->link_len);
        len = k->link_len;
    }
}


uint32_t dave_reg_rename(dave_reg_t *r, dave_reg_key_t *k,
                         const char *leaf, size_t leaf_len)
{
    if (!r || !k || !k->in_use || !leaf || !leaf_len)
        return DAVE_REG_STATUS_INVALID_PARAMETER;

    /* El padre es todo lo que hay hasta la ultima barra · una clave sin
     * barra es una raiz, y una raiz no se renombra. */
    size_t cut = 0;
    for (size_t i = 0; i < k->path_len; ++i)
        if (k->path[i] == '\\') cut = i;
    if (!cut) return DAVE_REG_STATUS_INVALID_PARAMETER;

    char np[DAVE_REG_PATH_MAX];
    if (cut + 1 + leaf_len >= sizeof(np)) return DAVE_REG_STATUS_INVALID_PARAMETER;
    memcpy(np, k->path, cut);
    np[cut] = '\\';
    /* EL NOMBRE SE PLIEGA · el registro no distingue mayusculas, y guardar
     * una clave con una caja que no coincide con la que usa la busqueda la
     * deja invisible para su propio nombre. */
    for (size_t i = 0; i < leaf_len; ++i) {
        char c = leaf[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        np[cut + 1 + i] = c;
    }
    size_t nlen = cut + 1 + leaf_len;

    /* ¿Ya hay alguien con ese nombre? */
    for (uint32_t i = 0; i < DAVE_REG_MAX_KEYS; ++i) {
        const dave_reg_key_t *o = &r->k[i];
        if (!o->in_use || o == k) continue;
        if (o->path_len == nlen && memcmp(o->path, np, nlen) == 0)
            return DAVE_REG_STATUS_NAME_COLLISION;
    }

    /* LA DESCENDENCIA PRIMERO · se recorre con la ruta VIEJA todavia puesta,
     * porque es la que la identifica.  Cambiar la de arriba antes dejaria a
     * las hijas sin prefijo que reconocer. */
    uint16_t old_len = k->path_len;
    char old[DAVE_REG_PATH_MAX];
    memcpy(old, k->path, old_len);

    for (uint32_t i = 0; i < DAVE_REG_MAX_KEYS; ++i) {
        dave_reg_key_t *o = &r->k[i];
        if (!o->in_use || o == k) continue;
        if (o->path_len <= old_len) continue;
        if (memcmp(o->path, old, old_len) != 0) continue;
        if (o->path[old_len] != '\\') continue;      /* vecino, no hija */
        size_t rest = (size_t)o->path_len - old_len;
        if (nlen + rest >= DAVE_REG_PATH_MAX) return DAVE_REG_STATUS_INVALID_PARAMETER;
        char tmp[DAVE_REG_PATH_MAX];
        memcpy(tmp, np, nlen);
        memcpy(tmp + nlen, o->path + old_len, rest);
        memcpy(o->path, tmp, nlen + rest);
        o->path_len = (uint16_t)(nlen + rest);
    }

    memcpy(k->path, np, nlen);
    k->path_len = (uint16_t)nlen;
    if (nlen < DAVE_REG_PATH_MAX) k->path[nlen] = 0;
    return DAVE_REG_STATUS_SUCCESS;
}
