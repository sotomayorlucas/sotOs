/*
 * daVE · almacen de archivos · el porque esta en store.h.
 */
#include "store.h"
#include <string.h>

static uint64_t pack_id(int slot, uint32_t gen)
{ return ((uint64_t)gen << 32) | (uint64_t)(slot + 1); }
static int id_slot(uint64_t id) { return (int)(id & 0xFFFFFFFFu) - 1; }
static uint32_t id_gen(uint64_t id) { return (uint32_t)(id >> 32); }

void dave_fs_init(dave_fs_t *s)
{ if (s) memset(s, 0, sizeof(*s)); }

void dave_fs_basename(const char *path, char *out, size_t cap)
{
    out[0] = 0;
    if (!path) return;
    const char *p = path, *last = path;
    for (; *p; ++p)
        if (*p == '\\' || *p == '/') last = p + 1;
    size_t n = strlen(last);
    if (n >= cap) n = cap - 1;
    memcpy(out, last, n);
    out[n] = 0;
}

/* ── UN NOMBRE DE ARCHIVO NO DISTINGUE MAYUSCULAS ────────────────────────
 *
 * NTFS conserva la forma con la que se creo el archivo y compara sin
 * distinguir.  daVE comparaba byte a byte, asi que `Documento.txt` y
 * `documento.txt` eran DOS archivos.
 *
 * Es el mismo defecto que ya se pago en el espacio de nombres de objetos, en
 * el otro almacen, y aqui tiene el mismo filo: una muestra que escribe
 * `Documento.txt` donde ya hay un `documento.txt` SOBREESCRIBE en Windows y
 * en daVE creaba uno nuevo — el original quedaba intacto y el analisis
 * informaba un archivo cifrado de menos.
 *
 * Se pliega para COMPARAR y no para guardar · el nombre que se devuelve es el
 * que puso quien lo creo. */
static int fs_name_eq(const char *a, const char *b)
{
    for (size_t i = 0; i < DAVE_FS_NAME_MAX; ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        if (!x) return 1;
    }
    return 1;
}

dave_fs_file_t *dave_fs_open(dave_fs_t *s, const char *name)
{
    if (!s || !name || !name[0]) return NULL;
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i)
        if (s->f[i].in_use && !s->f[i].deleted &&
            fs_name_eq(s->f[i].name, name))
            return &s->f[i];
    /* ── Y DESPUES LOS ALIAS · un enlace duro es OTRO NOMBRE, no otro
     * archivo.  Se buscan SEGUNDO a proposito: el nombre propio de un archivo
     * gana sobre un alias que apunte a otro, porque el alias se crea cuando
     * el nombre esta libre y el propio no puede estarlo. */
    for (uint32_t i = 0; i < s->n_alias; ++i)
        if (fs_name_eq(s->alias[i].name, name)) {
            dave_fs_file_t *f = dave_fs_by_id(s, s->alias[i].obj_id);
            if (f && !f->deleted) return f;
        }
    return NULL;
}

int dave_fs_link(dave_fs_t *s, dave_fs_file_t *f, const char *newname)
{
    if (!s || !f || f->deleted || !newname || !newname[0]) return 0;
    if (dave_fs_open(s, newname)) return 0;          /* ya esta tomado */
    if (s->n_alias >= DAVE_FS_MAX_ALIAS) return 0;
    size_t n = strlen(newname);
    if (n >= DAVE_FS_NAME_MAX) return 0;
    memcpy(s->alias[s->n_alias].name, newname, n);
    s->alias[s->n_alias].name[n] = 0;
    s->alias[s->n_alias].obj_id = f->obj_id;
    s->n_alias++;
    return 1;
}

uint32_t dave_fs_links(const dave_fs_t *s, const dave_fs_file_t *f)
{
    if (!s || !f) return 1;
    uint32_t n = 1;
    for (uint32_t i = 0; i < s->n_alias; ++i)
        if (s->alias[i].obj_id == f->obj_id) n++;
    return n;
}

dave_fs_file_t *dave_fs_create(dave_fs_t *s, const char *name, int *existed)
{
    if (existed) *existed = 0;
    if (!s || !name || !name[0]) return NULL;

    dave_fs_file_t *have = dave_fs_open(s, name);
    if (have) { if (existed) *existed = 1; return have; }

    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        if (s->f[i].in_use) continue;
        uint32_t g = ++s->gen[i];
        memset(&s->f[i], 0, sizeof(s->f[i]));
        s->f[i].in_use = 1;
        s->f[i].generation = g;
        s->f[i].obj_id = pack_id(i, g);
        size_t n = strlen(name);
        if (n >= DAVE_FS_NAME_MAX) n = DAVE_FS_NAME_MAX - 1;
        memcpy(s->f[i].name, name, n);
        s->f[i].name[n] = 0;
        s->n_live++;
        return &s->f[i];
    }
    /* ── SIN RANURAS · SE RECICLA LA LAPIDA MAS VIEJA ────────────────────
     *
     * Las lapidas existen para que abrir un archivo borrado diga «no existe»
     * en vez de crearlo, y para poder contar cuantos desaparecieron.  Pero se
     * quedan con la ranura, y con treinta y dos el almacen se llenaba de
     * muertos: el oraculo crea decenas de temporales y media `file.c` fallaba
     * con «failed to create temp file» sobre un almacen que no tenia ni un
     * archivo vivo de mas.
     *
     * Reciclar es SEGURO, y no por suerte: el id lleva la GENERACION de la
     * ranura, asi que un handle que todavia apunte al muerto deja de resolver
     * en cuanto la ranura se reusa — `dave_fs_by_id` lo comprueba.  Sin ese
     * campo, reciclar haria que un handle viejo escriba sobre el archivo
     * nuevo, que es la peor forma posible de quedarse sin ranuras.
     *
     * Y NO SE PIERDE LA CUENTA · el grafo se arma del FLUJO de eventos
     * (telemetry/detect.c) y no de una foto del almacen: el DELETE ya se
     * emitio cuando ocurrio.  La lapida es una comodidad para consultar, no
     * el registro.
     *
     * Se elige la de generacion MAS BAJA, que es la que lleva mas tiempo
     * muerta.  Reusar la primera que aparezca haria que el almacen se comporte
     * distinto segun el orden de creacion, y eso convierte una corrida
     * reproducible en una que depende de como se llego hasta ahi. */
    {
        int best = -1;
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i)
            if (s->f[i].in_use && s->f[i].deleted &&
                (best < 0 || s->f[i].generation < s->f[best].generation))
                best = i;
        if (best >= 0) {
            uint32_t g = ++s->gen[best];
            memset(&s->f[best], 0, sizeof(s->f[best]));
            s->f[best].in_use = 1;
            s->f[best].generation = g;
            s->f[best].obj_id = pack_id(best, g);
            size_t n = strlen(name);
            if (n >= DAVE_FS_NAME_MAX) n = DAVE_FS_NAME_MAX - 1;
            memcpy(s->f[best].name, name, n);
            s->f[best].name[n] = 0;
            if (s->n_deleted) s->n_deleted--;
            s->n_live++;
            s->n_recycled++;
            return &s->f[best];
        }
    }

    s->n_exhausted++;
    return NULL;
}


dave_fs_file_t *dave_fs_by_id(dave_fs_t *s, uint64_t obj_id)
{
    if (!s || obj_id == 0) return NULL;
    int i = id_slot(obj_id);
    if (i < 0 || i >= DAVE_FS_MAX_FILES) return NULL;
    if (!s->f[i].in_use) return NULL;
    if (s->f[i].generation != id_gen(obj_id)) return NULL;
    return &s->f[i];
}

uint32_t dave_fs_read(dave_fs_file_t *f, uint64_t off, void *dst, uint32_t n)
{
    if (!f || !dst || f->deleted) return 0;
    if (off >= f->size) return 0;
    uint64_t avail = f->size - off;
    if (n > avail) n = (uint32_t)avail;
    memcpy(dst, dave_fs_data(f) + off, n);
    f->n_reads++;
    f->bytes_read += n;
    return n;
}

uint32_t dave_fs_write(dave_fs_file_t *f, uint64_t off, const void *src, uint32_t n)
{
    if (!f || !src || f->deleted) return 0;
    uint32_t cap = dave_fs_cap(f);
    if (off >= cap) return 0;
    uint64_t room = cap - off;
    if (n > room) n = (uint32_t)room;
    memcpy(dave_fs_data(f) + off, src, n);
    if (off + n > f->size) f->size = (uint32_t)(off + n);
    f->n_writes++;
    f->bytes_written += n;
    return n;
}

int dave_fs_rename(dave_fs_t *s, dave_fs_file_t *f, const char *newname)
{
    if (!s || !f || !newname || !newname[0] || f->deleted) return 0;
    /* El destino no puede existir ya · pisarlo en silencio haria desaparecer
     * un archivo sin que ningun evento lo diga. */
    if (dave_fs_open(s, newname)) return 0;
    size_t n = strlen(newname);
    if (n >= DAVE_FS_NAME_MAX) n = DAVE_FS_NAME_MAX - 1;
    memset(f->name, 0, sizeof(f->name));
    memcpy(f->name, newname, n);
    f->n_renames++;
    /* El obj_id NO cambia · el archivo renombrado es EL MISMO objeto, y de eso
     * depende que el grafo vea «leer X, escribir X, renombrar X» como una
     * cadena y no como tres hechos sueltos. */
    return 1;
}

void dave_fs_delete(dave_fs_t *s, dave_fs_file_t *f)
{
    if (!s || !f || f->deleted) return;
    f->deleted = 1;
    f->size = 0;
    /* El area grande VUELVE · un muerto que se la queda la pierde para
     * siempre, y el reciclado de lapidas hace que esa ranura se reuse para
     * un archivo cualquiera. */
    if (f->big) { f->big = 0; s->big_taken = 0; }
    /* Y SUS ALIAS SE VAN CON EL.
     *
     * En NT de verdad, borrar UN nombre deja vivos los demas y el archivo
     * muere con el ultimo.  daVE borra por HANDLE y el handle no recuerda por
     * que nombre se abrio, asi que no puede distinguir cual quitar: se van
     * todos.  Es una divergencia DICHA, y su filo esta del lado seguro — daVE
     * informa que el archivo desaparecio cuando en Windows podria seguir por
     * otro nombre, no al reves. */
    for (uint32_t i = 0; i < s->n_alias; ) {
        if (s->alias[i].obj_id == f->obj_id) {
            s->alias[i] = s->alias[s->n_alias - 1];
            s->n_alias--;
        } else ++i;
    }
    if (s->n_live) s->n_live--;
    s->n_deleted++;
    /* El contenido se borra, el NOMBRE y el ID se quedan · la lapida es lo que
     * hace que abrirlo despues diga "no existe" en vez de crearlo, y lo que
     * deja contar cuantos archivos desaparecieron. */
    memset(dave_fs_data(f), 0, dave_fs_cap(f));
}

int dave_fs_next(const dave_fs_t *s, int from)
{
    if (!s) return -1;
    for (int i = from; i < DAVE_FS_MAX_FILES; ++i)
        if (s->f[i].in_use && !s->f[i].deleted) return i;
    return -1;
}

int dave_fs_check(const dave_fs_t *s)
{
    if (!s) return 0;
    uint32_t live = 0;
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *a = &s->f[i];
        if (!a->in_use) continue;
        if (a->size > dave_fs_cap(a)) return 0;
        if (a->obj_id == 0) return 0;
        if (!a->deleted) {
            live++;
            if (!a->name[0]) return 0;
        }
        for (int j = i + 1; j < DAVE_FS_MAX_FILES; ++j) {
            const dave_fs_file_t *b = &s->f[j];
            if (!b->in_use) continue;
            if (a->obj_id == b->obj_id) return 0;          /* ids repetidos */
            /* El invariante compara CON EL MISMO criterio que la busqueda ·
             * si el invariante distinguiera mayusculas daria por buenos dos
             * archivos que `dave_fs_open` considera el mismo, y esa es la
             * forma mas silenciosa de que un invariante deje de invariar. */
            if (!a->deleted && !b->deleted && fs_name_eq(a->name, b->name))
                return 0;                                   /* nombres repetidos */
        }
    }
    return live == s->n_live;
}

/* Ver `big` en store.h · UNA sola ranura, y quien la pide lo hace a
 * proposito.  Si ya esta tomada, el archivo se queda con los 8 KiB de
 * siempre y quien la pidio SE ENTERA por el valor de retorno: darsela en
 * silencio a medias seria la peor de las dos respuestas. */
int dave_fs_want_big(dave_fs_t *s, dave_fs_file_t *f)
{
    if (!s || !f || f->deleted) return 0;
    if (f->big) return 1;
    if (s->big_taken) return 0;
    s->big_taken = 1;
    f->big = s->big;
    /* Lo que ya hubiera escrito en el area chica se conserva · pedir el area
     * grande no es empezar de cero. */
    if (f->size) {
        uint32_t n = f->size < DAVE_FS_MAX_BYTES ? f->size : DAVE_FS_MAX_BYTES;
        memcpy(f->big, f->data, n);
    }
    return 1;
}

void dave_fs_totals(const dave_fs_t *s, uint64_t *rd_ops, uint64_t *wr_ops,
                    uint64_t *rd_bytes, uint64_t *wr_bytes)
{
    uint64_t ro = 0, wo = 0, rb = 0, wb = 0;
    if (s) for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *f = &s->f[i];
        if (!f->in_use) continue;
        /* Los BORRADOS cuentan igual · lo que se leyo de un archivo que
         * despues desaparecio se leyo.  Descontarlo dejaria a un ransomware
         * con las lecturas en cero justo despues de borrar lo que cifro. */
        ro += f->n_reads;  wo += f->n_writes;
        rb += f->bytes_read; wb += f->bytes_written;
    }
    if (rd_ops)   *rd_ops   = ro;
    if (wr_ops)   *wr_ops   = wo;
    if (rd_bytes) *rd_bytes = rb;
    if (wr_bytes) *wr_bytes = wb;
}
