/*
 * daVE · almacen de archivos · el porque esta en store.h.
 */
#include "store.h"
#include "wintree.h"
#include <string.h>

static uint64_t pack_id(int slot, uint32_t gen)
{ return ((uint64_t)gen << 32) | (uint64_t)(slot + 1); }
static int id_slot(uint64_t id) { return (int)(id & 0xFFFFFFFFu) - 1; }
static uint32_t id_gen(uint64_t id) { return (uint32_t)(id >> 32); }

void dave_fs_init(dave_fs_t *s)
{ if (s) memset(s, 0, sizeof(*s)); }

static uint64_t g_now;
void dave_fs_set_clock(uint64_t now) { g_now = now; }

/* Sella un archivo recien nacido · las cuatro fechas valen lo mismo, como en NTFS al crear. */
static void stamp_new(dave_fs_file_t *f)
{ f->t_create = f->t_access = f->t_write = f->t_change = g_now; }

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
        unsigned char x = dave_wt_upcase((unsigned char)a[i]), y = dave_wt_upcase((unsigned char)b[i]);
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
        stamp_new(&s->f[i]);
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
            stamp_new(&s->f[best]);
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
    if (f->tree) {                       /* una sombra del arbol · el contenido se GENERA, no se guarda */
        uint32_t got = dave_wt_read(f->tree - 1, off, dst, n);
        f->n_reads++;
        f->bytes_read += got;
        return got;
    }
    if (off >= f->size) return 0;
    uint64_t avail = f->size - off;
    if (n > avail) n = (uint32_t)avail;
    memcpy(dst, f->ext ? f->ext + off : dave_fs_data(f) + off, n);
    f->n_reads++;
    f->bytes_read += n;
    return n;
}

uint32_t dave_fs_peek(const dave_fs_file_t *f, uint64_t off, void *dst, uint32_t n)
{
    if (!f || !dst || f->deleted) return 0;
    if (f->tree) return dave_wt_read(f->tree - 1, off, dst, n);
    if (off >= f->size) return 0;
    uint64_t avail = f->size - off;
    if (n > avail) n = (uint32_t)avail;
    memcpy(dst, f->ext ? f->ext + off : dave_fs_data((dave_fs_file_t *)f) + off, n);
    return n;
}

uint32_t dave_fs_write(dave_fs_file_t *f, uint64_t off, const void *src, uint32_t n)
{
    if (!f || !src || f->deleted || f->tree || f->ext) return 0;   /* una sombra y la imagen que corre son de solo lectura */
    uint32_t cap = dave_fs_cap(f);
    if (off >= cap) return 0;
    uint64_t room = cap - off;
    if (n > room) n = (uint32_t)room;
    memcpy(dave_fs_data(f) + off, src, n);
    if (off + n > f->size) f->size = (uint32_t)(off + n);
    f->n_writes++;
    f->bytes_written += n;
    if (g_now) f->t_write = f->t_change = g_now;
    return n;
}

/* ¿`name` es un HIJO DIRECTO de `dir`?  Comparacion sin distinguir mayusculas, y sin bajar un nivel: `C:\a\b\c` es hijo de
 * `C:\a\b` y NO de `C:\a`.  La raiz es `C:\` (ya lleva la barra). */
static int is_child_of(const char *name, const char *dir)
{
    size_t dl = strlen(dir);
    size_t base = (dl && dir[dl - 1] == '\\') ? dl : dl + 1;
    size_t nl = strlen(name);
    if (nl <= base) return 0;
    for (size_t i = 0; i < dl; ++i) {
        if (dave_wt_upcase((unsigned char)name[i]) != dave_wt_upcase((unsigned char)dir[i])) return 0;
    }
    if (dl && dir[dl - 1] != '\\' && name[dl] != '\\') return 0;
    for (size_t i = base; i < nl; ++i) if (name[i] == '\\') return 0;
    return 1;
}

/* ¿`name` esta DEBAJO de `dir` a cualquier profundidad? · lo que hace falta para renombrar un directorio con su contenido. */
static int is_under(const char *name, const char *dir)
{
    size_t dl = strlen(dir);
    if (strlen(name) <= dl + 1 || name[dl] != '\\') return 0;
    for (size_t i = 0; i < dl; ++i) {
        if (dave_wt_upcase((unsigned char)name[i]) != dave_wt_upcase((unsigned char)dir[i])) return 0;
    }
    return 1;
}

int dave_fs_rename(dave_fs_t *s, dave_fs_file_t *f, const char *newname)
{
    if (!s || !f || !newname || !newname[0] || f->deleted || f->tree) return 0;
    /* El destino no puede existir ya · pisarlo en silencio haria desaparecer
     * un archivo sin que ningun evento lo diga. */
    if (dave_fs_open(s, newname)) return 0;
    size_t n = strlen(newname);
    if (n >= DAVE_FS_NAME_MAX) return 0;                    /* no cabe: se rechaza, no se trunca */
    /* UN DIRECTORIO SE MUDA CON LO QUE TIENE · los nombres son rutas completas, asi que renombrar `C:\a` a `C:\b` tiene que
     * reescribir `C:\a\x` como `C:\b\x`.  Si alguno no cupiera se rechaza ANTES de tocar nada. */
    if (f->is_dir) {
        size_t ol = strlen(f->name);
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
            const dave_fs_file_t *g = &s->f[i];
            if (g == f || !g->in_use || g->deleted || !is_under(g->name, f->name)) continue;
            if (n + strlen(g->name) - ol >= DAVE_FS_NAME_MAX) return 0;
        }
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
            dave_fs_file_t *g = &s->f[i];
            if (g == f || !g->in_use || g->deleted || !is_under(g->name, f->name)) continue;
            char tmp[DAVE_FS_NAME_MAX];
            memcpy(tmp, newname, n);
            strcpy(tmp + n, g->name + ol);
            memset(g->name, 0, sizeof(g->name));
            strcpy(g->name, tmp);
        }
    }
    memset(f->name, 0, sizeof(f->name));
    memcpy(f->name, newname, n);
    f->n_renames++;
    if (g_now) f->t_change = g_now;
    /* El obj_id NO cambia · el archivo renombrado es EL MISMO objeto, y de eso
     * depende que el grafo vea «leer X, escribir X, renombrar X» como una
     * cadena y no como tres hechos sueltos. */
    return 1;
}

void dave_fs_delete(dave_fs_t *s, dave_fs_file_t *f)
{
    if (!s || !f || f->deleted || f->tree || f->ext) return;   /* una sombra no se borra (el arbol es de solo lectura), ni la imagen mapeada */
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

dave_fs_file_t *dave_fs_put_image(dave_fs_t *s, const char *name, const void *bytes, uint32_t n)
{
    if (!s || !bytes) return NULL;
    int existed = 0;
    dave_fs_file_t *f = dave_fs_create(s, name, &existed);
    if (!f || existed) return NULL;                         /* un archivo del programa anterior con ese nombre: no se pisa */
    f->ext = (const uint8_t *)bytes;
    f->size = n;
    f->attrs = 0x20;                                        /* FILE_ATTRIBUTE_ARCHIVE, el de un .exe copiado */
    return f;
}

void dave_fs_drop_image(dave_fs_t *s, dave_fs_file_t *f)
{
    if (!s || !f || !f->in_use || !f->ext) return;
    memset(f, 0, sizeof(*f));
    if (s->n_live) s->n_live--;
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
        if (!a->tree && a->size > dave_fs_cap(a)) return 0;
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

/* ═══════════════════════════════════════════════════════════════════════════
 * RUTAS, SOMBRAS Y ENUMERACION · el almacen con un Windows debajo (ver wintree.h)
 * ═══════════════════════════════════════════════════════════════════════════ */

static inline unsigned char up8(unsigned char c) { return dave_wt_upcase(c); }

/* Lo que sigue a un NOMBRE DE DISPOSITIVO dentro de `\??\` o `\Device\` · devuelve el largo del componente. */
static size_t comp_len(const char *p)
{ size_t n = 0; while (p[n] && p[n] != '\\') ++n; return n; }

static int comp_is(const char *p, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    if (n != l) return 0;
    for (size_t i = 0; i < n; ++i) if (up8((unsigned char)p[i]) != up8((unsigned char)lit[i])) return 0;
    return 1;
}

/* LA RUTA DE NT, como la resuelve el Object Manager y no como la entiende Win32.
 *
 * Esto se escribio contra la tabla que midio Windows (`test_nt_names` de path.c: sesenta casos) y NO es la de `RtlGetFullPathName_U`:
 *
 *   · un nombre tiene que EMPEZAR por `\`.  `C:\x`, `x`, `/??\C:\x`: OBJECT_PATH_SYNTAX_BAD.  (daVE aceptaba las formas DOS y los nombres
 *     a pelo, y esa tolerancia delataba la caja: una muestra que le pasa `C:\Windows\notepad.exe` a NtOpenFile recibe SYNTAX_BAD en Windows.)
 *   · el primer componente es un directorio del Object Manager: `??` (o `DosDevices`) trae los vinculos de dispositivo (`C:`), `Device` trae
 *     los dispositivos (`HarddiskVolume1`, el mismo que informan NtQueryObject y ProcessImageFileName).  Lo demas no es un archivo.
 *   · un componente que no existe es OBJECT_NAME_NOT_FOUND si es el ULTIMO y OBJECT_PATH_NOT_FOUND si le sigue algo: `\??\C:/` (el
 *     vinculo se llama `C:/`) es lo primero, `\??/C:\` (el directorio se llama `??/C:`) lo segundo.
 *   · pasado el volumen empiezan las reglas de NTFS: ni `.` ni `..`, ni `" * / : < > ? |` ni controles, y un componente vacio es invalido
 *     — con UNA excepcion que Windows moderno concede: UNA barra de mas justo despues del volumen (`\??\C:\\windows` es `\??\C:\windows`).
 *   · una barra FINAL se anota en `*trail` (quien abre decide: `dir\` es una afirmacion de directorio).  Dos son un componente vacio. */
int dave_fs_canon(const char *nt, char *out, size_t cap, int *trail)
{
    if (trail) *trail = 0;
    if (!nt || !out || cap < 4) return DAVE_FS_E_BADNAME;
    if (nt[0] != '\\') return DAVE_FS_E_SYNTAX;
    const char *p = nt + 1;
    size_t n1 = comp_len(p);
    if (n1 == 0) return DAVE_FS_E_BADNAME;                  /* `\\?\` · el primer componente esta vacio (file.c:300-305, medido) */
    int more1 = p[n1] == '\\';
    const char *rest;
    if (comp_is(p, n1, "??") || comp_is(p, n1, "DosDevices")) {
        if (!more1) return DAVE_FS_E_BADNAME;                   /* `\??` a solas es el directorio de vinculos, no un archivo */
        const char *d = p + n1 + 1;
        size_t n2 = comp_len(d);
        if (n2 == 0) return DAVE_FS_E_BADNAME;                  /* `\??\` a solas: el nombre del vinculo esta VACIO */
        if (!comp_is(d, n2, "C:")) return d[n2] ? DAVE_FS_E_NOVOLUME : DAVE_FS_E_NOVOLUME_LAST;
        rest = d + n2;
    } else if (comp_is(p, n1, "Device")) {
        if (!more1) return DAVE_FS_E_BADNAME;
        const char *d = p + n1 + 1;
        size_t n2 = comp_len(d);
        if (n2 == 0) return DAVE_FS_E_BADNAME;
        if (!comp_is(d, n2, "HarddiskVolume1")) return d[n2] ? DAVE_FS_E_NOVOLUME : DAVE_FS_E_NOVOLUME_LAST;
        rest = d + n2;
    } else {
        return more1 ? DAVE_FS_E_NOVOLUME : DAVE_FS_E_NOVOLUME_LAST;
    }

    size_t w = 0;
    out[w++] = 'C'; out[w++] = ':';
    if (rest[0] == '\\' && rest[1] == '\\' && rest[2] != '\\') ++rest;          /* la barra de mas que concede NT justo tras el volumen */
    if (!*rest || (rest[0] == '\\' && rest[1] == 0)) {                          /* `C:` y `C:\` · la raiz */
        if (trail) *trail = rest[0] == '\\';
        out[w++] = '\\'; out[w] = 0;
        return 0;
    }
    if (*rest != '\\') return DAVE_FS_E_BADNAME;
    ++rest;
    for (;;) {
        const char *c = rest;
        while (*rest && *rest != '\\') ++rest;
        size_t n = (size_t)(rest - c);
        if (n == 0) {
            /* Vacio: solo vale como barra FINAL de un nombre que ya tiene algo (`C:\dir\`). */
            if (*rest == 0 && w > 3) { if (trail) *trail = 1; break; }
            return DAVE_FS_E_BADNAME;
        }
        if ((n == 1 && c[0] == '.') || (n == 2 && c[0] == '.' && c[1] == '.')) return DAVE_FS_E_BADNAME;
        for (size_t i = 0; i < n; ++i) {
            unsigned char ch = (unsigned char)c[i];
            if (ch < 0x20 || ch == '"' || ch == '*' || ch == '/' || ch == ':' || ch == '<' || ch == '>' || ch == '?' || ch == '|')
                return DAVE_FS_E_BADNAME;
        }
        if (n > 255) return DAVE_FS_E_TOOLONG;
        if (w + 1 + n + 1 > cap || w + 1 + n >= DAVE_FS_NAME_MAX) return DAVE_FS_E_TOOLONG;
        out[w++] = '\\';
        memcpy(out + w, c, n);
        w += n;
        if (*rest == 0) break;
        ++rest;
    }
    out[w] = 0;
    return 0;
}

uint64_t dave_fs_alloc_size(uint64_t size, int is_dir, int from_tree)
{ return is_dir ? 0 : (from_tree ? ((size + 4095ull) & ~4095ull) : size); }

uint64_t dave_fs_fsize(const dave_fs_file_t *f)
{ return !f ? 0 : (f->tree ? dave_wt_size(f->tree - 1) : (uint64_t)f->size); }

/* El FileId de una sombra sale de la entrada del arbol y no de la ranura: la ranura se suelta y se reusa, y el mismo
 * archivo tiene que seguir llamandose igual la proxima vez que se abra. */
uint64_t dave_fs_fileid(const dave_fs_file_t *f)
{ return !f ? 0 : (f->tree ? (0x0007000000000000ull | (uint64_t)f->tree) : f->obj_id); }

/* Un archivo del almacen VIVO por nombre (o por alias), o NULL.  `*dead` dice si habia una lapida con ese nombre y
 * ningun vivo: la lapida TAPA al arbol. */
static dave_fs_file_t *find_store(const dave_fs_t *cs, const char *name, int *dead)
{
    dave_fs_t *s = (dave_fs_t *)cs;
    if (dead) *dead = 0;
    dave_fs_file_t *f = dave_fs_open(s, name);
    if (f) return f;
    if (dead)
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i)
            if (s->f[i].in_use && s->f[i].deleted && fs_name_eq(s->f[i].name, name)) { *dead = 1; break; }
    return NULL;
}

static uint32_t norm_attrs(uint32_t a, int is_dir)
{
    a &= ~0x10u;
    if (is_dir) a |= 0x10u;
    return a ? a : 0x80u;
}

int dave_fs_stat(const dave_fs_t *s, const char *canon, dave_fs_stat_t *o)
{
    if (!s || !canon || !o) return 0;
    memset(o, 0, sizeof(*o));
    int dead = 0;
    const dave_fs_file_t *f = find_store(s, canon, &dead);
    if (f) {
        o->exists = 1; o->is_dir = f->is_dir ? 1 : 0; o->from_tree = f->tree ? 1 : 0;
        o->delete_pending = f->delete_pending ? 1 : 0;
        o->attrs = norm_attrs(f->tree ? dave_wt_attrs(f->tree - 1) : f->attrs, o->is_dir);
        o->size = dave_fs_fsize(f);
        o->ctime = f->t_create; o->atime = f->t_access; o->wtime = f->t_write; o->chtime = f->t_change;
        o->file_id = dave_fs_fileid(f);
        return 1;
    }
    if (dead) return 0;
    int t = dave_wt_resolve(canon);
    if (t < 0) return 0;
    o->exists = 1; o->from_tree = 1; o->is_dir = dave_wt_is_dir(t);
    o->attrs = dave_wt_attrs(t);
    o->size = dave_wt_size(t);
    dave_wt_times(t, &o->ctime, &o->atime, &o->wtime);
    o->chtime = o->wtime;
    o->file_id = 0x0007000000000000ull | (uint64_t)(t + 1);
    return 1;
}

int dave_fs_dirkind(const dave_fs_t *s, const char *canon_dir)
{
    if (!s || !canon_dir) return 0;
    if (canon_dir[0] && canon_dir[1] == ':' && canon_dir[2] == '\\' && !canon_dir[3]) return 1;
    dave_fs_stat_t st;
    if (!dave_fs_stat(s, canon_dir, &st)) return 0;
    return st.is_dir ? 1 : -1;
}

int dave_fs_is_under(const char *name, const char *dir) { return name && dir && is_under(name, dir); }

int dave_fs_has_children(const dave_fs_t *s, const char *canon_dir)
{
    if (!s || !canon_dir) return 0;
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *f = &s->f[i];
        if (f->in_use && !f->deleted && !f->tree && is_child_of(f->name, canon_dir)) return 1;
    }
    int t = dave_wt_resolve(canon_dir);
    return t >= 0 && dave_wt_is_dir(t) && dave_wt_ent[t].n_children > 0;
}

void dave_fs_drop(dave_fs_t *s, dave_fs_file_t *f)
{
    if (!s || !f || !f->tree) return;
    f->in_use = 0;                           /* la generacion (s->gen) NO se toca: un handle viejo deja de resolver */
    if (s->n_live) s->n_live--;
    memset(f, 0, sizeof(*f));
}

dave_fs_file_t *dave_fs_resolve(dave_fs_t *s, const char *canon, dave_fs_busy_fn busy, void *ctx, int *err)
{
    if (err) *err = 0;
    if (!s || !canon || !canon[0]) return NULL;
    int dead = 0;
    dave_fs_file_t *f = find_store(s, canon, &dead);
    if (f) return f;
    if (dead) return NULL;
    int t = dave_wt_resolve(canon);
    if (t < 0) return NULL;

    char path[DAVE_FS_NAME_MAX];
    if (!dave_wt_path(t, path, sizeof(path))) return NULL;
    f = dave_fs_create(s, path, NULL);
    if (!f && busy) {
        /* Sin ranura · se suelta una SOMBRA que nadie tenga abierta (la mas vieja: de generacion mas baja).  Un archivo
         * del almacen no se toca nunca: es lo que el programa creo y no se recupera. */
        int best = -1;
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
            dave_fs_file_t *g = &s->f[i];
            if (!g->in_use || g->deleted || !g->tree || busy(ctx, g->obj_id)) continue;
            if (best < 0 || g->generation < s->f[best].generation) best = i;
        }
        if (best >= 0) { dave_fs_drop(s, &s->f[best]); f = dave_fs_create(s, path, NULL); }
    }
    if (!f) { if (err) *err = 1; return NULL; }
    f->tree = t + 1;
    f->is_dir = dave_wt_is_dir(t) ? 1u : 0u;
    f->attrs = dave_wt_attrs(t) & ~0x10u;
    f->size = (uint32_t)(dave_wt_size(t) > 0xFFFFFFFFull ? 0xFFFFFFFFull : dave_wt_size(t));
    dave_wt_times(t, &f->t_create, &f->t_access, &f->t_write);
    f->t_change = f->t_write;
    return f;
}

/* ── enumeracion ────────────────────────────────────────────────────────── */

static const char *leaf_of(const char *name)
{
    const char *l = name;
    for (const char *p = name; *p; ++p) if (*p == '\\') l = p + 1;
    return l;
}

static void fill_ent(dave_fs_dirent_t *o, const char *leaf, const dave_fs_stat_t *st)
{
    size_t n = strlen(leaf);
    if (n >= sizeof(o->name)) n = sizeof(o->name) - 1;
    memcpy(o->name, leaf, n);
    o->name[n] = 0;
    o->is_dir = st->is_dir; o->from_tree = st->from_tree; o->attrs = st->attrs; o->size = st->size;
    o->ctime = st->ctime; o->atime = st->atime; o->wtime = st->wtime; o->chtime = st->chtime;
    o->file_id = st->file_id;
}

/* El padre de `C:\a\b` es `C:\a` · y el de `C:\a`, la raiz `C:\`. */
static void parent_of(const char *canon, char *out, size_t cap)
{
    size_t n = strlen(canon), k = n;
    while (k > 3 && canon[k - 1] != '\\') --k;
    if (k <= 3) { strcpy(out, "C:\\"); return; }
    if (k - 1 >= cap) k = cap;
    memcpy(out, canon, k - 1);
    out[k - 1] = 0;
}

int dave_fs_dir_nth(const dave_fs_t *s, const char *canon_dir, const char *pat, int n, dave_fs_dirent_t *out)
{
    if (!s || !canon_dir || !out || n < 0) return 1;
    if (dave_fs_dirkind(s, canon_dir) != 1) return 1;       /* lo que no es un directorio no se enumera */
    int is_root = canon_dir[3] == 0;
    int tdir = dave_wt_resolve(canon_dir);
    if (tdir >= 0 && !dave_wt_is_dir(tdir)) tdir = -1;

    int match_idx = 0;
    /* `.` y `..` · NTFS las enumera primero en todo directorio que no es la raiz. */
    if (!is_root) {
        for (int k = 0; k < 2; ++k) {
            const char *nm = k ? ".." : ".";
            if (pat && !dave_name_in_expression(pat, nm, 1)) continue;
            if (match_idx++ == n) {
                dave_fs_stat_t st;
                char par[DAVE_FS_NAME_MAX];
                if (k) parent_of(canon_dir, par, sizeof(par));
                if (!dave_fs_stat(s, k ? par : canon_dir, &st)) { memset(&st, 0, sizeof(st)); st.is_dir = 1; st.attrs = 0x10; }
                fill_ent(out, nm, &st);
                return 0;
            }
        }
    }

    /* Los hijos del almacen, ordenados como los del arbol. */
    int si[DAVE_FS_MAX_FILES], ns = 0;
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *f = &s->f[i];
        if (!f->in_use || f->deleted || f->unlisted || !is_child_of(f->name, canon_dir)) continue;
        const char *l = leaf_of(f->name);
        int j = ns++;
        while (j > 0) {
            const char *pl = leaf_of(s->f[si[j - 1]].name);
            if (dave_wt_namecmp(pl, strlen(pl), l, strlen(l)) <= 0) break;
            si[j] = si[j - 1]; --j;
        }
        si[j] = i;
    }
    int tcur = 0, tend = 0;
    if (tdir >= 0) { tcur = dave_wt_ent[tdir].first_child; tend = tcur + dave_wt_ent[tdir].n_children; }
    int scur = 0;
    while (tcur < tend || scur < ns) {
        int take_s = 0;
        if (tcur >= tend) take_s = 1;
        else if (scur < ns) {
            const char *tl = dave_wt_name(tcur), *sl = leaf_of(s->f[si[scur]].name);
            int c = dave_wt_namecmp(tl, strlen(tl), sl, strlen(sl));
            if (c > 0) take_s = 1; else if (c == 0) { take_s = 1; ++tcur; }   /* el mismo nombre · gana el almacen */
        }
        const char *leaf;
        dave_fs_stat_t st;
        if (take_s) {
            const dave_fs_file_t *f = &s->f[si[scur++]];
            leaf = leaf_of(f->name);
            memset(&st, 0, sizeof(st));
            st.exists = 1; st.is_dir = f->is_dir ? 1 : 0; st.from_tree = f->tree ? 1 : 0;
            st.attrs = norm_attrs(f->tree ? dave_wt_attrs(f->tree - 1) : f->attrs, st.is_dir);
            st.size = dave_fs_fsize(f);
            st.ctime = f->t_create; st.atime = f->t_access; st.wtime = f->t_write; st.chtime = f->t_change;
            st.file_id = dave_fs_fileid(f);
        } else {
            int t = tcur++;
            leaf = dave_wt_name(t);
            memset(&st, 0, sizeof(st));
            st.exists = 1; st.is_dir = dave_wt_is_dir(t); st.from_tree = 1;
            st.attrs = dave_wt_attrs(t);
            st.size = dave_wt_size(t);
            dave_wt_times(t, &st.ctime, &st.atime, &st.wtime);
            st.chtime = st.wtime;
            st.file_id = 0x0007000000000000ull | (uint64_t)(t + 1);
        }
        if (pat && !dave_name_in_expression(pat, leaf, 1)) continue;
        if (match_idx++ == n) { fill_ent(out, leaf, &st); return 0; }
    }
    return 1;
}

void dave_fs_seed_harness(dave_fs_t *s)
{
    static const char *const DIRS[] = { "C:\\sotOs", "C:\\temp" };
    for (unsigned i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); ++i) {
        dave_fs_file_t *d = dave_fs_create(s, DIRS[i], NULL);
        if (d) { d->is_dir = 1; d->unlisted = 1; }
    }
}

uint64_t dave_fs_used_bytes(const dave_fs_t *s)
{
    uint64_t t = 0;
    if (!s) return 0;
    for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
        const dave_fs_file_t *f = &s->f[i];
        if (f->in_use && !f->deleted && !f->tree && !f->is_dir) t += dave_fs_alloc_size(f->size, 0, 1);
    }
    return t;
}
