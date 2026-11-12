/*
 * daVE · objetos NT sincronizables · el porque esta en object.h.
 */
#include "object.h"
#include "../reg/store.h"
#include "../fs/store.h"
#include "../nt_table.h"
#include <string.h>

/* FNV-1a de 32 bits · UNA definicion, declarada en object.h.  El hash no es
 * seguridad: es lo que hace que un nombre truncado siga siendo el suyo. */
/* ── LOS NOMBRES DE OBJETO NO DISTINGUEN MAYUSCULAS ──────────────────────
 *
 * El Object Manager de NT compara sin distinguir — los directorios de objeto
 * se crean con `OBJ_CASE_INSENSITIVE` y todo kernel32 pasa esa bandera.  daVE
 * comparaba byte a byte, asi que `Foo` y `foo` eran DOS objetos.
 *
 * No es conformidad de adorno.  Una muestra crea su mutex y mira si ya
 * existia para saber si hay otra copia suya corriendo; con la comparacion
 * sensible, la segunda copia escribe otro mutex, no encuentra el primero y se
 * cree la unica.  El sistema ve dos objetos donde hay uno y el grafo pierde
 * la arista que los une.
 *
 * Lo destapo el espacio de nombres: `\\.\mailslot\x` llega como
 * `\??\mailslot\x` y el enlace sembrado se llama `MAILSLOT`.  No resolvia.
 *
 * SE PLIEGA PARA COMPARAR, NO PARA GUARDAR.  El nombre se almacena con las
 * mayusculas que le puso quien lo creo, porque `NtQueryObject` lo devuelve y
 * Windows conserva esa forma.  Plegarlo al guardar haria que un programa vea
 * su propio nombre cambiado. */
static char dn_fold_c(char c)
{ return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

uint32_t dave_objs_name_hash(const char *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) { h ^= (uint8_t)dn_fold_c(p[i]); h *= 16777619u; }
    return h;
}

/* El espacio de nombres que NT tiene ANTES de que corra nada.
 *
 * No es decorado.  `get_base_dir()` de om.c abre
 * \BaseNamedObjects\Session\<id> y falla la corrida entera si no esta; el
 * enlace \BaseNamedObjects\Local es lo que kernel32 sigue para todo objeto
 * con nombre sin prefijo.  Sembrarlos aqui —en el sitio donde nace el
 * almacen— es lo que impide que cada llamada tenga su propia idea de que
 * directorios existen, que es el defecto de siempre.
 *
 * Son PERMANENTES: el primer NtClose del test no puede borrar el namespace. */
static const struct { const char *name; const char *target; } dave_om_seed[] = {
    { "\\",                             NULL },
    { "\\BaseNamedObjects",             NULL },
    { "\\BaseNamedObjects\\Session",    NULL },
    /* ── LOS DOS NOMBRES DE LA MISMA CARPETA ─────────────────────────────
     *
     * `\Sessions\N\BaseNamedObjects` y `\BaseNamedObjects\Session\N` son
     * EL MISMO directorio visto por dos caminos, y el oraculo lo usa asi: el
     * arnes crea un mutex por el primero y lo busca por el segundo
     * (om.c:262-270).  daVE los tenia como dos directorios DISTINTOS —dos
     * registros del mismo hecho— y el sintoma fue el que deja ese defecto:
     * un objeto creado por un nombre que no aparece por el otro.
     *
     * El de `\Sessions` es el de verdad (es el que se ve en una maquina) y
     * este es el ENLACE.  Abrirlo como directorio funciona porque un enlace
     * en la HOJA se sigue — ver `dave_om_open`. */
    { "\\BaseNamedObjects\\Session\\#", "\\Sessions\\#\\BaseNamedObjects" },
    { "\\Sessions",                     NULL },
    { "\\Sessions\\#",                  NULL },
    { "\\Sessions\\#\\BaseNamedObjects", NULL },
    { "\\Sessions\\#\\DosDevices",      NULL },
    /* Donde viven la estacion de ventanas y su escritorio · son objetos del
     * espacio de nombres como cualquier otro, y el oraculo comprueba la ruta
     * COMPLETA de `GetProcessWindowStation()` (om.c:1863). */
    { "\\Sessions\\#\\Windows",         NULL },
    { "\\Sessions\\#\\Windows\\WindowStations", NULL },
    { "\\Device",                       NULL },
    /* Donde viven las tuberias y los mailslots · sin estos dos, crear
     * `\Device\NamedPipe\loquesea` da PATH_NOT_FOUND porque el padre no
     * existe, y son 200 aserciones del oraculo. */
    { "\\Device\\NamedPipe",            NULL },
    { "\\Device\\MailSlot",             NULL },
    { "\\GLOBAL??",                     NULL },
    { "\\KernelObjects",                NULL },
    { "\\RPC Control",                  NULL },
    /* Los enlaces · `Local` y `Global` apuntan al directorio de la sesion,
     * que es exactamente lo que hacen en una maquina de verdad. */
    { "\\BaseNamedObjects\\Local",      "\\Sessions\\#\\BaseNamedObjects" },
    { "\\BaseNamedObjects\\Global",     "\\BaseNamedObjects" },
    { "\\DosDevices",                   "\\??" },
    { "\\??",                           "\\GLOBAL??" },
    /* GLOBALROOT · un enlace al DIRECTORIO RAIZ, o sea con destino VACIO.
     *
     * No es una curiosidad: es como se escapa del espacio de nombres de la
     * sesion, y `\??\GLOBALROOT\??\GLOBALROOT\…` anidado es lo que el
     * oraculo usa para comprobar que los enlaces se siguen EN MEDIO de una
     * ruta y no solo al final.  Sin el, om.c abre un symlink que no existe,
     * deja `len` en 0xdeadbeef y lee `buffer[0x6f56df77]` — que es el fault
     * que mataba la corrida entera a mitad. */
    { "\\GLOBAL??\\GLOBALROOT",         "" },
    /* ── `PIPE` Y `MAILSLOT` · los dos enlaces que hacen `\\.\pipe\X` ────
     *
     * `\\.\pipe\loquesea` se convierte en `\??\pipe\loquesea`, y lo que
     * lleva eso a `\Device\NamedPipe\loquesea` es un ENLACE SIMBOLICO en
     * `\GLOBAL??`.  Los directorios de destino ya estaban sembrados; faltaba
     * el puente, asi que abrir una tuberia por su nombre de Win32 no
     * encontraba nada aunque el objeto existiera con su nombre de NT.
     *
     * Es medio hallazgo por si solo: `\\.\pipe\<algo>` es como una muestra
     * habla con su segunda etapa, y un sistema que no resuelve ese nombre no
     * ve el canal aunque lo tenga delante. */
    { "\\GLOBAL??\\PIPE",              "\\Device\\NamedPipe" },
    { "\\GLOBAL??\\MAILSLOT",          "\\Device\\MailSlot" },
    /* `NUL` · el dispositivo que se traga todo.  Redirigir la salida a `nul`
     * es como un programa se calla, y una muestra que lo haga y reciba un
     * error se comporta distinta de como lo haria en Windows.  El enlace y el
     * dispositivo se siembran juntos porque uno sin el otro no sirve. */
    { "\\Device\\Null",                 NULL },
    { "\\GLOBAL??\\NUL",               "\\Device\\Null" },
    /* EL GESTOR DE PUNTOS DE MONTAJE · existe en toda maquina de Windows y
     * el oraculo lo abre por su nombre de DOS (file.c:4675).  Se siembra el
     * dispositivo y su enlace juntos, igual que `NUL`: uno sin el otro no
     * sirve de nada. */
    { "\\Device\\MountPointManager",   NULL },
    { "\\GLOBAL??\\MountPointManager", "\\Device\\MountPointManager" },
};

/* `#` en un nombre sembrado es EL NUMERO DE SESION · sale de DAVE_SESSION_ID,
 * que es el mismo que el PEB le dice al programa.  Escribir el digito a mano
 * en la tabla seria un segundo registro del mismo hecho, y ya se pago una vez:
 * el namespace decia 1 y el PEB decia 0. */
static void seed_expand(char *out, size_t cap, const char *in)
{
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < cap; ++i) {
        if (in[i] != '#') { out[o++] = in[i]; continue; }
        unsigned v = DAVE_SESSION_ID;
        char d[12]; int nd = 0;
        do { d[nd++] = (char)('0' + (v % 10)); v /= 10; } while (v && nd < 12);
        while (nd-- && o + 1 < cap) out[o++] = d[nd];
    }
    out[o] = 0;
}

void dave_objs_init(dave_nt_objstore_t *s)
{
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->next_obj_id = 1;    /* 0 queda reservado para "ningun objeto" */

    for (size_t i = 0; i < sizeof(dave_om_seed)/sizeof(dave_om_seed[0]); ++i) {
        char n[DAVE_NT_OBJ_NAME_MAX], tb[DAVE_NT_OBJ_NAME_MAX];
        seed_expand(n, sizeof(n), dave_om_seed[i].name);
        const char *t = dave_om_seed[i].target;
        if (t) { seed_expand(tb, sizeof(tb), t); t = tb; }
        /* El destino VACIO es la raiz, y es un enlace valido · `t != NULL` es
         * lo que decide el tipo, no `t[0]`.  Mirarlo al reves convertiria
         * GLOBALROOT en un directorio. */
        dave_nt_obj_t *o = dave_objs_create(s, t ? DAVE_OBJ_SYMLINK
                                                 : DAVE_OBJ_DIRECTORY, n, NULL);
        if (!o) break;
        o->permanent = 1;
        /* refs = 0 · nadie lo tiene abierto.  Es `permanent` y no una
         * referencia falsa lo que lo mantiene vivo: una referencia que nadie
         * puede soltar seria una fuga con otro nombre. */
        o->refs = 0;
        if (t) {
            size_t k = strlen(t);
            if (k >= DAVE_NT_OBJ_NAME_MAX) k = DAVE_NT_OBJ_NAME_MAX - 1;
            memcpy(o->sym_target, t, k); o->sym_target[k] = 0;
            o->sym_set = 1;   /* destino VACIO sigue siendo un destino */
        }
        s->n_seed++;
    }
}

/* El obj_id lleva la ranura Y la generacion, por la misma razon que el handle:
 * una ranura que se reusa no puede resolver a la referencia vieja.  Lo
 * encontro TLC sobre la tabla de handles y la leccion es del mismo tipo. */
static uint64_t pack_id(int slot, uint32_t gen)
{ return ((uint64_t)gen << 32) | (uint64_t)(slot + 1); }
static int id_slot(uint64_t id)  { return (int)((id & 0xFFFFFFFFu)) - 1; }
static uint32_t id_gen(uint64_t id) { return (uint32_t)(id >> 32); }

/* La igualdad de nombres exige LOS TRES: prefijo, largo entero y hash.
 *
 * Con solo el prefijo, dos nombres de 32000 caracteres que difieren al final
 * serian el mismo objeto.  Con solo el hash, una colision los fundiria.  Los
 * tres juntos no dan garantia absoluta —nada que trunque la da— pero el modo
 * de fallo pasa de «seguro con nombres largos» a «una colision de FNV de 32
 * bits entre dos nombres del mismo largo». */
/* `case_sensitive` es el ULTIMO parametro y no el primero A PROPOSITO: los
 * ~20 llamadores que YA EXISTEN (seguir un symlink en medio del camino,
 * sembrar el namespace, KeyedEvent, hilos anonimos...) no piden nada sobre
 * mayusculas — son plomeria interna de daVE, no una ruta con OBJECT_ATTRIBUTES
 * de un cliente — y quedan intactos llamando a las versiones SIN el sufijo
 * `_cs`, que fijan `case_sensitive=0` y no cambian una sola linea de su
 * comportamiento. */
static int name_eq_long_ex(const dave_nt_obj_t *o, const char *name,
                           uint32_t stored, uint32_t full_len, uint32_t hash,
                           int case_sensitive)
{
    if (!name || !stored) return 0;       /* anonimo no colisiona con nada */
    if (!o->name_stored) return 0;
    if (o->name_len != full_len || o->name_hash != hash) return 0;
    if (o->name_stored != stored) return 0;
    /* El HASH siempre pliega (`dave_objs_name_hash`) · es solo un filtro
     * grueso, asi que dos nombres que difieren en mayusculas SIGUEN pasando
     * este prefiltro y la decision real queda en el bucle de abajo, que si
     * respeta `case_sensitive`.
     *
     * Por LARGO EXPLICITO, no `strncmp`: un NUL en medio del nombre es parte
     * del nombre.  Ver el comentario de `name_stored` en object.h. */
    if (case_sensitive) {
        for (uint32_t i = 0; i < stored; ++i)
            if (o->name[i] != name[i]) return 0;
    } else {
        for (uint32_t i = 0; i < stored; ++i)
            if (dn_fold_c(o->name[i]) != dn_fold_c(name[i])) return 0;
    }
    return 1;
}
static int name_eq_long(const dave_nt_obj_t *o, const char *name,
                        uint32_t stored, uint32_t full_len, uint32_t hash)
{ return name_eq_long_ex(o, name, stored, full_len, hash, 0); }

dave_nt_obj_t *dave_objs_open_long(dave_nt_objstore_t *s, dave_obj_type_t type,
                                   const char *name, uint32_t stored,
                                   uint32_t full_len, uint32_t hash)
{
    if (!s || !name || !stored) return NULL;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && s->o[i].type == type
            && name_eq_long(&s->o[i], name, stored, full_len, hash))
            return &s->o[i];
    return NULL;
}

dave_nt_obj_t *dave_objs_open_any(dave_nt_objstore_t *s, const char *name,
                                  uint32_t stored, uint32_t full_len,
                                  uint32_t hash)
{
    if (!s || !name || !stored) return NULL;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && name_eq_long(&s->o[i], name, stored, full_len, hash))
            return &s->o[i];
    return NULL;
}

/* ── LAS DOS DE ARRIBA, PERO RESPETANDO `OBJ_CASE_INSENSITIVE` DE VERDAD ──
 *
 * NT compara los nombres de \BaseNamedObjects SENSIBLE a mayusculas por
 * DEFECTO; `OBJ_CASE_INSENSITIVE` es la bandera que lo apaga, y kernel32 la
 * pasa siempre — por eso el resto de esta store sigue plegando sin
 * preguntar, y solo el llamador que SI mira `OBJECT_ATTRIBUTES.Attributes`
 * (`dave_om_create`/`dave_om_open`) usa estas dos. Antes de esto, daVE plegaba
 * SIEMPRE: creaba `\BaseNamedObjects\test` y `\BaseNamedObjects\Test` como
 * el MISMO objeto (om.c:117 del oraculo, "Failed to create Event(c0000035)" ·
 * STATUS_OBJECT_NAME_COLLISION en un nombre que en NT real es otro). */
dave_nt_obj_t *dave_objs_open_long_cs(dave_nt_objstore_t *s, dave_obj_type_t type,
                                      const char *name, uint32_t stored,
                                      uint32_t full_len, uint32_t hash)
{
    if (!s || !name || !stored) return NULL;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && s->o[i].type == type
            && name_eq_long_ex(&s->o[i], name, stored, full_len, hash, 1))
            return &s->o[i];
    return NULL;
}

dave_nt_obj_t *dave_objs_open_any_cs(dave_nt_objstore_t *s, const char *name,
                                     uint32_t stored, uint32_t full_len,
                                     uint32_t hash)
{
    if (!s || !name || !stored) return NULL;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && name_eq_long_ex(&s->o[i], name, stored, full_len, hash, 1))
            return &s->o[i];
    return NULL;
}

/* Atajo para nombres SIN NUL en medio · los que arma daVE por dentro.  Lo que
 * viene del cliente pasa por la version larga, que lleva el largo explicito. */
dave_nt_obj_t *dave_objs_open(dave_nt_objstore_t *s, dave_obj_type_t type,
                              const char *name)
{
    if (!name) return NULL;
    size_t n = strlen(name);
    return dave_objs_open_long(s, type, name, (uint32_t)n, (uint32_t)n,
                               dave_objs_name_hash(name, n));
}

dave_nt_obj_t *dave_objs_create(dave_nt_objstore_t *s, dave_obj_type_t type,
                                const char *name, int *existed)
{
    size_t n = name ? strlen(name) : 0;
    return dave_objs_create_long(s, type, name, (uint32_t)n, (uint32_t)n,
                                 dave_objs_name_hash(name ? name : "", n),
                                 existed);
}

/* La ranura NUEVA · lo que hacen `dave_objs_create_long` y su variante `_cs`
 * DESPUES de decidir (cada una a su manera) que el nombre no existe todavia.
 * Separado para que las dos compartan esto y solo difieran en COMO buscaron
 * antes. */
static dave_nt_obj_t *objs_alloc_slot(dave_nt_objstore_t *s, dave_obj_type_t type,
                                      const char *name, uint32_t stored,
                                      uint32_t full_len, uint32_t hash)
{
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        if (s->o[i].in_use) continue;
        uint32_t gen = ++s->gen[i];
        memset(&s->o[i], 0, sizeof(s->o[i]));
        s->o[i].in_use     = 1;
        s->o[i].type       = type;
        s->o[i].generation = gen;
        s->o[i].obj_id     = pack_id(i, gen);
        s->o[i].refs       = 1;
        if (name && stored) {
            size_t n = stored;
            if (n >= DAVE_NT_OBJ_NAME_MAX) n = DAVE_NT_OBJ_NAME_MAX - 1;
            memcpy(s->o[i].name, name, n);
            s->o[i].name[n] = 0;      /* por comodidad · el largo es el que manda */
            s->o[i].name_stored = (uint16_t)n;
            s->o[i].name_len    = full_len;
            s->o[i].name_hash   = hash;
        }
        s->n_live++;
        if ((unsigned)type < 32) {
            s->n_type[type]++;
            if (s->n_type[type] > s->hw_type[type]) s->hw_type[type] = s->n_type[type];
        }
        return &s->o[i];
    }
    /* Se CUENTA el agotamiento · un recurso que se acaba en silencio se
     * diagnostica rio abajo como otra cosa. */
    s->n_exhausted++;
    return NULL;
}

dave_nt_obj_t *dave_objs_create_long(dave_nt_objstore_t *s, dave_obj_type_t type,
                                     const char *name, uint32_t stored,
                                     uint32_t full_len, uint32_t hash,
                                     int *existed)
{
    if (existed) *existed = 0;
    if (!s) return NULL;

    /* EL PATRON DEL RANSOMWARE.  Crear un objeto con nombre que ya existe no
     * crea otro: devuelve el que hay.  Es como una muestra sabe que ya hay
     * otra copia suya corriendo, y si daVE creara dos objetos distintos la
     * muestra se duplicaria — y el analisis veria un comportamiento que en una
     * maquina real no ocurre. */
    dave_nt_obj_t *have = dave_objs_open_long(s, type, name, stored, full_len, hash);
    if (have) { if (existed) *existed = 1; have->refs++; return have; }
    return objs_alloc_slot(s, type, name, stored, full_len, hash);
}

/* Igual que `dave_objs_create_long`, pero el chequeo de «ya existe» es
 * SENSIBLE a mayusculas — la pareja de `dave_objs_open_long_cs`, para el
 * unico llamador (`dave_om_create`) que sabe si el cliente paso
 * `OBJ_CASE_INSENSITIVE` o no. */
dave_nt_obj_t *dave_objs_create_long_cs(dave_nt_objstore_t *s, dave_obj_type_t type,
                                        const char *name, uint32_t stored,
                                        uint32_t full_len, uint32_t hash,
                                        int *existed)
{
    if (existed) *existed = 0;
    if (!s) return NULL;
    dave_nt_obj_t *have = dave_objs_open_long_cs(s, type, name, stored, full_len, hash);
    if (have) { if (existed) *existed = 1; have->refs++; return have; }
    return objs_alloc_slot(s, type, name, stored, full_len, hash);
}

/* Suelta una referencia · destruye al llegar a cero.
 *
 * Un objeto ANONIMO tambien se destruye: nadie puede volver a encontrarlo, asi
 * que dejarlo vivo es solo ocupar ranura hasta agotar el almacen. */
int dave_objs_file_mapped(const dave_nt_objstore_t *s, uint64_t file_id)
{
    if (!s || !file_id) return 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i)
        if (s->o[i].in_use && s->o[i].type == DAVE_OBJ_SECTION && s->o[i].sec_file_id == file_id) return 1;
    return 0;
}

void dave_objs_release(dave_nt_objstore_t *s, uint64_t obj_id)
{
    dave_nt_obj_t *o = dave_objs_by_id(s, obj_id);
    if (!o) return;
    /* PERMANENTE · \BaseNamedObjects no desaparece porque alguien cierre su
     * handle.  Sin esto, el primer NtClose del oraculo borraba el espacio de
     * nombres y todo lo que venia despues fallaba por una razon que no era
     * la suya. */
    if (o->permanent) { if (o->refs) o->refs--; return; }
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
     * fantasma.  El TIPO se lee ANTES del memset, que si no la cuenta por
     * tipo se decrementa sobre el indice 0. */
    dave_obj_type_t t = o->type;
    /* Los avisos que quedaran en su cola se van CON el · el proximo objeto
     * que reuse el obj_id heredaria trabajo que no es suyo. */
    if (t == DAVE_OBJ_COMPLETION) dave_ioc_drop_port(s, obj_id);
    memset(o, 0, sizeof(*o));
    if (s->n_live) s->n_live--;
    if ((unsigned)t < 32 && s->n_type[t]) s->n_type[t]--;
}

/* ── el puerto de completado · ver object.h ───────────────────────────────*/
int dave_ioc_push(dave_nt_objstore_t *s, uint64_t port, uint64_t key,
                  uint64_t value, uint32_t status, uint64_t info)
{
    if (!s || !port) return 0;
    for (int i = 0; i < DAVE_IOC_MAX; ++i) {
        if (s->ioc[i].in_use) continue;
        s->ioc[i].in_use = 1;
        s->ioc[i].port   = port;
        s->ioc[i].seq    = ++s->ioc_seq;
        s->ioc[i].key    = key;
        s->ioc[i].value  = value;
        s->ioc[i].status = status;
        s->ioc[i].info   = info;
        return 1;
    }
    /* SE CUENTA · un puerto que descarta en silencio deja al programa
     * esperando para siempre un trabajo que ya paso, y eso rio abajo se
     * diagnostica como «se cuelga a veces». */
    s->n_ioc_dropped++;
    return 0;
}

int dave_ioc_pop(dave_nt_objstore_t *s, uint64_t port, dave_ioc_entry_t *out)
{
    if (!s || !port) return 0;
    int best = -1;
    for (int i = 0; i < DAVE_IOC_MAX; ++i) {
        if (!s->ioc[i].in_use || s->ioc[i].port != port) continue;
        if (best < 0 || s->ioc[i].seq < s->ioc[best].seq) best = i;
    }
    if (best < 0) return 0;
    if (out) *out = s->ioc[best];
    memset(&s->ioc[best], 0, sizeof(s->ioc[best]));
    return 1;
}

uint32_t dave_ioc_depth(const dave_nt_objstore_t *s, uint64_t port)
{
    uint32_t n = 0;
    if (!s || !port) return 0;
    for (int i = 0; i < DAVE_IOC_MAX; ++i)
        if (s->ioc[i].in_use && s->ioc[i].port == port) n++;
    return n;
}

void dave_ioc_drop_port(dave_nt_objstore_t *s, uint64_t port)
{
    if (!s || !port) return;
    for (int i = 0; i < DAVE_IOC_MAX; ++i)
        if (s->ioc[i].in_use && s->ioc[i].port == port)
            memset(&s->ioc[i], 0, sizeof(s->ioc[i]));
}

uint64_t dave_timers_tick(dave_nt_objstore_t *s, uint64_t now)
{
    uint64_t next = 0;
    if (!s) return 0;
    for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
        dave_nt_obj_t *o = &s->o[i];
        if (!o->in_use || o->type != DAVE_OBJ_TIMER || !o->tmr_due) continue;
        if (now >= o->tmr_due) {
            o->signaled = 1;
            if (o->tmr_period) {
                uint64_t k = (now - o->tmr_due) / o->tmr_period + 1;   /* los vencimientos perdidos no se acumulan (como NT) */
                o->tmr_due += k * o->tmr_period;
            } else o->tmr_due = 0;
        }
        if (o->tmr_due && (!next || o->tmr_due < next)) next = o->tmr_due;
    }
    return next;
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
    case DAVE_OBJ_KEYEDEVENT:
        /* UN EVENTO CON CLAVE SIEMPRE ESTA SEÑALADO para una espera normal.
         *
         * Suena raro y el oraculo lo confirma (sync.c:221): un
         * `WaitForSingleObject` sobre el handle vuelve en el acto.  No es una
         * contradiccion: la espera CON clave —`NtWaitForKeyedEvent`— no pasa
         * por aqui, va por la tabla de citas.  El objeto en si no tiene
         * estado que esperar. */
        return 1;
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
#define DAVE_OBJQ_BASIC        0u
#define DAVE_OBJQ_NAME         1u
#define DAVE_OBJQ_TYPE         2u
#define DAVE_OBJQ_TYPES        3u
#define DAVE_OBJQ_HANDLE_FLAGS 4u   /* OBJ_INHERIT + OBJ_PROTECT_CLOSE · ver
                                      * dave_ht_set_flags y nt_set_information_object */



/* ── ObjectTypeInformation ────────────────────────────────────────────────
 *
 * NO es «el nombre del tipo en una UNICODE_STRING».  Eso devolvia daVE, y el
 * oraculo lee la estructura ENTERA: el mapeo generico, la mascara de accesos
 * validos, y las cuentas de objetos.  Con solo la cadena, `type->TypeName`
 * caia sobre los primeros 16 bytes —que son la UNICODE_STRING correcta— pero
 * todo lo demas era basura, y `add_object_type` (om.c:1583) comparaba el
 * mapeo generico de un tipo contra el del anterior y fallaba en cada uno.
 *
 * EL MAPEO GENERICO SALE DE `dave_ht_expand_generic`, no de una tabla propia.
 * Es la MISMA funcion que la tabla de handles usa para expandir GENERIC_ALL
 * al abrir.  Si fueran dos, esta llamada diria que GENERIC_WRITE da un
 * derecho que el handle luego no tiene — y el programa creeria tener permiso
 * para algo que le van a negar.  El oraculo lo comprueba de rebote: exige que
 * el mismo tipo devuelva el mismo mapeo en todas las llamadas.
 *
 * Layout verificado contra winternl.h:2598 · x64, 0x68 bytes. */
#define DAVE_OTI_SIZE 0x68u

static uint32_t query_type_info(dave_io_ctx_t *c, const dave_handle_entry_t *e,
                                const uint64_t *args)
{
    uint64_t buf = args[2], blen = args[3], rlp = args[4];
    const char *tn = dave_obj_type_name(e->type);
    size_t n = strlen(tn);
    uint32_t need = (uint32_t)(DAVE_OTI_SIZE + (n + 1) * 2);

    if (rlp) {
        uint32_t r = need;
        if (c->mem.write(c->mem.user, rlp, &r, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    if (blen < need) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;

    uint8_t b[DAVE_OTI_SIZE];
    memset(b, 0, sizeof(b));
    /* TypeName · el texto va DETRAS de la estructura, en el mismo buffer. */
    uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(n * 2 + 2);
    uint64_t strat = buf + DAVE_OTI_SIZE;
    memcpy(b + 0, &len, 2); memcpy(b + 2, &maxl, 2);
    memcpy(b + 8, &strat, 8);

    uint32_t live = 0, hw = 0;
    if (c->objs && (unsigned)e->type < 32) {
        live = c->objs->n_type[e->type];
        hw   = c->objs->hw_type[e->type];
    }
    /* Cuantos HANDLES nombran objetos de este tipo · se cuenta, no se
     * inventa: es el numero que un programa usa para ver si alguien mas tiene
     * abierto lo mismo que el. */
    uint32_t nh = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
        if (c->ht->e[i].in_use && c->ht->e[i].type == e->type) nh++;

    memcpy(b + 0x10, &live, 4);   /* TotalNumberOfObjects */
    memcpy(b + 0x14, &nh,   4);   /* TotalNumberOfHandles */
    memcpy(b + 0x28, &hw,   4);   /* HighWaterNumberOfObjects · el PICO REAL */
    memcpy(b + 0x2C, &nh,   4);   /* HighWater de handles · sin pico propio */

    /* LA MISMA FILA que usa la tabla de handles al abrir.
     *
     * El primer intento derivaba estos cuatro llamando a
     * `dave_ht_expand_generic`, que es casi lo mismo pero no: esa funcion le
     * suma al resultado los bits que ya venian en la mascara, y
     * `ValidAccessMask` salia de la UNION de los cuatro — que es parecido al
     * de Windows y no igual.  `KEY`, `Section`, `Token` y `KeyedEvent` llevan
     * SYNCHRONIZE en la mascara valida sin llevarlo en ningun generico. */
    const dave_genmap_t *g = dave_ht_genmap(e->type);
    uint32_t gr = g ? g->r : 0, gw = g ? g->w : 0;
    uint32_t gx = g ? g->x : 0, ga = g ? g->all : 0;
    memcpy(b + 0x44, &gr, 4); memcpy(b + 0x48, &gw, 4);
    memcpy(b + 0x4C, &gx, 4); memcpy(b + 0x50, &ga, 4);
    uint32_t valid = g ? g->valid : 0;
    memcpy(b + 0x54, &valid, 4);
    b[0x5A] = (uint8_t)e->type;    /* TypeIndex */

    if (c->mem.write(c->mem.user, buf, b, sizeof(b)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = (uint16_t)(uint8_t)tn[i];
        if (c->mem.write(c->mem.user, strat + i * 2, &wc, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    uint16_t z = 0;
    if (c->mem.write(c->mem.user, strat + n * 2, &z, 2) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── ObjectBasicInformation ───────────────────────────────────────────────
 *
 * Lo que este handle es, visto desde el handle: sus OBJ_*, su mascara
 * concedida y cuanta gente lo nombra.  Layout en winternl.h:2580 · 0x38 en
 * x64.
 *
 * `GrantedAccess` es la mascara YA EXPANDIDA que guarda la tabla, no la que
 * pidio el llamante.  Es la diferencia entre «pedi GENERIC_ALL» y «tengo
 * estos derechos», y es la que sirve: el oraculo mira si DELETE esta o no
 * para decidir si NtMakeTemporaryObject deberia funcionar. */
#define DAVE_OBI_SIZE 0x38u

static uint32_t query_basic_info(dave_io_ctx_t *c, const dave_handle_entry_t *e,
                                 const uint64_t *args)
{
    uint64_t buf = args[2], blen = args[3], rlp = args[4];
    if (rlp) {
        uint32_t r = DAVE_OBI_SIZE;
        if (c->mem.write(c->mem.user, rlp, &r, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    if (blen < DAVE_OBI_SIZE) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;

    uint8_t b[DAVE_OBI_SIZE];
    memset(b, 0, sizeof(b));
    uint32_t attrs = e->attrs;
    /* OBJ_PERMANENT vive en el OBJETO, no en el handle · dos handles al mismo
     * objeto tienen que decir lo mismo, y el segundo nunca paso el bit.  Se
     * DERIVA del objeto en vez de copiarse al abrir: copiarlo lo dejaria
     * congelado en el valor que tenia entonces, y NtMakeTemporaryObject lo
     * cambia despues. */
    dave_nt_obj_t *o = c->objs ? dave_objs_by_id(c->objs, e->obj_id) : 0;
    if (o && o->permanent) attrs |= 0x00000010u;
    else                   attrs &= ~0x00000010u;

    uint32_t gr = e->access;
    memcpy(b + 0x00, &attrs, 4);
    memcpy(b + 0x04, &gr, 4);

    uint32_t nh = 0;
    for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
        if (c->ht->e[i].in_use && c->ht->e[i].obj_id == e->obj_id) nh++;
    uint32_t np = o ? o->refs : nh;
    memcpy(b + 0x08, &nh, 4);       /* HandleCount  */
    memcpy(b + 0x0C, &np, 4);       /* PointerCount */

    if (c->mem.write(c->mem.user, buf, b, sizeof(b)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── ObjectTypesInformation ───────────────────────────────────────────────
 *
 * TODOS los tipos de una vez: un ULONG con la cuenta y detras las
 * OBJECT_TYPE_INFORMATION, cada una seguida de su nombre y la siguiente
 * ALINEADA A 8.  El alineado no es un detalle de formato: el llamante avanza
 * con `align_ptr(TypeName.Buffer + MaximumLength)` (om.c:2260), asi que
 * emitirlas pegadas hace que lea la segunda a mitad de la primera.
 *
 * Es como un programa descubre que tipos de objeto existen en el sistema sin
 * abrir ninguno — y una muestra que lo pregunta esta perfilando la maquina. */
static uint32_t query_types_info(dave_io_ctx_t *c, const uint64_t *args)
{
    uint64_t buf = args[2], blen = args[3], rlp = args[4];

    /* Los tipos que daVE PRESENTA son los de la tabla generada · la misma que
     * da el mapeo generico.  Anunciar uno que no esta ahi lo dejaria sin
     * mapeo, y el oraculo compara las dos cosas. */
    const size_t nt = sizeof(DAVE_GENMAP) / sizeof(DAVE_GENMAP[0]);

    uint32_t need = 8;    /* NumberOfTypes(4), alineado a 8 */
    for (size_t i = 0; i < nt; ++i) {
        size_t n = strlen(DAVE_GENMAP[i].type);
        uint32_t e = DAVE_OTI_SIZE + (uint32_t)((n + 1) * 2);
        need += (e + 7u) & ~7u;
    }
    if (rlp) {
        if (c->mem.write(c->mem.user, rlp, &need, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    if (blen < need) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;

    uint32_t count = (uint32_t)nt;
    if (c->mem.write(c->mem.user, buf, &count, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    { uint32_t z = 0; c->mem.write(c->mem.user, buf + 4, &z, 4); }

    uint64_t at = buf + 8;
    for (size_t i = 0; i < nt; ++i) {
        const dave_genmap_t *g = &DAVE_GENMAP[i];
        size_t n = strlen(g->type);
        uint8_t b[DAVE_OTI_SIZE];
        memset(b, 0, sizeof(b));
        uint16_t len = (uint16_t)(n * 2), maxl = (uint16_t)(n * 2 + 2);
        uint64_t strat = at + DAVE_OTI_SIZE;
        memcpy(b + 0, &len, 2); memcpy(b + 2, &maxl, 2);
        memcpy(b + 8, &strat, 8);
        memcpy(b + 0x44, &g->r, 4);   memcpy(b + 0x48, &g->w, 4);
        memcpy(b + 0x4C, &g->x, 4);   memcpy(b + 0x50, &g->all, 4);
        memcpy(b + 0x54, &g->valid, 4);
        b[0x5A] = (uint8_t)i;
        if (c->mem.write(c->mem.user, at, b, sizeof(b)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        for (size_t k = 0; k < n; ++k) {
            uint16_t wc = (uint16_t)(uint8_t)g->type[k];
            if (c->mem.write(c->mem.user, strat + k * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        uint16_t z = 0;
        if (c->mem.write(c->mem.user, strat + n * 2, &z, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        uint32_t e = DAVE_OTI_SIZE + (uint32_t)((n + 1) * 2);
        at += (e + 7u) & ~7u;
    }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_query_object(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* ObjectTypesInformation se pregunta SIN handle · es del sistema, no de
     * un objeto.  Buscar el handle primero convertia la llamada legitima
     * `NtQueryObject(NULL, ObjectTypesInformation, …)` en INVALID_HANDLE, y
     * con ella se perdia la enumeracion entera de tipos. */
    if (DAVE_ARG_U32(args[1]) == DAVE_OBJQ_TYPES)
        return query_types_info(c, args);

    /* Los PSEUDO-HANDLES se arman a mano · ver `dave_nt_pseudo_type` en
     * io.h.  Un proceso o un hilo apuntado asi no tiene nombre —el oraculo
     * espera la cadena vacia (om.c:1972)— y su acceso es TODO, que es lo que
     * significa un pseudo-handle: el objeto es uno mismo. */
    dave_handle_entry_t pseudo;
    const dave_handle_entry_t *e;
    dave_obj_type_t pt = dave_nt_pseudo_type(args[0]);
    if (pt != DAVE_OBJ_NONE) {
        memset(&pseudo, 0, sizeof(pseudo));
        pseudo.in_use = 1;
        pseudo.type   = pt;
        pseudo.access = 0x001FFFFFu;   /* PROCESS/THREAD_ALL_ACCESS */
        pseudo.obj_id = (pt == DAVE_OBJ_PROCESS) ? c->self_process_id : c->tid;
        e = &pseudo;
    } else {
        e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
    }

    uint32_t cls = DAVE_ARG_U32(args[1]);
    if (cls == DAVE_OBJQ_TYPE)  return query_type_info(c, e, args);
    if (cls == DAVE_OBJQ_BASIC) return query_basic_info(c, e, args);
    if (cls == DAVE_OBJQ_HANDLE_FLAGS) {
        /* El lado de lectura de nt_set_information_object · el llamador de
         * Win32 (SetHandleInformation) necesita el estado VIEJO antes de
         * combinarlo con la mascara, y sin esto leia basura (la llamada
         * completa estaba en DAVE_NT_STUB). */
        uint64_t buf = args[2], blen = args[3], rlp = args[4];
        if (rlp) { uint32_t r = 2; c->mem.write(c->mem.user, rlp, &r, 4); }
        if (blen < 2) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;
        uint8_t flags[2] = { (e->attrs & DAVE_OBJ_INHERIT) ? 1 : 0,
                             (e->attrs & DAVE_OBJ_PROTECT_CLOSE) ? 1 : 0 };
        if (c->mem.write(c->mem.user, buf, flags, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    if (cls != DAVE_OBJQ_NAME) {
        dave_nt_unmodeled(c, "NtQueryObject", cls);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }

    /* El nombre sale del OBJETO, no del handle · dos handles al mismo objeto
     * dan el mismo nombre, que es justo lo que esta llamada sirve para
     * descubrir. */
    const char *name = "";
    uint32_t nch = 0;

    /* ── PERO «EL OBJETO» VIVE EN TRES SITIOS ─────────────────────────────
     *
     * daVE tiene TRES almacenes con ids propios —los objetos con nombre, el
     * registro y los archivos— y `e->obj_id` significa una cosa distinta en
     * cada uno.  Un campo con tres significados y nada que diga cual: es la
     * familia de defecto que este arbol lleva pagando, y aqui se cobro.
     *
     * Preguntarle el nombre a un handle de CLAVE buscaba su id en el almacen
     * de objetos, donde no esta, y devolvia la cadena vacia — con exito.  El
     * oraculo lo ve como «wrong name (null)» y «unexpected len 0», y un
     * programa lo ve como un objeto anonimo, que es una respuesta legitima
     * sobre otro objeto.
     *
     * Y ESTUVO CERCA DE SER PEOR.  Las ids del registro se empaquetan como
     * `(n << 8) | gen` y las de objetos como `(gen << 32) | (slot+1)`, asi
     * que el `id_gen` de una clave da CERO — y la generacion cero no existe,
     * porque los contadores arrancan en uno.  O sea que devolver NULL fue
     * suerte de la codificacion, no diseño: con otro empaquetado, preguntarle
     * el nombre a una clave habria devuelto el nombre de UN EVENTO CUALQUIERA
     * con el mismo numero.
     *
     * El tipo del handle es lo unico que dice a que almacen ir, y por eso el
     * despacho es por tipo y no por «probar los tres a ver cual contesta». */
    if (e->type == DAVE_OBJ_KEY) {
        /* Las rutas del registro se guardan NORMALIZADAS (minusculas).  Eso
         * alcanza porque NT compara los nombres de objeto sin distinguir
         * mayusculas — el propio oraculo usa `wcsnicmp` (om.c:1622). */
        dave_reg_key_t *k = c->reg ? dave_reg_by_id(c->reg, e->obj_id) : NULL;
        if (k) { name = k->path; nch = k->path_len; }
    } else if (e->type == DAVE_OBJ_FILE) {
        /* ── UN ARCHIVO TIENE NOMBRE, Y NO ES SU NOMBRE BASE ──────────────
         *
         * `NtQueryObject` sobre un handle de archivo devolvia la cadena
         * VACIA: `e->obj_id` es una id del almacen de archivos y se estaba
         * buscando en el de objetos.  El MISMO defecto que las claves del
         * registro, en el tercer almacen.
         *
         * El nombre de un objeto FILE en NT es su ruta de DISPOSITIVO —
         * `\Device\HarddiskVolume1\...`, no `C:\...` ni el nombre a secas—,
         * y el prefijo sale del MISMO sitio que usa `ProcessImageFileName`
         * (dave/nt/info.c).  Dos sitios que inventen el prefijo por su cuenta
         * darian dos rutas de dispositivo para la misma maquina, y un
         * analista que las cruce concluiria que hay dos volumenes.
         *
         * El almacen indexa por nombre base —divergencia ya anotada— asi que
         * la ruta se arma con el prefijo y ese nombre.  Es lo que daVE PUEDE
         * decir con honestidad, y es mucho mas que nada. */
        static char fp[DAVE_NT_OBJ_NAME_MAX];
        dave_fs_file_t *f = c->fs ? dave_fs_by_id(c->fs, e->obj_id) : NULL;
        if (f) {
            /* `f->name` es la ruta completa con unidad (`C:\a\b`) · el volumen ya esta en el prefijo, asi que se le quita. */
            dave_nt_path_join(fp, sizeof(fp), DAVE_NT_DEVICE_PREFIX,
                              (f->name[1] == ':' && f->name[2] == '\\') ? f->name + 3 : f->name);
            name = fp;
            size_t n = 0; while (fp[n]) n++;
            nch = (uint32_t)n;
        }
    } else if (c->objs) {
        dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
        /* El largo sale de `name_stored` y NO de strlen · un nombre con un
         * NUL en medio se reportaria corto, y el oraculo compara el largo
         * (om.c:2867 esperaba 78 y recibia 76). */
        if (o) { name = o->name; nch = o->name_stored; }
    }
    return dave_nt_put_unicode_string_n(c, args[2], args[3], args[4], name,
                                        nch, 4);
}

/* ── NtSetInformationObject · SOLO ObjectHandleFlagInformation ───────────
 *
 * La mitad de escritura de lo que NtQueryObject ya lee: OBJ_INHERIT y
 * OBJ_PROTECT_CLOSE son bits que `dave_ht_close` viene consultando desde
 * siempre (ver el comentario ahi), pero hasta ahora nadie podia CAMBIARLOS
 * despues de abrir el handle — esta syscall estaba en DAVE_NT_STUB, asi
 * que el `SetHandleInformation` de kernel32 volvia ERROR_CALL_NOT_IMPLEMENTED
 * (visto en el oraculo: info.c, cuatro sitios distintos, mismo sintoma).
 *
 * El valor que llega es ABSOLUTO, no una mascara — eso lo resuelve el
 * LLAMADOR (el Win32 SetHandleInformation lee el estado viejo con
 * NtQueryObject y combina antes de llamar aca), igual que en NT real. */
static uint32_t nt_set_information_object(void *ctx, const uint64_t *args,
                                          uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t cls = DAVE_ARG_U32(args[1]);
    if (cls != DAVE_OBJQ_HANDLE_FLAGS) {
        dave_nt_unmodeled(c, "NtSetInformationObject", cls);
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }

    uint64_t buf = args[2], blen = args[3];
    /* OBJECT_HANDLE_FLAG_INFORMATION son dos BOOLEAN · 2 bytes, sin relleno
     * (winternl.h:2575). */
    if (blen < 2) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return DAVE_STATUS_ACCESS_VIOLATION;

    uint8_t flags[2];
    if (c->mem.read(c->mem.user, buf, flags, 2) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    return dave_ht_set_flags(c->ht, (dave_handle_t)args[0], flags[0], flags[1]);
}

int dave_object_register(void)
{
    uint16_t id = dave_nt_by_name("NtQueryObject")
                ? dave_nt_by_name("NtQueryObject")->id : DAVE_NT_ID_NONE;
    int ok = id != DAVE_NT_ID_NONE && dave_nt_register(id, nt_query_object);

    uint16_t id2 = dave_nt_by_name("NtSetInformationObject")
                 ? dave_nt_by_name("NtSetInformationObject")->id : DAVE_NT_ID_NONE;
    if (id2 != DAVE_NT_ID_NONE)
        ok = dave_nt_register(id2, nt_set_information_object) && ok;

    return ok ? 1 : 0;
}

/* ── LAS CITAS DE LOS EVENTOS CON CLAVE ───────────────────────────────────
 *
 * Todo el mecanismo son cuatro operaciones sobre una tabla, y viven aqui —y
 * no en sync.c— por la misma razon que `dave_wait_check`: el estado de los
 * objetos tiene UN dueño.  Si el lado de la espera y el lado del soltar
 * llevaran cada uno su media tabla, la primera vez que uno se limpiara sin
 * que el otro se enterara habria un hilo esperando a un fantasma. */

int dave_ke_match(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t key,
                  int release)
{
    if (!s) return 0;
    for (int i = 0; i < DAVE_KE_MAX; ++i) {
        if (!s->ke[i].in_use || s->ke[i].done) continue;
        if (s->ke[i].obj_id != obj_id || s->ke[i].key != key) continue;
        /* EL PAR ES EL DEL LADO CONTRARIO · dos hilos que esperan con la
         * misma clave no se liberan entre si, y casarlos seria inventar una
         * cita que nadie pidio. */
        if (!!s->ke[i].release == !!release) continue;
        s->ke[i].done = 1;
        return 1;
    }
    return 0;
}

int dave_ke_park(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid,
                 uint64_t key, int release)
{
    if (!s) return 0;
    for (int i = 0; i < DAVE_KE_MAX; ++i) {
        if (s->ke[i].in_use) continue;
        s->ke[i].in_use  = 1;
        s->ke[i].release = release ? 1 : 0;
        s->ke[i].done    = 0;
        s->ke[i].obj_id  = obj_id;
        s->ke[i].tid     = tid;
        s->ke[i].key     = key;
        return 1;
    }
    s->n_ke_dropped++;
    return 0;
}

int dave_ke_take(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid)
{
    if (!s) return 0;
    for (int i = 0; i < DAVE_KE_MAX; ++i) {
        if (!s->ke[i].in_use || !s->ke[i].done) continue;
        if (s->ke[i].obj_id != obj_id || s->ke[i].tid != tid) continue;
        s->ke[i].in_use = 0;
        return 1;
    }
    return 0;
}

void dave_ke_drop(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid)
{
    if (!s) return;
    for (int i = 0; i < DAVE_KE_MAX; ++i)
        if (s->ke[i].in_use && s->ke[i].obj_id == obj_id &&
            s->ke[i].tid == tid)
            s->ke[i].in_use = 0;
}
