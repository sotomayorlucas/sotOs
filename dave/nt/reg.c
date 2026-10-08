/*
 * daVE · las Nt* del REGISTRO · Hito 4.
 *
 * El porque del registro —persistencia y deteccion de entorno— esta en
 * dave/reg/store.h.  Aqui esta la traduccion a NT, y lo que importa de esta
 * capa son tres cosas:
 *
 * LA RUTA RELATIVA ES LA FORMA NORMAL DE USARLO
 *
 * Casi nadie abre `\Registry\Machine\Software\…\Run` de una vez: abre
 * `\Registry\Machine` y despues va bajando con `RootDirectory` puesto a un
 * handle ya abierto.  Un modelo que solo entienda rutas absolutas contesta
 * OBJECT_NAME_NOT_FOUND a la mitad del mundo real, y lo hace justo en el
 * segundo paso — cuando el programa ya creia que iba bien.
 *
 * LA DISPOSICION NO ES DECORACION
 *
 * `NtCreateKey` dice si CREO la clave o ABRIO una que ya estaba.  Es el mismo
 * mecanismo que `STATUS_OBJECT_NAME_EXISTS` en los objetos con nombre, y lo
 * usa lo mismo: una muestra que quiere saber si ya se instalo en esta
 * maquina.  Devolver siempre «la cree» le oculta el hecho y cambia su
 * comportamiento.
 *
 * LOS HANDLES SON CAPACIDADES, TAMBIEN AQUI
 *
 * Un handle abierto con KEY_READ no escribe.  Sin eso, el modelo de
 * capacidades tiene un agujero con forma de registro.
 */
#include "io.h"
#include "../reg/store.h"
#include "../nt_table.h"
#include <string.h>
#include <stdio.h>

#define DAVE_STATUS_CANNOT_DELETE      0xC0000121u
#define DAVE_STATUS_NO_MORE_ENTRIES    0x8000001Au
#define DAVE_STATUS_BUFFER_OVERFLOW    0x80000005u
#define DAVE_STATUS_BUFFER_TOO_SMALL   0xC0000023u
/* NtDeleteKey deja el handle VIVO y la clave marcada · toda operacion
 * posterior sobre ese handle (salvo NtDeleteKey de nuevo, y NtClose)
 * contesta esto, no STATUS_INVALID_HANDLE.  Ver dave/reg/store.h. */
#define DAVE_STATUS_KEY_DELETED        0xC000017Cu

/* ACCESS_MASK del registro · um/winnt.h. */
#define DAVE_KEY_QUERY_VALUE       0x0001u
#define DAVE_KEY_SET_VALUE         0x0002u
#define DAVE_KEY_CREATE_SUB_KEY    0x0004u
#define DAVE_KEY_ENUMERATE_SUB_KEYS 0x0008u

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static void reg_prov(dave_io_ctx_t *c, uint8_t pred, const char *nt,
                     uint64_t obj, uint32_t st, uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid; ev.subj_tid = c->tid;
    ev.nt_id = id_of(nt);
    ev.pred = pred;
    ev.objkind = DAVE_OBJK_STO;
    ev.object = obj;
    ev.status = st;
    ev.extra = extra;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

/* La ruta COMPLETA que nombra un OBJECT_ATTRIBUTES · absoluta, o relativa a
 * `RootDirectory` si viene puesto.  Ver el comentario de arriba: la relativa
 * es la forma normal, no el caso raro. */
/* EL LARGO SE LLEVA DE PUNTA A PUNTA · NUNCA SE RECALCULA CON `strlen`.
 *
 * Un nombre de objeto de NT es una UNICODE_STRING y PUEDE llevar un NUL
 * adentro: `\Software\wine\0test` es una clave distinta de
 * `\Software\wine`.  `dave_nt_read_oa_name` ya devolvia el largo correcto —
 * era esta funcion la que lo tiraba y volvia a medir con `strlen`, y con eso
 * las dos rutas colapsaban en una.
 *
 * No fallaba: `NtOpenKey` de la segunda devolvia LA PRIMERA, con exito.  Para
 * un sistema cuyo producto es la visibilidad eso es un agujero con intencion
 * — una muestra le esconde una clave a daVE poniendole un NUL al nombre.
 *
 * Devuelve el largo de la ruta normalizada, o negativo. */
/* ── QUE VISTA DEL REGISTRO PIDE ESTA LLAMADA ─────────────────────────────
 *
 * Tres entradas y un orden que importa:
 *
 *   · `KEY_WOW64_64KEY` en el acceso · la vista NATIVA, aunque llame un
 *     proceso de 32 bits;
 *   · `KEY_WOW64_32KEY` en el acceso · la vista de 32, aunque llame uno de 64;
 *   · sin ninguna de las dos · la que corresponde al ANCHO del llamador.
 *
 * Las banderas GANAN sobre el ancho porque son una peticion explicita, y un
 * programa las usa justo para mirar la otra vista: un instalador de 64 bits
 * que escribe la clave de 32 lo hace con `KEY_WOW64_32KEY`.  Decidirlo solo
 * con `is32` le daria la vista equivocada precisamente a quien sabe lo que
 * esta pidiendo.
 *
 * Y las dos juntas no son una contradiccion que daVE tenga que resolver —
 * Windows se queda con la de 64— asi que el orden de las comprobaciones ES la
 * regla. */
static int wants_view32(dave_io_ctx_t *c, uint32_t access)
{
    if (access & DAVE_KEY_WOW64_64KEY) return 0;
    if (access & DAVE_KEY_WOW64_32KEY) return 1;
    return c->is32 ? 1 : 0;
}

static int oa_full_path(dave_io_ctx_t *c, uint64_t oa, char *out, size_t cap)
{
    char name[DAVE_REG_PATH_MAX];
    int nlen = dave_nt_read_oa_name(c, oa, name, sizeof(name));
    if (nlen < 0) return -1;
    { extern int dave_prov_echo_on(void);
      if (dave_prov_echo_on()) printf("[dave] nt ·   clave «%.*s»\n", nlen, name); }

    uint64_t root = 0;
    if (oa && c->mem.read(c->mem.user, oa + 8, &root, 8) != 0) return -1;

    if (!root) {
        if (nlen == 0) return -1;
        return dave_reg_normalize_n(name, (size_t)nlen, out, cap);
    }

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)root);
    if (!e || e->type != DAVE_OBJ_KEY) return -2;      /* raiz que no es clave */
    dave_reg_key_t *k = dave_reg_by_id(c->reg, e->obj_id);
    if (!k) return -2;
    /* Abrir/crear BAJO una raiz borrada es STATUS_KEY_DELETED, no
     * OBJECT_NAME_NOT_FOUND · reg.c:1826 lo mide justo asi con
     * `attr.RootDirectory` puesto a un handle que `NtDeleteKey` ya toco.
     * El -3 es un sentinel LOCAL a esta funcion; los dos llamadores lo
     * traducen. */
    if (k->deleted) return -3;

    /* Sin nombre, la ruta ES la de la raiz · `NtOpenKey(root, "")` duplica el
     * handle, no falla. */
    char joined[DAVE_REG_PATH_MAX];
    size_t n = k->path_len;
    if (n > sizeof(joined)) return -1;
    memcpy(joined, k->path, n);
    if (nlen > 0) {
        if (n + 1 + (size_t)nlen > sizeof(joined)) return -1;
        joined[n] = '\\';
        memcpy(joined + n + 1, name, (size_t)nlen);
        n += 1 + (size_t)nlen;
    }
    return dave_reg_normalize_n(joined, n, out, cap);
}

/* Resuelve un handle a su clave, comprobando el TIPO y el ACCESO pedido. */
static dave_reg_key_t *key_of(dave_io_ctx_t *c, uint64_t h, uint32_t need,
                              uint32_t *st)
{
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    if (e->type != DAVE_OBJ_KEY) { *st = DAVE_STATUS_OBJECT_TYPE_MISMATCH; return 0; }
    if (need) {
        *st = dave_ht_check_access(c->ht, (dave_handle_t)h, need);
        if (*st != DAVE_STATUS_SUCCESS) return 0;
    }
    dave_reg_key_t *k = dave_reg_by_id(c->reg, e->obj_id);
    if (!k) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    *st = DAVE_STATUS_SUCCESS;
    return k;
}

static uint32_t bind_handle(dave_io_ctx_t *c, uint64_t out_ptr,
                            dave_reg_key_t *k, uint32_t access)
{
    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_KEY, (uint64_t)(uintptr_t)k,
                                 k->obj_id, (dave_access_t)access, 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, out_ptr, &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── UN OPEN QUE FALLA DEJA EL HANDLE EN CERO ────────────────────────────
 *
 * El mismo criterio que en el gestor de objetos (ver `om_clear_out`): NT
 * escribe el handle de salida ANTES de nada, y un llamador que mire el handle
 * en vez del NTSTATUS usaria lo que tenia en la variable.  El oraculo pone
 * `0xdeadbeef` ahi a proposito y lo comprueba en las cuatro puertas del
 * registro (om.c:1095 y siguientes).
 *
 * Que este escrito dos veces —una aqui y otra en om.c— no es un descuido: son
 * dos almacenes distintos con dos tipos de handle distintos, y la funcion es
 * de tres lineas.  Lo que SI tiene que ser uno es el criterio, y por eso este
 * comentario apunta al otro. */
static uint32_t reg_clear_out(dave_io_ctx_t *c, uint64_t out_ptr)
{
    dave_handle_t z = 0;
    if (!out_ptr) return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, out_ptr, &z, sizeof(z)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* `OBJ_OPENLINK` · la OTRA puerta para «no sigas el enlace».
 *
 * NT la acepta por dos sitios: como bandera de `OBJECT_ATTRIBUTES` y como
 * opcion de `NtOpenKeyEx`.  Son el mismo pedido y tienen que dar el mismo
 * resultado — si una funcionara y la otra no, un programa que use la que no
 * abriria la clave equivocada creyendo que ve el enlace. */
#define DAVE_OBJ_OPENLINK 0x00000100u

static int oa_openlink(dave_io_ctx_t *c, uint64_t oa)
{
    uint32_t a = 0;
    if (!oa) return 0;
    if (c->mem.read(c->mem.user, oa + 24, &a, 4) != 0) return 0;
    return (a & DAVE_OBJ_OPENLINK) ? 1 : 0;
}

/* NtCreateKey(*Key, Access, OA, TitleIndex, Class, CreateOptions, *Disposition) */
static uint32_t nt_create_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;

    { uint32_t cz = reg_clear_out(c, args[0]);   /* ver `reg_clear_out` */
      if (cz != DAVE_STATUS_SUCCESS) return cz; }

    char path[DAVE_REG_PATH_MAX];
    int n = oa_full_path(c, args[2], path, sizeof(path));
    if (n == -3) return DAVE_STATUS_KEY_DELETED;
    if (n == -2) return DAVE_STATUS_INVALID_HANDLE;
    if (n < 0) return DAVE_STATUS_INVALID_PARAMETER;

    int created = 0;
    /* La vista se aplica DESPUES de armar la ruta y ANTES de tocar el
     * almacen · redirigir a medias dejaria el padre en una vista y la hija en
     * la otra. */
    char view[DAVE_REG_PATH_MAX];
    n = dave_reg_wow64(path, (size_t)n,
                       wants_view32(c, DAVE_ARG_U32(args[1])),
                       view, sizeof(view));
    if (n < 0) return DAVE_STATUS_INVALID_PARAMETER;

    /* ── `REG_OPTION_CREATE_LINK` · LA CLAVE ES UN ENLACE ────────────────
     *
     * Y hay que decidirlo AL CREAR: una clave normal no se vuelve enlace
     * despues.  El destino llega en un segundo paso, escribiendo el valor
     * `SymbolicLinkValue`, asi que entre medio existe un enlace SIN destino —
     * que es una clave que existe y no se puede abrir.  NT contesta
     * OBJECT_NAME_NOT_FOUND a eso, y para poder contestarlo hay que poder
     * representarlo. */
    uint32_t copts = DAVE_ARG_U32(args[5]);
    /* CREAR TAMBIEN SIGUE LOS ENLACES · `NtCreateKey` sobre la ruta de un
     * enlace devuelve la clave DESTINO, igual que abrir.  La excepcion es
     * crear el enlace mismo, que por definicion no puede seguirse a si
     * mismo. */
    if (!(copts & 0x2u) && !oa_openlink(c, args[2])) {
        int fn = dave_reg_follow_link(c->reg, view, (size_t)n, sizeof(view));
        if (fn < 0) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        n = fn;
    }
    dave_reg_key_t *k = dave_reg_create_n(c->reg, view, (size_t)n, &created);
    if (!k) {
        /* Sin padre es OBJECT_NAME_NOT_FOUND y no un error de recursos · NT
         * no crea rutas intermedias, y decir «no hay memoria» mandaria a
         * buscar el problema al sitio equivocado. */
        return c->reg->n_exhausted ? DAVE_STATUS_INSUFFICIENT_RESOURCES
                                   : DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (created && (copts & 0x2u /*REG_OPTION_CREATE_LINK*/)) k->is_link = 1;

    uint32_t st = bind_handle(c, args[0], k, DAVE_ARG_U32(args[1]));
    if (st != DAVE_STATUS_SUCCESS) return st;

    /* LA DISPOSICION · ver el comentario de arriba.  Es opcional en la
     * llamada, y cuando viene hay que ponerla: dejarla sin escribir hace que
     * el programa lea su propia basura y decida con ella. */
    if (args[6]) {
        uint32_t disp = created ? DAVE_REG_CREATED_NEW_KEY
                                : DAVE_REG_OPENED_EXISTING_KEY;
        if (c->mem.write(c->mem.user, args[6], &disp, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    reg_prov(c, created ? DAVE_PRED_CREATE : DAVE_PRED_OPEN, "NtCreateKey",
             k->obj_id, DAVE_STATUS_SUCCESS, (uint64_t)created);
    return DAVE_STATUS_SUCCESS;
}

/* NtOpenKey(*Key, Access, OA) */
static uint32_t open_key_opts(void *ctx, const uint64_t *args, uint64_t *out,
                              uint32_t open_opts);

static uint32_t nt_open_key(void *ctx, const uint64_t *args, uint64_t *out)
{ return open_key_opts(ctx, args, out, 0); }

static uint32_t open_key_opts(void *ctx, const uint64_t *args, uint64_t *out,
                              uint32_t open_opts)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;

    { uint32_t cz = reg_clear_out(c, args[0]);   /* ver `reg_clear_out` */
      if (cz != DAVE_STATUS_SUCCESS) return cz; }

    char path[DAVE_REG_PATH_MAX];
    int n = oa_full_path(c, args[2], path, sizeof(path));
    if (n == -3) return DAVE_STATUS_KEY_DELETED;
    if (n == -2) return DAVE_STATUS_INVALID_HANDLE;
    if (n < 0) return DAVE_STATUS_INVALID_PARAMETER;

    char view[DAVE_REG_PATH_MAX];
    n = dave_reg_wow64(path, (size_t)n,
                       wants_view32(c, DAVE_ARG_U32(args[1])),
                       view, sizeof(view));
    if (n < 0) return DAVE_STATUS_INVALID_PARAMETER;

    /* ── ABRIR UN ENLACE POR SU NOMBRE DEVUELVE EL DESTINO ───────────────
     *
     * Esa es toda la razon de ser de un enlace de registro, y es la que un
     * analisis pierde si no lo modela: una muestra hace que
     * `…\CurrentVersion\Run` apunte a otra parte, escribe ahi, y quien mire
     * `Run` ve una clave vacia.
     *
     * `REG_OPTION_OPEN_LINK` pide lo contrario —el enlace MISMO— y esa es la
     * unica forma de verlo.  La bandera la trae `NtOpenKeyEx`; `NtOpenKey` a
     * secas siempre sigue. */
    if (!(open_opts & 0x8u /*REG_OPTION_OPEN_LINK*/) && !oa_openlink(c, args[2])) {
        int fn = dave_reg_follow_link(c->reg, view, (size_t)n, sizeof(view));
        if (fn < 0) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
        n = fn;
    }

    dave_reg_key_t *k = dave_reg_open_n(c->reg, view, (size_t)n);
    if (!k) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    k->n_reads++;
    uint32_t st = bind_handle(c, args[0], k, DAVE_ARG_U32(args[1]));
    if (st == DAVE_STATUS_SUCCESS)
        reg_prov(c, DAVE_PRED_OPEN, "NtOpenKey", k->obj_id, st, 0);
    return st;
}

/* ── `NtQueryLicenseValue` · NO ES UNA CONSULTA DE REGISTRO MAS ──────────
 *
 * No toma handle: toma un NOMBRE suelto y contesta desde la politica de
 * licencia de la maquina.  Era un stub declarado, y lo que el oraculo mide no
 * es el dato sino el ORDEN de las validaciones — veinte aserciones que
 * comprueban que `type` y `ResultLength` NO SE TOCAN cuando la llamada falla.
 *
 * Ese es el punto: un llamador los inicializa en basura y mira uno de los dos
 * despues.  Si un camino de error los escribe, la basura se vuelve un dato
 * creible.  Por eso las comprobaciones van en este orden y ninguna escribe
 * antes de haber decidido.
 *
 * DONDE VIVE EL DATO · en `…\System\CurrentControlSet\Control\ProductOptions`.
 * En Windows moderno los valores de licencia salen de decodificar el blob
 * binario `ProductPolicy`; daVE los guarda como valores normales de esa clave.
 * Es una divergencia ANOTADA y observable: quien lea el blob directamente no
 * encontrara nada. */
#define DAVE_LICENSE_KEY "\\registry\\machine\\system\\currentcontrolset" \
                         "\\control\\productoptions"

/* ── UN NOMBRE DE VALOR QUE NO ENTRA NO SE RECORTA ───────────────────────
 *
 * Recortarlo hace que dos nombres distintos colapsen en uno: quien escriba
 * `…aaaa_uno` y `…aaaa_dos` termina con UN valor, y el segundo se lleva
 * puesto el primero sin que nada lo diga.
 *
 * NT tiene su propio tope (16383 caracteres) y daVE uno mucho mas chico, que
 * es una limitacion DECLARADA.  Lo que no puede diferir es la RESPUESTA en el
 * tope: un nombre demasiado largo es INVALID_PARAMETER al escribir, y
 * OBJECT_NAME_NOT_FOUND al leer o borrar — porque un nombre que no se puede
 * escribir tampoco puede estar guardado.
 *
 * Devuelve 0 si el nombre entra, 1 si es demasiado largo, -1 si la memoria no
 * se pudo leer.  Un nombre VACIO es legitimo: es el valor por omision de la
 * clave. */
static int read_value_name(dave_io_ctx_t *c, uint64_t us, char *out, size_t cap)
{
    out[0] = 0;
    if (!us) return 0;                       /* sin UNICODE_STRING · el default */
    uint16_t nlen = 0; uint64_t nbuf = 0;
    if (c->mem.read(c->mem.user, us, &nlen, 2) != 0 ||
        c->mem.read(c->mem.user, us + 8, &nbuf, 8) != 0)
        return -1;
    size_t chars = nlen / 2;
    if (!chars || !nbuf) return 0;
    if (chars >= cap) return 1;              /* NO se recorta · se dice */
    for (size_t i = 0; i < chars; ++i) {
        uint16_t wc = 0;
        if (c->mem.read(c->mem.user, nbuf + i * 2, &wc, 2) != 0) return -1;
        out[i] = wc < 0x80 ? (char)wc : '?';
    }
    out[chars] = 0;
    return 0;
}

static uint32_t nt_query_license(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* 1 · el nombre tiene que existir Y no estar vacio, 2 · y hace falta
     *     donde devolver el largo.  Las dos ANTES de tocar nada. */
    if (!args[0] || !args[4]) return DAVE_STATUS_INVALID_PARAMETER;

    uint16_t nlen = 0; uint64_t nbuf = 0;
    if (c->mem.read(c->mem.user, args[0], &nlen, 2) != 0 ||
        c->mem.read(c->mem.user, args[0] + 8, &nbuf, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (!nlen || !nbuf) return DAVE_STATUS_INVALID_PARAMETER;

    char name[DAVE_REG_NAME_MAX];
    size_t chars = nlen / 2;
    if (chars >= sizeof(name)) chars = sizeof(name) - 1;
    for (size_t i = 0; i < chars; ++i) {
        uint16_t wc = 0;
        if (c->mem.read(c->mem.user, nbuf + i * 2, &wc, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        name[i] = wc < 0x80 ? (char)wc : '?';
    }
    name[chars] = 0;

    dave_reg_key_t *k = dave_reg_open(c->reg, DAVE_LICENSE_KEY);
    const dave_reg_value_t *v = k ? dave_reg_value_get(k, name) : 0;
    /* 3 · no esta · y `type` y el largo SIGUEN COMO ESTABAN. */
    if (!v) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;

    /* Desde aca si se escribe · la llamada ya encontro el valor.  El TIPO se
     * informa aunque el buffer no alcance: es lo que el llamador necesita
     * para decidir cuanto pedir en la segunda vuelta. */
    if (args[1] && c->mem.write(c->mem.user, args[1], &v->type, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[4], &v->size, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (DAVE_ARG_U32(args[3]) < v->size) return DAVE_STATUS_BUFFER_TOO_SMALL;
    if (v->size && c->mem.write(c->mem.user, args[2], v->data, v->size) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── `NtOpenKeyEx` · LA MISMA, CON OPCIONES ──────────────────────────────
 *
 * `NtOpenKeyEx(Key, Access, OA, OpenOptions)` es `NtOpenKey` mas un ULONG de
 * opciones.  La unica que importa es `REG_OPTION_OPEN_LINK`: abre la clave de
 * ENLACE en vez de seguirla.
 *
 * daVE no modela enlaces simbolicos de REGISTRO —los del espacio de nombres de
 * objetos si, pero son otra cosa— y en un registro sin enlaces las dos formas
 * de abrir dan la MISMA clave.  O sea que ignorar la opcion no es un stub
 * silencioso: es la respuesta correcta mientras no haya enlaces, y esta
 * dicho.  El dia que los haya, este es el sitio.
 *
 * Lo que SI cambia es que ahora la llamada existe.  Era un stub declarado, y
 * reg.c la usa para todo el bloque de enlaces: veintiuna aserciones median
 * sobre un handle que nunca se abrio. */
static uint32_t nt_open_key_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t opts = DAVE_ARG_U32(args[3]);
    /* `REG_OPTION_OPEN_LINK` es 0x8 · cualquier OTRA opcion no se conoce, y
     * una opcion desconocida que se ignora es memoria que no cumple lo
     * pedido, igual que en los parametros extendidos de la memoria. */
    if (opts & ~0x8u) {
        dave_nt_unmodeled(c, "NtOpenKeyEx", opts);
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }
    return open_key_opts(ctx, args, out, opts);
}

/* NtDeleteKey(Key) */
static uint32_t nt_delete_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], 0x10000u /* DELETE */, &st);
    if (!k) return st;
    uint64_t id = k->obj_id;
    st = dave_reg_delete_key(c->reg, k);
    reg_prov(c, DAVE_PRED_DELETE, "NtDeleteKey", id, st, 0);
    return st;
}

/* ── `NtRenameKey(Key, NewName)` · SOLO EL ULTIMO COMPONENTE ─────────────
 *
 * La clave se queda donde esta y cambia de nombre.  Un «rename» que aceptara
 * una ruta entera MOVERIA la clave de padre, y NT no hace eso — es la
 * confusion natural con `NtSetInformationFile(FileRenameInformation)`, que si
 * mueve.
 *
 * Importa porque es una forma barata de esconder persistencia: renombrar
 * `Run` deja el contenido donde estaba pero bajo otro nombre, y un analisis
 * que solo mire la creacion de claves no ve nada pasar.
 *
 * Los codigos que el oraculo separa (reg.c:2377-2412), y que no son
 * intercambiables:
 *
 *   handle 0 y nombre NULL   → ACCESS_VIOLATION   · se mira el PUNTERO primero
 *   handle 0 y nombre bueno  → INVALID_HANDLE
 *   nombre con largo CERO    → INVALID_PARAMETER  · existe pero no dice nada
 *   handle sin DELETE        → ACCESS_DENIED      · renombrar BORRA un nombre
 *   al MISMO nombre          → CANNOT_DELETE
 */
static uint32_t nt_rename_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* El nombre se lee ANTES de mirar el handle · el oraculo pasa el mismo
     * handle invalido con y sin nombre y espera codigos distintos. */
    char leaf[DAVE_REG_PATH_MAX];
    int rv = read_value_name(c, args[1], leaf, sizeof(leaf));
    if (rv < 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (rv > 0) return DAVE_STATUS_INVALID_PARAMETER;   /* no entra */
    int n = 0; while (leaf[n]) n++;
    if (n == 0) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t st = 0;
    /* RENOMBRAR PIDE LAS DOS COSAS · borra un nombre y crea otro, asi que
     * hace falta `DELETE` **y** los derechos de escritura de una clave
     * (`KEY_SET_VALUE | KEY_CREATE_SUB_KEY`).
     *
     * No es una suposicion: el oraculo abre la clave con `KEY_READ|DELETE`
     * —que tiene el borrado pero no la escritura— y exige ACCESS_DENIED
     * (reg.c:2402), y despues la reabre con `KEY_WRITE|DELETE` y exige que
     * funcione.  Pedir solo DELETE dejaria renombrar con un handle de solo
     * lectura, que es media capacidad de mas. */
    dave_reg_key_t *k = key_of(c, args[0],
                               0x10000u /*DELETE*/ | 0x2u /*SET_VALUE*/ |
                               0x4u /*CREATE_SUB_KEY*/, &st);
    if (!k) return st;

    /* AL MISMO NOMBRE NO · NT lo cuenta como «no se puede borrar el que
     * hay», que es literalmente lo que pasa: el destino esta ocupado por el
     * propio origen. */
    { size_t cut = 0;
      for (uint16_t i = 0; i < k->path_len; ++i)
          if (k->path[i] == '\\') cut = i;
      if ((size_t)k->path_len == cut + 1 + (size_t)n) {
          int igual = 1;
          for (int i = 0; i < n; ++i) {
              char a = k->path[cut + 1 + i], b = leaf[i];
              if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
              if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
              if (a != b) { igual = 0; break; }
          }
          if (igual) return DAVE_STATUS_CANNOT_DELETE;
      } }

    uint64_t id = k->obj_id;
    st = dave_reg_rename(c->reg, k, leaf, (size_t)n);
    reg_prov(c, DAVE_PRED_WRITE, "NtRenameKey", id, st, 0);
    return st;
}

/* NtSetValueKey(Key, *Name, TitleIndex, Type, Data, Size) */
/* Compara dos nombres de valor SIN distinguir mayusculas · el registro no las
 * distingue en ningun sitio, y esta comparacion decide si una escritura es el
 * destino de un enlace o un dato cualquiera. */
static int dave_reg_name_eq(const char *a, const char *b)
{
    for (;; ++a, ++b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
        if (!x) return 1;
    }
}

static uint32_t nt_set_value(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], DAVE_KEY_SET_VALUE, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;

    char name[DAVE_REG_NAME_MAX];
    { int r = read_value_name(c, args[1], name, sizeof(name));
      if (r < 0) return DAVE_STATUS_ACCESS_VIOLATION;
      /* Escribir un nombre que no entra es INVALID_PARAMETER · recortarlo
       * colapsaria dos nombres distintos en uno, y el segundo se llevaria
       * puesto al primero sin que nada lo diga. */
      if (r > 0) return DAVE_STATUS_INVALID_PARAMETER; }

    uint32_t size = DAVE_ARG_U32(args[5]);
    uint8_t data[DAVE_REG_DATA_MAX];
    if (size > sizeof(data)) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    if (size && (!args[4] ||
                 c->mem.read(c->mem.user, args[4], data, size) != 0))
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* ── EN UNA CLAVE DE ENLACE SOLO SE ESCRIBE `SymbolicLinkValue` ─────
     *
     * Un enlace no guarda datos: guarda UN destino.  NT rechaza cualquier
     * otro nombre con ACCESS_DENIED, y esa negativa es la que impide que un
     * enlace se use como clave normal — que seria una clave que a veces es
     * ella misma y a veces otra.
     *
     * Y el destino se guarda TAMBIEN en el campo propio de la clave, no solo
     * como valor.  Tenerlo en un solo sitio obligaria a que el resolvedor
     * busque un valor por nombre en cada salto; tenerlo en dos y no
     * sincronizarlos seria el defecto de siempre, asi que se escriben juntos
     * y en el mismo sitio. */
    int es_link_val = (name[0] &&
                       (name[0] == 'S' || name[0] == 's') &&
                       dave_reg_name_eq(name, "SymbolicLinkValue"));
    if (k->is_link && !es_link_val) return DAVE_STATUS_ACCESS_DENIED;
    /* Y EL TIPO TIENE QUE SER `REG_LINK` · `SymbolicLinkValue` con REG_SZ es
     * una cadena que PARECE un destino y no lo es.  NT lo rechaza con el
     * mismo ACCESS_DENIED, y hace bien: aceptarlo dejaria un enlace cuyo
     * destino no se sigue, o sea una clave que a veces redirige y a veces no
     * segun como se escribio el valor. */
    if (k->is_link && es_link_val && DAVE_ARG_U32(args[3]) != DAVE_REG_LINK)
        return DAVE_STATUS_ACCESS_DENIED;
    if (k->is_link && es_link_val) {
        /* El destino llega en UTF-16 · se pasa a la forma normalizada que usa
         * el almacen, que es la misma que compara el resolvedor. */
        char t[DAVE_REG_PATH_MAX], tn[DAVE_REG_PATH_MAX];
        size_t tc = size / 2;
        if (tc >= sizeof(t)) return DAVE_STATUS_INVALID_PARAMETER;
        for (size_t i = 0; i < tc; ++i) {
            uint16_t wc; memcpy(&wc, data + i * 2, 2);
            t[i] = wc < 0x80 ? (char)wc : '?';
        }
        int tl = dave_reg_normalize_n(t, tc, tn, sizeof(tn));
        if (tl < 0) return DAVE_STATUS_INVALID_PARAMETER;
        memcpy(k->link_target, tn, (size_t)tl);
        k->link_len = (uint16_t)tl;
    }

    st = dave_reg_value_set(c->reg, k, name, DAVE_ARG_U32(args[3]), data, size);
    reg_prov(c, DAVE_PRED_WRITE, "NtSetValueKey", k->obj_id, st,
             dave_reg_is_autorun(k->path));
    return st;
}

/* NtDeleteValueKey(Key, *Name) */
static uint32_t nt_delete_value(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], DAVE_KEY_SET_VALUE, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;
    char name[DAVE_REG_NAME_MAX];
    { int r = read_value_name(c, args[1], name, sizeof(name));
      if (r < 0) return DAVE_STATUS_ACCESS_VIOLATION;
      /* Un nombre que no se puede escribir tampoco puede estar guardado. */
      if (r > 0) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND; }
    st = dave_reg_value_del(k, name);
    reg_prov(c, DAVE_PRED_DELETE, "NtDeleteValueKey", k->obj_id, st, 0);
    return st;
}

/* Escribe `src` de `n` bytes en el buffer del cliente con la semantica de
 * las consultas del registro:
 *
 *   · cabe            → SUCCESS
 *   · cabe la cabecera pero no todo → BUFFER_OVERFLOW (se escribe lo que cabe)
 *   · no cabe ni eso  → BUFFER_TOO_SMALL (no se escribe nada)
 *
 * Son TRES respuestas y no dos, y la del medio es la que se pierde: un
 * programa que recibe BUFFER_OVERFLOW sabe que lo que leyo es valido hasta
 * donde llego, y con BUFFER_TOO_SMALL sabe que no leyo nada.  Fundirlas hace
 * que el caso normal —pedir, ver cuanto hace falta, reintentar— se comporte
 * distinto segun el tamaño del primer intento. */
static uint32_t put_reg(dave_io_ctx_t *c, uint64_t buf, uint32_t buflen,
                        const void *src, uint32_t n, uint32_t hdr,
                        uint64_t retlen_ptr)
{
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (buflen < hdr) return DAVE_STATUS_BUFFER_TOO_SMALL;
    uint32_t w = buflen < n ? buflen : n;
    if (w && c->mem.write(c->mem.user, buf, src, w) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return buflen < n ? DAVE_STATUS_BUFFER_OVERFLOW : DAVE_STATUS_SUCCESS;
}

/* Pasa ASCII a UTF-16 en `dst`, devuelve los BYTES escritos. */
static uint32_t to_utf16_n(uint8_t *dst, size_t cap, const char *s, size_t n)
{
    uint32_t o = 0;
    for (size_t i = 0; i < n && o + 2 <= cap; ++i) {
        dst[o++] = (uint8_t)s[i];
        dst[o++] = 0;
    }
    return o;
}

static uint32_t to_utf16(uint8_t *dst, size_t cap, const char *s)
{ return to_utf16_n(dst, cap, s, strlen(s)); }

/* EL NOMBRE HOJA · con su largo, porque la ruta puede llevar un NUL adentro.
 *
 * Recorrer con `*p` se detiene en el primer NUL, y entonces el nombre hoja de
 * `\software\wine\0test` sale `wine` en vez de `wine\0test` — o sea que
 * enumerar el padre muestra una clave que NO es la que hay.  Es el mismo
 * defecto que la comparacion de rutas, en el sitio donde se exhibe. */
static const char *leaf_of(const char *path, size_t len, size_t *out_len)
{
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) if (path[i] == '\\') start = i + 1;
    *out_len = len - start;
    return path + start;
}

/* ── LA DISPOSICION DE UN VALOR · UNA SOLA VEZ ───────────────────────────
 *
 * `NtQueryValueKey` y `NtEnumerateValueKey` devuelven EXACTAMENTE las mismas
 * tres estructuras.  Estaban escritas dos veces y ya habian empezado a
 * separarse: la consulta sabia las tres clases y la enumeracion solo la
 * primera, asi que `RtlQueryRegistryValues` —que enumera pidiendo la
 * completa— recibia INVALID_INFO_CLASS y creia que la clave estaba vacia.
 *
 * Devuelve el tamanio, o 0 si la clase no es ninguna de las tres.  `hdr` es
 * lo que hay ANTES de la parte variable, que es lo que `put_reg` necesita
 * para decidir entre BUFFER_TOO_SMALL y BUFFER_OVERFLOW. */
static uint32_t value_blob(const dave_reg_value_t *v, uint32_t cls,
                           uint8_t *blob, size_t cap, uint32_t *hdr)
{
    switch (cls) {
    case 0: {   /* KeyValueBasicInformation · TitleIndex Type NameLength Name[] */
        *hdr = 12;
        uint32_t nl = to_utf16(blob + 12, cap - 12, v->name);
        memcpy(blob + 4, &v->type, 4);
        memcpy(blob + 8, &nl, 4);
        return 12 + nl;
    }
    case 4:     /* KeyValueFullInformationAlign64 · LA MISMA, con el dato
                 * alineado a ocho.  Comparte cuerpo porque es la misma
                 * estructura: lo unico que cambia es donde empieza `Data`, y
                 * eso se decide abajo con `cls`.  Darle un cuerpo propio
                 * seria copiar cinco campos para cambiar uno. */
    case 1: {   /* KeyValueFullInformation
                 * TitleIndex Type DataOffset DataLength NameLength Name[] Data[] */
        *hdr = 20;
        uint32_t nl = to_utf16(blob + 20, cap - 20, v->name);
        uint32_t doff = 20 + nl;
        /* La variante `Align64` empuja el dato al siguiente multiplo de ocho ·
         * existe para que un `REG_QWORD` se pueda leer sin copiarlo, y un
         * desplazamiento sin alinear ahi produce una lectura desalineada en
         * arquitecturas que no la perdonan. */
        if (cls == 4) doff = (doff + 7u) & ~7u;
        memcpy(blob + 4, &v->type, 4);
        memcpy(blob + 8, &doff, 4);
        memcpy(blob + 12, &v->size, 4);
        memcpy(blob + 16, &nl, 4);
        if (v->size) memcpy(blob + doff, v->data, v->size);
        return doff + v->size;
    }
    case 2: {   /* KeyValuePartialInformation · TitleIndex Type DataLength Data[] */
        *hdr = 12;
        memcpy(blob + 4, &v->type, 4);
        memcpy(blob + 8, &v->size, 4);
        if (v->size) memcpy(blob + 12, v->data, v->size);
        return 12 + v->size;
    }
    default:
        return 0;
    }
}

/* NtQueryValueKey(Key, *Name, Class, Buffer, Length, *ResultLength) */
static uint32_t nt_query_value(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], DAVE_KEY_QUERY_VALUE, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;

    char name[DAVE_REG_NAME_MAX];
    { int r = read_value_name(c, args[1], name, sizeof(name));
      if (r < 0) return DAVE_STATUS_ACCESS_VIOLATION;
      /* Un nombre que no se puede escribir tampoco puede estar guardado. */
      if (r > 0) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND; }

    const dave_reg_value_t *v = dave_reg_value_get(k, name);
    if (!v) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    k->n_reads++;

    uint8_t blob[24 + DAVE_REG_NAME_MAX * 2 + DAVE_REG_DATA_MAX];
    memset(blob, 0, sizeof(blob));
    uint32_t hdr = 0;
    uint32_t n = value_blob(v, DAVE_ARG_U32(args[2]), blob, sizeof(blob), &hdr);
    if (!n) { dave_nt_unmodeled(c, "NtQueryValueKey", DAVE_ARG_U32(args[2])); return DAVE_STATUS_INVALID_INFO_CLASS; }

    st = put_reg(c, args[3], DAVE_ARG_U32(args[4]), blob, n, hdr, args[5]);
    reg_prov(c, DAVE_PRED_READ, "NtQueryValueKey", k->obj_id, st, 0);
    return st;
}

/* NtEnumerateValueKey(Key, Index, Class, Buffer, Length, *ResultLength) */
static uint32_t nt_enum_value(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], DAVE_KEY_QUERY_VALUE, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;

    const dave_reg_value_t *v = dave_reg_value_at(k, DAVE_ARG_U32(args[1]));
    /* Pasado el final es NO_MORE_ENTRIES y no un error · es como termina un
     * bucle de enumeracion, y darle un error de verdad haria que el programa
     * lo reporte como fallo. */
    if (!v) return DAVE_STATUS_NO_MORE_ENTRIES;

    uint8_t blob[24 + DAVE_REG_NAME_MAX * 2 + DAVE_REG_DATA_MAX];
    memset(blob, 0, sizeof(blob));
    uint32_t hdr = 0;
    uint32_t n = value_blob(v, DAVE_ARG_U32(args[2]), blob, sizeof(blob), &hdr);
    if (!n) { dave_nt_unmodeled(c, "NtEnumerateValueKey", DAVE_ARG_U32(args[2])); return DAVE_STATUS_INVALID_INFO_CLASS; }
    return put_reg(c, args[3], DAVE_ARG_U32(args[4]), blob, n, hdr, args[5]);
}

/* NtEnumerateKey(Key, Index, Class, Buffer, Length, *ResultLength) */
static uint32_t nt_enum_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], DAVE_KEY_ENUMERATE_SUB_KEYS, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;

    const dave_reg_key_t *ch = dave_reg_child_at_n(c->reg, k->path, k->path_len,
                                                 DAVE_ARG_U32(args[1]));
    if (!ch) return DAVE_STATUS_NO_MORE_ENTRIES;
    if (DAVE_ARG_U32(args[2]) != 0) { dave_nt_unmodeled(c, "NtEnumerateKey", DAVE_ARG_U32(args[2]));
                                      return DAVE_STATUS_INVALID_INFO_CLASS; }

    /* El nombre que devuelve la enumeracion es el ULTIMO COMPONENTE, no la
     * ruta entera.  Devolver la ruta hace que quien la concatene con la del
     * padre construya `…\Run\…\Run\foo`, y el error aparece un nivel mas
     * abajo de donde esta. */
    size_t ll = 0;
    const char *leaf = leaf_of(ch->path, ch->path_len, &ll);

    /* KEY_BASIC_INFORMATION · LastWriteTime(8) TitleIndex(4) NameLength(4)
     * Name[] · 16 de cabecera. */
    uint8_t blob[16 + DAVE_REG_PATH_MAX * 2];
    memset(blob, 0, sizeof(blob));
    uint32_t nl = to_utf16_n(blob + 16, sizeof(blob) - 16, leaf, ll);
    memcpy(blob + 12, &nl, 4);
    return put_reg(c, args[3], DAVE_ARG_U32(args[4]), blob, 16 + nl, 16, args[5]);
}

/* NtQueryKey(Key, Class, Buffer, Length, *ResultLength) */
static uint32_t nt_query_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->reg || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_reg_key_t *k = key_of(c, args[0], 0, &st);
    if (!k) return st;
    if (k->deleted) return DAVE_STATUS_KEY_DELETED;

    uint32_t cls = DAVE_ARG_U32(args[1]);
    uint8_t blob[64 + DAVE_REG_PATH_MAX * 2];
    memset(blob, 0, sizeof(blob));

    if (cls == 0) {          /* KeyBasicInformation · el nombre hoja */
        size_t ll = 0;
        const char *leaf = leaf_of(k->path, k->path_len, &ll);
        uint32_t nl = to_utf16_n(blob + 16, sizeof(blob) - 16, leaf, ll);
        memcpy(blob + 12, &nl, 4);
        return put_reg(c, args[2], DAVE_ARG_U32(args[3]), blob, 16 + nl, 16, args[4]);
    }
    /* Las CUENTAS de una clave las piden DOS clases · `KeyFullInformation` y
     * `KeyCachedInformation`.  Se calculan una vez: dos recorridos separados
     * del mismo arbol se separan en cuanto uno aprenda algo que el otro no
     * —por ejemplo a saltar una clave borrada— y entonces la misma clave
     * informaria dos numeros distintos segun por donde se pregunte. */
    uint32_t subs = 0, maxname = 0, vals = 0, maxvn = 0, maxvd = 0;
    if (cls == 2 || cls == 4) {
        for (uint32_t i = 0; ; ++i) {
            const dave_reg_key_t *ch = dave_reg_child_at_n(c->reg, k->path, k->path_len, i);
            if (!ch) break;
            subs++;
            size_t ll = 0;
            (void)leaf_of(ch->path, ch->path_len, &ll);
            uint32_t l = (uint32_t)ll * 2;
            if (l > maxname) maxname = l;
        }
        for (uint32_t i = 0; ; ++i) {
            const dave_reg_value_t *v = dave_reg_value_at(k, i);
            if (!v) break;
            vals++;
            uint32_t l = (uint32_t)strlen(v->name) * 2;
            if (l > maxvn) maxvn = l;
            if (v->size > maxvd) maxvd = v->size;
        }
    }

    if (cls == 3) {
        /* ── `KeyNameInformation` · EL NOMBRE COMPLETO, NO LA HOJA ────────
         *
         * NameLength(4) + Name[] · y el nombre es la RUTA ENTERA, que es
         * justo lo que la distingue de `KeyBasicInformation`.  Devolver la
         * hoja aqui haria que quien la concatene con la del padre construya
         * `…\Run\…\Run\foo` — el mismo error que ya se pago en la
         * enumeracion, visto desde el otro lado.
         *
         * Es ademas como un programa averigua el nombre real de una clave que
         * abrio por un handle heredado, y el oraculo lo compara contra la
         * ruta que uso para abrirla (reg.c:2100). */
        uint32_t nl = to_utf16_n(blob + 4, sizeof(blob) - 4, k->path, k->path_len);
        memcpy(blob + 0, &nl, 4);
        return put_reg(c, args[2], DAVE_ARG_U32(args[3]), blob, 4 + nl, 4, args[4]);
    }
    if (cls == 4) {
        /* `KeyCachedInformation` · LastWriteTime(8) TitleIndex(4) SubKeys(4)
         * MaxNameLen(4) Values(4) MaxValueNameLen(4) MaxValueDataLen(4)
         * NameLength(4) = 36.
         *
         * Son las mismas cuentas que `KeyFullInformation` en OTRO orden y sin
         * la clase — por eso comparten el recorrido de arriba.  `NameLength`
         * es el de la HOJA, no el de la ruta: esta clase describe la clave,
         * no su ubicacion. */
        size_t ll = 0;
        (void)leaf_of(k->path, k->path_len, &ll);
        uint32_t nl = (uint32_t)ll * 2;
        memcpy(blob + 12, &subs, 4);
        memcpy(blob + 16, &maxname, 4);
        memcpy(blob + 20, &vals, 4);
        memcpy(blob + 24, &maxvn, 4);
        memcpy(blob + 28, &maxvd, 4);
        memcpy(blob + 32, &nl, 4);
        /* CUARENTA, NO TREINTA Y SEIS · la estructura empieza con un
         * LARGE_INTEGER, asi que su alineacion es de ocho y `sizeof` redondea
         * los 36 bytes de campos a 40.  El oraculo compara contra `sizeof`
         * (reg.c:2119), no contra la suma de los campos — y un llamador que
         * reserve `sizeof` y reciba 36 cree que le faltan cuatro. */
        return put_reg(c, args[2], DAVE_ARG_U32(args[3]), blob, 40, 40, args[4]);
    }
    if (cls == 2) {          /* KeyFullInformation · las CUENTAS */
        /* LastWriteTime(8) TitleIndex(4) ClassOffset(4) ClassLength(4)
         * SubKeys(4) MaxNameLen(4) MaxClassLen(4) Values(4)
         * MaxValueNameLen(4) MaxValueDataLen(4) Class[] → 44 de cabecera. */
        uint32_t coff = 44;
        memcpy(blob + 12, &coff, 4);
        memcpy(blob + 20, &subs, 4);
        memcpy(blob + 24, &maxname, 4);
        memcpy(blob + 32, &vals, 4);
        memcpy(blob + 36, &maxvn, 4);
        memcpy(blob + 40, &maxvd, 4);
        return put_reg(c, args[2], DAVE_ARG_U32(args[3]), blob, 44, 44, args[4]);
    }
    dave_nt_unmodeled(c, "NtQueryKey", DAVE_ARG_U32(args[1]));
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

/* NtFlushKey(Key) · daVE no tiene colmena en disco, asi que no hay nada que
 * vaciar y el exito es la VERDAD, no un stub.  Queda dicho aqui para que no
 * se lea como un «devolvemos que si y ya». */
static uint32_t nt_flush_key(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    if (!key_of(c, args[0], 0, &st)) return st;
    return DAVE_STATUS_SUCCESS;
}

int dave_reg_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtCreateKey",          nt_create_key },
        { "NtOpenKey",            nt_open_key },
        { "NtDeleteKey",          nt_delete_key },
        { "NtRenameKey",          nt_rename_key },
        { "NtSetValueKey",        nt_set_value },
        { "NtDeleteValueKey",     nt_delete_value },
        { "NtQueryValueKey",      nt_query_value },
        { "NtEnumerateValueKey",  nt_enum_value },
        { "NtQueryLicenseValue",  nt_query_license },
        { "NtOpenKeyEx",          nt_open_key_ex },
        { "NtEnumerateKey",       nt_enum_key },
        { "NtQueryKey",           nt_query_key },
        { "NtFlushKey",           nt_flush_key },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
