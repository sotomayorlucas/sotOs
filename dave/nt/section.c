/*
 * daVE · SECCIONES · Hito 4.
 *
 * LO QUE HACE FALTA QUE SEA CIERTO
 *
 * Una seccion es un objeto compartible: dos vistas de la misma seccion ven
 * LOS MISMOS BYTES.  Eso no es un detalle de compatibilidad — es el mecanismo.
 * Mapear una seccion en otro proceso y escribir por la vista propia es la
 * inyeccion clasica, y un modelo donde cada vista tiene su memoria propia
 * responde «exito» a todo y no observa nada.
 *
 * Por eso aqui NO SE GUARDAN BYTES.  El objeto guarda el EXTENTO (tamaño,
 * proteccion, quien la respalda) y el VAD guarda las vistas; el contenido vive
 * en las paginas que pone el respaldo, en un solo sitio, y compartir sale
 * solo.  Una copia mas aqui seria el defecto que este arbol lleva toda la
 * sesion pagando, con una consecuencia concreta y facil de no ver: todo
 * "funciona" hasta que hay dos vistas a la vez.
 *
 * LO QUE TODAVIA NO ES
 *
 * · SEC_IMAGE no construye un mapeo de imagen (secciones con sus
 *   protecciones, relocalizaciones): se acepta y se trata como datos, y queda
 *   DICHO.  El cargador de PE de daVE ya sabe hacer eso y es donde tiene que
 *   vivir cuando se unan.
 * · Una seccion respaldada por archivo copia el contenido al mapear y NO lo
 *   devuelve al archivo.  Las escrituras se ven entre vistas (que es lo que
 *   importa para observar una inyeccion) pero no llegan al STO.
 *
 * Las dos cosas se cuentan, no se disimulan.
 *
 * LOS NTSTATUS SALEN DE ntstatus.h DE ESTE DISCO · no de la memoria.
 */
#include "io.h"
#include "object.h"
#include "../vm/vad.h"
#include "../fs/store.h"
#include "../nt_table.h"
#include <string.h>

#define DAVE_STATUS_SECTION_TOO_BIG          0xC0000040u
#define DAVE_STATUS_INVALID_VIEW_SIZE        0xC000001Fu
#define DAVE_STATUS_NOT_MAPPED_VIEW          0xC0000019u
#define DAVE_STATUS_MAPPED_ALIGNMENT         0xC0000220u
#define DAVE_STATUS_INVALID_FILE_FOR_SECTION 0xC0000020u
#define DAVE_STATUS_INVALID_PARAMETER_4      0xC00000F2u

/* AllocationAttributes · um/winnt.h. */
#define DAVE_SEC_COMMIT    0x08000000u
#define DAVE_SEC_RESERVE   0x04000000u
#define DAVE_SEC_IMAGE     0x01000000u
#define DAVE_SEC_NOCACHE   0x10000000u
#define DAVE_SEC_FILE      0x00800000u
#define DAVE_SEC_KNOWN     (DAVE_SEC_COMMIT | DAVE_SEC_RESERVE | DAVE_SEC_IMAGE | \
                            DAVE_SEC_NOCACHE | DAVE_SEC_FILE)

#define PG   DAVE_VM_PAGE
#define GRAN DAVE_VM_GRANULARITY

static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

static uint64_t up_pg(uint64_t v)  { return (v + PG - 1) & ~(uint64_t)(PG - 1); }

static void sec_prov(dave_io_ctx_t *c, uint8_t pred, const char *nt,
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

/* Resuelve un handle a su objeto SECCION · comprueba el tipo, porque un
 * handle de evento que se cuela aqui daria una seccion de tamaño basura. */
static dave_nt_obj_t *sec_of(dave_io_ctx_t *c, uint64_t h, uint32_t *st)
{
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    if (e->type != DAVE_OBJ_SECTION) { *st = DAVE_STATUS_OBJECT_TYPE_MISMATCH; return 0; }
    dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
    if (!o) { *st = DAVE_STATUS_INVALID_HANDLE; return 0; }
    *st = DAVE_STATUS_SUCCESS;
    return o;
}

/* NtCreateSection(*Handle, Access, OA, *MaximumSize, PageProtection,
 *                 AllocationAttributes, FileHandle) */
static uint32_t nt_create_section(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* LA PROTECCION PRIMERO · NT la valida antes de mirar nada mas, y un
     * valor invalido tiene su propio codigo.  Devolver INVALID_PARAMETER
     * aqui hace que el programa busque el error en el argumento equivocado. */
    uint32_t prot = DAVE_ARG_U32(args[4]);
    if (!dave_vm_prot_valid(prot)) return DAVE_STATUS_INVALID_PAGE_PROTECTION;

    uint32_t attrs = DAVE_ARG_U32(args[5]);
    if (attrs & ~DAVE_SEC_KNOWN) return DAVE_STATUS_INVALID_PARAMETER;

    uint64_t size = 0;
    if (args[3]) {
        if (c->mem.read(c->mem.user, args[3], &size, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }

    uint64_t file_id = 0;
    if (args[6]) {
        const dave_handle_entry_t *fe = dave_ht_lookup(c->ht, (dave_handle_t)args[6]);
        if (!fe) return DAVE_STATUS_INVALID_HANDLE;
        if (fe->type != DAVE_OBJ_FILE) return DAVE_STATUS_INVALID_FILE_FOR_SECTION;
        file_id = fe->obj_id;
        if (!size) {
            /* Sin MaximumSize, una seccion de archivo toma el tamaño DEL
             * ARCHIVO.  Un archivo vacio no da una seccion de 0: da
             * STATUS_MAPPED_FILE_SIZE_ZERO en NT · aqui se rechaza con el
             * mismo motivo aunque el codigo todavia no se distinga. */
            const dave_fs_file_t *f = dave_fs_by_id(c->fs, file_id);
            if (!f || dave_fs_fsize(f) == 0) return DAVE_STATUS_INVALID_FILE_FOR_SECTION;
            size = dave_fs_fsize(f);
        }
    } else if (!size) {
        /* Sin archivo, MaximumSize es OBLIGATORIO · es el argumento 4, y NT
         * lo dice con ese numero. */
        return DAVE_STATUS_INVALID_PARAMETER_4;
    }

    size = up_pg(size);
    if (!size || size > DAVE_SECTION_MAX_BYTES) return DAVE_STATUS_SECTION_TOO_BIG;

    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_nt_create_named(c, args, DAVE_OBJ_SECTION,
                                       "NtCreateSection", &o);
    if (!o) return st;
    if (st != DAVE_STATUS_OBJECT_NAME_EXISTS) {
        o->sec_size    = size;
        o->sec_protect = prot;
        o->sec_attrs   = attrs;
        o->sec_file_id = file_id;
        if (attrs & DAVE_SEC_IMAGE) c->n_sec_image++;
    }
    return st;
}

/* NtOpenSection(*Handle, Access, OA) */
/* NtOpenSection · por el MISMO camino que los demas objetos con nombre.
 *
 * Tenia su propio lector de OBJECT_ATTRIBUTES —el decimoquinto— y por eso
 * fallaba 109 aserciones del oraculo con OBJECT_NAME_NOT_FOUND mientras
 * NtOpenEvent, sobre el mismo nombre y el mismo directorio, las pasaba: el
 * lector de aqui no sabia resolver RootDirectory, asi que buscaba la hoja
 * suelta y no la encontraba nunca.
 *
 * Dos lectores del mismo formato se separan.  Este se separo. */
static uint32_t nt_open_section(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !args) return DAVE_STATUS_INVALID_PARAMETER;
    dave_nt_obj_t *o = NULL;
    uint32_t st = dave_om_open(c, args, DAVE_OBJ_SECTION, &o);
    if (st == DAVE_STATUS_SUCCESS && o)
        sec_prov(c, DAVE_PRED_OPEN, "NtOpenSection", o->obj_id,
                 DAVE_STATUS_SUCCESS, 0);
    return st;
}


/* NtMapViewOfSection(Section, Process, *Base, ZeroBits, CommitSize,
 *                    *SectionOffset, *ViewSize, Inherit, AllocType, Protect) */
/* ── `MEM_ADDRESS_REQUIREMENTS` · lo que se puede validar con honestidad ──
 *
 * winnt.h:753 · `{ PVOID LowestStartingAddress; PVOID HighestEndingAddress;
 * SIZE_T Alignment; }` — 24 bytes, y llega DENTRO de un
 * `MEM_EXTENDED_PARAMETER` de 16 (un qword con el tipo en los 8 bits bajos, y
 * un qword de union que aqui lleva el PUNTERO a la estructura).
 *
 * Las reglas salen del oraculo, que las fija una por una (virtual.c:1826-1890):
 *
 *   · `HighestEndingAddress` tiene que ser `n*PAGINA - 1` · `0x20001000+1`,
 *     `-2` y `0x20000800-1` se rechazan los tres.  Es «el ultimo byte
 *     utilizable», no «el primero que sobra», y confundirlos corre el limite
 *     una pagina;
 *   · no puede pasar de la direccion mas alta de usuario;
 *   · y `Alignment` TIENE QUE SER CERO · el oraculo recorre las sesenta y
 *     cuatro potencias de dos y espera INVALID_PARAMETER en TODAS.  Para una
 *     vista de seccion la alineacion no se pide por aqui.
 *
 * Lo que daVE NO puede todavia es COLOCAR la vista dentro de un rango pedido:
 * el modelo de VADs no toma techo por esta via.  Cuando el rango es valido y
 * de verdad acota, se contesta NOT_IMPLEMENTED y se cuenta — devolver una
 * direccion FUERA del rango seria peor que fallar: el programa pidio un limite
 * precisamente porque le importa. */
#define DAVE_MEM_EXT_ADDR_REQUIREMENTS  1u
/* Los tipos de `MEM_EXTENDED_PARAMETER` · winnt.h `MEM_EXTENDED_PARAMETER_TYPE`.
 * Solo se modelan dos (el rango y las banderas de atributo); el resto se
 * cuenta y se dice, porque devolver memoria que no cumple lo pedido es un stub
 * silencioso con forma de exito. */
#define DAVE_MEM_EXT_ATTRIBUTE_FLAGS    5u
#define DAVE_MEM_EXT_MAX                7u

/* Se exporta porque la piden DOS · `NtMapViewOfSectionEx` y
 * `NtAllocateVirtualMemoryEx`.  Escrita dos veces se separaria, y la primera
 * vez que se note sera cuando una acepte un rango que la otra rechaza —
 * misma estructura, dos opiniones. */
uint32_t dave_nt_addr_req(dave_io_ctx_t *c, uint64_t ext, uint32_t count,
                          uint64_t *out_lo, uint64_t *out_hi, uint64_t *out_align)
{
    int acota_tmp = 0;
    int *acota = &acota_tmp;
    if (out_lo) *out_lo = 0;
    if (out_hi) *out_hi = 0;
    if (out_align) *out_align = 0;
    *acota = 0;
    uint32_t seen = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t tag = 0, val = 0;
        if (c->mem.read(c->mem.user, ext + i * 16, &tag, 8) != 0 ||
            c->mem.read(c->mem.user, ext + i * 16 + 8, &val, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        uint32_t type = (uint32_t)(tag & 0xFFu);
        /* Un tipo INVALIDO (0) o uno que ya no existe (>= Max) es un parametro
         * que no se puede interpretar: INVALID_PARAMETER, no «no lo se»
         * (virtual.c:729, :737). */
        if (type == 0 || type >= DAVE_MEM_EXT_MAX)
            return DAVE_STATUS_INVALID_PARAMETER;
        /* Repetir el MISMO tipo dos veces es un parametro duplicado · el
         * oraculo lo mide con dos AddressRequirements (virtual.c:756) y con
         * dos AttributeFlags (virtual.c:635). */
        if (seen & (1u << type)) return DAVE_STATUS_INVALID_PARAMETER;
        seen |= 1u << type;

        if (type == DAVE_MEM_EXT_ATTRIBUTE_FLAGS) {
            /* El valor ES el juego de banderas, no un puntero.  Cero banderas
             * es un parametro inofensivo y se acepta; cualquier bandera que
             * daVE no modela (EC_CODE, etc.) se dice y se rechaza con
             * NOT_SUPPORTED — no NOT_IMPLEMENTED, que el oraculo no acepta
             * aqui (virtual.c:702). */
            if (val != 0) {
                dave_nt_unmodeled(c, "MEM_EXTENDED_PARAMETER_ATTR", (uint32_t)val);
                return 0xC00000BBu /*STATUS_NOT_SUPPORTED*/;
            }
            continue;
        }
        /* ── UN PARAMETRO EXTENDIDO QUE NO SE MODELA NO SE IGNORA ───────
         *
         * `MEM_EXTENDED_PARAMETER` puede pedir un nodo NUMA, una particion de
         * memoria o banderas de atributo.  Saltarse el que no se entiende y
         * seguir devuelve memoria que NO cumple lo que el programa pidio, y
         * el programa sigue creyendo que si — que es la definicion del stub
         * silencioso.
         *
         * Se atiende UNO: el rango obligatorio.  Los demas se cuentan y se
         * dicen. */
        if (type != DAVE_MEM_EXT_ADDR_REQUIREMENTS) {
            dave_nt_unmodeled(c, "MEM_EXTENDED_PARAMETER", type);
            return DAVE_STATUS_NOT_IMPLEMENTED;
        }
        if (!val) return DAVE_STATUS_INVALID_PARAMETER;

        uint64_t lo = 0, hi = 0, align = 0;
        if (c->mem.read(c->mem.user, val,      &lo,    8) != 0 ||
            c->mem.read(c->mem.user, val + 8,  &hi,    8) != 0 ||
            c->mem.read(c->mem.user, val + 16, &align, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        if (align) {
            /* La ALINEACION es para `NtAllocateVirtualMemoryEx`: tiene que ser
             * potencia de dos y al menos la granularidad de asignacion (64 KiB).
             * El oraculo rechaza 0x8000 (< 64 KiB) y 0x30000 (no potencia de
             * dos) (virtual.c:882, :889). */
            if (align < GRAN || (align & (align - 1)) != 0)
                return DAVE_STATUS_INVALID_PARAMETER;
            if (out_align) *out_align = align;
        }
        if (hi) {
            /* `n*PAGINA - 1` · el ULTIMO byte utilizable. */
            if (((hi + 1) & 0xFFFu) != 0) return DAVE_STATUS_INVALID_PARAMETER;
            if (hi > 0x00007FFFFFFEFFFFull) return DAVE_STATUS_INVALID_PARAMETER;
            *acota = 1;
            if (out_hi) *out_hi = hi;
        }
        /* `LowestStartingAddress` va a GRANULARIDAD de asignacion, como toda
         * base de reserva · 0x20001000 no esta alineado y es INVALID_PARAMETER
         * (virtual.c:916, :923, :930). */
        if (lo) {
            if (lo & (GRAN - 1)) return DAVE_STATUS_INVALID_PARAMETER;
            *acota = 1;
            if (out_lo) *out_lo = lo;
        }
    }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t check_addr_req(dave_io_ctx_t *c, uint64_t ext, uint32_t count,
                               uint64_t *out_lo, uint64_t *out_hi)
{
    uint64_t lo = 0, hi = 0, align = 0;
    uint32_t st = dave_nt_addr_req(c, ext, count, &lo, &hi, &align);
    /* Para una VISTA DE SECCION la alineacion no se pide por aqui · el oraculo
     * recorre las potencias de dos y espera INVALID_PARAMETER en TODAS
     * (virtual.c:1826-1890). */
    if (st == DAVE_STATUS_SUCCESS && align) return DAVE_STATUS_INVALID_PARAMETER;
    *out_lo = lo;
    *out_hi = hi;
    return st;
}

/* NtMapViewOfSectionEx(Section, Process, *Base, *Offset, *ViewSize,
 *                      AllocationType, Protect, ExtendedParameters, Count)
 *
 * Contra `NtMapViewOfSection` se fueron `ZeroBits`, `CommitSize` e
 * `InheritDisposition`, y llegaron los dos ultimos.  Sin parametros
 * extendidos ES la otra llamada, asi que delega — tener dos implementaciones
 * del mismo mapeo seria el defecto de siempre. */
static uint32_t nt_map_view_impl(void *ctx, const uint64_t *args, uint64_t *out,
                                 uint64_t lo, uint64_t hi);

static uint32_t nt_map_view(void *ctx, const uint64_t *args, uint64_t *out)
{ return nt_map_view_impl(ctx, args, out, 0, 0); }

static uint32_t nt_map_view_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    uint32_t count = DAVE_ARG_U32(args[8]);
    if (count && !args[7]) return DAVE_STATUS_INVALID_PARAMETER;

    uint64_t lo = 0, hi = 0;
    if (count) {
        uint32_t st = check_addr_req(c, args[7], count, &lo, &hi);
        if (st != DAVE_STATUS_SUCCESS) return st;
    }

    uint64_t a[10];
    a[0] = args[0];                 /* Section    */
    a[1] = args[1];                 /* Process    */
    a[2] = args[2];                 /* *Base      */
    a[3] = 0;                       /* ZeroBits   */
    a[4] = 0;                       /* CommitSize */
    a[5] = args[3];                 /* *Offset    */
    a[6] = args[4];                 /* *ViewSize  */
    a[7] = 1;                       /* ViewShare  */
    a[8] = DAVE_ARG_U32(args[5]);   /* AllocationType · ULONG, en la PILA */
    a[9] = DAVE_ARG_U32(args[6]);   /* Protect       · idem */
    return nt_map_view_impl(ctx, a, out, lo, hi);
}

static uint32_t nt_map_view_impl(void *ctx, const uint64_t *args, uint64_t *out,
                                 uint64_t lo, uint64_t hi)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->objs || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* El proceso ANTES que nada · handle 0 es invalido, no «yo» (hallazgo
     * O15), y el oraculo llama con NULL aqui a proposito. */
    int who = dave_nt_process_self(c, args[1]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    /* El HIJO mapea en SU vspace (VAD + buffer), no en el del padre.  Los
     * punteros del LLAMADOR (*Base, *Offset, *ViewSize) siguen siendo los del
     * padre: solo el CONTENIDO de la vista va al buffer del hijo. */
    struct dave_vm *vm = dave_nt_vm_of(c, who);
    const dave_nt_mem_t *remote = dave_nt_mem_of(c, who);
    const int is_child = (who == 2);

    uint32_t st = 0;
    dave_nt_obj_t *o = sec_of(c, args[0], &st);
    if (!o) return st;

    uint32_t prot = DAVE_ARG_U32(args[9]);
    if (!dave_vm_prot_valid(prot)) return DAVE_STATUS_INVALID_PAGE_PROTECTION;

    /* ── UNA VISTA DE IMAGEN LLEVA CODIGO · Y EL CODIGO SE EJECUTA ───────
     *
     * `SEC_IMAGE` no es «un archivo mapeado con otra bandera»: NT LEE las
     * cabeceras del PE y le da a cada seccion la proteccion que pide su
     * `Characteristics`.  Por eso `MapViewOfFile(FILE_MAP_READ)` sobre una
     * seccion de imagen devuelve un modulo cuyo `.text` SE PUEDE LLAMAR — la
     * proteccion de la vista no manda sobre la del contenido.
     *
     * daVE no dispone las secciones: mapea la imagen ENTERA con una sola
     * proteccion.  Asi que aqui elige la unica que no rompe ningun uso
     * legitimo —RWX— y eso es una DIVERGENCIA CON FILO, no una comodidad:
     * un programa que mapee su propio modulo como imagen obtiene paginas
     * ejecutables y escribibles sin haberlas pedido.
     *
     * Por eso se cuenta.  `n_sec_image` ya lleva las secciones de imagen
     * creadas; el analista que vea una sabe que esa caja tuvo RWX por esta
     * via y no por una peticion del binario.
     *
     * Lo encontro virtual.c:2145: mapea su propio ntdll, le aplica las
     * reubicaciones y LLAMA a `NtClose` en la copia.  Sin esto, un fault de
     * `ifetch` sobre una pagina que el test tenia todo el derecho de suponer
     * ejecutable — y la suite moria ahi. */
    if (o->sec_attrs & DAVE_SEC_IMAGE) prot = DAVE_PAGE_EXECUTE_READWRITE;

    if (!args[2] || !args[6]) return DAVE_STATUS_ACCESS_VIOLATION;
    uint64_t want_base = 0, view = 0, off = 0;
    if (c->mem.read(c->mem.user, args[2], &want_base, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.read(c->mem.user, args[6], &view, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[5] && c->mem.read(c->mem.user, args[5], &off, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* Pedir una base CONCRETA y ademas una ventana es una contradiccion · el
     * sistema elige la base O el programa la fija, no las dos (virtual.c:1875:
     * `ptr` no-NULL con `HighestEndingAddress` → INVALID_PARAMETER). */
    if (want_base && (lo || hi)) return DAVE_STATUS_INVALID_PARAMETER;

    /* SI VIENE UNA BASE CON zero_bits, LA BASE TIENE QUE CUMPLIRLO.  Va ANTES
     * del MAPPED_ALIGNMENT: el oraculo mide `ptr + 0x1000` con
     * `zero_bits = get_zero_bits(ptr2 >> 1)` y espera INVALID_PARAMETER_4
     * (virtual.c:1538), no MAPPED_ALIGNMENT — que es lo que pide la linea de
     * abajo (:1546) cuando el zero_bits SI se cumple y lo que falla es la
     * granularidad.  La forma MASCARA (>= 32) no es un conteo: se deja pasar. */
    {
        uint32_t zb = DAVE_ARG_U32(args[3]);
        if (want_base && zb && zb < 32) {
            if (want_base >> (32 - zb)) return DAVE_STATUS_INVALID_PARAMETER_4;
        }
    }

    /* LA BASE, SI VIENE DADA, TAMBIEN VA A 64 KiB · igual que el offset.  El
     * oraculo mide `ptr + 42` y `ptr + 0x1000` (virtual.c:1523, :1530): una
     * base alineada a pagina pero no a granularidad es MAPPED_ALIGNMENT. */
    if (want_base & (GRAN - 1)) return DAVE_STATUS_MAPPED_ALIGNMENT;

    /* EL OFFSET VA A GRANULARIDAD DE ASIGNACION, no de pagina · 64 KiB.
     * Aceptar un offset de pagina «porque funciona» es como se pierde la
     * distincion, y NT tiene un codigo propio para esto. */
    if (off & (GRAN - 1)) return DAVE_STATUS_MAPPED_ALIGNMENT;
    if (off >= o->sec_size) return DAVE_STATUS_INVALID_VIEW_SIZE;

    if (view == 0) view = o->sec_size - off;          /* el resto de la seccion */
    view = up_pg(view);
    if (off + view > o->sec_size) return DAVE_STATUS_INVALID_VIEW_SIZE;

    uint64_t base = want_base, size = view;
    st = dave_vm_alloc_in(vm, &base, &size, args[3],
                          DAVE_MEM_RESERVE | DAVE_MEM_COMMIT, prot, lo, hi, 0);
    if (st != DAVE_STATUS_SUCCESS) {
        sec_prov(c, DAVE_PRED_MAP, "NtMapViewOfSection", o->obj_id, st, 0);
        return st;
    }

    /* El VAD ya dice que el rango es nuestro · ahora se convierte en VISTA.
     * Colocar lo hizo dave_vm_alloc, que es quien sabe (base pedida o no,
     * ZeroBits, granularidad); aqui solo se marca. */
    st = dave_vm_mark_view(vm, base, size, o->obj_id, off);
    if (st != DAVE_STATUS_SUCCESS) {
        uint64_t b0 = base, s0 = 0;
        (void)dave_vm_free(vm, &b0, &s0, DAVE_MEM_RELEASE);
        return st;
    }

    /* El respaldo de sotKernel solo toca al padre · el hijo es un buffer, no el
     * vspace, asi que su «respaldo» es el `mem.write` de abajo. */
    if (!is_child && c->vmback.sec_map) {
        if (c->vmback.sec_map(c->vmback.user, o->obj_id, off, base,
                              size / PG, (int)dave_nt_backend_prot(c, prot)) != 0) {
            /* El respaldo dijo que no · el modelo NO se queda la vista.  Es
             * el mismo hallazgo O12, y aqui tiene ademas un segundo filo:
             * una vista sin paginas detras se desmapearia despues contra
             * nada y el contador de vistas de la seccion quedaria alto. */
            uint64_t b2 = base, s2 = 0;
            (void)dave_vm_free(vm, &b2, &s2, DAVE_MEM_RELEASE);
            c->n_vm_backend_refused++;
            return DAVE_STATUS_NO_MEMORY;
        }
    }

    /* Una seccion de archivo se rellena LA PRIMERA VEZ que se mapea.  Queda
     * dicho arriba que las escrituras no vuelven al STO.  Para el hijo, la
     * escritura va a SU buffer (`remote`). */
    if (o->sec_file_id && o->sec_views == 0 && c->fs) {
        const dave_fs_file_t *f = dave_fs_by_id(c->fs, o->sec_file_id);
        if (f) {
            /* Por tramos y SIN contar: el contenido de un archivo del arbol se genera, no se guarda, y mapearlo no es una lectura. */
            uint64_t fsz = dave_fs_fsize(f);
            uint64_t n = fsz > off ? fsz - off : 0;
            if (n > size) n = size;
            uint8_t tmp[4096];
            for (uint64_t k = 0; k < n; ) {
                uint32_t want = (uint32_t)((n - k) > sizeof(tmp) ? sizeof(tmp) : (n - k));
                uint32_t got = dave_fs_peek(f, off + k, tmp, want);
                if (!got) break;
                remote->write(remote->user, base + k, tmp, got);
                k += got;
            }
        }
    }

    o->sec_views++;
    if (c->mem.write(c->mem.user, args[2], &base, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[6], &size, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* DOS VISTAS VIVAS DE LA MISMA SECCION se cuenta aparte.  Es el paso que
     * distingue «uso una seccion de memoria» de «tengo dos ventanas al mismo
     * sitio», que es la forma de la inyeccion. */
    if (o->sec_views > 1) c->n_sec_multiview++;
    sec_prov(c, DAVE_PRED_MAP, "NtMapViewOfSection", o->obj_id,
             DAVE_STATUS_SUCCESS, base);
    return DAVE_STATUS_SUCCESS;
}

/* NtUnmapViewOfSection(Process, BaseAddress) */
static uint32_t nt_unmap_view(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !c->vm || !args) return DAVE_STATUS_INVALID_PARAMETER;
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }
    struct dave_vm *vm = dave_nt_vm_of(c, who);
    const int is_child = (who == 2);

    /* CUALQUIER direccion DENTRO de la vista sirve · NT busca el VAD que la
     * contiene y suelta la vista entera.  Yo habia exigido la base exacta,
     * razonando que desmapear desde el medio dejaria media vista viva, y el
     * oraculo lo desmintio: info.c:2874 llama con base+0x1050 —sin alinear
     * siquiera— y espera SUCCESS.  La premisa era falsa, no el razonamiento:
     * no queda media vista porque no se suelta un trozo. */
    const dave_vm_region_t *r = dave_vm_view_at(vm, args[1]);
    if (!r) return DAVE_STATUS_NOT_MAPPED_VIEW;

    uint64_t sec_id = r->sec_id, base = r->base, size = r->size;
    if (!is_child && c->vmback.sec_unmap)
        c->vmback.sec_unmap(c->vmback.user, sec_id, base, size / PG);

    uint64_t fb = base, fs = 0;
    uint32_t st = dave_vm_free(vm, &fb, &fs, DAVE_MEM_RELEASE);
    if (st != DAVE_STATUS_SUCCESS) return st;

    dave_nt_obj_t *o = dave_objs_by_id(c->objs, sec_id);
    if (o && o->sec_views) o->sec_views--;
    sec_prov(c, DAVE_PRED_DELETE, "NtUnmapViewOfSection", sec_id,
             DAVE_STATUS_SUCCESS, base);
    return DAVE_STATUS_SUCCESS;
}

/* NtQuerySection(Handle, Class, Buffer, Length, *ReturnLength) */
static uint32_t nt_query_section(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = sec_of(c, args[0], &st);
    if (!o) return st;

    if (DAVE_ARG_U32(args[1]) != 0) {     /* SectionBasicInformation */
        dave_nt_unmodeled(c, "NtQuerySection", DAVE_ARG_U32(args[1]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
    /* SECTION_BASIC_INFORMATION en x64 · 24 bytes:
     *   +0  PVOID         BaseAddress   (siempre 0 salvo SEC_BASED)
     *   +8  ULONG         Attributes
     *   +12 relleno
     *   +16 LARGE_INTEGER Size
     * Los 4 de relleno son parte del contrato: sin ellos `Size` se lee a
     * caballo y sale un tamaño enorme que el programa usa para reservar. */
    uint8_t sbi[24];
    memset(sbi, 0, sizeof(sbi));
    { uint32_t a = o->sec_attrs; memcpy(sbi + 8, &a, 4); }
    { uint64_t s = o->sec_size;  memcpy(sbi + 16, &s, 8); }

    uint64_t need = sizeof(sbi);
    if (DAVE_ARG_U32(args[3]) < need) {
        if (args[4]) c->mem.write(c->mem.user, args[4], &need, 8);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    if (c->mem.write(c->mem.user, args[2], sbi, sizeof(sbi)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[4] && c->mem.write(c->mem.user, args[4], &need, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtExtendSection(Handle, *NewSize) */
static uint32_t nt_extend_section(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = 0;
    dave_nt_obj_t *o = sec_of(c, args[0], &st);
    if (!o) return st;
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

    uint64_t want = 0;
    if (c->mem.read(c->mem.user, args[1], &want, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    want = up_pg(want);

    /* ENCOGER NO ES EXTENDER · NT devuelve el tamaño actual y no toca nada.
     * Aceptarlo recortaria una seccion por debajo de vistas ya mapeadas. */
    if (want > o->sec_size) {
        if (want > DAVE_SECTION_MAX_BYTES) return DAVE_STATUS_SECTION_TOO_BIG;
        o->sec_size = want;
    }
    if (c->mem.write(c->mem.user, args[1], &o->sec_size, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

int dave_section_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtCreateSection",      nt_create_section },
        { "NtOpenSection",        nt_open_section },
        { "NtMapViewOfSection",   nt_map_view },
        { "NtMapViewOfSectionEx", nt_map_view_ex },
        { "NtUnmapViewOfSection", nt_unmap_view },
        { "NtQuerySection",       nt_query_section },
        { "NtExtendSection",      nt_extend_section },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
