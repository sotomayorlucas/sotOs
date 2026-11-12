/*
 * daVE · E/S minima sobre la consola · el porque esta en io.h.
 */
#include "io.h"
#include "../fs/store.h"
#include "object.h"
#include "../nt_table.h"
#include "../vm/vad.h"
#include "../pe/pe.h"    /* DAVE_PROT_* · la traduccion que espera el respaldo */
#include "except.h"   /* dave_apc_queue · la APC de una E/S terminada */
#include <string.h>
#include <stdio.h>

#define CHUNK 256

/* Emite un evento de procedencia con el OBJETO exacto y la cap involucrada.
 *
 * El despachador ya emite entrada y salida por cada Nt*, y esto NO es una
 * segunda copia de ese hecho: aquellos describen el flujo de control (que se
 * llamo, que devolvio) y este describe la RELACION (este sujeto escribio en
 * este objeto con esta cap).  El puente generico adivina el objeto mirando
 * args[0]; aca no hay que adivinar. */
static void io_prov(dave_io_ctx_t *c, uint8_t pred, uint16_t nt_id,
                    uint64_t object, uint64_t cap, uint32_t status,
                    uint64_t extra)
{
    if (!c->prov) return;
    dave_prov_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.subj_pid = c->pid;
    ev.subj_tid = c->tid;
    ev.nt_id    = nt_id;
    ev.pred     = pred;
    ev.objkind  = DAVE_OBJK_HANDLE;
    ev.object   = object;
    ev.status   = status;
    ev.extra    = extra;
    ev.capset   = cap ? dave_prov_capset(c->prov, &cap, 1) : DAVE_CAPSET_NONE;
    ev.timestamp = c->prov->next_seq;
    dave_prov_emit(c->prov, &ev);
}

static uint16_t id_of(const char *name)
{
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    return e ? e->id : DAVE_NT_ID_NONE;
}

/* Escribe el IO_STATUS_BLOCK · EL UNICO SITIO DONDE SE ESCRIBE.
 *
 * Se escriben el NTSTATUS (4 bytes bajos) y `Information`, y en el camino de
 * 64 bits los 4 bytes de en medio NO se tocan.  En el ABI de Windows esos 4
 * bytes solo existen porque el campo es una union con un puntero, y su
 * contenido en el camino sincrono no esta documentado: cerarlos seria afirmar
 * un hecho que no medi, y escribirlos con cualquier cosa seria peor.
 *
 * EL ANCHO LO DECIDE QUIEN LLAMA, NO ESTA FUNCION
 *
 *     32 bits: { NTSTATUS Status; ULONG     Information; }       ·  8 bytes
 *     64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16 bytes
 *
 * `Information` esta en +4 o en +8 segun el ancho del hilo que llamo.  Un
 * PE32 reserva ocho bytes; escribirle los dieciseis del layout de 64 le pisa
 * ocho bytes de SU pila y ademas deja `Information` fuera de la estructura.
 * No falla en el momento: el programa lee cero bytes transferidos de una
 * escritura que si ocurrio, y se rompe despues y en otro lado.
 *
 * Y ES UNO SOLO A PROPOSITO · `file.c` tenia el suyo, con el mismo layout
 * escrito otra vez.  Dos registros del mismo hecho se separan, y separarse
 * aqui significaba que arreglar el ancho en uno dejara el otro pisando la
 * pila — que es literalmente lo que paso mientras estuvieron duplicados. */
int dave_nt_iosb_write(dave_io_ctx_t *c, uint64_t iosb, uint32_t status,
                       uint64_t information)
{
    uint32_t st32 = status;
    if (c->mem.write(c->mem.user, iosb, &st32, sizeof(st32)) != 0) return -1;
    if (c->is32) {
        uint32_t info32 = (uint32_t)information;
        if (c->mem.write(c->mem.user, iosb + 4, &info32, sizeof(info32)) != 0)
            return -1;
        return 0;
    }
    if (c->mem.write(c->mem.user, iosb + 8, &information, sizeof(information)) != 0)
        return -1;
    return 0;
}

static int iosb_write(dave_io_ctx_t *c, uint64_t iosb, uint32_t status,
                      uint64_t information)
{ return dave_nt_iosb_write(c, iosb, status, information); }

/* El handle tiene que existir, ser un archivo y traer los derechos pedidos.
 *
 * Las tres preguntas estan separadas porque las tres respuestas son NTSTATUS
 * distintos y un binario los distingue: fundirlas en "fallo" le daria al
 * programa —y al analisis— menos informacion de la que NT da. */
static uint32_t file_handle(dave_io_ctx_t *c, uint64_t raw, dave_access_t want,
                            const dave_handle_entry_t **out)
{
    dave_handle_t h = (dave_handle_t)raw;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    if (e->type != DAVE_OBJ_FILE) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
    uint32_t st = dave_ht_check_access(c->ht, h, want);
    if (st != DAVE_STATUS_SUCCESS) return st;
    *out = e;
    return DAVE_STATUS_SUCCESS;
}

/* ── NtWriteFile ──────────────────────────────────────────────────────────
 * ddk/ntifs.h:2114 · nueve argumentos:
 *   0 FileHandle  1 Event  2 ApcRoutine  3 ApcContext  4 IoStatusBlock
 *   5 Buffer      6 Length 7 ByteOffset  8 Key
 */
/* ── LA FINALIZACION DE UNA E/S ─────────────────────────────────────────
 *
 * Ver el comentario de io.h.  Dos avisos, y el orden importa: primero se
 * señala el evento y despues se encola la APC.  Es el orden de NT y no es
 * cosmetico — el oraculo comprueba que el evento YA esta señalado y que la
 * APC TODAVIA no corrio en el mismo punto (file.c:661-664): la APC se entrega
 * en la proxima espera ALERTABLE, no al terminar la E/S. */
uint32_t dave_nt_io_notify_check(dave_io_ctx_t *c, const uint64_t *args)
{
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* EL EVENTO SE VALIDA ANTES DE HACER NADA · un handle que no es un evento
     * no se ignora en silencio: la E/S NO ocurre.  Dejarla ocurrir y callar
     * el aviso es el stub silencioso exacto — el programa espera un evento
     * que nadie va a señalar y el cuelgue aparece lejos de aqui. */
    if (args[1]) {
        if (!c->ht || !c->objs) return DAVE_STATUS_NOT_IMPLEMENTED;
        const dave_handle_entry_t *e =
            dave_ht_lookup(c->ht, (dave_handle_t)args[1]);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        if (e->type != DAVE_OBJ_EVENT) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        if (!dave_objs_by_id(c->objs, e->obj_id))
            return DAVE_STATUS_INVALID_HANDLE;
    }
    /* Y SI NO HAY DONDE ENCOLAR LA APC, SE DICE · una caja sin estado de
     * excepciones no puede entregarla, y hacer la E/S igual dejaria al
     * programa esperando una rutina que nadie va a llamar. */
    if (args[2] && !c->exc) return DAVE_STATUS_NOT_IMPLEMENTED;
    return DAVE_STATUS_SUCCESS;
}

void dave_nt_io_complete(dave_io_ctx_t *c, const uint64_t *args) { dave_nt_io_complete_ex(c, args, 1); }

/* Apaga el evento de una E/S que ARRANCA · NT lo pone en no-señalado al aceptar la peticion, antes de saber si va a poder hacerla.  Se ve
 * en file.c:4947-4949: un NtWriteFile con el buffer en NULL falla con INVALID_USER_BUFFER y el evento, que estaba señalado, queda apagado. */
void dave_nt_io_event_reset(dave_io_ctx_t *c, uint64_t event_handle)
{
    if (!c || !event_handle || !c->ht || !c->objs) return;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)event_handle);
    if (e && e->type == DAVE_OBJ_EVENT) {
        dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
        if (o) o->signaled = 0;
    }
}

/* `with_apc` · NO toda finalizacion encola la APC, y esto esta MEDIDO (file.c:700-750): una lectura sobre un handle SINCRONO que termina en
 * el acto no la encola (Windows la resuelve por el camino rapido, sin IRP), y una lectura que falla con END_OF_FILE tampoco, en ningun modo.
 * Una escritura si, en los dos modos.  El evento se señala siempre: es la otra mitad del aviso y no depende del camino. */
void dave_nt_io_complete_ex(dave_io_ctx_t *c, const uint64_t *args, int with_apc)
{
    if (!c || !args) return;

    if (args[1] && c->ht && c->objs) {
        const dave_handle_entry_t *e =
            dave_ht_lookup(c->ht, (dave_handle_t)args[1]);
        if (e && e->type == DAVE_OBJ_EVENT) {
            dave_nt_obj_t *o = dave_objs_by_id(c->objs, e->obj_id);
            if (o) o->signaled = 1;
        }
    }

    /* LA APC LLEVA EL IOSB · su prototipo es
     * `void (*)(void *ApcContext, IO_STATUS_BLOCK *iosb, ULONG reserved)`.
     * Pasarle otra cosa en el segundo argumento haria que el manejador lea el
     * resultado de la E/S de una direccion cualquiera. */
    if (with_apc && args[2] && c->exc)
        (void)dave_apc_queue((dave_exc_t *)c->exc, c->tid, args[2],
                             args[3], args[4], 0);
}

static uint32_t nt_write_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !c->ht || !c->con || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const uint64_t iosb   = args[4];
    const uint64_t buf    = args[5];
    const uint32_t length = DAVE_ARG_U32(args[6]);
    const uint16_t myid   = id_of("NtWriteFile");

    /* El aviso se valida ANTES de escribir un byte · ver
     * `dave_nt_io_notify_check`. */
    { uint32_t nst = dave_nt_io_notify_check(c, args);
      if (nst != DAVE_STATUS_SUCCESS) {
          io_prov(c, DAVE_PRED_WRITE, myid, args[0], 0, nst, 0);
          return nst;
      } }

    /* ── ESCRIBIR A `NUL` SIEMPRE FUNCIONA, Y NO GUARDA NADA ────────────
     *
     * El dispositivo nulo acepta todo y no deja rastro.  Va ANTES de la
     * comprobacion de acceso y del almacen porque no es un archivo: no tiene
     * contenido que proteger ni respaldo donde escribir.
     *
     * `Information` lleva la CUENTA COMPLETA · decir que se escribieron menos
     * bytes de los que se pidieron haria que un bucle de escritura reintente
     * para siempre sobre algo que ya acepto todo. */
    { const dave_handle_entry_t *nd = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
      /* UN DISPOSITIVO CUYA E/S NO ESTA MODELADA DICE QUE NO, y lo dice
       * CONTADO.  Es lo contrario del nulo: aquel se traga lo que le
       * escriban porque eso ES su modelo; este no tiene ninguno, y contestar
       * «listo» seria un exito inventado sobre un dispositivo del sistema. */
      if (nd && nd->type == DAVE_OBJ_DEVICE) {
          dave_nt_unmodeled(c, "NtWriteFile · dispositivo", nd->type);
          return DAVE_STATUS_NOT_IMPLEMENTED;
      }
      if (nd && nd->type == DAVE_OBJ_NULLDEV) {
          if (iosb) { uint64_t io[2] = { 0, length };
                      if (c->mem.write(c->mem.user, iosb, io, sizeof(io)) != 0)
                          return DAVE_STATUS_ACCESS_VIOLATION; }
          io_prov(c, DAVE_PRED_WRITE, myid, args[0], 0,
                  DAVE_STATUS_SUCCESS, length);
          dave_nt_io_complete(c, args);
          return DAVE_STATUS_SUCCESS;
      } }

    /* Escribir necesita FILE_WRITE_DATA **o** FILE_APPEND_DATA · en NT un
     * handle abierto solo para agregar escribe igual.  Exigir unicamente
     * WRITE_DATA le negaria el servicio a un handle que en Windows funciona,
     * y una negacion inventada es tan divergente como un permiso inventado. */
    const dave_handle_entry_t *e = NULL;
    uint32_t st = file_handle(c, args[0], DAVE_FILE_WRITE_DATA, &e);
    if (st == DAVE_STATUS_ACCESS_DENIED)
        st = file_handle(c, args[0], DAVE_FILE_APPEND_DATA, &e);
    if (st != DAVE_STATUS_SUCCESS) {
        /* Ni una escritura ni un IO_STATUS_BLOCK: NT no toca el IOSB cuando
         * el fallo es de validacion de parametros. */
        io_prov(c, DAVE_PRED_WRITE, myid, args[0], 0, st, 0);
        return st;
    }

    /* UNA sola NtWriteFile, dos respaldos · la consola y el almacen de
     * archivos.  Tener dos entradas en la tabla para la misma funcion de NT
     * seria mentir sobre la superficie, y ademas dejaria que las dos se
     * separen: un arreglo en una no llegaria a la otra. */
    if (c->fs && e->obj_id != c->con->obj_id)
        return dave_file_write(c, e, args);

    if (iosb == 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (length > 0 && buf == 0) return DAVE_STATUS_ACCESS_VIOLATION;

    uint8_t tmp[CHUNK];

    /* SONDEO · se lee el buffer entero ANTES de escribir un solo byte.
     *
     * NT valida todo el buffer por adelantado, asi que un buffer que se corta
     * a la mitad no escribe NADA.  Sin esta pasada, daVE escribiria la primera
     * mitad y despues fallaria — una divergencia observable desde el binario,
     * que es justo lo que el Hito 5 no se puede permitir.
     *
     * Dos pasadas y no un buffer grande porque este codigo corre en el camino
     * de fault y ahi no se reserva memoria.  Es seguro releer porque el
     * despacho es de un solo hilo (documento compartido §3.4): nadie puede
     * cambiar el mapeo entre las dos pasadas. */
    for (uint32_t off = 0; off < length; off += CHUNK) {
        uint32_t n = length - off < CHUNK ? length - off : CHUNK;
        if (c->mem.read(c->mem.user, buf + off, tmp, n) != 0) {
            c->n_probe_faults++;
            io_prov(c, DAVE_PRED_WRITE, myid, args[0], e->cap,
                    DAVE_STATUS_ACCESS_VIOLATION, 0);
            return DAVE_STATUS_ACCESS_VIOLATION;
        }
    }

    for (uint32_t off = 0; off < length; off += CHUNK) {
        uint32_t n = length - off < CHUNK ? length - off : CHUNK;
        if (c->mem.read(c->mem.user, buf + off, tmp, n) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;   /* no puede pasar · ver arriba */
        if (c->con->out) c->con->out(c->con->user, tmp, n);
        /* Con el eco encendido, los primeros bytes en hexadecimal: la consola los muestra ya interpretados, y un byte de una pagina de
         * codigos mal puesta se ve como un espacio (whoami.exe escribia «   » y no se sabia que habia ahi). */
        { extern int dave_prov_echo_on(void);
          if (!off && dave_prov_echo_on()) {
              printf("[dave] nt ·   escribe %u B ·", length);
              for (uint32_t i = 0; i < n && i < 32; ++i) printf(" %02x", tmp[i]);
              printf("\n");
          } }
    }

    c->con->bytes_written += length;
    c->con->n_writes++;

    if (iosb_write(c, iosb, DAVE_STATUS_SUCCESS, length) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    io_prov(c, DAVE_PRED_WRITE, myid, args[0], e->cap,
            DAVE_STATUS_SUCCESS, length);
    dave_nt_io_complete(c, args);
    return DAVE_STATUS_SUCCESS;
}

/* ── NtFlushBuffersFile ───────────────────────────────────────────────────
 *   0 FileHandle  1 IoStatusBlock
 *
 * Sobre una consola no hay nada que vaciar, y devolver exito es la respuesta
 * CORRECTA, no un stub: la funcion valida el handle, comprueba el derecho y
 * escribe el IOSB.  La diferencia con un stub silencioso es que un handle
 * invalido aca falla — un stub que devuelve exito sin mirar nada hace que un
 * binario crea que un handle cerrado sigue vivo. */
static uint32_t nt_flush_buffers_file(void *ctx, const uint64_t *args,
                                      uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !c->ht || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const dave_handle_entry_t *e = NULL;
    uint32_t st = file_handle(c, args[0], 0, &e);
    if (st != DAVE_STATUS_SUCCESS) return st;
    /* Vaciar los buffers pide poder ESCRIBIR, y «solo agregar» es escribir (file.c:5724-5727: un handle con FILE_APPEND_DATA vacia; uno de
     * solo lectura es ACCESS_DENIED). */
    if (!(e->access & (DAVE_FILE_WRITE_DATA | DAVE_FILE_APPEND_DATA))) return DAVE_STATUS_ACCESS_DENIED;
    /* El IOSB es obligatorio · con NULL Windows contesta ACCESS_VIOLATION (o INVALID_PARAMETER segun la version), nunca exito. */
    if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;
    if (iosb_write(c, args[1], DAVE_STATUS_SUCCESS, 0) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* ── NtClose ──────────────────────────────────────────────────────────────
 *   0 Handle
 *
 * El cierre es el punto donde una cap deja de existir para el proceso, asi
 * que es el que el grafo necesita para cerrar la arista.  Sin este evento, un
 * grafo de procedencia muestra objetos que el proceso todavia tiene abiertos
 * cuando ya los solto. */
static uint32_t nt_close(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !c->ht || !args) return DAVE_STATUS_INVALID_PARAMETER;

    dave_handle_t h = (dave_handle_t)args[0];
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, h);
    uint64_t cap = e ? e->cap : 0;
    uint64_t oid = e ? e->obj_id : 0;
    dave_obj_type_t ot = e ? e->type : DAVE_OBJ_NONE;

    uint32_t st = dave_ht_close(c->ht, h);
    /* Cerrar el handle es soltar UNA referencia · el objeto muere cuando era
     * la ultima.  Sin esto, un objeto con nombre vive para siempre y la
     * siguiente creacion con ese nombre encuentra el estado de la corrida
     * anterior. */
    if (st == DAVE_STATUS_SUCCESS && oid && c->objs &&
        ot != DAVE_OBJ_FILE && ot != DAVE_OBJ_PROCESS)
        dave_objs_release(c->objs, oid);

    /* ── Y AQUI DESAPARECE UN ARCHIVO MARCADO PARA BORRAR ────────────────
     *
     * `FileDispositionInformation` y `FILE_DELETE_ON_CLOSE` MARCAN; el
     * borrado ocurre cuando se va el ULTIMO handle.  Hacerlo en el momento de
     * marcar es lo que hacia daVE, y cambia lo que ve el programa: el archivo
     * desaparecia mientras otro handle seguia abierto sobre el.
     *
     * La cuenta se mira DESPUES de cerrar, que es cuando este handle ya no
     * esta · mirarla antes daria siempre uno de mas y el archivo no se
     * borraria nunca. */
    if (st == DAVE_STATUS_SUCCESS && ot == DAVE_OBJ_FILE && oid && c->fs &&
        dave_ht_count_obj(c->ht, DAVE_OBJ_FILE, oid) == 0) {
        dave_fs_file_t *f = dave_fs_by_id(c->fs, oid);
        if (f && (f->delete_pending || f->delete_on_close)) {
            dave_fs_delete(c->fs, f);
            io_prov(c, DAVE_PRED_DELETE, id_of("NtClose"), args[0], cap,
                    DAVE_STATUS_SUCCESS, 1);
        }
    }
    io_prov(c, DAVE_PRED_DELETE, id_of("NtClose"), args[0], cap, st, 0);
    return st;
}

/* ── NtDuplicateObject ───────────────────────────────────────────────────
 *   0 SourceProcessHandle  1 SourceHandle  2 TargetProcessHandle  3 TargetHandle*
 *   4 DesiredAccess  5 HandleAttributes  6 Options
 *
 * En daVE un handle ES una capacidad: duplicarlo es otra entrada de la tabla apuntando al MISMO objeto, con los derechos que se pidan
 * (nunca mas que los del origen: ver dave_ht_duplicate).  `DuplicateHandle` de Win32 es esto mismo.  Antes no existia —la tabla lo declaraba
 * STUB y nadie lo registraba— y la suite de Wine, que duplica handles para casi todo, fallaba con INVALID_HANDLE sobre la copia.
 *
 * LO QUE SE HACE:
 *   · `DUPLICATE_SAME_ACCESS` (2) ignora DesiredAccess · sin el, un cero ahi quiere decir «ningun derecho».
 *   · `DUPLICATE_SAME_ATTRIBUTES` (4) copia los atributos del handle de origen.
 *   · `DUPLICATE_CLOSE_SOURCE` (1) cierra el origen DESPUES de crear la copia (al reves, un fallo dejaria al proceso sin ninguno).
 *   · sin TargetHandle solo se puede cerrar el origen (CLOSE_SOURCE) · es como se cierra un handle de otro proceso.
 *   · un objeto con nombre cuenta UNA referencia mas por cada copia, y su NtClose suelta la suya: si no, cerrar la copia lo destruiria
 *     mientras el original sigue vivo.
 *   · lo que es del ARCHIVO y no del handle (modo de E/S, comparticion, puntero) y el estado del listado de un directorio pasan a la copia.
 *
 * LO QUE NO: otro proceso.  daVE corre UNO por caja, asi que solo el pseudo-handle `-1` (el propio) es un proceso valido; cualquier otro
 * es INVALID_HANDLE, que es lo que NT contesta ante un handle de proceso que no existe. */
extern void dave_file_dup_state(dave_io_ctx_t *c, dave_handle_t src, uint32_t src_gen, dave_handle_t dst);

static int is_self_process(uint64_t h) { return h == ~0ull || h == 0xFFFFFFFFull; }

static uint32_t nt_duplicate_object(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !c->ht || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t options = (uint32_t)args[6];
    if (!is_self_process(args[0])) return DAVE_STATUS_INVALID_HANDLE;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[1]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;

    int have_target = args[2] != 0 && args[3] != 0;
    if (args[2] && !is_self_process(args[2])) return DAVE_STATUS_INVALID_HANDLE;
    if (!have_target) {
        /* Sin destino solo vale para CERRAR el origen · es lo unico que se puede hacer con un handle y ningun sitio donde ponerlo. */
        if (!(options & DAVE_DUP_CLOSE_SOURCE)) return DAVE_STATUS_INVALID_PARAMETER;
        uint64_t a[1] = { args[1] };
        return nt_close(ctx, a, NULL);
    }

    uint32_t attrs = (options & 0x4u /*SAME_ATTRIBUTES*/) ? e->attrs : (uint32_t)args[5];
    const dave_handle_entry_t src_copy = *e;                 /* el origen puede cerrarse en la llamada */
    dave_handle_t nh = DAVE_HANDLE_NULL;
    uint32_t st = dave_ht_duplicate(c->ht, (dave_handle_t)args[1], c->ht, (dave_access_t)(uint32_t)args[4],
                                    options & (DAVE_DUP_CLOSE_SOURCE | DAVE_DUP_SAME_ACCESS), attrs, &nh);
    if (st != DAVE_STATUS_SUCCESS) return st;

    if (src_copy.type == DAVE_OBJ_FILE) {
        /* Es el MISMO archivo: el modo, la comparticion y el puntero son del objeto, no de cada nombre del handle. */
        dave_ht_set_file_mode(c->ht, nh, src_copy.file_mode);
        dave_ht_set_file_share(c->ht, nh, src_copy.file_share);
        dave_ht_set_file_pos(c->ht, nh, src_copy.file_pos);
        dave_file_dup_state(c, (dave_handle_t)args[1], src_copy.generation, nh);
    } else if (c->objs && src_copy.obj_id && src_copy.type != DAVE_OBJ_PROCESS &&
               !(options & DAVE_DUP_CLOSE_SOURCE)) {
        /* Una referencia mas · con CLOSE_SOURCE el origen se fue y la copia lo reemplaza, asi que la cuenta queda igual. */
        dave_nt_obj_t *o = dave_objs_by_id(c->objs, src_copy.obj_id);
        if (o) o->refs++;
    }
    if (c->mem.write(c->mem.user, args[3], &nh, sizeof(nh)) != 0) {
        (void)dave_ht_close(c->ht, nh);
        return DAVE_STATUS_ACCESS_VIOLATION;
    }
    io_prov(c, DAVE_PRED_DUPLICATE, id_of("NtDuplicateObject"), nh, src_copy.cap, DAVE_STATUS_SUCCESS, args[1]);
    return DAVE_STATUS_SUCCESS;
}


/* ── NtDeviceIoControlFile SOBRE LA CONSOLA · \Device\ConDrv ─────────────
 *
 * K3.  La consola de Windows 8+ es un DISPOSITIVO: kernelbase (la de Windows y
 * la de Wine) no llama a nada que se llame «consola», manda IOCTL al handle.
 * GetConsoleMode es IOCTL_CONDRV_GET_MODE, WriteConsoleW es
 * IOCTL_CONDRV_WRITE_CONSOLE con el texto en UTF-16, GetConsoleScreenBufferInfo
 * es IOCTL_CONDRV_GET_OUTPUT_INFO.  Sin esto GetConsoleMode fallaba y cualquier
 * programa de consola caia a WriteFile, que es otra rama observable (whoami.exe
 * la tomo: medido en el eco de syscalls).
 *
 * Los codigos son CTL_CODE(FILE_DEVICE_CONSOLE=0x50, n, METHOD_BUFFERED,
 * acceso) de include/wine/condrv.h.  La salida es la MISMA que la de
 * NtWriteFile (c->con->out), en UTF-8.  Lo que la consola de daVE no modela
 * (leer, el buffer de pantalla, el titulo de la ventana) contesta como una
 * consola sin ventana: INVALID_DEVICE_REQUEST para lo que no existe.
 *
 *   0 FileHandle  1 Event  2 ApcRoutine  3 ApcContext  4 IoStatusBlock
 *   5 IoControlCode  6 InputBuffer  7 InputLength  8 OutputBuffer  9 OutputLength */
#define CON_CTL(fn, acc) ((0x50u << 16) | ((uint32_t)(acc) << 14) | ((uint32_t)(fn) << 2))
#define IOCTL_CONDRV_GET_MODE        CON_CTL(0, 1)
#define IOCTL_CONDRV_SET_MODE        CON_CTL(1, 2)
#define IOCTL_CONDRV_IS_UNIX         CON_CTL(2, 0)
#define IOCTL_CONDRV_GET_INPUT_INFO  CON_CTL(15, 1)
#define IOCTL_CONDRV_GET_TITLE       CON_CTL(17, 1)
#define IOCTL_CONDRV_SET_TITLE       CON_CTL(18, 2)
#define IOCTL_CONDRV_WRITE_CONSOLE   CON_CTL(30, 2)
#define IOCTL_CONDRV_WRITE_FILE      CON_CTL(31, 2)
#define IOCTL_CONDRV_GET_OUTPUT_INFO CON_CTL(34, 1)
#define IOCTL_CONDRV_FLUSH           CON_CTL(21, 0)
#define DAVE_STATUS_INVALID_DEVICE_REQUEST_ 0xC0000010u
/* ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT · lo que trae una consola recien abierta */
#define CON_MODE_DEFAULT 0x3u

static int con_put_u16_as_utf8(dave_io_ctx_t *c, uint64_t src, uint32_t nchars)
{
    uint8_t out[256]; uint32_t o = 0;
    uint16_t w[64];
    for (uint32_t i = 0; i < nchars; ) {
        uint32_t k = nchars - i < 64 ? nchars - i : 64;
        if (c->mem.read(c->mem.user, src + (uint64_t)i * 2, w, k * 2) != 0) return -1;
        for (uint32_t j = 0; j < k; ++j) {
            uint32_t cp = w[j];
            if (cp >= 0xD800 && cp < 0xDC00 && j + 1 < k && w[j + 1] >= 0xDC00 && w[j + 1] < 0xE000) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (w[j + 1] - 0xDC00); ++j; }
            if (o + 4 > sizeof(out)) { if (c->con->out) c->con->out(c->con->user, out, o); o = 0; }
            if (cp < 0x80) out[o++] = (uint8_t)cp;
            else if (cp < 0x800) { out[o++] = (uint8_t)(0xC0 | (cp >> 6)); out[o++] = (uint8_t)(0x80 | (cp & 0x3F)); }
            else if (cp < 0x10000) { out[o++] = (uint8_t)(0xE0 | (cp >> 12)); out[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F)); out[o++] = (uint8_t)(0x80 | (cp & 0x3F)); }
            else { out[o++] = (uint8_t)(0xF0 | (cp >> 18)); out[o++] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F)); out[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F)); out[o++] = (uint8_t)(0x80 | (cp & 0x3F)); }
        }
        i += k;
    }
    if (o && c->con->out) c->con->out(c->con->user, out, o);
    return 0;
}

static uint32_t nt_device_io_control_file(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = (dave_io_ctx_t *)ctx;
    if (!c || !c->ht || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    /* Solo la consola esta modelada · cualquier otro dispositivo sigue
     * contestando NOT_IMPLEMENTED, trazado, como antes. */
    if (!c->con || e->type != DAVE_OBJ_FILE || e->obj_id != c->con->obj_id) {
        dave_nt_unmodeled(c, "NtDeviceIoControlFile · no es la consola", e->type);
        return DAVE_STATUS_NOT_IMPLEMENTED;
    }
    const uint64_t iosb = args[4];
    const uint32_t code = DAVE_ARG_U32(args[5]);
    const uint64_t in = args[6], outb = args[8];
    const uint32_t inlen = DAVE_ARG_U32(args[7]), outlen = DAVE_ARG_U32(args[9]);
    uint32_t st = DAVE_STATUS_SUCCESS; uint64_t info = 0;
    c->con->n_ioctls++;
    switch (code) {
    case IOCTL_CONDRV_GET_MODE: {
        if (outlen < 4 || !outb) { st = DAVE_STATUS_INVALID_PARAMETER; break; }
        uint32_t m = c->con->mode ? c->con->mode : CON_MODE_DEFAULT;
        if (c->mem.write(c->mem.user, outb, &m, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        info = 4; break; }
    case IOCTL_CONDRV_SET_MODE: {
        uint32_t m = 0;
        if (inlen < 4 || !in || c->mem.read(c->mem.user, in, &m, 4) != 0) { st = DAVE_STATUS_INVALID_PARAMETER; break; }
        c->con->mode = m ? m : CON_MODE_DEFAULT; break; }
    case IOCTL_CONDRV_WRITE_CONSOLE:
        if (inlen & 1) { st = DAVE_STATUS_INVALID_PARAMETER; break; }
        if (in && inlen && con_put_u16_as_utf8(c, in, inlen / 2) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        c->con->bytes_written += inlen; c->con->n_writes++;
        info = inlen; break;
    case IOCTL_CONDRV_WRITE_FILE: {
        uint8_t tmp[256];
        for (uint32_t off = 0; off < inlen; off += sizeof(tmp)) {
            uint32_t k = inlen - off < sizeof(tmp) ? inlen - off : (uint32_t)sizeof(tmp);
            if (c->mem.read(c->mem.user, in + off, tmp, k) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (c->con->out) c->con->out(c->con->user, tmp, k);
        }
        c->con->bytes_written += inlen; c->con->n_writes++;
        info = inlen; break; }
    case IOCTL_CONDRV_GET_OUTPUT_INFO: {
        /* struct condrv_output_info · 18 shorts + color_map[16] · una consola de 120x30 sin desplazar */
        uint8_t oi[100]; memset(oi, 0, sizeof(oi));
        int16_t *s = (int16_t *)oi;
        s[0] = 25; s[1] = 1;              /* cursor_size, cursor_visible */
        s[2] = 0;  s[3] = 0;              /* cursor x, y */
        s[4] = 120; s[5] = 9001;          /* width, height (el buffer de conhost) */
        s[6] = 0x07; s[7] = 0xF5;         /* attr, popup_attr */
        s[8] = 0; s[9] = 0; s[10] = 119; s[11] = 29;   /* ventana */
        s[12] = 120; s[13] = 30;          /* max */
        s[14] = 8; s[15] = 16; s[16] = 400; s[17] = 0x36;
        static const uint32_t cmap[16] = { 0x0C0C0C, 0xDA3700, 0x0EA113, 0xDD963A, 0x1F0FC5, 0x981788, 0x009CC1, 0xCCCCCC,
                                           0x767676, 0xFF783B, 0x0CC616, 0xD6D661, 0x5648E7, 0x9E00B4, 0xA5F1F9, 0xF2F2F2 };
        memcpy(oi + 36, cmap, sizeof(cmap));
        uint32_t n = outlen < sizeof(oi) ? outlen : (uint32_t)sizeof(oi);
        if (!outb || n < 36) { st = DAVE_STATUS_INVALID_PARAMETER; break; }
        if (c->mem.write(c->mem.user, outb, oi, n) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        info = n; break; }
    case IOCTL_CONDRV_GET_INPUT_INFO: {
        uint32_t ii[2] = { 850, 850 };    /* input_cp, output_cp · la OEM de es-MX (Control\\Nls\\CodePage OEMCP=850, medido) */
        if (!outb || outlen < 8) { st = DAVE_STATUS_INVALID_PARAMETER; break; }
        if (c->mem.write(c->mem.user, outb, ii, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        info = 8; break; }
    case IOCTL_CONDRV_GET_TITLE: info = 0; break;   /* sin ventana · titulo vacio */
    case IOCTL_CONDRV_SET_TITLE: case IOCTL_CONDRV_FLUSH: break;
    default:   /* IS_UNIX (es de Wine, no existe en Windows), leer, el buffer de pantalla… */
        st = DAVE_STATUS_INVALID_DEVICE_REQUEST_;
        dave_nt_unmodeled(c, "NtDeviceIoControlFile · IOCTL de consola sin modelar", (int)code);
        break;
    }
    if (iosb_write(c, iosb, st, info) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (st == DAVE_STATUS_SUCCESS) dave_nt_io_complete(c, args);
    return st;
}

int dave_io_register(void)
{
    static const struct { const char *name; dave_nt_handler_t fn; } m[] = {
        { "NtWriteFile",        nt_write_file },
        { "NtFlushBuffersFile", nt_flush_buffers_file },
        { "NtClose",            nt_close },
        { "NtDuplicateObject",  nt_duplicate_object },
        { "NtDeviceIoControlFile", nt_device_io_control_file },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].name);
        if (id == DAVE_NT_ID_NONE) continue;   /* la tabla manda · no se inventa */
        if (dave_nt_register(id, m[i].fn)) n++;
    }
    return n;
}

uint32_t dave_io_console_open(dave_io_ctx_t *c, dave_access_t access,
                              dave_handle_t *out)
{
    if (!c || !c->ht || !c->con || !out) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_FILE, c->con->cap,
                                 c->con->obj_id, access, 0, out);
    if (st == DAVE_STATUS_SUCCESS)
        io_prov(c, DAVE_PRED_OPEN, id_of("NtCreateFile"), *out, c->con->cap,
                st, access);
    return st;
}

/* Ver el comentario en io.h · la definicion vive aqui para que no haya dos. */
int dave_nt_process_self(dave_io_ctx_t *c, uint64_t h)
{
    if (h == DAVE_CURRENT_PROCESS) return 1;
    if (h == 0) return -1;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e || e->type != DAVE_OBJ_PROCESS) return -1;
    if (e->obj_id == c->self_process_id) return 1;
    /* El HIJO comparte el vspace del padre pero es un objeto de proceso
     * distinto: devuelve 2 para que los caminos de memoria lo atiendan igual
     * que al padre, y NtTerminateProcess lo distinga y no mate al padre. */
    if (c->child_process_id && e->obj_id == c->child_process_id) return 2;
    return 0;
}

/* ── EL RESPALDO DEL HIJO · un buffer, no el vspace ────────────────────────
 *
 * El hijo NUNCA corre (es el relaunch «sleep» de la suite), asi que su memoria
 * no vive en el vspace de sotKernel: vive en un BUFFER.  La direccion logica del
 * hijo (desde `child_vm->lo`) se traduce a `child_mem_base` + offset.  Fuera
 * del rango es un fallo, no un truncado silencioso: leer de mas es como un
 * AV en memoria real. */
static int dave_child_mem_read(void *user, uint64_t addr, void *dst, size_t n)
{
    dave_io_ctx_t *c = user;
    uint64_t lo = c->child_vm ? c->child_vm->lo : 0;
    if (!c->child_mem_base || addr < lo || addr - lo > c->child_mem_size ||
        n > c->child_mem_size - (addr - lo))
        return -1;
    memcpy(dst, c->child_mem_base + (addr - lo), n);
    return 0;
}

static int dave_child_mem_write(void *user, uint64_t addr, const void *src, size_t n)
{
    dave_io_ctx_t *c = user;
    uint64_t lo = c->child_vm ? c->child_vm->lo : 0;
    if (!c->child_mem_base || addr < lo || addr - lo > c->child_mem_size ||
        n > c->child_mem_size - (addr - lo))
        return -1;
    memcpy(c->child_mem_base + (addr - lo), src, n);
    return 0;
}

void dave_io_child_mem_setup(dave_io_ctx_t *c, uint8_t *base, size_t size)
{
    if (!c) return;
    c->child_mem_base = base;
    c->child_mem_size = size;
    c->child_mem.read  = dave_child_mem_read;
    c->child_mem.write = dave_child_mem_write;
    c->child_mem.user  = c;
}

/* Vuelve el vspace del hijo a cero · lo llama NtCreateUserProcess antes de
 * marcar el hijo nuevo, para que un segundo hijo no herede las vistas del
 * primero.  El rango (lo/hi) se conserva; el bump vuelve a lo y las regiones
 * se borran. */
void dave_io_child_reset(dave_io_ctx_t *c)
{
    if (!c || !c->child_vm) return;
    uint64_t lo = c->child_vm->lo, hi = c->child_vm->hi;
    dave_vm_init(c->child_vm, lo, hi);
    if (c->child_mem_base) memset(c->child_mem_base, 0, c->child_mem_size);
}

/* Ver io.h · el modelo guarda lo pedido, el respaldo recibe lo permitido. */
uint32_t dave_nt_backend_prot(const dave_io_ctx_t *c, uint32_t page_protect)
{
    uint32_t p = dave_vm_prot_to_page(page_protect);
    if (c && (c->execute_flags & DAVE_MEM_EXECUTE_OPTION_ENABLE))
        p |= DAVE_PROT_EXEC;
    return p;
}

/* ── una UNICODE_STRING SEGUIDA DE SU TEXTO ──────────────────────────────
 *
 * Es el formato de ProcessImageFileName y de media docena de clases mas: la
 * estructura primero, y el texto justo detras, con `Buffer` apuntando ahi
 * DENTRO DEL BUFFER DEL CLIENTE.  O sea que el puntero que se escribe depende
 * de la direccion que el cliente paso, y no puede calcularse antes.
 *
 * UNICODE_STRING en x64 son 16 bytes: Length(2) MaximumLength(2) relleno(4)
 * Buffer(8).  Los 4 de relleno importan — sin ellos `Buffer` cae en el offset
 * 4, se lee medio puntero, y lo que el test recibe es una direccion que casi
 * siempre apunta a algo mapeado.
 *
 * `Length` va en BYTES y sin el NUL; `MaximumLength` lo incluye.  Es la misma
 * distincion que RtlInitUnicodeString, y confundirla da un nombre que «casi»
 * coincide — la mitad o el doble de largo. */
uint32_t dave_nt_put_unicode_string(dave_io_ctx_t *c, uint64_t buf,
                                    uint64_t buflen, uint64_t retlen_ptr,
                                    const char *ascii, int lenw)
{
    uint16_t n = 0;
    while (ascii[n] && n < 500) n++;
    return dave_nt_put_unicode_string_n(c, buf, buflen, retlen_ptr, ascii, n, lenw);
}

uint32_t dave_nt_put_unicode_string_n(dave_io_ctx_t *c, uint64_t buf,
                                      uint64_t buflen, uint64_t retlen_ptr,
                                      const char *ascii, uint32_t nch, int lenw)
{
    uint64_t bytes = (uint64_t)nch * 2;
    uint64_t need  = 16 + bytes + 2;              /* + el NUL de terminacion */

    /* ── SIN NOMBRE NO ES «NOMBRE VACIO» ─────────────────────────────────
     *
     * Un objeto anonimo —un evento creado sin nombre— devuelve la
     * UNICODE_STRING SOLA: dieciseis bytes, `Length` en cero y `Buffer` en
     * NULL.  No lleva terminador porque no hay cadena que terminar.
     *
     * daVE devolvia dieciocho y un puntero al NUL que acababa de escribir, y
     * eso es una cadena vacia — que es OTRA cosa.  El llamador que mira
     * `Buffer` ve un puntero valido y se cree que el objeto tiene nombre; el
     * oraculo lo separa con dos aserciones seguidas (om.c:1749-1752: el largo
     * EXACTO y el puntero NULO).
     *
     * La distincion importa fuera de la conformidad: un objeto con nombre es
     * un canal entre procesos y uno anonimo no lo es, y el grafo de
     * procedencia se apoya justo en esa diferencia. */
    if (nch == 0) {
        if (DAVE_ARG_U32(buflen) < 16) {
            uint64_t n16 = 16;
            if (retlen_ptr) c->mem.write(c->mem.user, retlen_ptr, &n16, (size_t)lenw);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        uint8_t z[16];
        memset(z, 0, sizeof(z));
        if (c->mem.write(c->mem.user, buf, z, sizeof(z)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        uint64_t n16 = 16;
        if (retlen_ptr &&
            c->mem.write(c->mem.user, retlen_ptr, &n16, (size_t)lenw) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }

    if (DAVE_ARG_U32(buflen) < need) {
        /* EL LARGO VIENE CON EL ERROR · el que llama lo usa para reservar y
         * reintentar, y si no se escribe usa lo que tenia en la variable.
         * Esa linea, ausente, es la que mataba la corrida de info.c. */
        if (retlen_ptr) c->mem.write(c->mem.user, retlen_ptr, &need, (size_t)lenw);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }

    uint8_t us[16];
    memset(us, 0, sizeof(us));
    { uint16_t l = (uint16_t)bytes, m = (uint16_t)(bytes + 2);
      memcpy(us + 0, &l, 2); memcpy(us + 2, &m, 2); }
    { uint64_t p = buf + 16; memcpy(us + 8, &p, 8); }
    if (c->mem.write(c->mem.user, buf, us, sizeof(us)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    /* El texto, carácter a carácter · ASCII a UTF-16 es una ampliacion a cero
     * y no una conversion, porque las rutas que daVE arma son ASCII por
     * construccion.  Un byte >= 0x80 aqui seria un nombre que daVE mismo
     * invento, asi que no hay nada que decodificar. */
    for (uint32_t i = 0; i < nch; ++i) {
        uint16_t w = (uint8_t)ascii[i];
        if (c->mem.write(c->mem.user, buf + 16 + (uint64_t)i * 2, &w, 2) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    { uint16_t z = 0;
      if (c->mem.write(c->mem.user, buf + 16 + bytes, &z, 2) != 0)
          return DAVE_STATUS_ACCESS_VIOLATION; }

    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &need, (size_t)lenw) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}


/* Arma una ruta con prefijo en un buffer del llamador · sin snprintf, que no
 * hay libc aqui. */
void dave_nt_path_join(char *out, size_t cap, const char *pfx, const char *name)
{
    size_t i = 0;
    for (; pfx[i] && i + 1 < cap; ++i) out[i] = pfx[i];
    for (size_t j = 0; name[j] && i + 1 < cap; ++j, ++i) out[i] = name[j];
    out[i] = 0;
}

/* Win32 «C:\dir\x» → NT «\Device\HarddiskVolume1\dir\x» (la unidad C: es el volumen 1). */
static void win32_to_nt(const char *w, int nt_space, char *out, size_t cap)
{
    if (nt_space && w[0] && w[1] == ':' && w[2] == '\\') dave_nt_path_join(out, cap, DAVE_NT_DEVICE_PREFIX, w + 3);
    else dave_nt_path_join(out, cap, "", w);
}
void dave_nt_image_path(const dave_io_ctx_t *c, int nt_space, char *out, size_t cap)
{
    char w[260];
    dave_nt_path_join(w, sizeof(w), (c && c->image_dir) ? c->image_dir : DAVE_NT_WIN32_PREFIX,
                      (c && c->image_name) ? c->image_name : "sotos.exe");
    win32_to_nt(w, nt_space, out, cap);
}
void dave_nt_module_path(const dave_io_ctx_t *c, const char *name, int nt_space, char *out, size_t cap)
{
    if (c && c->image_name && name && name == c->image_name) { dave_nt_image_path(c, nt_space, out, cap); return; }
    char w[260];
    dave_nt_path_join(w, sizeof(w), "C:\\Windows\\System32\\", name ? name : "?");
    win32_to_nt(w, nt_space, out, cap);
}

void dave_nt_unmodeled(dave_io_ctx_t *c, const char *who, uint32_t cls)
{
    if (!c) return;
    c->n_info_unmodeled++;
    uint32_t n = sizeof(c->unmodeled) / sizeof(c->unmodeled[0]);
    for (uint32_t i = 0; i < c->n_unmodeled_kinds && i < n; ++i)
        if (c->unmodeled[i].cls == cls && c->unmodeled[i].who == who) {
            c->unmodeled[i].n++;
            return;
        }
    if (c->n_unmodeled_kinds >= n) { c->n_unmodeled_over++; return; }
    c->unmodeled[c->n_unmodeled_kinds].who = who;
    c->unmodeled[c->n_unmodeled_kinds].cls = cls;
    c->unmodeled[c->n_unmodeled_kinds].n   = 1;
    c->n_unmodeled_kinds++;
}
