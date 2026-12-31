/* SPDX-License-Identifier: MIT
 * sotfs (PD) · el almacén de evidencia de sotOs sobre un disco virtio-blk.
 *
 * Une tres cosas y no decide nada sobre el formato (eso es sotfs.c):
 *   - el driver de bloques de sDDF (`virtio_blk_drv`), del que es el único
 *     cliente: le hace un pedido por vez, por las colas de sDDF;
 *   - mercury_gate, que le manda evidencia por un anillo de un solo escritor
 *     (sot/evidence.h): eventos de la frontera y artefactos `.mrepro`;
 *   - sotsh_orch, que le pregunta por lo persistido (sot/ctl.h, sot/fs_ctl.h).
 * No habla con nadie más (tests/check_sdf.py).
 *
 * Qué garantiza este PD:
 *  - Nunca frena a mercury_gate: solo lee su anillo. Si el disco es lento, no
 *    está o se llenó, el anillo se llena y es el gate quien descarta y cuenta.
 *  - Lo que entrega a sotsh se releyó del disco y verificó su CRC64 (o su
 *    SHA-256, si es un blob) en ese momento; no sale de una copia en memoria.
 *  - No confía en el estado que informa el driver para dar algo por escrito:
 *    sotfs.c relee y compara.
 * Qué no:
 *  - El driver y el dispositivo ven todo lo que se guarda y pueden devolver
 *    otra cosa; frente a eso solo hay CRC64 (accidentes) y SHA-256 en blobs.
 *  - DMA: este PD le da al driver la dirección física de su buffer de datos
 *    (`blk_data_paddr`, que fija el SDF). Es parte de lo que hay que confiar
 *    mientras no haya IOMMU (system/include/layout.h).
 *  - Sin disco conectado el driver no llega a iniciar y este PD informa "sin
 *    dispositivo" para siempre, después de esperarlo un par de segundos al
 *    arrancar (device_wait): no hay reintento ni conexión en caliente.
 *
 * TODO(clementina): el orquestador todavía no carga nada desde acá (las
 * imágenes de los invitados y los contratos siguen embebidos en el build); los
 * blobs se registran y se leen con verificación, y nada más.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/storage_info.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/fs_ctl.h>
#include <sot/evidence.h>
#include <sot/mercury_events.h>
#include "layout.h"
#include "sotfs.h"

#define CH_BLK 1
#define CH_GATE 2
#define CH_SHELL 3

_Static_assert(SOTFS_BLOCK == BLK_TRANSFER_SIZE, "sotFS y sDDF usan la misma unidad de transferencia");
_Static_assert(SOT_MREPRO_MAX <= SOTFS_PAYLOAD_MAX, "un .mrepro entra en un registro");
_Static_assert(SOT_FS_PUT_MAX <= SOTFS_BLOB_CHUNK, "un blob registrado por control entra en un trozo");

/* setvar en el SDF. gate_log_vaddr queda en 0 si el SDF no une el gate con este PD. */
uintptr_t blk_storage_info_vaddr, blk_req_vaddr, blk_resp_vaddr, blk_data_vaddr, blk_data_paddr;
uintptr_t gate_log_vaddr, ctl_vaddr;

/* Cuántos períodos de planificación se le dan al driver para publicar el disco al arrancar
 * (ver device_wait). Con el período de sotfs en el SDF, 10 ms, son unos 2 segundos. */
#define ATTACH_WAIT_PERIODS 200u
#define LOG_LINES 12u           /* eventos que muestra `fs log` */
#define MREPRO_LINES 6u         /* artefactos que lista `fs mrepro` */

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

static sotfs_t fs;
static bool attached;           /* el driver publicó el dispositivo y sotfs_init ya corrió */
static bool mount_announced;
static uint64_t device_blocks;

static blk_queue_handle_t blk;
static struct {
    bool active;
    uint32_t id;
    sotfs_io_t io;
} in_flight;
static uint32_t next_request_id;

static sot_ring_t gate_log;
static bool has_gate;
static sot_duplex_t shell;

static uint64_t n_from_gate, n_malformed, n_not_stored, n_stray_responses;

/* Un pedido de sotsh que necesita E/S y se contesta cuando termina. */
typedef enum { JOB_IDLE = 0, JOB_LIST, JOB_GET, JOB_PUT } job_kind_t;
static struct {
    job_kind_t kind;
    uint16_t type;              /* SOTFS_T_EVENT o SOTFS_T_MREPRO */
    uint32_t index, end;        /* registros recientes que faltan mostrar: [index, end) */
    bool reading;
    bool full;                  /* un .mrepro entero en vez de una línea */
    char name[SOT_FS_NAME_MAX + 1];
} job;

static sot_ctl_resp_t resp;

/* ------------------------------------------------------------------ */
/* Texto de las respuestas                                             */
/* ------------------------------------------------------------------ */

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = *s++;
    }
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = digits[--n];
    }
}

static void say_field(const char *label, uint64_t v)
{
    say(label);
    say_u(v);
}

static void hex(char *out, const uint8_t *bytes, uint32_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    out[2 * n] = 0;
}

static void say_hex(const uint8_t *bytes, uint32_t n)
{
    char text[2 * 32 + 1];
    for (uint32_t off = 0; off < n; off += 32) {
        hex(text, bytes + off, n - off < 32 ? n - off : 32);
        say(text);
    }
}

static const char *state_name(void)
{
    if (!attached) return "sin dispositivo";
    switch (fs.state) {
    case SOTFS_ST_READY:    return "montado, lectura y escritura";
    case SOTFS_ST_READONLY: return "montado, SOLO LECTURA por errores de escritura";
    case SOTFS_ST_UNUSABLE:
        if (fs.why == SOTFS_WHY_BAD_SUPER) return "NO MONTADO: el bloque 0 no es un superbloque valido (no se toca)";
        if (fs.why == SOTFS_WHY_TOO_SMALL) return "NO MONTADO: disco demasiado chico";
        return "NO MONTADO: error de lectura";
    default:                return "montando";
    }
}

static const char *twin_verdict(uint16_t status)
{
    switch (status) {
    case SOT_TWIN_ACCEPTED: return "acepta";
    case SOT_TWIN_SILENT:   return "sin-respuesta";
    case SOT_TWIN_TIMEOUT:  return "timeout";
    case SOT_TWIN_FAULTED:  return "falta";
    default:                return "rechaza";      /* con un código propio de su protocolo */
    }
}

/* ------------------------------------------------------------------ */
/* Disco: un pedido por vez al driver de sDDF                          */
/* ------------------------------------------------------------------ */

/* Toma el dispositivo cuando el driver lo publica. El tamaño viene de otro PD:
 * se copia una vez y se usa esa copia. */
static void device_attach(void)
{
    blk_storage_info_t *info = (blk_storage_info_t *)blk_storage_info_vaddr;
    if (attached || !blk_storage_is_ready(info)) return;
    device_blocks = info->capacity;
    sotfs_init(&fs, (uint8_t *)blk_data_vaddr, (uint32_t)(L_BLK_DATA_SIZE / SOTFS_BLOCK), device_blocks);
    attached = true;
}

/* Le da tiempo al driver para publicar el disco. Que el disco está listo se lee de la
 * página de información que comparten el driver y este PD; hasta v0.4 este PD la miraba
 * una vez, al arrancar, y si todavía no estaba listo no volvía a mirar hasta que otro PD
 * le hablara. Eso dependía de arrancar siempre después del driver, y no está garantizado:
 * el driver tiene más prioridad, pero también un presupuesto por período, y si lo agota a
 * mitad de su arranque corre el que sigue. Así que acá se espera, cediendo el procesador:
 * en seL4 MCS ceder gasta el presupuesto que quedaba, y el hilo vuelve un período después.
 * La espera está acotada: sin disco conectado el driver no publica nunca, y este PD tiene
 * que seguir de largo e informar "sin dispositivo". */
static void device_wait(void)
{
    blk_storage_info_t *info = (blk_storage_info_t *)blk_storage_info_vaddr;
    for (unsigned waited = 0; waited < ATTACH_WAIT_PERIODS && !blk_storage_is_ready(info); waited++) {
        seL4_Yield();
    }
}

/* Si sotfs.c tiene una operación para hacer y no hay otra en vuelo, la manda. */
static void disk_request(void)
{
    sotfs_io_t io;
    if (!attached || in_flight.active || !sotfs_next_io(&fs, &io)) return;
    /* sotfs.c ya acota contra el tamaño del disco; se repite acá, al lado del pedido: en
     * el reparto de tareas de sDDF, acotar un pedido le toca a quien lo hace. */
    bool in_range = io.count > 0 && io.count <= L_BLK_DATA_SIZE / SOTFS_BLOCK && io.block < device_blocks
                    && io.count <= device_blocks - io.block;
    blk_req_code_t code = io.op == SOTFS_IO_WRITE ? BLK_REQ_WRITE : BLK_REQ_READ;
    if (!in_range || blk_enqueue_req(&blk, code, blk_data_paddr, io.block, (uint16_t)io.count, next_request_id) != 0) {
        sotfs_io_done(&fs, false);
        return;
    }
    in_flight.active = true;
    in_flight.id = next_request_id++;
    in_flight.io = io;
    microkit_notify(CH_BLK);
}

/* Respuestas del driver. Las colas son memoria que el driver también escribe:
 * se atiende una cantidad acotada por aviso y solo vale la respuesta del pedido
 * en vuelo, con todos sus bloques. */
static void disk_responses(void)
{
    for (unsigned i = 0; i < L_BLKQ_CAPACITY; i++) {
        blk_resp_status_t status;
        uint16_t done_blocks;
        uint32_t id;
        if (blk_dequeue_resp(&blk, &status, &done_blocks, &id) != 0) return;
        if (!in_flight.active || id != in_flight.id) {
            n_stray_responses++;
            continue;
        }
        in_flight.active = false;
        sotfs_io_done(&fs, status == BLK_RESP_OK && done_blocks == in_flight.io.count);
    }
}

static void announce_mount(void)
{
    if (mount_announced || !attached) return;
    if (fs.state == SOTFS_ST_READY) {
        sddf_dprintf("sotfs: montado (#%lu)%s: %lu registros verificados con CRC64 (%lu eventos, %lu mrepro, %u blobs)%s\n",
                     fs.stats.mounts, fs.formatted ? ", disco en blanco formateado" : "", fs.stats.replayed,
                     fs.stats.by_type[SOTFS_T_EVENT], fs.stats.by_type[SOTFS_T_MREPRO], sotfs_blob_count(&fs),
                     fs.stats.torn_tail ? "; habia un resto sin verificar al final" : "");
        mount_announced = true;
    } else if (fs.state == SOTFS_ST_UNUSABLE) {
        sddf_dprintf("sotfs: %s\n", state_name());
        mount_announced = true;
    }
}

/* ------------------------------------------------------------------ */
/* Evidencia que manda mercury_gate                                    */
/* ------------------------------------------------------------------ */

/* ¿El contenido tiene la forma de su clase? Lo que no, no se guarda. */
static bool evidence_well_formed(uint16_t kind, const uint8_t *payload, uint32_t len)
{
    if (kind == SOT_EVID_EVENT) return len == sizeof(sot_mev_t);
    if (kind == SOT_EVID_MREPRO && len >= sizeof(sot_mrepro_t)) {
        sot_mrepro_t m;
        memcpy(&m, payload, sizeof m);
        return m.magic == SOT_MREPRO_MAGIC && m.input_len <= SOT_MREPRO_INPUT_MAX && m.reply_len <= SOT_MREPRO_REPLY_MAX
               && len == sizeof m + m.input_len + m.reply_len;
    }
    return false;
}

/* Pasa registros del anillo del gate a la bitácora mientras haya lugar para
 * armar el grupo. Mientras se monta, o si no hay lugar, quedan en el anillo. */
static void gate_drain(void)
{
    static uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    if (!has_gate || !attached || fs.state == SOTFS_ST_INIT || fs.state == SOTFS_ST_MOUNTING) return;
    for (;;) {
        if (fs.state == SOTFS_ST_READY && sotfs_stage_room(&fs) < SOTFS_REC_MAX) return;
        int n = sot_ring_get_rec(&gate_log, rec, sizeof rec);
        if (n == 0) return;
        sot_evid_hdr_t h;
        if (n < (int)sizeof h) {
            n_malformed++;
            continue;
        }
        memcpy(&h, rec, sizeof h);
        n_from_gate++;
        if (h.len != (uint32_t)n - sizeof h || !evidence_well_formed(h.kind, rec + sizeof h, h.len)) {
            n_malformed++;
            continue;
        }
        uint16_t type = h.kind == SOT_EVID_EVENT ? SOTFS_T_EVENT : SOTFS_T_MREPRO;
        if (sotfs_append(&fs, type, rec + sizeof h, h.len) != SOTFS_OK) {
            n_not_stored++;     /* disco lleno o en solo lectura: sotfs.c lleva la cuenta por causa */
        }
    }
}

/* ------------------------------------------------------------------ */
/* Lo que se le muestra al operador                                    */
/* ------------------------------------------------------------------ */

static void say_status(void)
{
    say("sotFS | ");
    say(state_name());
    if (!attached) {
        say("\nel driver de bloques no publico ningun disco");
        return;
    }
    say_field(" | montaje #", fs.stats.mounts);
    say_field("\ndisco: ", device_blocks);
    say_field(" bloques de 4 KiB | bitacora ", sotfs_used_bytes(&fs));
    say_field(" de ", sotfs_capacity_bytes(&fs));
    say(" bytes");
    say_field("\nregistros verificados al montar (CRC64) ", fs.stats.replayed);
    say(fs.stats.torn_tail ? " | habia un resto sin verificar al final" : " | sin restos");
    say_field("\nagregados ", fs.stats.appended);
    say_field(" en ", fs.stats.groups);
    say(" grupos escritos y releidos");
    say_field("\neventos ", fs.stats.by_type[SOTFS_T_EVENT]);
    say_field(" | mrepro ", fs.stats.by_type[SOTFS_T_MREPRO]);
    say_field(" | blobs ", sotfs_blob_count(&fs));
    say_field("\ndel gate ", n_from_gate);
    say_field(" | mal formados ", n_malformed);
    say_field(" | no guardados ", n_not_stored);
    say_field(" (disco lleno ", fs.stats.dropped_full);
    say_field(", sin escritura ", fs.stats.dropped_state);
    say(")");
    say_field("\nerrores: escritura ", fs.stats.write_errors);
    say_field(" | relectura ", fs.stats.verify_errors);
    say_field(" | lectura ", fs.stats.read_errors);
    say_field(" | del driver sin pedido ", n_stray_responses);
    say("\nformato: bitacora con CRC64 encadenado; blobs con SHA-256. Sin firma.");
}

/* Una línea por evento persistido: la secuencia en el disco y el evento. Va
 * también al serie de depuración, como los `.mrepro`. */
static void say_event(const sotfs_record_t *rec)
{
    sot_mev_t e;
    char line[120];
    if (rec->len != sizeof e) {
        say("(registro de evento con otra forma)");
        return;
    }
    memcpy(&e, rec->payload, sizeof e);
    sot_mev_fmt(&e, line, sizeof line);
    sddf_dprintf("sotfs: evento fs%lu slot%u %s crc64=ok\n", rec->seq, e.slot, line);
    say_field("fs", rec->seq);
    say(" slot");
    say_u(e.slot);
    say(" ");
    say(line);
}

/* Un `.mrepro` releído y verificado: una línea, o entero. También va al serie
 * de depuración, que es donde lo puede leer una prueba del escritorio. */
static void say_mrepro(const sotfs_record_t *rec, bool full)
{
    static char input_hex[2 * SOT_MREPRO_INPUT_MAX + 1];
    sot_mrepro_t m;
    if (rec->len < sizeof m) {
        say("(registro mrepro con otra forma)");
        return;
    }
    memcpy(&m, rec->payload, sizeof m);
    if (m.magic != SOT_MREPRO_MAGIC || m.input_len > SOT_MREPRO_INPUT_MAX || m.reply_len > SOT_MREPRO_REPLY_MAX
        || rec->len != sizeof m + m.input_len + m.reply_len) {
        say("(registro mrepro con otra forma)");
        return;
    }
    const uint8_t *input = rec->payload + sizeof m;
    const uint8_t *reply = input + m.input_len;
    hex(input_hex, input, m.input_len);
    sddf_dprintf("sotfs: mrepro fs%lu slot=%u tap=%lu %s contrato=E_%s@%u gemelo=%s crc64=ok entrada=%s\n", rec->seq,
                 m.slot, m.tap_seq, sot_mev_kind(m.differential), sot_comic_status(m.contract_status), m.contract_err_at,
                 twin_verdict(m.twin_status), input_hex);
    say_field("fs", rec->seq);
    say_field(" slot", m.slot);
    say_field(" tap=", m.tap_seq);
    say(" ");
    say(sot_mev_kind(m.differential));
    say(" contrato=E_");
    say(sot_comic_status(m.contract_status));
    say_field("@", m.contract_err_at);
    say(" gemelo=");
    say(twin_verdict(m.twin_status));
    say_field(" entrada ", m.input_len);
    say("b ");
    if (!full) {
        say_hex(input, m.input_len < 12 ? m.input_len : 12);
        say(m.input_len > 12 ? ".." : "");
        return;
    }
    say_hex(input, m.input_len);
    say_field("\nrespuesta del gemelo ", m.reply_len);
    say("b ");
    say_hex(reply, m.reply_len);
    say("\ncontrato (hash de la gramatica) ");
    say_hex(m.grammar_hash, 32);
    say("\nCRC64 del registro verificado al releerlo del disco");
}

static void say_blobs(void)
{
    if (sotfs_blob_count(&fs) == 0) {
        say("(sin blobs registrados)");
    }
    for (uint32_t i = 0; i < sotfs_blob_count(&fs); i++) {
        const sotfs_blob_info_t *b = sotfs_blob_at(&fs, i);
        say(i ? "\n" : "");
        say(b->name);
        say_field(" ", b->len);
        say(" bytes sha256 ");
        say_hex(b->sha256, 32);
    }
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static void reply_send(void)
{
    sot_ring_put_rec(&shell.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
    microkit_notify(CH_SHELL);
    job.kind = JOB_IDLE;
}

static void refuse(uint16_t status, const char *why)
{
    resp.status = status;
    say(why);
}

/* Empieza a mostrar los últimos `lines` registros de `type` (o uno solo, entero). */
static void list_start(uint16_t type, uint32_t lines, uint32_t nth_newest)
{
    uint32_t have = sotfs_recent_count(&fs, type);
    job.kind = JOB_LIST;
    job.type = type;
    job.reading = false;
    job.full = nth_newest != 0;
    job.end = have;
    job.index = have > lines ? have - lines : 0;
    if (job.full) {
        if (nth_newest > have) {
            job.index = job.end = 0;
            refuse(SOT_CTL_EINVAL, "no hay tantos registros persistidos");
            return;
        }
        job.index = have - nth_newest;
        job.end = job.index + 1;
    } else if (have == 0) {
        say(type == SOTFS_T_EVENT ? "(sin eventos persistidos)" : "(sin .mrepro persistidos)");
    }
}

/* Avanza el listado: relee un registro por vez. Devuelve true cuando terminó. */
static bool list_step(void)
{
    for (;;) {
        if (job.reading) {
            const sotfs_record_t *rec;
            if (!sotfs_job_done(&fs)) return false;
            job.reading = false;
            if (sotfs_record_result(&fs, &rec) != SOTFS_OK || rec->type != job.type) {
                say("(un registro no verifico al releerlo)");
            } else if (job.type == SOTFS_T_EVENT) {
                say_event(rec);
            } else {
                say_mrepro(rec, job.full);
            }
            job.index++;
            say(job.index < job.end ? "\n" : "");
        }
        if (job.index >= job.end) return true;
        sotfs_cursor_t at;
        if (!sotfs_recent_at(&fs, job.type, job.index, &at) || sotfs_read_record(&fs, &at) != SOTFS_OK) {
            say("(un registro ya no se puede leer)\n");
            job.index++;
            continue;
        }
        job.reading = true;
    }
}

static bool get_step(void)
{
    const sotfs_blob_info_t *info;
    const uint8_t *data;
    uint32_t len;
    if (!sotfs_job_done(&fs)) return false;
    sotfs_err_t rc = sotfs_blob_result(&fs, &info, &data, &len);
    if (rc != SOTFS_OK) {
        refuse(SOT_CTL_EINVAL, rc == SOTFS_E_HASH ? "el SHA-256 del blob NO coincide con el registrado: no se entrega"
                                                  : "el blob no verifica al releerlo: no se entrega");
        return true;
    }
    char digest[2 * 32 + 1];
    hex(digest, info->sha256, 32);
    sddf_dprintf("sotfs: blob %s %u bytes sha256=%s verificado\n", info->name, info->len, digest);
    say(info->name);
    say_field(": ", info->len);
    say(" bytes, SHA-256 verificado ");
    say(digest);
    say("\n");
    for (uint32_t i = 0; i < len && resp.len < SOT_CTL_TEXT_MAX; i++) {
        resp.text[resp.len++] = (char)data[i];      /* sotsh lo sanea antes de mostrarlo */
    }
    return true;
}

/* El blob quedó agregado; se contesta cuando está persistido (o no va a estarlo). */
static bool put_step(void)
{
    if (fs.state != SOTFS_ST_READY) {
        refuse(SOT_CTL_EBUSY, "el blob no se pudo escribir: el almacen quedo en solo lectura");
        return true;
    }
    bool persisted = false;
    for (uint32_t i = 0; i < sotfs_blob_count(&fs); i++) {
        const sotfs_blob_info_t *b = sotfs_blob_at(&fs, i);
        persisted = persisted || (!strcmp(b->name, job.name) && b->end_off <= sotfs_used_bytes(&fs));
    }
    if (!persisted) return false;
    say("blob ");
    say(job.name);
    say(" registrado y persistido");
    return true;
}

/* `nombre`, un byte 0 y el contenido, tal como llegaron en el pedido. */
static bool name_from(const uint8_t *bytes, uint32_t len, uint32_t *name_len)
{
    uint32_t n = 0;
    while (n < len && bytes[n] != 0) {
        n++;
    }
    if (n == 0 || n > SOT_FS_NAME_MAX) return false;
    memcpy(job.name, bytes, n);
    job.name[n] = 0;
    *name_len = n;
    return true;
}

static void put_start(const uint8_t *bytes, uint32_t len)
{
    uint32_t name_len;
    if (!name_from(bytes, len, &name_len) || name_len + 1 > len || len - name_len - 1 > SOT_FS_PUT_MAX) {
        refuse(SOT_CTL_EINVAL, "uso: nombre ([A-Za-z0-9._-], hasta 32) y contenido (hasta 1024 bytes)");
        return;
    }
    const uint8_t *content = bytes + name_len + 1;
    uint32_t content_len = len - name_len - 1;
    sotfs_err_t rc = sotfs_blob_begin(&fs, job.name);
    if (rc == SOTFS_OK) {
        rc = sotfs_blob_data(&fs, content, content_len);
    }
    if (rc == SOTFS_OK) {
        rc = sotfs_blob_end(&fs);
    }
    if (rc == SOTFS_OK) {
        job.kind = JOB_PUT;
    } else if (rc == SOTFS_E_INVAL) {
        refuse(SOT_CTL_EINVAL, "nombre invalido");
    } else {
        refuse(SOT_CTL_EBUSY, rc == SOTFS_E_FULL ? "disco lleno" : "no se pudo agregar ahora; reintentar");
    }
}

static void get_start(const uint8_t *bytes, uint32_t len)
{
    uint32_t name_len;
    if (!name_from(bytes, len, &name_len)) {
        refuse(SOT_CTL_EINVAL, "uso: nombre del blob");
        return;
    }
    sotfs_err_t rc = sotfs_read_blob(&fs, job.name);
    if (rc == SOTFS_OK) {
        job.kind = JOB_GET;
    } else {
        refuse(SOT_CTL_EINVAL, rc == SOTFS_E_NOTFOUND ? "no hay un blob persistido con ese nombre" : "almacen ocupado");
    }
}

/* Atiende un pedido. Los que necesitan E/S dejan `job` armado y se contestan después. */
static void request_start(const sot_ctl_req_t *q, const uint8_t *extra, uint32_t extra_len)
{
    bool mounted = attached && (fs.state == SOTFS_ST_READY || fs.state == SOTFS_ST_READONLY);
    resp.op = q->op;
    resp.seq = q->seq;
    resp.status = SOT_CTL_OK;
    resp.len = 0;
    if (q->op == SOT_CTL_PING) {
        say("sotfs vivo");
    } else if (q->op == SOT_CTL_STATUS) {
        say_status();
    } else if (!mounted) {
        refuse(SOT_CTL_EBUSY, state_name());
    } else if (q->op == SOT_CTL_LOG) {
        list_start(SOTFS_T_EVENT, LOG_LINES, 0);
    } else if (q->op == SOT_CTL_FS_MREPRO) {
        list_start(SOTFS_T_MREPRO, MREPRO_LINES, q->arg[0]);
    } else if (q->op == SOT_CTL_FS_BLOBS) {
        say_blobs();
    } else if (q->op == SOT_CTL_FS_PUT) {
        put_start(extra, extra_len);
    } else if (q->op == SOT_CTL_FS_GET) {
        get_start(extra, extra_len);
    } else {
        refuse(SOT_CTL_ENOSYS, "operacion no soportada por sotfs");
    }
}

static bool job_step(void)
{
    switch (job.kind) {
    case JOB_LIST: return list_step();
    case JOB_GET:  return get_step();
    case JOB_PUT:  return put_step();
    default:       return true;
    }
}

/* Un pedido por vez: mientras uno espera su E/S, los siguientes quedan en el anillo. */
static void shell_pump(void)
{
    static uint8_t rec[SOT_FS_REQ_MAX];
    for (;;) {
        if (job.kind != JOB_IDLE) {
            if (!job_step()) return;
            reply_send();
        }
        int n = sot_ring_get_rec(&shell.rx, rec, sizeof rec);
        if (n == 0) return;
        if (n < (int)sizeof(sot_ctl_req_t)) continue;
        sot_ctl_req_t q;
        memcpy(&q, rec, sizeof q);
        request_start(&q, rec + sizeof q, (uint32_t)n - (uint32_t)sizeof q);
        if (job.kind == JOB_IDLE) {
            reply_send();
        }
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

void init(void)
{
    blk_queue_init(&blk, (blk_req_queue_t *)blk_req_vaddr, (blk_resp_queue_t *)blk_resp_vaddr, L_BLKQ_CAPACITY);
    sot_duplex_open(&shell, (void *)ctl_vaddr, L_CTL_RING, 1);
    has_gate = gate_log_vaddr != 0;
    if (has_gate) {
        sot_ring_attach(&gate_log, (void *)gate_log_vaddr, L_FS_LOG_RING);
    }
    device_wait();
    device_attach();
    disk_request();
    if (!attached) {
        sddf_dprintf("sotfs: sin dispositivo de bloques por ahora\n");
    }
}

void notified(microkit_channel ch)
{
    device_attach();
    if (ch == CH_BLK) {
        disk_responses();
    }
    announce_mount();
    shell_pump();
    gate_drain();
    disk_request();
}
