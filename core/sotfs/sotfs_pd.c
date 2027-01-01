/* SPDX-License-Identifier: MIT
 * sotfs (PD) · el almacén de evidencia de sotOs sobre un disco virtio-blk.
 *
 * Une cuatro cosas y no decide nada sobre los formatos (eso es sotfs.c, store.c
 * y core/sotdb/):
 *   - el driver de bloques de sDDF (`virtio_blk_drv`), del que es el único
 *     cliente, por las colas de sDDF;
 *   - las dos zonas del disco (sotfs.h): la bitácora de eventos, que escribe
 *     sotfs.c, y las páginas de sotDB, donde store.c guarda los `.mrepro` y los
 *     blobs. Este PD es quien le da bloques a sotDB: implementa sus tres
 *     primitivas (sotdb_dev_read, sotdb_dev_write, sotdb_dev_barrier);
 *   - mercury_gate, que le manda evidencia por un anillo de un solo escritor
 *     (sot/evidence.h): eventos de la frontera y artefactos `.mrepro`;
 *   - sotsh_orch, que le pregunta por lo persistido (sot/ctl.h, sot/fs_ctl.h).
 * No habla con nadie más (tests/check_sdf.py).
 *
 * Dos formas de usar el disco, sobre la misma cola:
 *   - la bitácora, asíncrona: un pedido por vez, y la respuesta se atiende
 *     cuando el driver avisa (como desde v0.3);
 *   - sotDB, síncrona: su motor llama a una primitiva y espera el resultado.
 *     El PD manda el pedido y se queda mirando la cola de respuestas, cediendo
 *     el procesador entre miradas (disk_sync), con un tope de períodos. Usa el
 *     último bloque del buffer de DMA; la bitácora, los demás. Mientras tanto
 *     este PD no atiende otra cosa: el gate no lo nota (escribe en su anillo y
 *     sigue) y sotsh espera su respuesta.
 *
 * Qué garantiza este PD:
 *  - Nunca frena a mercury_gate: solo lee su anillo. Si el disco es lento, no
 *    está o se llenó, o si este PD está ocupado o detenido, el anillo se llena
 *    y es el gate quien descarta y cuenta.
 *  - Lo que entrega a sotsh se releyó del disco en ese momento y verificó: su
 *    CRC64 si es un evento; si es un `.mrepro` o un blob, el SHA-256 de cada
 *    página de sotDB desde la raíz, y el del contenido si es un blob.
 *  - No confía en el estado que informa el driver para dar algo por escrito:
 *    la bitácora relee y compara cada grupo, y cada página de sotDB se relee y
 *    se compara antes de darla por escrita.
 *  - Ningún pedido de la bitácora cae en la zona de sotDB ni al revés: se
 *    acota acá, al lado de cada pedido, además de en sotfs.c.
 * Qué no:
 *  - `barrier` no es una promesa del medio. El PD le manda al driver un pedido
 *    de vaciado (BLK_REQ_FLUSH) y espera su respuesta, pero no se comprobó
 *    ni se afirma que tenga efecto en el medio: la durabilidad que se sostiene
 *    es "el dispositivo dio la escritura por completa y al releerla
 *    devolvió lo mismo". Qué sobrevive a qué está en core/sotfs/README.md.
 *  - El driver y el dispositivo ven todo lo que se guarda y pueden devolver
 *    otra cosa. Un cambio parcial lo detectan el CRC64 o los hashes; un disco
 *    reescrito entero con hashes coherentes, o devuelto a un estado anterior,
 *    no se detecta: nada está firmado y no hay ancla fuera del disco.
 *  - DMA: este PD le da al driver la dirección física de su buffer de datos
 *    (`blk_data_paddr`, que fija el SDF). Es parte de lo que hay que confiar
 *    mientras no haya IOMMU (system/include/layout.h).
 *  - Sin disco conectado el driver no llega a iniciar y este PD informa "sin
 *    dispositivo" para siempre, después de esperarlo un par de segundos al
 *    arrancar (device_wait): no hay reintento ni conexión en caliente.
 *  - Un pánico del motor de sotDB detiene este PD entero (sotdb_host_panic):
 *    deja de persistir y de contestar. El resto del sistema sigue.
 *
 *
 * Desde v0.9 este PD firma: arma los paquetes de evidencia que salen de la
 * máquina (sot/export.h) con su propia clave, que no tiene ningún otro PD. Y
 * sotsh_orch lee de acá las imágenes que cargan los slots 3 y 4 (sot/image.h);
 * que esas imágenes valgan lo decide el slot.
 *
 * TODO(clementina): los contratos y las imágenes de los demás slots siguen
 * embebidos en el build.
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
#include <sot/export.h>
#include <sot/image.h>
#include <sot/mercury_events.h>
#include <sot/trace.h>
#include <sot/web.h>
#include "ed25519.h"
#include "layout.h"
#include "sha256.h"
#include "sotfs_sk.h"
#include "sotfs.h"
#include "store.h"

#define CH_BLK 1
#define CH_GATE 2
#define CH_SHELL 3
#define CH_TRACE 4
#define CH_WEB 5                /* sot_web: el paquete forense que pide el panel (sot/web.h, v1.5) */

_Static_assert(SOTFS_BLOCK == BLK_TRANSFER_SIZE, "sotFS y sDDF usan la misma unidad de transferencia");
_Static_assert(SOTFS_BLOCK == SOTDB_PAGE_SIZE, "una página de sotDB es un bloque del disco");
_Static_assert(SOT_MREPRO_MAX <= STORE_MREPRO_MAX, "un .mrepro entra en un valor de sotDB");
_Static_assert(SOT_FS_PUT_MAX <= STORE_BLOB_MAX, "un blob registrado por control entra en el almacén");
_Static_assert(SOT_IMAGE_CHUNK == STORE_CHUNK, "una imagen viaja en los mismos trozos en que se guarda");
_Static_assert(SOT_IMAGE_MAX == STORE_BLOB_MAX, "una imagen entra en un blob");
_Static_assert(STORE_CHUNK + 4u <= SOT_CTL_TEXT_MAX, "un trozo entra en una respuesta");
_Static_assert(sizeof(sot_mev_t) <= SOTFS_PAYLOAD_MAX, "un evento entra en un registro");
_Static_assert(sizeof(sot_trace_rec_t) == STORE_TRACE_BYTES, "el almacén guarda los registros de sotTrace enteros");

/* El buffer de DMA se reparte: el último bloque es la página de sotDB; los demás, de la bitácora. */
#define DATA_BLOCKS ((uint32_t)(L_BLK_DATA_SIZE / SOTFS_BLOCK))
#define DB_IO_BLOCK (DATA_BLOCKS - 1u)
#define LOG_IO_BLOCKS DB_IO_BLOCK
_Static_assert(L_BLK_DATA_SIZE / SOTFS_BLOCK > SOTFS_STAGE_BLOCKS, "el buffer de DMA alcanza: un grupo y una página");

/* setvar en el SDF. gate_log_vaddr queda en 0 si el SDF no une el gate con este PD. */
uintptr_t blk_storage_info_vaddr, blk_req_vaddr, blk_resp_vaddr, blk_data_vaddr, blk_data_paddr;
uintptr_t gate_log_vaddr, ctl_vaddr;
uintptr_t web_vaddr;            /* anillo de bytes hacia sot_web; 0 si el SDF no lo tiene */
uintptr_t trace_vaddr;          /* anillo de registros de sot_trace (sot/trace.h); 0 si el SDF no lo tiene */

/* Cuántos períodos de planificación se le dan al driver para publicar el disco al arrancar
 * (ver device_wait). Con el período de sotfs en el SDF, 10 ms, son unos 2 segundos. */
#define ATTACH_WAIT_PERIODS 200u
#define LOG_LINES 12u           /* eventos que muestra `fs log` */
#define MREPRO_LINES 6u         /* artefactos que lista `fs mrepro` */
#define BLOB_LINES 12u          /* blobs que lista `fs blobs` */
/* Espera síncrona de una respuesta del driver (disk_sync): cuántas veces se mira la cola
 * antes de ceder el procesador, y cuántos períodos (de 10 ms) se cede antes de dar el disco
 * por perdido. Unos 5 segundos. */
#define SYNC_SPINS 4000u
#define SYNC_WAIT_PERIODS 500u

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

static sotfs_t fs;
static store_t store;
static bool attached;           /* el driver publicó el dispositivo y ya se decidió qué hacer con él */
static bool log_started;        /* sotfs_init corrió: la bitácora se está montando o está montada */
static bool store_started;      /* ya se intentó abrir (o formatear) la zona de sotDB */
static bool format_failed;      /* disco en blanco al que no se le pudo dar formato */
static bool mount_announced;
static uint64_t device_blocks;
static sotfs_layout_t zones;    /* el reparto de este disco; todo en cero si es demasiado chico */

/* La zona del disco que sotDB puede tocar, una vez que se sabe cuál es. */
static struct {
    bool bound;
    uint64_t first, blocks;
} db_zone;

static blk_queue_handle_t blk;
static struct {
    bool active;
    uint32_t id;
    sotfs_io_t io;
} in_flight;
static uint32_t next_request_id;

static sot_ring_t gate_log;
static sot_ring_t trace_ring;    /* registros de sot_trace, para guardar en sotDB */
static bool has_trace;
static uint64_t n_trace_malformed, n_trace_unsaved;
static bool has_gate;
static sot_duplex_t shell;

static uint64_t n_from_gate, n_malformed, n_not_stored, n_stray_responses;
static bool disk_lost;          /* un pedido síncrono no tuvo respuesta a tiempo: no se manda ninguno más */
static uint64_t n_sync_requests, n_sync_yields, n_sync_timeouts;
static uint64_t n_db_reads, n_db_writes, n_db_barriers, n_db_verify_errors, n_db_out_of_zone;

/* Un pedido de sotsh que necesita E/S de la bitácora y se contesta cuando termina. Los que
 * leen o escriben sotDB se contestan en el momento: su E/S es síncrona. */
typedef enum { JOB_IDLE = 0, JOB_LIST } job_kind_t;
static struct {
    job_kind_t kind;
    uint32_t index, end;        /* eventos recientes que faltan mostrar: [index, end) */
    bool reading;
} job;

static sot_ctl_resp_t resp;

#ifdef SOTFS_PANIC_PROBE
/* Solo en la imagen de prueba (build/probe/, tests/sotdb_faults_qemu.py): `fs verify`
 * provoca un pánico del motor en vez de verificar, para ver qué hace el sistema entonces.
 * La biblioteca del sistema no tiene este símbolo y este PD no lo nombra. */
void sotdb_panic_probe(void);
#define PANIC_PROBE() sotdb_panic_probe()
#else
#define PANIC_PROBE() ((void)0)
#endif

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
    if (format_failed) return "NO MONTADO: disco en blanco al que no se le pudo dar formato";
    if (!log_started) return "NO MONTADO: disco demasiado chico";
    switch (fs.state) {
    case SOTFS_ST_READY:    return "montado, lectura y escritura";
    case SOTFS_ST_READONLY: return "montado, SOLO LECTURA por errores de escritura";
    case SOTFS_ST_UNUSABLE:
        if (fs.why == SOTFS_WHY_OLD_FORMAT) {
            return "NO MONTADO: el disco tiene el formato 1 de sotFS (v0.3 a v0.5); no se migra ni se toca";
        }
        if (fs.why == SOTFS_WHY_BAD_SUPER) return "NO MONTADO: el bloque 0 no es un superbloque valido (no se toca)";
        if (fs.why == SOTFS_WHY_TOO_SMALL) return "NO MONTADO: disco demasiado chico";
        return "NO MONTADO: error de lectura";
    default:                return "montando";
    }
}

static const char *store_state_name(void)
{
    if (store.state == STORE_ST_OPEN) return "abierta";
    if (store.state == STORE_ST_DAMAGED) {
        return "abierta, CORRUPTA: lo que guarda no verifica; se lee lo que verifique y no se escribe";
    }
    if (store.state == STORE_ST_FAILED) return "FUERA DE SERVICIO tras un error de escritura";
    if (!store_started) return "sin abrir";
    switch (store.why) {
    case SOTDB_E_NO_SUPERBLOCK: return "NO ABIERTA: ninguna de sus dos ranuras tiene superbloque valido (no se toca)";
    case SOTDB_E_UNSUPPORTED:   return "NO ABIERTA: es de otro formato de sotDB (no se toca)";
    case SOTDB_E_CORRUPT:       return "NO ABIERTA: lo que guarda no verifica (no se toca)";
    case SOTDB_E_IO:            return "NO ABIERTA: error de lectura";
    default:                    return "NO ABIERTA";
    }
}

/* ¿Se puede leer y verificar la base? (abierta, o abierta con daños) */
static bool store_readable(void)
{
    return store.state == STORE_ST_OPEN || store.state == STORE_ST_DAMAGED;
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

/* Si sotfs.c tiene una operación para hacer y no hay otra suya en vuelo, la manda. */
static void disk_request(void)
{
    sotfs_io_t io;
    if (!log_started || in_flight.active || !sotfs_next_io(&fs, &io)) return;
    /* sotfs.c ya acota contra su zona; se repite acá, al lado del pedido: en el reparto de
     * tareas de sDDF, acotar un pedido le toca a quien lo hace. La bitácora solo puede tocar
     * el superbloque y su zona: nunca un bloque de sotDB. */
    uint64_t log_end = zones.log_first + zones.log_blocks;
    bool in_range = io.count > 0 && io.count <= LOG_IO_BLOCKS && io.block < log_end && io.count <= log_end - io.block;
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

/* Una respuesta del driver, ya sacada de la cola. Si es la del pedido de la bitácora en
 * vuelo, se la entrega a sotfs.c; cualquier otra no tiene dueño y se cuenta. */
static void log_response(uint32_t id, blk_resp_status_t status, uint16_t done_blocks)
{
    if (!in_flight.active || id != in_flight.id) {
        n_stray_responses++;
        return;
    }
    in_flight.active = false;
    sotfs_io_done(&fs, status == BLK_RESP_OK && done_blocks == in_flight.io.count);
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
        log_response(id, status, done_blocks);
    }
}

/* ------------------------------------------------------------------ */
/* Disco, en forma síncrona: lo que necesita sotDB                     */
/* ------------------------------------------------------------------ */

/* ¿Hay algo en la cola de respuestas? Se lee por un puntero volátil: es memoria que
 * escribe otro PD mientras este espera en un bucle. */
static bool response_waiting(void)
{
    const volatile blk_resp_queue_t *queue = blk.resp_queue;
    return queue->tail != queue->head;
}

/* Saca respuestas hasta encontrar la del pedido `id`. Las de la bitácora que lleguen
 * mientras tanto se le entregan a sotfs.c. true si la encontró, y en `ok` cómo terminó. */
static bool sync_response(uint32_t id, uint16_t count, bool *ok)
{
    blk_resp_status_t status;
    uint16_t done_blocks;
    uint32_t got;
    while (response_waiting() && blk_dequeue_resp(&blk, &status, &done_blocks, &got) == 0) {
        if (got == id) {
            *ok = status == BLK_RESP_OK && done_blocks == count;
            return true;
        }
        log_response(got, status, done_blocks);
    }
    return false;
}

/* Un pedido al driver, esperando acá su respuesta. Mira la cola SYNC_SPINS veces y, si no
 * llegó, cede el procesador hasta el período siguiente; a los SYNC_WAIT_PERIODS da el disco
 * por perdido y no manda ningún pedido síncrono más (la respuesta, si llegara después, no
 * tendría dueño). `block` es un bloque del disco; los datos van y vienen por el último
 * bloque del buffer de DMA. */
static bool disk_sync(blk_req_code_t code, uint64_t block, uint16_t count)
{
    bool ok = false;
    uint32_t id = next_request_id;
    uintptr_t io_paddr = blk_data_paddr + (uintptr_t)DB_IO_BLOCK * SOTFS_BLOCK;
    if (disk_lost || blk_enqueue_req(&blk, code, io_paddr, block, count, id) != 0) return false;
    next_request_id++;
    n_sync_requests++;
    microkit_notify(CH_BLK);
    for (unsigned period = 0; period < SYNC_WAIT_PERIODS; period++) {
        for (unsigned spin = 0; spin < SYNC_SPINS; spin++) {
            if (sync_response(id, count, &ok)) return ok;
        }
        n_sync_yields++;
        seL4_Yield();
    }
    n_sync_timeouts++;
    disk_lost = true;
    return false;
}

static uint8_t *db_io(void)
{
    return (uint8_t *)blk_data_vaddr + (size_t)DB_IO_BLOCK * SOTFS_BLOCK;
}

static bool db_block_of(uint64_t page_no, uint64_t *block)
{
    if (!db_zone.bound || page_no >= db_zone.blocks) {
        n_db_out_of_zone++;
        return false;
    }
    *block = db_zone.first + page_no;
    return true;
}

/* Las tres primitivas de sotDB (core/sotdb/ffi/sotdb.h). La página p de la base es el
 * bloque db_zone.first + p; fuera de la zona no se lee ni se escribe. El motor verifica
 * sobre su propia copia de la página, no sobre el buffer de DMA. */
int sotdb_dev_read(uint64_t page_no, uint8_t *buf)
{
    uint64_t block;
    if (!db_block_of(page_no, &block) || !disk_sync(BLK_REQ_READ, block, 1)) return -1;
    memcpy(buf, db_io(), SOTFS_BLOCK);
    n_db_reads++;
    return 0;
}

/* Escribir es escribir, releer y comparar con la copia del motor: una página se da por
 * escrita cuando el dispositivo la devuelve igual. Antes de releer se ensucia el buffer,
 * para que una lectura que no trae nada no pase por buena. */
int sotdb_dev_write(uint64_t page_no, const uint8_t *buf)
{
    uint64_t block;
    if (!db_block_of(page_no, &block)) return -1;
    memcpy(db_io(), buf, SOTFS_BLOCK);
    if (!disk_sync(BLK_REQ_WRITE, block, 1)) return -1;
    memset(db_io(), 0xA5, SOTFS_BLOCK);
    if (!disk_sync(BLK_REQ_READ, block, 1)) return -1;
    if (memcmp(db_io(), buf, SOTFS_BLOCK) != 0) {
        n_db_verify_errors++;
        return -1;
    }
    n_db_writes++;
    return 0;
}

/* Le pide al driver que vacíe. Esa respuesta no se toma como prueba de que el medio lo hizo (ver
 * el encabezado): lo que sostiene a un commit es la relectura de cada página. */
int sotdb_dev_barrier(void)
{
    if (!disk_sync(BLK_REQ_FLUSH, 0, 0)) return -1;
    n_db_barriers++;
    return 0;
}

/* Detiene este PD para siempre: escribe en la dirección 0, que no está mapeada. El kernel
 * le entrega la falta al monitor de Microkit, que la informa y no reanuda al PD. Es lo que
 * hace libmicrokit ante un error sin salida; la dirección pasa por una variable volátil
 * para que el compilador no la conozca. */
static void pd_stop(void)
{
    volatile uintptr_t unmapped = 0;
    *(volatile int *)unmapped = 0;
    for (;;) {
    }
}

/* Pánico del motor de sotDB: un defecto suyo, no del disco. Se dice por el serie de
 * depuración y este PD se detiene con una falta deliberada, que el monitor de Microkit
 * informa: no vuelve a escribir el disco ni a contestar. El gate sigue, descarta y cuenta. */
void sotdb_host_panic(const uint8_t *file, uint32_t file_len, uint32_t line)
{
    char where[48];
    uint32_t skip = file_len > sizeof where - 1 ? file_len - (uint32_t)(sizeof where - 1) : 0;
    uint32_t n = 0;
    while (skip + n < file_len) {
        where[n] = (char)file[skip + n];
        n++;
    }
    where[n] = 0;
    sddf_dprintf("sotfs: PANICO en sotDB (%s:%u): defecto del motor; sotfs se detiene y no escribe mas\n", where, line);
    pd_stop();
}

/* ------------------------------------------------------------------ */
/* Tomar el disco: decidir de quién es cada zona                       */
/* ------------------------------------------------------------------ */

static void db_zone_bind(uint64_t first, uint64_t blocks)
{
    db_zone.first = first;
    db_zone.blocks = blocks;
    db_zone.bound = true;
}

static bool block_zero_is_blank(void)
{
    if (!disk_sync(BLK_REQ_READ, 0, 1)) return false;
    const uint8_t *block = db_io();
    for (uint32_t i = 0; i < SOTFS_BLOCK; i++) {
        if (block[i]) return false;
    }
    return true;
}

/* Un disco en blanco (bloque 0 en cero) es entero nuestro: primero se le da formato a la
 * zona de sotDB y recién después sotfs.c escribe el superbloque. Así, un superbloque
 * válido implica que la base ya estaba formateada; si el corte cae en el medio, el bloque
 * 0 sigue en blanco y el próximo arranque empieza de nuevo. */
static void blank_disk_format(void)
{
    if (!block_zero_is_blank()) return;
    db_zone_bind(zones.db_first, zones.db_blocks);
    store_started = true;
    format_failed = store_format(&store, zones.db_blocks) != STORE_OK;
}

/* Toma el dispositivo cuando el driver lo publica. El tamaño viene de otro PD:
 * se copia una vez y se usa esa copia. */
static void device_attach(void)
{
    blk_storage_info_t *info = (blk_storage_info_t *)blk_storage_info_vaddr;
    if (attached || !blk_storage_is_ready(info)) return;
    device_blocks = info->capacity;
    attached = true;
    if (!sotfs_layout(device_blocks, &zones)) return;
    blank_disk_format();
    if (format_failed) return;
    sotfs_init(&fs, (uint8_t *)blk_data_vaddr, LOG_IO_BLOCKS, device_blocks);
    log_started = true;
}

/* Con la bitácora montada se sabe que el disco es nuestro y dónde está la zona de sotDB:
 * se abre la base. Si la formateó este mismo arranque, ya está abierta. */
static void store_start(void)
{
    uint64_t first, blocks;
    if (store_started || !log_started || !sotfs_db_zone(&fs, &first, &blocks)) return;
    store_started = true;
    db_zone_bind(first, blocks);
    (void)store_open(&store, blocks);       /* si falla, store.why dice por qué y se informa */
}

/* Los dos renglones con que sotfs dice, al arrancar, qué montó y qué base abrió. Se guardan tal como
 * salieron: `fs status` los vuelve a sacar por el serie, iguales. Al arrancar escriben todos los
 * procesos a la vez y un renglón largo sale partido por los de otros; pedido después, con el sistema
 * quieto, sale entero. Es para quien lee el serie (las pruebas), y no cambia nada. */
static char said_mount[256], said_store[320];

static void announce_store(void)
{
    sotdb_info_t info;
    char root[2 * SOTDB_HASH_LEN + 1];
    if (!store_readable()) {
        sddf_sprintf(said_store, "sotfs: sotDB %s\n", store_state_name());
        sddf_dprintf("%s", said_store);
        return;
    }
    store_info(&store, &info);
    hex(root, info.root, SOTDB_HASH_LEN);
    sddf_sprintf(said_store, "sotfs: sotDB %s%s: generacion %lu, %lu claves (%lu mrepro, %lu blobs), raiz %s\n", store_state_name(),
                 store.formatted ? ", zona en blanco formateada" : "", info.generation, info.keys,
                 store_mrepro_count(&store), store.blobs, root);
    sddf_dprintf("%s", said_store);
}

static void announce_mount(void)
{
    if (mount_announced || !attached) return;
    if (!log_started) {
        sddf_sprintf(said_mount, "sotfs: %s\n", state_name());
        sddf_dprintf("%s", said_mount);
        mount_announced = true;
    } else if (fs.state == SOTFS_ST_READY && store_started) {
        sddf_sprintf(said_mount, "sotfs: montado (#%lu)%s: %lu registros de bitacora verificados con CRC64 (%lu eventos)%s\n",
                     fs.stats.mounts, fs.formatted ? ", disco en blanco formateado" : "", fs.stats.replayed,
                     fs.stats.by_type[SOTFS_T_EVENT],
                     fs.stats.torn_tail ? "; habia un resto sin verificar al final" : "");
        sddf_dprintf("%s", said_mount);
        announce_store();
        mount_announced = true;
    } else if (fs.state == SOTFS_ST_UNUSABLE) {
        sddf_sprintf(said_mount, "sotfs: %s\n", state_name());
        sddf_dprintf("%s", said_mount);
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
    if (kind == SOT_EVID_PAYLOAD && len >= sizeof(sot_payload_t)) {
        sot_payload_t p;
        memcpy(&p, payload, sizeof p);
        return p.magic == SOT_PAYLOAD_MAGIC && p.len <= SOT_PAYLOAD_MAX && len == sizeof p + p.len;
    }
    return false;
}

/* Un registro del gate, ya validado, a donde le toca: los eventos a la bitácora (se
 * agregan y salen en el próximo grupo) y los `.mrepro` y las cargas de los señuelos a sotDB
 * (una transacción cada uno, confirmada antes de seguir). A una carga se le pone el número
 * de montaje, como a los registros de sotTrace: es lo que después las junta. */
static void evidence_store(uint16_t kind, uint8_t *payload, uint32_t len)
{
    uint64_t seq;
    bool stored;
    if (kind == SOT_EVID_EVENT) {
        stored = sotfs_append(&fs, SOTFS_T_EVENT, payload, len) == SOTFS_OK;
    } else if (kind == SOT_EVID_MREPRO) {
        stored = store_mrepro_put(&store, payload, len, &seq) == STORE_OK;
    } else {
        uint32_t mount = (uint32_t)fs.stats.mounts;
        memcpy(payload + offsetof(sot_payload_t, mount), &mount, sizeof mount);
        stored = store_payload_put(&store, payload, len) == STORE_OK;
    }
    if (!stored) {
        n_not_stored++;         /* bitácora llena o en solo lectura, o sotDB sin servicio: cada uno lleva su cuenta */
    }
}

/* Pasa registros del anillo del gate al disco mientras haya lugar para armar el grupo de
 * la bitácora. Mientras se monta, o si no hay lugar, quedan en el anillo. */
static void gate_drain(void)
{
    static uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    if (!has_gate || !log_started || fs.state == SOTFS_ST_INIT || fs.state == SOTFS_ST_MOUNTING) return;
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
        evidence_store(h.kind, rec + sizeof h, h.len);
    }
}

/* ------------------------------------------------------------------ */
/* Lo que se le muestra al operador                                    */
/* ------------------------------------------------------------------ */

/* Los registros de sotTrace: de a un lote por transacción, y solo con la base abierta. Si no se
 * puede escribir quedan en el anillo, y es sot_trace el que deja de leer (sot/trace.h). */
static void trace_drain(void)
{
    static uint8_t batch[STORE_TRACE_BATCH * STORE_TRACE_BYTES];
    if (!has_trace || !store_started || store.state != STORE_ST_OPEN) return;
    for (;;) {
        uint32_t n = 0;
        while (n < STORE_TRACE_BATCH) {
            sot_trace_rec_t rec;
            int len = sot_ring_get_rec(&trace_ring, &rec, sizeof rec);
            if (len == 0) break;
            if (len != (int)sizeof rec || rec.source >= SOT_TRACE_SOURCES) {
                n_trace_malformed++;
                continue;
            }
            rec.mount = (uint32_t)fs.stats.mounts;      /* en qué montaje pasó: lo sabe este PD, no sot_trace */
            memcpy(batch + n * STORE_TRACE_BYTES, &rec, sizeof rec);
            n++;
        }
        if (n == 0) return;
        if (store_trace_put(&store, batch, n) != STORE_OK) {
            n_trace_unsaved += n;
            return;
        }
    }
}

static void say_log_status(void)
{
    say_field("\ndisco: ", device_blocks);
    say_field(" bloques de 4 KiB | bitacora: bloques 1 a ", zones.log_blocks);
    say_field(", ", sotfs_used_bytes(&fs));
    say_field(" de ", sotfs_capacity_bytes(&fs));
    say(" bytes");
    say_field("\nregistros verificados al montar (CRC64) ", fs.stats.replayed);
    say(fs.stats.torn_tail ? " | habia un resto sin verificar al final" : " | sin restos");
    say_field("\nagregados ", fs.stats.appended);
    say_field(" en ", fs.stats.groups);
    say_field(" grupos escritos y releidos | eventos ", fs.stats.by_type[SOTFS_T_EVENT]);
    say_field("\ndel gate ", n_from_gate);
    say_field(" | mal formados ", n_malformed);
    say_field(" | no guardados ", n_not_stored);
    say_field(" (bitacora llena ", fs.stats.dropped_full);
    say_field(", sin escritura ", fs.stats.dropped_state);
    say(")");
    say_field("\nerrores: escritura ", fs.stats.write_errors);
    say_field(" | relectura ", fs.stats.verify_errors);
    say_field(" | lectura ", fs.stats.read_errors);
    say_field(" | del driver sin pedido ", n_stray_responses);
}

static void say_store_status(void)
{
    sotdb_info_t info;
    store_info(&store, &info);
    say_field("\nsotDB: bloques ", zones.db_first);
    say_field(" a ", zones.total - 1);
    say(" | ");
    say(store_state_name());
    if (!store_readable()) return;
    say_field("\ngeneracion ", info.generation);
    say_field(" | claves ", info.keys);
    say_field(" (mrepro ", store_mrepro_count(&store));
    say_field(", blobs ", store.blobs);
    say_field(") | paginas ", info.page_count);
    say_field(" de ", info.max_pages);
    say_field(" | fijadas ", info.snapshots);
    say("\nraiz ");
    say_hex(info.root, SOTDB_HASH_LEN);
    say_field("\ntransacciones ", store.stats.commits);
    say_field(" | no confirmadas ", store.stats.failed_writes);
    say_field(" | lecturas que no verifican ", store.stats.corrupt_reads);
    say_field(" | sin lugar ", store.stats.full);
    say_field("\npaginas leidas ", n_db_reads);
    say_field(" | escritas y releidas ", n_db_writes);
    say_field(" | no releidas igual ", n_db_verify_errors);
    say_field(" | fuera de la zona ", n_db_out_of_zone);
    say_field(" | vaciados pedidos ", n_db_barriers);
    say_field(" | esperas cedidas ", n_sync_yields);
    say_field(" | sin respuesta ", n_sync_timeouts);
}

static void say_status(void)
{
    /* Lo que se dijo al arrancar, otra vez y tal cual, por el serie (ver said_mount). */
    if (said_mount[0]) sddf_dprintf("%s", said_mount);
    if (said_store[0]) sddf_dprintf("%s", said_store);
    say("sotFS | ");
    say(state_name());
    if (!attached) {
        say("\nel driver de bloques no publico ningun disco");
        return;
    }
    if (!log_started) return;
    say_field(" | montaje #", fs.stats.mounts);
    say_log_status();
    say_store_status();
    say("\nformato: bitacora con CRC64 encadenado; sotDB con SHA-256 por pagina desde la raiz. Sin firma.");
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

/* Un `.mrepro` recién leído de sotDB (cada página verificada desde la raíz): una línea, o
 * entero. También va al serie de depuración, que es donde lo puede leer una prueba del
 * escritorio. `seq` es su secuencia en el almacén. */
static void say_mrepro(uint64_t seq, const uint8_t *artifact, uint32_t len, bool full)
{
    static char input_hex[2 * SOT_MREPRO_INPUT_MAX + 1];
    sot_mrepro_t m;
    if (!evidence_well_formed(SOT_EVID_MREPRO, artifact, len)) {
        say("(artefacto mrepro con otra forma)");
        return;
    }
    memcpy(&m, artifact, sizeof m);
    const uint8_t *input = artifact + sizeof m;
    const uint8_t *reply = input + m.input_len;
    hex(input_hex, input, m.input_len);
    sddf_dprintf("sotfs: mrepro #%lu slot=%u tap=%lu %s contrato=E_%s@%u gemelo=%s merkle=ok entrada=%s\n", seq, m.slot,
                 m.tap_seq, sot_mev_kind(m.differential), sot_comic_status(m.contract_status), m.contract_err_at,
                 twin_verdict(m.twin_status), input_hex);
    say_field("#", seq);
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
    say("\nleido de sotDB: cada pagina verificada con SHA-256 desde la raiz");
}

/* Una generación: su número, cuántas claves tiene y su raíz. */
static void say_generation(const sotdb_info_t *info)
{
    say_field("generacion ", info->generation);
    say_field(", ", info->keys);
    say(" claves, raiz ");
    say_hex(info->root, SOTDB_HASH_LEN);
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

/* Lo que se contesta cuando una operación del almacén no salió. */
static void refuse_store(store_err_t rc)
{
    switch (rc) {
    case STORE_E_STATE:    refuse(SOT_CTL_EBUSY, store_state_name()); break;
    case STORE_E_NOTFOUND: refuse(SOT_CTL_EINVAL, "no hay nada persistido con ese nombre"); break;
    case STORE_E_CORRUPT:  refuse(SOT_CTL_EINVAL, "lo leido de sotDB NO verifica desde la raiz: no se entrega"); break;
    case STORE_E_HASH:     refuse(SOT_CTL_EINVAL, "el SHA-256 del blob NO es el de su manifiesto: no se da"); break;
    case STORE_E_FULL:     refuse(SOT_CTL_EBUSY, "no queda lugar en sotDB"); break;
    case STORE_E_IO:       refuse(SOT_CTL_EBUSY, "error del disco: no quedo escrito"); break;
    default:               refuse(SOT_CTL_EINVAL, "uso: nombre ([A-Za-z0-9._-], hasta 32) y hasta 1024 bytes"); break;
    }
}

/* ---- eventos: de la bitácora, un registro por vez ---- */

/* Empieza a mostrar los últimos LOG_LINES eventos persistidos. */
static void log_start(void)
{
    uint32_t have = sotfs_recent_count(&fs, SOTFS_T_EVENT);
    job.kind = JOB_LIST;
    job.reading = false;
    job.end = have;
    job.index = have > LOG_LINES ? have - LOG_LINES : 0;
    if (have == 0) {
        say("(sin eventos persistidos)");
    }
}

/* Avanza el listado: relee un registro por vez. Devuelve true cuando terminó. */
static bool log_step(void)
{
    for (;;) {
        if (job.reading) {
            const sotfs_record_t *rec;
            if (!sotfs_job_done(&fs)) return false;
            job.reading = false;
            if (sotfs_record_result(&fs, &rec) != SOTFS_OK || rec->type != SOTFS_T_EVENT) {
                say("(un registro no verifico al releerlo)");
            } else {
                say_event(rec);
            }
            job.index++;
            say(job.index < job.end ? "\n" : "");
        }
        if (job.index >= job.end) return true;
        sotfs_cursor_t at;
        if (!sotfs_recent_at(&fs, SOTFS_T_EVENT, job.index, &at) || sotfs_read_record(&fs, &at) != SOTFS_OK) {
            say("(un registro ya no se puede leer)\n");
            job.index++;
            continue;
        }
        job.reading = true;
    }
}

/* ---- `.mrepro`: de sotDB ---- */

/* Los últimos MREPRO_LINES, una línea cada uno; o el `nth_newest`-ésimo más nuevo, entero. */
static void mrepro_show(uint32_t nth_newest)
{
    static uint8_t artifact[STORE_MREPRO_MAX];
    if (store.state != STORE_ST_OPEN) {
        refuse_store(STORE_E_STATE);        /* con la base dañada no se sabe cuántos hay */
        return;
    }
    uint64_t have = store_mrepro_count(&store);
    uint64_t first = have > MREPRO_LINES ? have - MREPRO_LINES + 1 : 1;
    if (nth_newest > have) {
        refuse(SOT_CTL_EINVAL, "no hay tantos registros persistidos");
        return;
    }
    if (nth_newest != 0) {
        first = have - nth_newest + 1;
        have = first;
    } else if (have == 0) {
        say("(sin .mrepro persistidos)");
    }
    for (uint64_t seq = first; seq <= have; seq++) {
        uint32_t len = 0;
        if (store_mrepro_get(&store, seq, artifact, sizeof artifact, &len) != STORE_OK) {
            say("(un artefacto no verifico al leerlo de sotDB)");
        } else {
            say_mrepro(seq, artifact, len, nth_newest != 0);
        }
        say(seq < have ? "\n" : "");
    }
}

/* ---- blobs: de sotDB ---- */

static void blobs_show(void)
{
    store_blob_info_t info;
    char after[STORE_NAME_MAX + 1] = "";
    uint32_t shown = 0;
    store_err_t rc = store_blob_next(&store, after, &info);
    while (rc == STORE_OK && shown < BLOB_LINES) {
        say(shown++ ? "\n" : "");
        say(info.name);
        say_field(" ", info.len);
        say(" bytes sha256 ");
        say_hex(info.sha256, 32);
        memcpy(after, info.name, sizeof after);
        rc = store_blob_next(&store, after, &info);
    }
    if (rc == STORE_OK) {
        say_field("\n(y mas: ", store.blobs - shown);
        say(")");
    } else if (rc != STORE_E_NOTFOUND) {
        refuse_store(rc);
    } else if (shown == 0) {
        say("(sin blobs registrados)");
    }
}

/* `nombre`, un byte 0 y el contenido, tal como llegaron en el pedido. */
static bool name_from(const uint8_t *bytes, uint32_t len, char *name, uint32_t *name_len)
{
    uint32_t n = 0;
    while (n < len && bytes[n] != 0) {
        n++;
    }
    if (n == 0 || n > SOT_FS_NAME_MAX) return false;
    memcpy(name, bytes, n);
    name[n] = 0;
    *name_len = n;
    return true;
}

/* Registra un blob. Cuando contesta que quedó, la transacción ya está confirmada. */
static void blob_put(const uint8_t *bytes, uint32_t len)
{
    char name[SOT_FS_NAME_MAX + 1];
    uint32_t name_len;
    if (!name_from(bytes, len, name, &name_len) || name_len + 1 > len || len - name_len - 1 > SOT_FS_PUT_MAX) {
        refuse_store(STORE_E_INVAL);
        return;
    }
    store_err_t rc = store_blob_put(&store, name, bytes + name_len + 1, len - name_len - 1);
    if (rc != STORE_OK) {
        refuse_store(rc);
        return;
    }
    say("blob ");
    say(name);
    say(" registrado y persistido");
}

static void blob_get(const uint8_t *bytes, uint32_t len)
{
    static uint8_t content[SOT_FS_PUT_MAX];
    char name[SOT_FS_NAME_MAX + 1];
    char digest[2 * 32 + 1];
    store_blob_info_t info;
    uint32_t name_len, got = 0;
    if (!name_from(bytes, len, name, &name_len)) {
        refuse(SOT_CTL_EINVAL, "uso: nombre del blob");
        return;
    }
    store_err_t rc = store_blob_get(&store, name, content, sizeof content, &got, &info);
    if (rc != STORE_OK) {
        refuse_store(rc);
        return;
    }
    hex(digest, info.sha256, 32);
    sddf_dprintf("sotfs: blob %s %u bytes sha256=%s verificado\n", info.name, info.len, digest);
    say(info.name);
    say_field(": ", info.len);
    say(" bytes, SHA-256 verificado ");
    say(digest);
    say("\n");
    for (uint32_t i = 0; i < got && resp.len < SOT_CTL_TEXT_MAX; i++) {
        resp.text[resp.len++] = (char)content[i];       /* sotsh lo sanea antes de mostrarlo */
    }
}

/* Un trozo de un blob, en crudo, para quien los va a juntar: el largo del blob y los bytes. */
static void blob_chunk(uint32_t index, const uint8_t *bytes, uint32_t len)
{
    char name[SOT_FS_NAME_MAX + 1];
    store_blob_info_t info;
    uint32_t name_len, got = 0;
    if (!name_from(bytes, len, name, &name_len)) {
        refuse_store(STORE_E_INVAL);
        return;
    }
    store_err_t rc = store_blob_chunk(&store, name, index, (uint8_t *)resp.text + sizeof info.len, &got, &info);
    if (rc != STORE_OK) {
        refuse_store(rc);
        return;
    }
    memcpy(resp.text, &info.len, sizeof info.len);
    resp.len = (uint32_t)sizeof info.len + got;
}

/* ---- paquetes de evidencia (sot/export.h) ---- */

/* Un paquete sale por dos lados: en la respuesta, para el operador, y por el serie, en
 * renglones cortos y numerados que tools/verify_evidence.py sabe juntar. */
#define EXPORT_LINE_BYTES 48u       /* 64 caracteres de base64 por renglón */

static uint32_t base64(char *out, const uint8_t *in, uint32_t n)
{
    static const char digit[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t len = 0;
    for (uint32_t i = 0; i < n; i += 3) {
        uint32_t have = n - i < 3 ? n - i : 3;
        uint32_t v = (uint32_t)in[i] << 16 | (have > 1 ? (uint32_t)in[i + 1] << 8 : 0) | (have > 2 ? in[i + 2] : 0);
        for (uint32_t k = 0; k < 4; k++) {
            out[len++] = k <= have ? digit[(v >> (18 - 6 * k)) & 63] : '=';
        }
    }
    out[len] = 0;
    return len;
}

static void export_emit(uint64_t counter, const uint8_t *package, uint32_t len)
{
    char text[EXPORT_LINE_BYTES / 3 * 4 + 1];
    uint32_t lines = (len + EXPORT_LINE_BYTES - 1) / EXPORT_LINE_BYTES;
    for (uint32_t i = 0; i < lines; i++) {
        uint32_t at = i * EXPORT_LINE_BYTES;
        base64(text, package + at, len - at < EXPORT_LINE_BYTES ? len - at : EXPORT_LINE_BYTES);
        sddf_dprintf("sotfs: paquete %lu %u/%u %s\n", counter, i + 1, lines, text);
        say(text);
        say(i + 1 < lines ? "\n" : "");
    }
}

/* Llena la cabecera del paquete de ese `.mrepro`, salvo su número y el del anterior. */
static void export_describe(sot_export_hdr_t *h, uint64_t seq, const uint8_t *artifact, uint32_t len)
{
    sotdb_info_t info;
    store_info(&store, &info);
    memset(h, 0, sizeof *h);
    memcpy(h->magic, SOT_EXPORT_MAGIC, sizeof h->magic);
    h->generation = info.generation;
    memcpy(h->root, info.root, sizeof h->root);
    h->mrepro_seq = seq;
    h->mrepro_count = store_mrepro_count(&store);
    h->mrepro_len = len;
    mc_sha256(artifact, len, h->mrepro_sha256);
}

/* `fs export [n]`: el n-ésimo `.mrepro` más nuevo, numerado y firmado. */
static void export_mrepro(uint32_t nth_newest)
{
    static struct { char domain[sizeof SOT_EXPORT_DOMAIN]; uint8_t package[SOT_EXPORT_MAX]; } message;
    static uint8_t artifact[STORE_MREPRO_MAX];
    sot_export_hdr_t h;
    uint8_t previous[32], digest[32];
    uint64_t last;
    uint32_t len = 0, have = (uint32_t)store_mrepro_count(&store);
    if (nth_newest == 0 || nth_newest > have) {
        refuse(SOT_CTL_EINVAL, "no hay tantos .mrepro persistidos");
        return;
    }
    store_err_t rc = store_mrepro_get(&store, have - nth_newest + 1, artifact, sizeof artifact, &len);
    if (rc == STORE_OK) {
        rc = store_export_last(&store, &last, previous);
    }
    if (rc != STORE_OK) {
        refuse_store(rc);
        return;
    }
    export_describe(&h, have - nth_newest + 1, artifact, len);
    h.counter = last + 1;
    memcpy(h.previous, previous, sizeof h.previous);
    memcpy(message.domain, SOT_EXPORT_DOMAIN, sizeof message.domain);
    memcpy(message.package, &h, sizeof h);
    memcpy(message.package + sizeof h, artifact, len);
    uint32_t signed_len = (uint32_t)sizeof h + len;
    mc_sha256(message.package, signed_len, digest);
    rc = store_export_commit(&store, h.counter, digest);        /* antes de firmar: ver store.h */
    if (rc != STORE_OK) {
        refuse_store(rc);
        return;
    }
    mc_ed25519_sign(MC_LINK_SEED, MC_LINK_PUBLIC, &message, sizeof message.domain + signed_len, message.package + signed_len);
    say_field("paquete ", h.counter);
    say_field(" (mrepro ", h.mrepro_seq);
    say_field(", generacion ", h.generation);
    say(MC_LINK_KEY_IS_EPHEMERAL ? "), firmado con la clave PUBLICA de desarrollo:\n" : "), firmado:\n");
    export_emit(h.counter, message.package, signed_len + SOT_EXPORT_SIGNATURE);
}

/* ---- sotTrace: el paquete forense ---- */

/* `trace export [n]`: los últimos n registros de sotTrace (0: todos) como JSONL por el serie, y al
 * final un renglón con la generación y la raíz de sotDB y la firma (sot/fs_ctl.h dice sobre qué).
 * Cada renglón lleva el evento crudo: quien verifica recalcula la cadena con esos bytes, y los
 * campos legibles son solo para quien lee. */
/* El token del operador para sotWeb (sot/web.h): sale de la semilla de la clave de este PD y del
 * número de montaje, así que cambia en cada arranque y no está escrito en ningún lado. Solo se le
 * contesta a sotsh_orch, que es quien lo muestra. Con la clave de desarrollo, que es pública, lo
 * puede calcular cualquiera que sepa cuántas veces se montó el disco: como la firma de la evidencia,
 * vale lo que valga la clave. */
static void web_token(void)
{
    static const char digits[] = "0123456789abcdef";
    mc_sha256_t h;
    uint8_t mounts[8], out[32];
    char token[SOT_WEB_TOKEN_CHARS + 1];
    for (unsigned i = 0; i < 8; i++) {
        mounts[i] = (uint8_t)(fs.stats.mounts >> (8 * i));
    }
    mc_sha256_init(&h);
    mc_sha256_update(&h, SOT_WEB_TOKEN_DOMAIN, sizeof SOT_WEB_TOKEN_DOMAIN);
    mc_sha256_update(&h, MC_LINK_SEED, 32);
    mc_sha256_update(&h, mounts, sizeof mounts);
    mc_sha256_final(&h, out);
    for (unsigned i = 0; i < SOT_WEB_TOKEN_CHARS; i++) {
        token[i] = digits[(out[i / 2] >> (i % 2 ? 0 : 4)) & 15];
    }
    token[SOT_WEB_TOKEN_CHARS] = 0;
    say(token);
}

/* Los renglones del paquete salen por el serie de depuración (`trace export`) o, si lo pidió el panel
 * web, por el anillo hacia sot_web: los mismos, byte por byte, así los lee la misma herramienta. Se
 * arman enteros antes de salir. */
static bool export_to_web;
static sot_ring_t web_ring;
static bool has_web;
static char export_line[2 * SOT_PAYLOAD_MAX + 640];
static uint32_t export_len;
#define EXPORT(...) do { export_len += (uint32_t)sddf_sprintf(export_line + export_len, __VA_ARGS__); export_flush(); } while (0)

static void export_flush(void)
{
    if (export_len == 0 || export_line[export_len - 1] != '\n') return;     /* el renglón todavía no terminó */
    if (export_to_web) {
        sot_ring_write(&web_ring, export_line, export_len);
    } else {
        export_line[export_len] = 0;
        sddf_dprintf("%s", export_line);
    }
    export_len = 0;
}

/* Cuántos registros entran en el anillo hacia sot_web junto con todas las cargas: cada renglón de
 * registro mide menos de 360 bytes y cada carga, menos de 2 * su largo + 260. */
static uint64_t web_fit(uint64_t lures)
{
    uint64_t space = sot_ring_space(&web_ring), need = 1024 + lures * (2 * SOT_PAYLOAD_MAX + 260);
    return space > need ? (space - need) / 368 : 0;
}

static void trace_export_lines(uint32_t last, bool to_web)
{
    static struct {
        char domain[sizeof SOT_TRACE_EXPORT_DOMAIN];
        uint8_t count[8], first[8], generation[8], root[32], records[32], payload_count[8], payloads[32];
    } message;
    sot_trace_rec_t rec;
    sotdb_info_t info;
    mc_sha256_t hash;
    static struct {
        sot_payload_t head;
        uint8_t bytes[SOT_PAYLOAD_MAX];
    } lure;
    static char lure_text[2 * SOT_PAYLOAD_MAX + 1];
    mc_sha256_t lure_hash;
    uint8_t signature[64], position[8];
    char text[2 * 64 + 1];
    uint64_t lures = store_payload_count(&store);
    uint64_t have = store_trace_count(&store);
    uint64_t first = last == 0 || last >= have ? 1 : have - last + 1;
    if (have == 0) {
        refuse(SOT_CTL_EINVAL, "no hay registros de sotTrace guardados");
        return;
    }
    export_to_web = to_web;
    export_len = 0;
    if (to_web) {
        /* Al panel van los que entran en su anillo, los más nuevos: la firma dice desde cuál. */
        uint64_t fit = has_web ? web_fit(lures) : 0;
        if (fit == 0) {
            refuse(SOT_CTL_EINVAL, "el paquete no entra en el anillo hacia sot_web (o el sistema no lo tiene)");
            return;
        }
        if (have - first + 1 > fit) {
            first = have - fit + 1;
        }
    }
    store_info(&store, &info);
    mc_sha256_init(&hash);
    for (uint64_t at = first; at <= have; at++) {
        store_err_t rc = store_trace_get(&store, at, (uint8_t *)&rec);
        if (rc != STORE_OK) {
            refuse_store(rc);
            return;
        }
        for (unsigned i = 0; i < 8; i++) {
            position[i] = (uint8_t)(at >> (8 * i));
        }
        mc_sha256_update(&hash, position, sizeof position);
        mc_sha256_update(&hash, &rec, sizeof rec);
        hex(text, (const uint8_t *)&rec.ev, sizeof rec.ev);
        EXPORT("sotfs: traza {\"pos\":%lu,\"montaje\":%u,\"seq\":%lu,\"fuente\":\"%s\",\"tipo\":\"%s\",\"slot\":%d,\"ev\":\"%s\",", at, rec.mount,
                     rec.seq, sot_trace_source_name(rec.source), sot_trace_kind(rec.ev.kind),
                     sot_trace_slot(&rec.ev) == SOT_TRACE_NO_SLOT ? -1 : rec.ev.slot,
                     text);
        hex(text, rec.chain, sizeof rec.chain);
        EXPORT("\"src\":%u,\"cadena\":\"%s\"}\n", rec.source, text);
    }
    /* Las cargas de los señuelos, todas: lo que mandó cada uno que recibió un señuelo. Van enteras
     * aunque se hayan pedido solo los últimos registros: son pocas, y son lo que más interesa. */
    mc_sha256_init(&lure_hash);
    for (uint64_t at = 1; at <= lures; at++) {
        uint32_t len = 0;
        store_err_t rc = store_payload_get(&store, at, (uint8_t *)&lure, sizeof lure, &len);
        if (rc != STORE_OK || len < sizeof lure.head || len != sizeof lure.head + lure.head.len) {
            refuse_store(rc != STORE_OK ? rc : STORE_E_INVAL);
            return;
        }
        for (unsigned i = 0; i < 8; i++) {
            position[i] = (uint8_t)(at >> (8 * i));
        }
        mc_sha256_update(&lure_hash, position, sizeof position);
        mc_sha256_update(&lure_hash, &lure, len);
        hex(lure_text, lure.bytes, lure.head.len);
        EXPORT("sotfs: traza-carga {\"pos\":%lu,\"montaje\":%u,\"evento\":%lu,\"slot\":%u,\"conn\":%u,\"tipo\":\"%s\",\"clase\":%u,"
                     "\"estado\":%u,\"largo\":%u,\"bytes\":\"%s\"}\n", at, lure.head.mount, lure.head.event_seq, lure.head.slot,
                     lure.head.conn, sot_trace_kind(lure.head.kind), lure.head.kind, lure.head.status, lure.head.len, lure_text);
    }
    memset(&message, 0, sizeof message);
    memcpy(message.domain, SOT_TRACE_EXPORT_DOMAIN, sizeof message.domain);
    for (unsigned i = 0; i < 8; i++) {
        message.count[i] = (uint8_t)((have - first + 1) >> (8 * i));
        message.first[i] = (uint8_t)(first >> (8 * i));
        message.generation[i] = (uint8_t)(info.generation >> (8 * i));
        message.payload_count[i] = (uint8_t)(lures >> (8 * i));
    }
    memcpy(message.root, info.root, sizeof message.root);
    mc_sha256_final(&hash, message.records);
    mc_sha256_final(&lure_hash, message.payloads);
    mc_ed25519_sign(MC_LINK_SEED, MC_LINK_PUBLIC, &message, sizeof message, signature);
    hex(text, message.root, sizeof message.root);
    EXPORT("sotfs: traza-firma {\"registros\":%lu,\"desde\":%lu,\"hasta\":%lu,\"generacion\":%lu,\"raiz\":\"%s\",", have - first + 1, first, have,
                 info.generation, text);
    hex(text, message.records, sizeof message.records);
    EXPORT("\"sha256\":\"%s\",\"cargas\":%lu,", text, lures);
    hex(text, message.payloads, sizeof message.payloads);
    EXPORT("\"sha256_cargas\":\"%s\",", text);
    hex(text, signature, sizeof signature);
    EXPORT("\"clave\":\"%s\",\"firma\":\"%s\"}\n", MC_LINK_KEY_IS_EPHEMERAL ? "desarrollo" : "propia", text);
    say_field("paquete forense: ", have - first + 1);
    say_field(" registros de sotTrace (", first);
    say_field(" a ", have);
    say_field(") y ", lures);
    say_field(" cargas de senuelos, generacion ", info.generation);
    say(MC_LINK_KEY_IS_EPHEMERAL ? ", firmado con la clave PUBLICA de desarrollo.\n" : ", firmado.\n");
    if (to_web) {
        say("Va hacia sot_web: se descarga del panel y se comprueba con tools/verify_forensic_bundle.py");
        return;
    }
    say("Salio por el serie: se comprueba afuera con tools/verify_forensic_bundle.py");
}

static void web_bundle_end(void)
{
    if (has_web) {
        sot_ring_write(&web_ring, SOT_WEB_BUNDLE_END, sizeof SOT_WEB_BUNDLE_END - 1);
        microkit_notify(CH_WEB);
    }
}

/* `trace export`. Hacia el panel, el paquete termina SIEMPRE con el renglón de fin y un aviso, haya
 * salido entero, a medias o nada (un error del almacén, o ningún registro): sot_web espera ese
 * renglón para saber que sotfs ya terminó, y un paquete al que le falta la firma no verifica. */
static void trace_export(uint32_t last, bool to_web)
{
    trace_export_lines(last, to_web);
    export_to_web = false;
    export_len = 0;
    if (to_web) {
        web_bundle_end();
    }
}

/* ---- generaciones: fijar y verificar ---- */

static void snapshot_take(void)
{
    sotdb_info_t info;
    char root[2 * SOTDB_HASH_LEN + 1];
    int handle = store_snapshot(&store, &info);
    if (handle == STORE_E_FULL) {
        refuse(SOT_CTL_EBUSY, "ya hay 8 generaciones fijadas: `fs snapshot release` las suelta");
        return;
    }
    if (handle < 0) {
        refuse_store((store_err_t)handle);
        return;
    }
    hex(root, info.root, SOTDB_HASH_LEN);
    sddf_dprintf("sotfs: snapshot %d generacion=%lu claves=%lu raiz=%s\n", handle, info.generation, info.keys, root);
    say_field("fijada en el lugar ", (uint64_t)handle);
    say(": ");
    say_generation(&info);
    say("\nsus paginas no se reciclan mientras siga fijada. Vive en memoria: no sobrevive a un reinicio.");
}

static void snapshot_release(void)
{
    if (!store_readable()) {
        refuse_store(STORE_E_STATE);
        return;
    }
    say_field("generaciones sueltas: ", store_release_all(&store));
}

/* Verifica una generación y lo informa. `snapshot` -1 es la confirmada. Devuelve si verificó. */
static bool verify_one(int snapshot)
{
    sotdb_info_t info;
    char root[2 * SOTDB_HASH_LEN + 1];
    memset(&info, 0, sizeof info);
    store_err_t rc = store_verify(&store, snapshot, &info);
    if (rc == STORE_E_NOTFOUND) return true;        /* ese lugar no tiene nada fijado */
    hex(root, info.root, SOTDB_HASH_LEN);
    sddf_dprintf("sotfs: verify %s generacion=%lu claves=%lu raiz=%s %s\n", snapshot < 0 ? "confirmada" : "fijada",
                 info.generation, info.keys, root, rc == STORE_OK ? "OK" : "NO VERIFICA");
    say(snapshot < 0 ? "confirmada: " : "\nfijada: ");
    say_generation(&info);
    say(rc == STORE_OK ? " | arbol entero verificado" : " | NO VERIFICA: una pagina no es la que apunta su padre");
    return rc == STORE_OK;
}

/* `fs verify`: recorre entero el árbol de la generación confirmada y el de cada fijada. */
static void verify_all(void)
{
    bool all = true;
    if (!store_readable()) {
        refuse_store(STORE_E_STATE);
        return;
    }
    for (int snapshot = -1; snapshot < SOTDB_SNAPSHOTS_MAX; snapshot++) {
        all = verify_one(snapshot) && all;
    }
    if (!all) {
        resp.status = SOT_CTL_EINVAL;
    }
}

/* ---- despacho ---- */

/* Atiende un pedido. El de la bitácora deja `job` armado y se contesta después. */
static void request_start(const sot_ctl_req_t *q, const uint8_t *extra, uint32_t extra_len)
{
    bool mounted = log_started && (fs.state == SOTFS_ST_READY || fs.state == SOTFS_ST_READONLY);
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
        if (q->op == SOT_CTL_FS_TRACE && q->arg[1]) {
            web_bundle_end();       /* el panel espera el renglón de fin: un paquete vacío no verifica */
        }
    } else if (q->op == SOT_CTL_LOG) {
        log_start();
    } else if (q->op == SOT_CTL_FS_MREPRO) {
        mrepro_show(q->arg[0]);
    } else if (q->op == SOT_CTL_FS_BLOBS) {
        blobs_show();
    } else if (q->op == SOT_CTL_FS_PUT) {
        blob_put(extra, extra_len);
    } else if (q->op == SOT_CTL_FS_GET) {
        blob_get(extra, extra_len);
    } else if (q->op == SOT_CTL_FS_CHUNK) {
        blob_chunk(q->arg[0], extra, extra_len);
    } else if (q->op == SOT_CTL_FS_EXPORT) {
        export_mrepro(q->arg[0]);
    } else if (q->op == SOT_CTL_FS_TRACE) {
        trace_drain();                  /* lo que ya llegó entra en el paquete */
        trace_export(q->arg[0], q->arg[1] != 0);
    } else if (q->op == SOT_CTL_FS_WEBTOKEN) {
        web_token();
    } else if (q->op == SOT_CTL_FS_SNAPSHOT && q->arg[0] == SOT_FS_SNAPSHOT_PIN) {
        snapshot_take();
    } else if (q->op == SOT_CTL_FS_SNAPSHOT && q->arg[0] == SOT_FS_SNAPSHOT_RELEASE) {
        snapshot_release();
    } else if (q->op == SOT_CTL_FS_VERIFY) {
        PANIC_PROBE();
        verify_all();
    } else {
        refuse(SOT_CTL_ENOSYS, "operacion no soportada por sotfs");
    }
}

/* Un pedido por vez: mientras uno espera su E/S, los siguientes quedan en el anillo. */
static void shell_pump(void)
{
    static uint8_t rec[SOT_FS_REQ_MAX];
    for (;;) {
        if (job.kind != JOB_IDLE) {
            if (!log_step()) return;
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

/* Lo que hay para hacer cada vez que este PD corre, en orden: tomar el disco si apareció,
 * abrir la base cuando la bitácora ya montó, contestar, guardar, y pedir más disco. */
static void work(void)
{
    device_attach();
    store_start();
    announce_mount();
    shell_pump();
    gate_drain();
    trace_drain();
    disk_request();
}

void init(void)
{
    blk_queue_init(&blk, (blk_req_queue_t *)blk_req_vaddr, (blk_resp_queue_t *)blk_resp_vaddr, L_BLKQ_CAPACITY);
    sot_duplex_open(&shell, (void *)ctl_vaddr, L_CTL_RING, 1);
    has_gate = gate_log_vaddr != 0;
    if (has_gate) {
        sot_ring_attach(&gate_log, (void *)gate_log_vaddr, L_FS_LOG_RING);
    }
    has_web = web_vaddr != 0;
    if (has_web) {
        sot_ring_init(&web_ring, (void *)web_vaddr, L_WEB_BUNDLE_RING);
    }
    has_trace = trace_vaddr != 0;
    if (has_trace) {
        sot_ring_attach(&trace_ring, (void *)trace_vaddr, L_TRACE_RING);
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
    if (ch == CH_BLK) {
        disk_responses();
    }
    work();
}
