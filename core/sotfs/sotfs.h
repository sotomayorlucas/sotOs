/* SPDX-License-Identifier: MIT
 * sotfs · la bitácora de eventos del disco, con WAL y CRC64, sin dependencias
 * de Microkit. Y el reparto del disco entre esa bitácora y sotDB.
 *
 * Qué es. Desde v0.6 el disco tiene DOS zonas fijas, que decide el superbloque
 * al dar formato y no cambian después:
 *
 *   bloque 0                      superbloque de sotFS (este archivo)
 *   bloques 1 .. db_first-1       la bitácora de solo agregar (este archivo)
 *   bloques db_first .. total-1   las páginas de sotDB (core/sotdb/): la página
 *                                 p de la base es el bloque db_first + p
 *
 * Este módulo escribe y lee el superbloque y la bitácora, y NUNCA toca un
 * bloque de la zona de sotDB: solo dice dónde está (sotfs_db_zone). Quien une
 * las dos cosas con el disco es el PD (sotfs_pd.c).
 *
 * La bitácora: registros tipados con longitud, número de secuencia y CRC64
 * encadenado. No hay directorios, ni registros que se modifiquen, ni espacio
 * que se recupere. Al montar se recorren desde el principio y se frena en el
 * primero que no verifica: lo anterior es el contenido, y ahí se sigue
 * escribiendo. Guarda dos cosas: los eventos de la frontera (mercury_gate) y
 * un registro por montaje.
 *
 * Por qué los eventos siguen acá y no en sotDB. Son muchos, chicos, se agregan
 * y se leen en orden, y llegan en ráfagas: un grupo de la bitácora cuesta dos
 * operaciones de disco para decenas de eventos, y en sotDB cada confirmación
 * cuesta una decena para una clave. Lo que hay que buscar por clave, reemplazar
 * de forma atómica y autenticar con un hash (los `.mrepro` y los blobs con su
 * manifiesto) pasó a sotDB (core/sotfs/store.h). Hasta el formato 1 (v0.3 a
 * v0.5) también vivían acá, como registros de tipo 3 a 6: esos tipos quedaron
 * retirados y un registro que los lleve no se acepta.
 *
 * Formato en disco (todo little-endian; bloques de 4096 bytes):
 *
 *   bloque 0, superbloque
 *      0  "SOTFS\0v2"          8 bytes
 *      8  versión (2)          u32
 *     12  tamaño de bloque     u32
 *     16  bloques totales      u64
 *     24  primer bloque de la bitácora (1)   u64
 *     32  bloques de la bitácora             u64
 *     40  época                u64
 *     48  primer bloque de la zona de sotDB  u64   (1 + bloques de la bitácora)
 *     56  bloques de la zona de sotDB        u64   (hasta el final del disco)
 *     64  CRC64 de los bytes 0..63           u64
 *   bloques 1.., bitácora: registros uno tras otro
 *      0  "SREC"               u32
 *      4  tipo                 u16
 *      6  reservado (0)        u16
 *      8  bytes de contenido   u32   (<= SOTFS_PAYLOAD_MAX)
 *     12  reservado (0)        u32
 *     16  secuencia            u64   (1, 2, 3...)
 *     24  CRC64                u64
 *     32  contenido, con ceros hasta múltiplo de 8
 *
 * El reparto lo calcula sotfs_layout(): la mitad del disco, redondeada hacia
 * abajo, es de sotDB; el resto, menos el superbloque, de la bitácora.
 *
 * Un disco con el formato 1 (el superbloque "SOTFS\0v1" de v0.3 a v0.5, con la
 * bitácora ocupando todo el disco) NO se monta, no se migra y no se toca:
 * queda como SOTFS_WHY_OLD_FORMAT. La zona que hoy es de sotDB ahí podía tener
 * registros, y convertirlo en el lugar sería reescribir evidencia.
 *
 * El CRC de un registro se calcula sobre: el CRC del registro anterior (8
 * bytes; para el primero, el CRC del superbloque), los bytes 0..23 de su
 * encabezado y su contenido. Encadenarlo hace que un registro viejo que quedó
 * más adelante en el disco no se pueda tomar por continuación de otra
 * historia.
 *
 * Escritura (WAL). Los registros nuevos se juntan en memoria y se escriben en
 * grupos, uno a continuación del otro, sin huecos. El bloque que contiene el
 * final de la bitácora se reescribe entero cada vez; lo ya persistido de ese
 * bloque va con los mismos bytes que tenía. Después de escribir se RELEE y se
 * compara: un grupo se da por persistido recién cuando lo releído coincide.
 * Ese es el punto de durabilidad. sotFS no pide al dispositivo que vacíe sus
 * cachés: que un grupo releído sobreviva a un corte de energía depende de cómo
 * esté configurado el almacenamiento que hay debajo.
 *
 * Qué garantiza:
 *  - Un registro que el recorrido acepta está entero y es el que se escribió,
 *    salvo una alteración que además acierte el CRC64 (no es criptográfico).
 *  - Un corte en medio de una escritura no daña registros ya persistidos si el
 *    dispositivo escribe cada sector de 512 bytes entero o no lo escribe: los
 *    sectores que compartían bloque con lo nuevo se reescriben idénticos o
 *    conservan lo persistido delante de lo nuevo.
 *  - Ninguna operación que pide este módulo cae fuera del superbloque y de la
 *    zona de la bitácora.
 * Qué NO garantiza:
 *  - Nada frente a quien puede escribir el disco: no hay firma ni clave. Un
 *    registro alterado con su CRC recalculado se acepta (la prueba de host lo
 *    muestra).
 *  - Si el dispositivo puede dejar un sector a medio escribir, un corte puede
 *    dañar registros persistidos del bloque que se estaba reescribiendo; el
 *    recorrido lo detecta y la bitácora termina ahí (lo que seguía no se lee).
 *  - No recupera espacio. Bitácora llena: los registros nuevos se rechazan y
 *    se cuentan. El espacio libre de la zona de sotDB no se le presta.
 *
 * Cómo se usa. Este módulo no hace E/S: pide una operación de bloques por vez
 * (`sotfs_next_io`) y hay que avisarle cómo terminó (`sotfs_io_done`). Así el
 * mismo código corre en el PD (pedidos asíncronos a virtio_blk_drv) y en la
 * prueba de host (un archivo), incluidos los cortes y los bits cambiados.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOTFS_BLOCK        4096u
#define SOTFS_VERSION      2u
#define SOTFS_REC_HDR      32u
#define SOTFS_PAYLOAD_MAX  1536u
#define SOTFS_REC_MAX      (SOTFS_REC_HDR + SOTFS_PAYLOAD_MAX)
#define SOTFS_MIN_BLOCKS   16u             /* un disco más chico no se usa: no entran las dos zonas */
#define SOTFS_STAGE_BLOCKS 8u              /* registros en memoria que esperan su turno de escritura */
#define SOTFS_STAGE_BYTES  (SOTFS_STAGE_BLOCKS * SOTFS_BLOCK)
#define SOTFS_RECENT       16u             /* cuántos registros de cada tipo se pueden volver a leer */

/* Tipos de registro. El núcleo interpreta MOUNT; EVENT es contenido de quien
 * lo agrega (core/ipc_contracts: sot/evidence.h). Los números 3 a 6 fueron los
 * `.mrepro` y los blobs del formato 1: retirados, no se escriben ni se aceptan. */
enum {
    SOTFS_T_MOUNT = 1,      /* un arranque: u64 número de montaje */
    SOTFS_T_EVENT = 2,
    SOTFS_TYPES = 3,        /* uno más que el último tipo vigente */
};

typedef enum {
    SOTFS_OK = 0,
    SOTFS_E_BUSY = -1,      /* no entra ahora: hay que dejar que se escriba lo pendiente */
    SOTFS_E_FULL = -2,      /* no entra nunca: la bitácora llegó al final del disco */
    SOTFS_E_STATE = -3,     /* no montado, o en solo lectura por un error de escritura */
    SOTFS_E_INVAL = -4,
    SOTFS_E_NOTFOUND = -5,
    SOTFS_E_CORRUPT = -6,   /* lo leído no verifica */
} sotfs_err_t;

typedef enum {
    SOTFS_ST_INIT = 0,
    SOTFS_ST_MOUNTING,
    SOTFS_ST_READY,
    SOTFS_ST_READONLY,      /* montado; una escritura falló y no se agrega más */
    SOTFS_ST_UNUSABLE,      /* no se pudo montar: ver `why` */
} sotfs_state_t;

typedef enum {
    SOTFS_WHY_NONE = 0,
    SOTFS_WHY_TOO_SMALL,
    SOTFS_WHY_BAD_SUPER,    /* el bloque 0 no está en blanco ni es un superbloque válido: no se toca */
    SOTFS_WHY_IO,
    SOTFS_WHY_OLD_FORMAT,   /* un superbloque del formato 1 (v0.3 a v0.5): no se migra ni se toca */
} sotfs_why_t;

/* Cómo se reparte un disco de `total` bloques. */
typedef struct sotfs_layout {
    uint64_t total;
    uint64_t log_first, log_blocks;
    uint64_t db_first, db_blocks;
} sotfs_layout_t;

typedef enum { SOTFS_IO_READ = 1, SOTFS_IO_WRITE = 2 } sotfs_io_op_t;

/* Una operación de bloques sobre el buffer de E/S que se le dio a sotfs_init. */
typedef struct sotfs_io {
    sotfs_io_op_t op;
    uint64_t block;
    uint32_t count;
} sotfs_io_t;

/* Dónde está un registro: su desplazamiento en la bitácora, el CRC del
 * anterior (lo que hace falta para verificarlo solo) y su secuencia. */
typedef struct sotfs_cursor {
    uint64_t off;
    uint64_t chain;
    uint64_t seq;
} sotfs_cursor_t;

typedef struct sotfs_record {
    uint16_t type;
    uint32_t len;
    uint64_t seq;
    uint64_t crc;
    uint8_t payload[SOTFS_PAYLOAD_MAX];
} sotfs_record_t;

typedef struct sotfs_stats {
    uint64_t replayed;          /* registros válidos encontrados al montar */
    uint64_t appended;          /* agregados desde que se montó */
    uint64_t groups;            /* grupos escritos y verificados */
    uint64_t dropped_full;      /* registros rechazados porque la bitácora llegó al final del disco */
    uint64_t dropped_state;     /* rechazados por no estar montado o estar en solo lectura */
    uint64_t write_errors;      /* escrituras que el dispositivo informó fallidas */
    uint64_t verify_errors;     /* escrituras cuya relectura no coincidió */
    uint64_t read_errors;       /* lecturas fallidas o registros que no verificaron al releer */
    uint64_t torn_tail;         /* 1 si al montar había bytes que no verifican después del último registro válido */
    uint64_t mounts;            /* cuántas veces se montó este disco, contando esta */
    uint64_t by_type[SOTFS_TYPES];
} sotfs_stats_t;

typedef struct sotfs {
    /* dispositivo */
    uint8_t *io;                /* buffer de E/S, de io_blocks bloques */
    uint32_t io_blocks;
    uint64_t dev_blocks;
    /* superbloque */
    uint64_t log_first, log_blocks, epoch, super_crc;
    uint64_t db_first, db_blocks;
    /* estado */
    sotfs_state_t state;
    sotfs_why_t why;
    int phase;                  /* qué operación está en curso (sotfs.c) */
    bool formatted;             /* este montaje encontró el disco en blanco y le dio formato */
    bool have_request;          /* hay una operación decidida que todavía no se entregó */
    bool io_pending;
    sotfs_io_t last_io;
    int retries;
    /* fin de la bitácora y registros en espera */
    sotfs_cursor_t tail;        /* donde irá el próximo registro */
    uint64_t valid_end;         /* fin del último registro válido (al montar) */
    uint64_t stage_block;       /* bloque de la bitácora donde empieza `stage` */
    uint32_t stage_len;         /* bytes usados de `stage` */
    uint32_t durable_len;       /* de esos, los que ya están persistidos */
    uint32_t flush_len;         /* hasta dónde llega el grupo en vuelo */
    uint8_t stage[SOTFS_STAGE_BYTES];
    /* índices en memoria */
    sotfs_cursor_t recent[SOTFS_TYPES][SOTFS_RECENT];
    /* trabajo de lectura en curso */
    int job;                    /* ninguno, o un registro */
    bool job_done;
    sotfs_err_t job_status;
    sotfs_cursor_t job_cursor;
    sotfs_record_t job_rec;
    sotfs_stats_t stats;
} sotfs_t;

/* ---- reparto del disco ---- */

/* El reparto que se le da a un disco en blanco de `dev_blocks` bloques. false
 * si es demasiado chico. Es una función pura: el PD la usa para saber dónde
 * formatear sotDB ANTES de que exista el superbloque. */
bool sotfs_layout(uint64_t dev_blocks, sotfs_layout_t *out);
/* La zona de sotDB del disco montado. false si no está montado. */
bool sotfs_db_zone(const sotfs_t *fs, uint64_t *first, uint64_t *blocks);

/* ---- ciclo de E/S ---- */

/* `io` es memoria del llamador de `io_blocks` bloques (>= SOTFS_STAGE_BLOCKS);
 * `dev_blocks`, el tamaño del dispositivo en bloques de SOTFS_BLOCK. */
void sotfs_init(sotfs_t *fs, uint8_t *io, uint32_t io_blocks, uint64_t dev_blocks);
/* true si hay una operación para hacer ahora; nunca hay dos en vuelo. */
bool sotfs_next_io(sotfs_t *fs, sotfs_io_t *io);
/* Resultado de la última operación entregada por sotfs_next_io. */
void sotfs_io_done(sotfs_t *fs, bool ok);

/* ---- agregar ---- */

sotfs_err_t sotfs_append(sotfs_t *fs, uint16_t type, const void *payload, uint32_t len);
/* Bytes de registros que entran ahora sin esperar a que se escriba lo pendiente. */
uint32_t sotfs_stage_room(const sotfs_t *fs);
/* true si no queda nada por escribir (todo lo agregado está persistido). */
bool sotfs_settled(const sotfs_t *fs);

/* ---- leer lo persistido ---- */

/* Cuántos registros de `type` se pueden volver a leer (<= SOTFS_RECENT) y, del
 * más viejo (0) al más nuevo, dónde están. Solo cuenta los ya persistidos. */
uint32_t sotfs_recent_count(const sotfs_t *fs, uint16_t type);
bool sotfs_recent_at(const sotfs_t *fs, uint16_t type, uint32_t index, sotfs_cursor_t *out);

/* Un trabajo de lectura por vez. Se lanza, se deja correr la E/S hasta que
 * sotfs_job_done() y se mira el resultado. */
sotfs_err_t sotfs_read_record(sotfs_t *fs, const sotfs_cursor_t *at);
bool sotfs_job_busy(const sotfs_t *fs);
bool sotfs_job_done(const sotfs_t *fs);
/* Resultado de sotfs_read_record: SOTFS_OK y el registro, o SOTFS_E_CORRUPT. */
sotfs_err_t sotfs_record_result(sotfs_t *fs, const sotfs_record_t **rec);
/* Bytes de la bitácora ya persistidos y capacidad total. */
uint64_t sotfs_used_bytes(const sotfs_t *fs);
uint64_t sotfs_capacity_bytes(const sotfs_t *fs);
