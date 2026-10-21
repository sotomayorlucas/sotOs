/*
 * daVE · eventos de procedencia · exportador al grafo
 *
 * Schema de DOS NIVELES, que es la decision tomada en
 * docs/dave-lucAs-shared.md §3.1:
 *
 *   nivel 1 · un evento de TAMAÑO FIJO y sin malloc · usable desde el camino
 *             de fault, que es donde se emite;
 *   nivel 2 · una tabla lateral con las capabilities involucradas, referenciada
 *             por `cap_set_id`.
 *
 * El goal pide (sujeto, predicado, objeto, timestamp, caps involucradas).  Las
 * caps son un conjunto de tamaño variable y NO entran en un registro fijo; la
 * alternativa —una union que crece— rompe el tamaño fijo del anillo, que es
 * justo lo que lo hace seguro donde se usa.
 *
 * EL ID COLGADO · el problema que este diseño tiene que resolver
 *
 * Si la tabla lateral desaloja una entrada, un evento viejo queda apuntando a
 * un `cap_set_id` que ya no existe — o peor, que ahora es OTRO conjunto.  Un
 * grafo de procedencia que resuelve un id reciclado no queda incompleto:
 * queda MINTIENDO, y afirma una relacion que nunca ocurrio.
 *
 * Es el mismo defecto que TLC encontro en la tabla de handles (un id que se
 * recicla usado como referencia duradera), asi que la solucion es la misma:
 * GENERACION.  Un id lleva la generacion de su ranura, y resolver una ranura
 * reusada devuelve "no disponible" en vez de otro conjunto.
 *
 * SILENCIO NO · el anillo cuenta lo que descarta
 *
 * `sotguard_event_t` de lucAs sobreescribe el mas viejo cuando se llena y no
 * lo cuenta.  Para trazas de operador alcanza; para un grafo que alimenta
 * deteccion, no: perder en silencio hace indistinguible «no paso» de «se
 * sobreescribio».  Aca todo descarte se cuenta, y el consumidor puede declarar
 * el grafo incompleto en vez de mentir por omision.
 */
#ifndef DAVE_PROV_H
#define DAVE_PROV_H

#include <stdint.h>
#include <stddef.h>

/* Predicado · que hizo el sujeto.  El ID de la Nt* va aparte; esto es la
 * CLASE de accion, que es lo que un detector agrupa. */
typedef enum {
    DAVE_PRED_NONE      = 0,
    DAVE_PRED_CALL      = 1,   /* entro a una Nt* */
    DAVE_PRED_RETURN    = 2,   /* salio de una Nt* */
    DAVE_PRED_OPEN      = 3,
    DAVE_PRED_READ      = 4,
    DAVE_PRED_WRITE     = 5,
    DAVE_PRED_DELETE    = 6,
    DAVE_PRED_CREATE    = 7,
    DAVE_PRED_MAP       = 8,
    DAVE_PRED_DUPLICATE = 9,
    DAVE_PRED_DECEIVED  = 10,  /* una politica transformo el resultado */
} dave_pred_t;

/* Clase del objeto sobre el que se actuo. */
typedef enum {
    DAVE_OBJK_NONE    = 0,
    DAVE_OBJK_HANDLE  = 1,
    DAVE_OBJK_STO     = 2,     /* id de objeto STO */
    DAVE_OBJK_PATH    = 3,     /* hash del camino · el texto no entra */
    DAVE_OBJK_ADDRESS = 4,
    DAVE_OBJK_PROCESS = 5,
    /* Un HILO es su propia clase y no un STO cualquiera: el consumidor del
     * grafo necesita poder preguntar «¿que hilos nacieron?» sin tener que
     * adivinarlo por el nt_id de la llamada que los creo. */
    DAVE_OBJK_THREAD  = 6,
} dave_objkind_t;

#define DAVE_CAPSET_NONE  ((uint64_t)0)

/* El evento · 64 bytes EXACTOS.
 *
 * El tamaño fijo no es estetica: el anillo es un array sin malloc porque se
 * escribe desde el camino de fault, donde reservar memoria no es una opcion. */
typedef struct {
    uint64_t seq;          /* orden global · un hueco significa descarte */
    uint64_t timestamp;    /* monotono */
    uint32_t subj_pid;     /* SUJETO */
    uint32_t subj_tid;
    uint16_t nt_id;        /* PREDICADO · cual Nt* */
    uint8_t  pred;         /* dave_pred_t */
    uint8_t  objkind;      /* dave_objkind_t */
    uint32_t status;       /* NTSTATUS devuelto */
    uint64_t object;       /* OBJETO · handle / obj_id / hash / direccion */
    uint64_t capset;       /* nivel 2 · DAVE_CAPSET_NONE si no hay caps */
    uint64_t extra;        /* dependiente del predicado · 0 si no aplica */
    /* Relleno hasta 64 · UNA LINEA DE CACHE exacta.
     *
     * No es estetica: el anillo se escribe desde el camino de fault, y un
     * evento que cruza dos lineas duplica el costo de cada emision en el lugar
     * donde menos se puede pagar.  Se declara con nombre y se cera, en vez de
     * dejar un hueco anonimo: el dia que haga falta un campo nuevo sale de
     * aca y el tamaño no cambia — y mientras tanto, un relleno con basura se
     * exporta al grafo como si fuera dato.
     *
     * El _Static_assert de abajo ya encontro una cuenta mal hecha (los campos
     * sumaban 56 y yo habia escrito 64), que es justo para lo que esta. */
    uint64_t _reserved;
} dave_prov_event_t;

_Static_assert(sizeof(dave_prov_event_t) == 64,
    "el evento de procedencia tiene que quedar en 64 B · una linea de cache, "
    "y el anillo es un array sin malloc porque se escribe desde el camino de "
    "fault");

#define DAVE_PROV_RING      512
#define DAVE_CAPSET_SLOTS    64
#define DAVE_CAPSET_MAX_CAPS  8

typedef struct {
    dave_prov_event_t ring[DAVE_PROV_RING];
    uint64_t next_seq;       /* proximo numero a asignar · nunca retrocede */
    uint32_t head;           /* proxima ranura a escribir */
    uint32_t count;          /* eventos vivos en el anillo */

    /* DESCARTES · ver la nota de arriba.  Sin esto, el grafo no puede saber
     * que esta incompleto. */
    uint64_t dropped_events;
    uint64_t dropped_capsets;

    /* Nivel 2 · conjuntos de capabilities, con generacion por ranura. */
    struct {
        uint32_t generation;
        uint8_t  n;
        uint64_t caps[DAVE_CAPSET_MAX_CAPS];
        uint8_t  truncated;   /* habia mas caps de las que entran */
    } capset[DAVE_CAPSET_SLOTS];
    uint32_t capset_head;
} dave_prov_t;

void dave_prov_init(dave_prov_t *p);

/* Guarda un conjunto de caps y devuelve su id (ranura + generacion).
 * Devuelve DAVE_CAPSET_NONE si `n` es 0.  Si `n` supera DAVE_CAPSET_MAX_CAPS
 * se guardan las primeras y se MARCA truncado — un conjunto recortado que no
 * dice que lo esta afirma que el proceso uso menos caps de las que uso. */
uint64_t dave_prov_capset(dave_prov_t *p, const uint64_t *caps, size_t n);

/* Resuelve un id.  Devuelve el numero de caps escritas en `out`, o -1 si la
 * ranura se reuso (generacion distinta) o el id no es valido.
 *
 * -1 y no 0: «no disponible» y «conjunto vacio» son hechos distintos, y
 * confundirlos haria que el grafo afirme que una llamada no uso capabilities
 * cuando en realidad se perdio el dato. */
int dave_prov_capset_get(const dave_prov_t *p, uint64_t id,
                         uint64_t *out, size_t cap, int *truncated);

/* Emite.  Nunca falla: si el anillo esta lleno, sobreescribe el mas viejo y lo
 * CUENTA.  El `seq` del evento es global y monotono, asi que un consumidor
 * detecta el hueco aunque no mire el contador. */
void dave_prov_emit(dave_prov_t *p, const dave_prov_event_t *ev);

/* Lectura · los eventos vivos, del mas viejo al mas nuevo.  `out` recibe hasta
 * `cap`.  Devuelve cuantos se copiaron. */
size_t dave_prov_drain(const dave_prov_t *p, dave_prov_event_t *out, size_t cap);

/* ── puente con el despachador ─────────────────────────────────────────────
 * Se instala como dave_nt_set_trace.  Es lo que hace que «todo Nt* emite un
 * evento» sea cierto sin que cada Nt* lo escriba. */
/* Eco de syscalls al serial · ver prov.c.  0 lo apaga. */
void dave_prov_set_echo(uint32_t max_lines);
void dave_prov_install(dave_prov_t *p, uint32_t pid, uint32_t tid);

#endif /* DAVE_PROV_H */
