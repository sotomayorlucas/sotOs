/*
 * daVE · objetos NT sincronizables · Hito 2
 *
 * Event, Mutant, Semaphore y Timer.  Cada uno tiene un `obj_id` de STO —la
 * mitad de IDENTIDAD de la decision §3.3 del documento compartido— y su estado
 * de señalizacion vive aqui, que es la mitad que NO es transaccional: un
 * evento que se señala mil veces por segundo no abre mil transacciones.
 *
 * EL ESTADO SEÑALADO SE DERIVA, NO SE GUARDA DOS VECES
 *
 * Un semaforo esta señalado si y solo si su cuenta es > 0.  Un mutant, si y
 * solo si no tiene dueño.  Guardar ademas un `signaled` para ellos seria DOS
 * REGISTROS DEL MISMO HECHO, que es el defecto que este arbol lleva toda la
 * sesion pagando: en cuanto alguien arregle uno, se separan y el objeto
 * empieza a mentir sobre si mismo.
 *
 * Solo EVENT y TIMER guardan la bandera, porque para ellos la señalizacion ES
 * el estado y no se deduce de nada.
 *
 * LO QUE UN WAIT TIENE QUE HACER ATOMICAMENTE
 *
 * `WaitAll` sobre cinco objetos no puede consumir tres y despues bloquearse.
 * Esas tres adquisiciones no se devuelven: el semaforo bajo, el evento
 * automatico se limpio, y el proceso queda esperando un estado que el mismo
 * destruyo.  Es un interbloqueo que aparece bajo carga y se diagnostica como
 * "el programa se cuelga a veces".
 *
 * Por eso la comprobacion y la adquisicion son DOS FASES separadas, y la
 * segunda solo corre si la primera dijo que si.
 *
 * MUTANTS ABANDONADOS · no es un caso raro en esta casa
 *
 * Si el dueño de un mutant muere sin soltarlo, NT lo marca ABANDONADO: el
 * siguiente en esperar lo consigue, pero con STATUS_ABANDONED_WAIT_0 para que
 * sepa que el estado protegido puede estar a medias.
 *
 * Para daVE esto no es un detalle de compatibilidad: el mutex con nombre es EL
 * patron del ransomware commodity —«¿ya estoy corriendo en esta maquina?»— y
 * una muestra que encuentra un mutant abandonado se comporta distinto que una
 * que lo encuentra libre.  Si daVE no modela la diferencia, no puede observarla.
 */
#ifndef DAVE_NT_OBJECT_H
#define DAVE_NT_OBJECT_H

#include <stdint.h>
#include <stddef.h>
#include "../handle/handle_table.h"
#include "io.h"     /* DAVE_STATUS_OBJECT_TYPE_MISMATCH y companyia */

#define DAVE_NT_OBJ_MAX      256
#define DAVE_NT_OBJ_NAME_MAX  64
#define DAVE_NT_WAIT_MAX      64   /* MAXIMUM_WAIT_OBJECTS de NT es 64 */

/* NTSTATUS de esta capa · los valores son los de Windows. */
#define DAVE_STATUS_WAIT_0             0x00000000u
#define DAVE_STATUS_ABANDONED_WAIT_0   0x00000080u
#define DAVE_STATUS_TIMEOUT            0x00000102u
#define DAVE_STATUS_PENDING            0x00000103u
#define DAVE_STATUS_MUTANT_NOT_OWNED   0xC0000046u
#define DAVE_STATUS_SEMAPHORE_LIMIT_EXCEEDED 0xC0000047u

typedef struct dave_nt_obj {
    int             in_use;
    dave_obj_type_t type;
    uint64_t        obj_id;       /* id del STO que lo respalda */
    uint32_t        generation;   /* la ranura se reusa · ver handle_table.h */

    /* EVENT / TIMER · la bandera ES el estado. */
    int             signaled;
    int             manual_reset;

    /* SEMAPHORE · señalado si count > 0.  No hay `signaled` aparte. */
    int32_t         count;
    int32_t         limit;

    /* MUTANT · señalado si owner_tid == 0.  Tampoco hay `signaled` aparte. */
    uint64_t        owner_tid;
    int32_t         recursion;
    int             abandoned;

    /* ── THREAD · Hito 2/3 ───────────────────────────────────────────────
     *
     * Un hilo ES un objeto esperable: señalado cuando TERMINO.  Modelarlo
     * como «siempre señalado» o «nunca» es tentador porque casi nadie espera
     * un hilo… salvo el codigo que lo crea para hacer una cosa y esperarlo —
     * que es la forma normal de un worker, y la que deja un mutant
     * ABANDONADO cuando el hilo muere sin soltarlo.
     *
     * `thr_start` es la direccion donde ARRANCO.  Se guarda porque es el dato
     * con el que se ve una inyeccion: un hilo que empieza fuera de todo
     * modulo mapeado. */
    /* DE QUE PROCESO ES.
     *
     * El almacen de objetos es de la MAQUINA a proposito: un evento o un
     * mutex CON NOMBRE existe para todos, y que una segunda caja vea el que
     * dejo la primera es justo lo que hace observable a un ransomware.
     *
     * Un hilo no.  Un hilo pertenece a su proceso, y cuando el proceso muere
     * sus hilos mueren con el — arrastrando sus mutants a ABANDONADO, que es
     * medio punto de todo esto.
     *
     * Sin este campo los hilos sobrevivian a su caja, y no fallaba: hacia
     * PASAR tres aserciones de `NtOpenThread` en el binario SIGUIENTE, que
     * encontraba un hilo de la corrida anterior.  Un falso verde, que es
     * peor que un rojo. */
    uint64_t        thr_owner_pid;
    uint64_t        thr_tid;
    uint64_t        thr_start;
    uint64_t        thr_param;
    uint64_t        thr_stack;      /* base de la pila que se le reservo */
    /* El hilo PRINCIPAL no lo creo daVE: su TCB es el de la caja y su pila
     * tambien.  Pedirle al respaldo que lo pare es pedirle que toque un TCB
     * que no conoce, y el sintoma es un aviso por cada caja que muere. */
    int             thr_is_main;
    uint32_t        thr_suspend;    /* cuenta de suspension · 0 = corriendo */
    int             thr_exited;
    uint32_t        thr_exit_status;

    /* ── SECTION · Hito 4 ────────────────────────────────────────────────
     *
     * Lo que se guarda es el EXTENTO, no el contenido.  Los bytes de una
     * seccion viven en UN SOLO SITIO —las paginas que el respaldo pone— y
     * por eso dos vistas de la misma seccion ven lo mismo sin que nadie
     * copie nada.  Guardar ademas una copia aqui seria el defecto de
     * siempre, y con una consecuencia concreta: un inyector escribe por una
     * vista y lee por la otra, que es justo lo que dejaria de funcionar.
     *
     * `sec_file_id` es el STO del archivo que la respalda, o 0 si la
     * respalda el pagefile.  Es un id y no un puntero por lo mismo que en
     * todos lados: la ranura se reusa. */
    uint64_t        sec_size;       /* MaximumSize, redondeado a pagina */
    uint32_t        sec_protect;    /* SectionPageProtection */
    uint32_t        sec_attrs;      /* SEC_COMMIT | SEC_IMAGE | SEC_NOCACHE… */
    uint64_t        sec_file_id;    /* 0 = respaldada por el pagefile */
    uint32_t        sec_views;      /* vistas mapeadas AHORA MISMO */

    /* Nombre · el Object Manager completo es Hito 4; esto es la tabla plana
     * que hace falta para que un mutex con nombre signifique algo. */
    char            name[DAVE_NT_OBJ_NAME_MAX];

    /* Cuantos HANDLES lo nombran.
     *
     * Sin esto, un objeto con nombre vivia para siempre: el test creaba
     * `\BaseNamedObjects\testEvent`, lo cerraba, lo volvia a crear, y la
     * segunda vez recibia OBJECT_NAME_EXISTS sobre un objeto que en Windows ya
     * no existia — con el estado de la corrida anterior.  Lo encontro la suite
     * de Wine (sync.c:80). */
    uint32_t        refs;
} dave_nt_obj_t;

typedef struct dave_nt_objstore {
    dave_nt_obj_t o[DAVE_NT_OBJ_MAX];
    uint32_t      gen[DAVE_NT_OBJ_MAX];
    uint64_t      next_obj_id;
    uint32_t      n_live;
    uint32_t      n_exhausted;
    /* Cuantas veces un wait quedo SIN satisfacer con timeout 0 · es el numero
     * que distingue un programa que sondea de uno que espera, y sondear en
     * bucle es una tecnica de evasion por temporizacion. */
    uint32_t      n_poll_miss;
    /* Cuantas veces se entrego un mutant ABANDONADO · la señal de que algo
     * murio con el estado protegido a medias. */
    uint32_t      n_abandoned;
} dave_nt_objstore_t;

void dave_objs_init(dave_nt_objstore_t *s);

/* Crea un objeto.  `name` puede ser NULL o "" (anonimo).  Si ya existe uno con
 * ese nombre y el mismo tipo, NO se crea otro: se devuelve el existente y
 * `*existed` queda en 1 — es lo que hace NT, y es exactamente el mecanismo que
 * usa una muestra para saber si ya hay otra copia suya corriendo. */
dave_nt_obj_t *dave_objs_create(dave_nt_objstore_t *s, dave_obj_type_t type,
                                const char *name, int *existed);

/* Busca por nombre y tipo, o NULL. */
dave_nt_obj_t *dave_objs_open(dave_nt_objstore_t *s, dave_obj_type_t type,
                              const char *name);

/* Resuelve un obj_id a su objeto, o NULL si ya no existe.  Compara la
 * GENERACION: una ranura reusada no resuelve al objeto viejo. */
dave_nt_obj_t *dave_objs_by_id(dave_nt_objstore_t *s, uint64_t obj_id);

void dave_objs_destroy(dave_nt_objstore_t *s, uint64_t obj_id);

/* Suelta UNA referencia · destruye cuando llega a cero.  Es lo que NtClose
 * tiene que llamar: cerrar un handle no es destruir el objeto salvo que fuera
 * el ultimo que lo nombraba. */
void dave_objs_release(dave_nt_objstore_t *s, uint64_t obj_id);

/* ¿Esta señalado PARA `tid`?  El tid importa: un mutant que ya posee el hilo
 * que pregunta esta señalado para EL, y no para los demas.  Ignorarlo hace
 * que un lock recursivo se bloquee contra si mismo. */
int dave_obj_signaled_for(const dave_nt_obj_t *o, uint64_t tid);

/* ── el wait ──────────────────────────────────────────────────────────────
 *
 * DOS FASES, y la separacion es la propiedad:
 *
 *   dave_wait_check    · ¿se puede satisfacer?  NO toca nada.
 *   dave_wait_acquire  · aplica los efectos.  Solo se llama si check dijo si.
 *
 * `objs` son punteros a los objetos esperados (ya resueltos desde handles).
 * `out_index` recibe el indice que satisfizo (WaitAny) o 0 (WaitAll).
 * `out_abandoned` queda en 1 si alguno era un mutant abandonado.
 *
 * check devuelve 1 si se puede satisfacer, 0 si no. */
int dave_wait_check(dave_nt_obj_t *const *objs, int n, int wait_all,
                    uint64_t tid, int *out_index, int *out_abandoned);

/* Aplica los efectos de la satisfaccion.  `index` es el que devolvio check.
 * Para WaitAll adquiere TODOS. */
void dave_wait_acquire(dave_nt_objstore_t *s, dave_nt_obj_t *const *objs, int n,
                       int wait_all, uint64_t tid, int index);

/* El NTSTATUS de un wait satisfecho. */
uint32_t dave_wait_status(int index, int abandoned);

/* ── operaciones de cada tipo ─────────────────────────────────────────────*/

/* NtSetEvent · devuelve el estado ANTERIOR en `*prev`. */
uint32_t dave_event_set(dave_nt_obj_t *o, int32_t *prev);
uint32_t dave_event_reset(dave_nt_obj_t *o, int32_t *prev);
/* NtPulseEvent · señala, libera a los que esperan y vuelve a no-señalado.
 * Sin hilos que esperen es indistinguible de no hacer nada, y eso es CORRECTO:
 * es la semantica de NT y la razon por la que PulseEvent esta documentado como
 * inseguro.  Se cuenta para que el grafo lo vea. */
uint32_t dave_event_pulse(dave_nt_obj_t *o, int32_t *prev);

/* NtReleaseSemaphore · suma `n`.  Pasarse del limite NO suma nada y devuelve
 * SEMAPHORE_LIMIT_EXCEEDED · sumar hasta el tope y decir que si haria que el
 * programa cuente recursos que no tiene. */
uint32_t dave_semaphore_release(dave_nt_obj_t *o, int32_t n, int32_t *prev);

/* NtReleaseMutant · solo el dueño puede soltarlo.  Decrementa la recursion y
 * libera cuando llega a cero. */
uint32_t dave_mutant_release(dave_nt_obj_t *o, uint64_t tid, int32_t *prev);

/* Un hilo murio · todos los mutants que tenia quedan ABANDONADOS.
 * Devuelve cuantos.  Sin esto, un mutex tomado por un hilo que murio bloquea
 * al proceso para siempre — que es como se cuelga una muestra y se diagnostica
 * como "el sandbox no la deja correr". */
int dave_objs_abandon_by_tid(dave_nt_objstore_t *s, uint64_t tid);

#endif /* DAVE_NT_OBJECT_H */
