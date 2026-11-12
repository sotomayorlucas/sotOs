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
/* Citas de evento con clave vivas a la vez · una por hilo esperando, y daVE
 * tiene nueve hilos como mucho.  El doble deja sitio para los dos lados. */
#define DAVE_KE_MAX          24
/* El nombre es la RUTA COMPLETA del espacio de nombres, no la hoja: dos
 * objetos `om.c-test` en directorios distintos son objetos distintos, y
 * guardar solo la hoja los funde.  Por eso 128 y no 64. */
#define DAVE_NT_OBJ_NAME_MAX 128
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
    /* TIMER · cuando vence (reloj del modelo, 100 ns desde el arranque; 0 = no armado) y cada cuanto se rearma (0 = una vez).
     * Se «dispara» al evaluarse (dave_timers_tick): en cada espera y al despertar a los que esperan. */
    uint64_t        tmr_due;
    uint64_t        tmr_period;
    /* JOB · los limites que se fijaron (JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags y compania) y cuantos procesos paso por el. */
    uint32_t        job_limit_flags;
    uint32_t        job_procs_total;
    uint32_t        job_active_limit;
    uint32_t        job_priority_class;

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
    /* EL ID DE OBJETO DEL PROCESO, no su pid.
     *
     * Se llamaba `thr_owner_pid` y el nombre mentia: guarda
     * `ctx->self_process_id` —la identidad del proceso como OBJETO— y no el
     * pid que el programa ve en su TEB.  Son dos numeros distintos, y yo
     * mismo me equivoque comparando uno contra el otro al escribir la lista
     * de procesos: el proceso no se encontraba a si mismo.
     *
     * Un campo cuyo nombre no dice lo que guarda es la version mas barata del
     * defecto de esta casa. */
    uint64_t        thr_owner_proc_id;
    uint64_t        thr_tid;
    uint64_t        thr_start;
    uint64_t        thr_param;
    uint64_t        thr_stack;      /* base de la pila que se le reservo */
    /* Y EL TOPE, APARTE · la pila crece HACIA ABAJO, asi que el hilo arranca
     * con rsp en el tope y la region se LIBERA por la base.  Son dos numeros
     * distintos y el mismo campo no puede ser los dos: guardar solo la base y
     * usarla tambien para arrancar pone el puntero de pila en el fondo, y el
     * primer push se sale de la region por abajo. */
    uint64_t        thr_stack_top;
    /* EL FONDO COMPROMETIDO Y LA GUARDIA · la pila crece hacia abajo, asi que
     * `thr_stack_top` (el tope) y `thr_stack` (la base de la RESERVA) no
     * alcanzan para describirla: entre los dos hay una parte comprometida, una
     * pagina de guardia y una parte reservada sin comprometer.  `thr_stack_limit`
     * es el fondo de la parte COMPROMETIDA — lo que el TEB reporta como
     * StackLimit — y `thr_guard` el principio de la pagina de guardia, que esta
     * justo debajo.  Son dos numeros distintos porque cuando la pila crece la
     * guardia baja y `thr_stack_limit` baja con ella, mientras que `thr_stack`
     * y `thr_stack_top` no se mueven. */
    uint64_t        thr_stack_limit;
    uint64_t        thr_guard;
    /* El hilo PRINCIPAL no lo creo daVE: su TCB es el de la caja y su pila
     * tambien.  Pedirle al respaldo que lo pare es pedirle que toque un TCB
     * que no conoce, y el sintoma es un aviso por cada caja que muere. */
    int             thr_is_main;
    uint32_t        thr_suspend;    /* cuenta de suspension · 0 = corriendo */
    /* El puerto de completado al que ESTE HILO quedo asociado.
     *
     * Es estado DEL HILO y no del puerto: en NT cada hilo se asocia por su
     * cuenta, y ponerlo en el puerto haria que dos hilos compartieran una
     * asociacion que no comparten.  Decide quien gana entre un aviso en la
     * cola y un APC pendiente — ver la cabecera del puerto en om.c. */
    uint64_t        thr_ioc_assoc;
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

    /* ── DIRECTORY / SYMLINK · el espacio de nombres ─────────────────────
     *
     * Un directorio no guarda una lista de hijos: la pertenencia SE DERIVA
     * del nombre completo de cada objeto.  Guardar ademas la lista seria el
     * defecto de siempre —dos registros del mismo hecho— y aqui se separaria
     * en cuanto un objeto se destruya por refcount sin pasar por el padre.
     *
     * `sym_target` es a donde apunta un enlace.  Se guarda porque
     * NtQuerySymbolicLinkObject tiene que devolverlo tal cual. */
    char            sym_target[DAVE_NT_OBJ_NAME_MAX];
    /* Si el destino ESTA PUESTO · un enlace a la raiz tiene destino "" y hay
     * que distinguirlo de uno sin destino.  `sym_target[0]` no sirve: los dos
     * casos dan 0, y tomar el vacio por «no hay» convierte GLOBALROOT —el
     * enlace que el oraculo usa para salir del namespace de la sesion— en un
     * objeto sin destino. */
    int             sym_set;
    /* Permanente · los directorios y enlaces que daVE siembra al arrancar no
     * se destruyen cuando el ultimo handle se cierra.  En NT es el bit
     * OBJ_PERMANENT y lo llevan \BaseNamedObjects y compania; sin el, el
     * primer `NtClose` del test borraria el espacio de nombres entero. */
    int             permanent;

    /* Nombre · la RUTA COMPLETA, truncada a DAVE_NT_OBJ_NAME_MAX.
     *
     * EL TRUNCADO NO PUEDE FUNDIR IDENTIDADES.  El oraculo crea nombres de
     * 32766 caracteres (om.c:731); guardar los primeros 127 y comparar solo
     * eso haria que dos nombres distintos fueran el mismo objeto — y el
     * sintoma seria una muestra encontrando un mutex que no es el suyo, que
     * es justo el hecho que daVE existe para observar.
     *
     * `name_len` y `name_hash` son del nombre ENTERO.  La comparacion exige
     * los tres: prefijo, largo y hash. */
    char            name[DAVE_NT_OBJ_NAME_MAX];
    /* CUANTOS BYTES HAY DE VERDAD EN `name` · no se deduce con strlen.
     *
     * Un nombre NT puede llevar un NUL EN MEDIO —`Length` va en bytes y NT no
     * lo interpreta— y el oraculo lo usa a proposito: crea
     * `…\wine_test` y `…\wine_test\0` y exige que sean DOS objetos
     * distintos (om.c:2863).  Con strlen los dos miden lo mismo, se guardan
     * iguales y colapsan: una muestra encontraria un evento que no es el
     * suyo, que es el hecho que daVE existe para observar.
     *
     * `name_len` sigue siendo el largo de la ruta COMPLETA (puede pasar del
     * buffer) y `name_stored` es lo que cupo. */
    uint16_t        name_stored;
    uint32_t        name_len;
    uint32_t        name_hash;

    /* Cuantos HANDLES lo nombran.
     *
     * Sin esto, un objeto con nombre vivia para siempre: el test creaba
     * `\BaseNamedObjects\testEvent`, lo cerraba, lo volvia a crear, y la
     * segunda vez recibia OBJECT_NAME_EXISTS sobre un objeto que en Windows ya
     * no existia — con el estado de la corrida anterior.  Lo encontro la suite
     * de Wine (sync.c:80). */
    uint32_t        refs;
} dave_nt_obj_t;

/* ── LA COLA DE UN PUERTO DE COMPLETADO ───────────────────────────────────
 *
 * Un `IoCompletion` es una cola de avisos: alguien empuja (NtSetIoCompletion,
 * o una E/S asincrona al terminar) y alguien saca (NtRemoveIoCompletion).  Es
 * como funciona TODO el trabajo asincrono moderno de Windows —los thread
 * pools, los sockets, las tuberias con nombre— y por eso es como funciona el
 * malware moderno: encolar trabajo sin crear un hilo por tarea.
 *
 * LA COLA VIVE EN EL ALMACEN, NO EN EL OBJETO.  Un arreglo por objeto serian
 * 256 colas reservadas para las dos o tres que se usan; un fondo comun las
 * reparte.  Cada entrada dice de QUE puerto es, y el orden lo da `seq` —no la
 * posicion— porque sacar del medio dejaria huecos y el FIFO es parte del
 * contrato. */
#define DAVE_IOC_MAX 128
typedef struct {
    int      in_use;
    uint64_t port;        /* obj_id del IoCompletion */
    uint64_t seq;         /* orden de llegada · el FIFO es del contrato */
    uint64_t key;         /* CompletionKey  · lo puso quien asocio el archivo */
    uint64_t value;       /* CompletionValue · el ApcContext de la E/S */
    uint32_t status;      /* el IoStatusBlock.Status del aviso */
    uint64_t info;        /* …y su Information */
} dave_ioc_entry_t;

typedef struct dave_nt_objstore {
    dave_nt_obj_t o[DAVE_NT_OBJ_MAX];
    uint32_t      gen[DAVE_NT_OBJ_MAX];
    uint64_t      next_obj_id;
    uint32_t      n_live;
    /* Cuantos de los vivos son del ESPACIO DE NOMBRES sembrado al arrancar.
     *
     * `n_live` sigue significando «ranuras ocupadas» y nada mas — darle dos
     * significados («vivos, pero sin contar los de sistema») es el defecto
     * que este arbol lleva toda la sesion pagando.  Lo que hace falta es OTRO
     * numero, no otro sentido para el mismo. */
    uint32_t      n_seed;
    /* Cuantos hay AHORA de cada tipo, y cuantos llego a haber.
     *
     * El pico no es adorno: `NtQueryObject(ObjectTypeInformation)` lo
     * devuelve y el oraculo comprueba `Total <= HighWater` (om.c:1611).
     * Poner los dos iguales lo haria pasar y seria MENTIRA en cuanto algo se
     * destruya — y el pico por tipo es ademas una señal util por si sola: mil
     * secciones creadas y cerradas no se parecen a una.
     *
     * Se indexa por dave_obj_type_t, que llega hasta DAVE_OBJ_DEBUG. */
    uint32_t      n_type[32];
    uint32_t      hw_type[32];

    /* El fondo comun de avisos · ver dave_ioc_entry_t. */
    dave_ioc_entry_t ioc[DAVE_IOC_MAX];
    uint64_t         ioc_seq;
    /* Cuantos avisos se perdieron por falta de sitio · un puerto que descarta
     * en silencio hace que el programa espere para siempre un trabajo que ya
     * paso.  Se cuenta. */
    uint32_t         n_ioc_dropped;
    uint32_t      n_exhausted;
    /* Cuantas veces un wait quedo SIN satisfacer con timeout 0 · es el numero
     * que distingue un programa que sondea de uno que espera, y sondear en
     * bucle es una tecnica de evasion por temporizacion. */
    uint32_t      n_poll_miss;
    /* Cuantas veces se entrego un mutant ABANDONADO · la señal de que algo
     * murio con el estado protegido a medias. */
    uint32_t      n_abandoned;

    /* ── LA CITA DE LOS EVENTOS CON CLAVE ────────────────────────────────
     *
     * Un evento con clave no se «señala»: es una CITA entre dos hilos que
     * llegan con la misma clave por lados opuestos.  El que llega primero
     * espera; el segundo los libera a los dos.  Es el mecanismo debajo de
     * las secciones criticas de Windows cuando hay contencion, asi que sin
     * el, cualquier programa con dos hilos y un lock se queda sin modelo.
     *
     * La tabla es del ALMACEN y no del objeto: son pocas citas a la vez y
     * una tabla por objeto multiplicaria por 256 un espacio que casi siempre
     * esta vacio.  El `obj_id` distingue de que evento es cada una — dos
     * eventos con clave distintos no se citan entre si.
     *
     * `done` es la mitad que hace falta para el park: el hilo que espera se
     * duerme, y lo que lo despierta es que ALGUIEN LE PUSO done, no que un
     * objeto cambio de estado. */
    struct {
        uint8_t  in_use;
        uint8_t  release;   /* 1 = llego por el lado que SUELTA */
        uint8_t  done;      /* 1 = ya se encontro con su par */
        uint64_t obj_id;
        uint64_t tid;
        uint64_t key;
    } ke[DAVE_KE_MAX];
    /* Citas que no entraron · un evento con clave que descarta en silencio
     * deja a los dos lados esperando para siempre. */
    uint32_t      n_ke_dropped;
} dave_nt_objstore_t;

/* ¿Hay una cita CUMPLIDA para este hilo en este evento?  La consulta el park
 * cuando lo vuelven a mirar.  Si la hay, la consume y devuelve 1. */
int dave_ke_take(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid);
/* Deja una cita PENDIENTE.  Devuelve 0 si no entro. */
int dave_ke_park(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid,
                 uint64_t key, int release);
/* Busca al par contrario con la misma clave y los casa a los dos.  Devuelve 1
 * si encontro con quien. */
int dave_ke_match(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t key,
                  int release);
/* Saca la cita pendiente de un hilo · lo usa el camino del TIMEOUT: un hilo
 * que se canso no puede quedar en la tabla, o el proximo que suelte se citaria
 * con un fantasma. */
void dave_ke_drop(dave_nt_objstore_t *s, uint64_t obj_id, uint64_t tid);

void dave_objs_init(dave_nt_objstore_t *s);

/* ── el puerto de completado ──────────────────────────────────────────────*/
/* Empuja un aviso.  Devuelve 1 si entro, 0 si el fondo esta lleno (y lo
 * cuenta).  El orden de salida es el de llegada. */
int dave_ioc_push(dave_nt_objstore_t *s, uint64_t port, uint64_t key,
                  uint64_t value, uint32_t status, uint64_t info);
/* Saca el MAS VIEJO de `port`, o 0 si no hay ninguno. */
int dave_ioc_pop(dave_nt_objstore_t *s, uint64_t port, dave_ioc_entry_t *out);
/* Cuantos hay esperando en `port`. */
uint32_t dave_ioc_depth(const dave_nt_objstore_t *s, uint64_t port);
/* Tira los de un puerto que se destruye · dejarlos haria que el proximo
 * puerto que reuse el obj_id heredara avisos que no son suyos. */
void dave_ioc_drop_port(dave_nt_objstore_t *s, uint64_t port);

/* Los objetos que creo el PROGRAMA · `n_live` menos el namespace sembrado.
 * Es lo que quiere decir una prueba que escribe «y solo hay un objeto vivo». */
static inline uint32_t dave_objs_n_created(const dave_nt_objstore_t *s)
{ return (s->n_live > s->n_seed) ? (s->n_live - s->n_seed) : 0u; }

/* Crea un objeto.  `name` puede ser NULL o "" (anonimo).  Si ya existe uno con
 * ese nombre y el mismo tipo, NO se crea otro: se devuelve el existente y
 * `*existed` queda en 1 — es lo que hace NT, y es exactamente el mecanismo que
 * usa una muestra para saber si ya hay otra copia suya corriendo. */
dave_nt_obj_t *dave_objs_create(dave_nt_objstore_t *s, dave_obj_type_t type,
                                const char *name, int *existed);

/* Igual, pero el nombre viene TRUNCADO y se sabe su largo y su hash reales ·
 * es el camino que usa el espacio de nombres, donde los nombres pueden pasar
 * de 32000 caracteres.  Ver el comentario de `name_hash`. */
dave_nt_obj_t *dave_objs_create_long(dave_nt_objstore_t *s, dave_obj_type_t type,
                                     const char *name, uint32_t stored,
                                     uint32_t full_len, uint32_t hash,
                                     int *existed);
dave_nt_obj_t *dave_objs_open_long(dave_nt_objstore_t *s, dave_obj_type_t type,
                                   const char *name, uint32_t stored,
                                   uint32_t full_len, uint32_t hash);
/* Busca por nombre SIN mirar el tipo · lo necesita la resolucion de rutas,
 * que tiene que encontrar el directorio o el enlace que hay en el camino sin
 * saber de antemano cual de los dos es. */
dave_nt_obj_t *dave_objs_open_any(dave_nt_objstore_t *s, const char *name,
                                  uint32_t stored, uint32_t full_len,
                                  uint32_t hash);

/* Las tres de arriba (`_create_long`, `_open_long`, `_open_any`), pero
 * SENSIBLES a mayusculas — para el unico llamador que sabe si el cliente
 * paso `OBJ_CASE_INSENSITIVE` (`dave_om_create`/`dave_om_open`, que miran
 * `OBJECT_ATTRIBUTES.Attributes`).  Todo lo demas sigue plegando: es plomeria
 * interna de daVE, no una decision que tome el cliente. Ver el comentario
 * grande en object.c. */
dave_nt_obj_t *dave_objs_create_long_cs(dave_nt_objstore_t *s, dave_obj_type_t type,
                                        const char *name, uint32_t stored,
                                        uint32_t full_len, uint32_t hash,
                                        int *existed);
dave_nt_obj_t *dave_objs_open_long_cs(dave_nt_objstore_t *s, dave_obj_type_t type,
                                      const char *name, uint32_t stored,
                                      uint32_t full_len, uint32_t hash);
dave_nt_obj_t *dave_objs_open_any_cs(dave_nt_objstore_t *s, const char *name,
                                     uint32_t stored, uint32_t full_len,
                                     uint32_t hash);

/* El hash de un nombre · FNV-1a de 32 bits.  UNA definicion: dos copias que
 * se separen harian que un objeto no se encuentre a si mismo. */
uint32_t dave_objs_name_hash(const char *s, size_t n);


/* Busca por nombre y tipo, o NULL. */
dave_nt_obj_t *dave_objs_open(dave_nt_objstore_t *s, dave_obj_type_t type,
                              const char *name);

/* Resuelve un obj_id a su objeto, o NULL si ya no existe.  Compara la
 * GENERACION: una ranura reusada no resuelve al objeto viejo. */
dave_nt_obj_t *dave_objs_by_id(dave_nt_objstore_t *s, uint64_t obj_id);

void dave_objs_destroy(dave_nt_objstore_t *s, uint64_t obj_id);

/* ¿Hay una SECCION viva respaldada por este archivo?  Un archivo mapeado no se puede borrar (STATUS_CANNOT_DELETE), y la seccion que lo mapea
 * puede seguir viva sin ningun handle (quedan vistas).  Se recorre el almacen: es un camino frio (borrar) y la alternativa —una cuenta en el
 * archivo— seria un segundo registro del mismo hecho. */
int dave_objs_file_mapped(const dave_nt_objstore_t *s, uint64_t file_id);

/* Suelta UNA referencia · destruye cuando llega a cero.  Es lo que NtClose
 * tiene que llamar: cerrar un handle no es destruir el objeto salvo que fuera
 * el ultimo que lo nombraba. */
void dave_objs_release(dave_nt_objstore_t *s, uint64_t obj_id);

/* ¿Esta señalado PARA `tid`?  El tid importa: un mutant que ya posee el hilo
 * que pregunta esta señalado para EL, y no para los demas.  Ignorarlo hace
 * que un lock recursivo se bloquee contra si mismo. */
int dave_obj_signaled_for(const dave_nt_obj_t *o, uint64_t tid);
/* Los timers vencidos quedan señalados (y los periodicos se rearman) · `now` en el reloj del modelo.  Devuelve el vencimiento
 * pendiente MAS PROXIMO (0 = ninguno), para que una espera sobre un timer tenga plazo. */
uint64_t dave_timers_tick(dave_nt_objstore_t *s, uint64_t now);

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
