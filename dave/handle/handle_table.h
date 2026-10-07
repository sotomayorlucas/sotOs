/*
 * daVE · tabla de handles · HANDLE → (cap, ACCESS_MASK)
 *
 * Es el centro del diseño: el goal dice «handles = capabilities» y pide que la
 * no-escalacion sea verificable formalmente.  La spec vive en
 * docs/dave-tla/HandleTable.tla y este modulo es su espejo ejecutable, igual
 * que cap_invariants.h lo es de CSpaceLifecycle.tla.
 *
 * LA PROPIEDAD QUE HAY QUE SOSTENER
 *
 *   Para todo handle d derivado de s por NtDuplicateObject:
 *       d.access ⊆ s.access
 *
 * Y por transitividad, el acceso de cualquier handle esta contenido en el que
 * tenia el handle original.  Duplicar NUNCA agrega derechos.  Eso no es una
 * comodidad de API: es lo unico que hace que la tabla de handles sea una
 * particion de capabilities y no una tabla de punteros con nombre elegante.
 *
 * POR QUE NO SE REUSA lucas_fd_t
 *
 * La tabla de fds de lucAs no tiene cap ni ACCESS_MASK, y si tiene `mount`,
 * `pipe`, `sock_typefam`, `writes_denied` — especificidades de VFS y de tiers.
 * Meter HANDLE ahi seria dos significados en un campo, que es el defecto que
 * aparece diecinueve veces en docs/gvisor-oracle-findings.md.  Lo que SI se
 * copia es su forma, y por las razones ya pagadas:
 *
 *   · array por proceso indexado por entero y NO por puntero, porque el estado
 *     del proceso se copia entero al forkear y un puntero dejaria al hijo
 *     apuntando al padre;
 *   · indirección a una entrada compartida, que es lo que NtDuplicateObject
 *     necesita para que dos handles nombren el mismo objeto.
 *
 * Sin dependencias de sotKernel: la cap es un entero opaco.  Se compila igual
 * dentro de daVE y en el test de host.
 */
#ifndef DAVE_HANDLE_TABLE_H
#define DAVE_HANDLE_TABLE_H

#include <stdint.h>
#include <stddef.h>

/* ── ACCESS_MASK ───────────────────────────────────────────────────────────
 * Los bits estandar de NT.  Solo estan los que el Hito 1-2 necesita; el resto
 * se agrega cuando haya una Nt* que los mire, no antes. */
#define DAVE_DELETE                 0x00010000u
#define DAVE_READ_CONTROL           0x00020000u
#define DAVE_WRITE_DAC              0x00040000u
#define DAVE_WRITE_OWNER            0x00080000u
#define DAVE_SYNCHRONIZE            0x00100000u
#define DAVE_STANDARD_RIGHTS_ALL    0x001F0000u

#define DAVE_FILE_READ_DATA         0x00000001u
#define DAVE_FILE_WRITE_DATA        0x00000002u
#define DAVE_FILE_APPEND_DATA       0x00000004u
#define DAVE_FILE_READ_ATTRIBUTES   0x00000080u
#define DAVE_FILE_WRITE_ATTRIBUTES  0x00000100u

/* um/winnt.h:13921-13945 · STANDARD_RIGHTS_REQUIRED(0xF0000)|SYNCHRONIZE
 * (0x100000) es lo que DAVE_STANDARD_RIGHTS_ALL ya vale. */
#define DAVE_EVENT_QUERY_STATE      0x00000001u
#define DAVE_EVENT_MODIFY_STATE     0x00000002u
#define DAVE_EVENT_ALL_ACCESS       (DAVE_STANDARD_RIGHTS_ALL | 0x3u)
#define DAVE_MUTANT_QUERY_STATE     0x00000001u
#define DAVE_MUTANT_ALL_ACCESS      (DAVE_STANDARD_RIGHTS_ALL | 0x1u)
#define DAVE_SEMAPHORE_QUERY_STATE  0x00000001u
#define DAVE_SEMAPHORE_MODIFY_STATE 0x00000002u
#define DAVE_SEMAPHORE_ALL_ACCESS   (DAVE_STANDARD_RIGHTS_ALL | 0x3u)
#define DAVE_TIMER_QUERY_STATE      0x00000001u
#define DAVE_TIMER_MODIFY_STATE     0x00000002u
#define DAVE_TIMER_ALL_ACCESS       (DAVE_STANDARD_RIGHTS_ALL | 0x3u)
/* Espacio de nombres · winnt.h:  DIRECTORY_* y SYMBOLIC_LINK_*. */
#define DAVE_DIRECTORY_QUERY        0x00000001u
#define DAVE_DIRECTORY_TRAVERSE     0x00000002u
#define DAVE_DIRECTORY_CREATE_OBJECT      0x00000004u
#define DAVE_DIRECTORY_CREATE_SUBDIRECTORY 0x00000008u
#define DAVE_DIRECTORY_ALL_ACCESS   (DAVE_STANDARD_RIGHTS_ALL | 0xFu)
#define DAVE_IO_COMPLETION_QUERY_STATE  0x00000001u
#define DAVE_IO_COMPLETION_MODIFY_STATE 0x00000002u
#define DAVE_SYMBOLIC_LINK_QUERY    0x00000001u
#define DAVE_SYMBOLIC_LINK_ALL_ACCESS (DAVE_STANDARD_RIGHTS_ALL | 0x1u)

/* GENERIC_* · en NT los expande el Object Manager segun el tipo, ANTES de
 * guardar el ACCESS_MASK.  Un handle nunca guarda un GENERIC_ sin expandir:
 * si lo hiciera, dos handles con la misma mascara significarian cosas
 * distintas segun el tipo, y la comparacion de subconjunto —que es toda la
 * propiedad de este modulo— dejaria de tener sentido. */
#define DAVE_GENERIC_READ           0x80000000u
#define DAVE_GENERIC_WRITE          0x40000000u
#define DAVE_GENERIC_EXECUTE        0x20000000u
#define DAVE_GENERIC_ALL            0x10000000u
#define DAVE_GENERIC_ANY            0xF0000000u

/* Tipos de objeto NT · cada uno mapea a un STO. */
typedef enum {
    DAVE_OBJ_NONE      = 0,
    DAVE_OBJ_FILE      = 1,
    DAVE_OBJ_EVENT     = 2,
    DAVE_OBJ_MUTANT    = 3,
    DAVE_OBJ_SEMAPHORE = 4,
    DAVE_OBJ_SECTION   = 5,
    DAVE_OBJ_KEY       = 6,
    DAVE_OBJ_PROCESS   = 7,
    DAVE_OBJ_THREAD    = 8,
    DAVE_OBJ_TOKEN     = 9,
    /* ── el ESPACIO DE NOMBRES · Hito 4, la mitad que faltaba ────────────
     *
     * Un directorio y un enlace simbolico son OBJETOS, no una estructura
     * aparte del gestor.  Esto no es purismo: `NtQueryObject` sobre un
     * handle de directorio tiene que decir "Directory", `NtClose` tiene que
     * contarle la referencia, y un `NtOpenEvent` con RootDirectory apuntando
     * a un enlace simbolico tiene que devolver OBJECT_TYPE_MISMATCH.  Las
     * tres cosas salen gratis si el directorio vive en el mismo almacen que
     * todo lo demas, y las tres hay que escribirlas a mano si no. */
    DAVE_OBJ_DIRECTORY = 10,
    DAVE_OBJ_SYMLINK   = 11,
    /* Los cuatro que el oraculo nombra y daVE no tenia.  Un job o un puerto
     * de completado sin modelo propio siguen siendo objetos CON NOMBRE, y el
     * nombre es la mitad que importa aqui: es por donde una muestra descubre
     * que ya hay otra copia suya. */
    DAVE_OBJ_JOB        = 12,
    DAVE_OBJ_COMPLETION = 13,
    DAVE_OBJ_KEYEDEVENT = 14,
    DAVE_OBJ_TIMER      = 15,
    DAVE_OBJ_DEBUG      = 16,
    /* Los objetos RESERVADOS · un APC o una entrada de completado que el
     * programa aparta de antemano para que encolar no pueda fallar por falta
     * de memoria.  Son DOS tipos distintos y no uno con bandera: NT les da
     * nombres de tipo distintos ("UserApcReserve" e "IoCompletionReserve") y
     * el oraculo los compara por nombre. */
    DAVE_OBJ_APC_RESERVE = 17,
    DAVE_OBJ_IOC_RESERVE = 18,
    /* Tuberia con nombre y mailslot · viven en el espacio de nombres
     * (`\Device\NamedPipe\…`) y NT los presenta como tipo "File".
     *
     * Son tipos PROPIOS del modelo y no DAVE_OBJ_FILE aunque se llamen igual
     * hacia afuera: un handle de archivo lleva un `obj_id` del almacen de
     * ARCHIVOS y uno de tuberia lo lleva del almacen de OBJETOS.  Dos
     * espacios de identificadores bajo un mismo tipo de handle se cruzan, y
     * cruzarse aqui significa resolver el id de una tuberia contra un archivo
     * que no tiene nada que ver. */
    DAVE_OBJ_NAMEDPIPE  = 19,
    DAVE_OBJ_MAILSLOT   = 20,
    /* ── `\Device\Null` · EL DISPOSITIVO QUE SE TRAGA TODO ────────────────
     *
     * `NUL` no es un archivo especial del shell: es un DISPOSITIVO del
     * espacio de nombres, y `CreateFile("nul")` devuelve un handle de tipo
     * "File" como cualquier otro dispositivo.  Escribirle tiene exito y no
     * guarda nada; leerlo da cero bytes.
     *
     * Importa mas de lo que parece: redirigir la salida a `nul` es como un
     * programa se calla, y una muestra que lo haga y reciba un error se
     * comporta distinta de como se comportaria en Windows.  Ademas es el
     * unico objeto de daVE cuyo CONTENIDO es la nada por diseño — no por
     * falta de modelo— y por eso tiene tipo propio en vez de ser un archivo
     * vacio del almacen. */
    DAVE_OBJ_NULLDEV    = 21,
    /* ── UN DISPOSITIVO QUE EXISTE Y CUYA E/S daVE NO MODELA ─────────────
     *
     * `\Device\MountPointManager` es el ejemplo: el oraculo lo ABRE
     * (file.c:4675) y le pregunta su modo, y eso no necesita saber nada de
     * lo que el dispositivo hace.  Lo que no se puede es leerlo o escribirlo
     * sin modelo.
     *
     * Existe como tipo propio y no como `NULLDEV` justamente por eso: el
     * dispositivo nulo se TRAGA lo que se le escriba —eso es su modelo— y
     * este no tiene ninguno.  Fundirlos haria que escribir al gestor de
     * puntos de montaje conteste «listo» sin que pase nada, que es la clase
     * de mentira que este arbol persigue.  Aqui la E/S contesta
     * NOT_IMPLEMENTED y queda contada. */
    DAVE_OBJ_DEVICE     = 22,
    /* ── LA ESTACION DE VENTANAS Y EL ESCRITORIO ─────────────────────────
     *
     * No son adornos de la interfaz: son el LIMITE de aislamiento de la
     * entrada.  Un proceso solo ve las ventanas de su estacion y su
     * escritorio, y por eso el truco de crearse un escritorio propio
     * —`CreateDesktop` + `SetThreadDesktop`— es como una muestra corre algo
     * sin que se vea en la pantalla del usuario, y como una que se inyecta
     * en un servicio descubre que sus ventanas no aparecen en ningun lado.
     *
     * Un sistema que no los tenga se delata con una llamada: `NtQueryObject`
     * sobre lo que devuelve `GetProcessWindowStation()` tiene que decir
     * "WindowStation" y su nombre completo (om.c:1862-1871). */
    DAVE_OBJ_WINSTA     = 23,
    DAVE_OBJ_DESKTOP    = 24,
} dave_obj_type_t;

/* Banderas de NtDuplicateObject. */
#define DAVE_DUP_CLOSE_SOURCE   0x00000001u
#define DAVE_DUP_SAME_ACCESS    0x00000002u

/* Atributos de handle (OBJ_*). */
#define DAVE_OBJ_INHERIT        0x00000002u
#define DAVE_OBJ_PROTECT_CLOSE  0x00000001u

#define DAVE_HANDLE_MAX  1024

typedef uint32_t dave_handle_t;      /* el valor que ve el binario */
typedef uint32_t dave_access_t;

/* HANDLE nulo · NT usa 0 para "ninguno" y nunca lo asigna. */
#define DAVE_HANDLE_NULL     ((dave_handle_t)0)

typedef struct {
    int             in_use;
    dave_obj_type_t type;
    uint64_t        cap;         /* sot_cap_t · opaco aca */
    uint64_t        obj_id;      /* id del STO que respalda al objeto */
    dave_access_t   access;      /* ACCESS_MASK ya expandido */
    uint32_t        attrs;       /* DAVE_OBJ_* */
    /* GENERACION de esta ranura · sube cada vez que se reusa.
     *
     * Existe por un defecto que encontro TLC, no por prolijidad: un valor de
     * handle se RECICLA cuando su ranura se libera, asi que usarlo como
     * referencia duradera crea ciclos.  La secuencia es corta — crear h1,
     * duplicar a h2, cerrar h1, duplicar h2 (que reusa la ranura de h1) — y
     * deja h1.parent = h2 con h2.parent = h1.  El model checker se colgo
     * recorriendo esa cadena.
     *
     * Es la misma clase de defecto que la sesion de lucAs pago varias veces:
     * una identidad reutilizable guardada como si fuera estable (el registro
     * de mapeos indexado por pid, el cursor de directorio contando registros).
     *
     * Con la generacion, una referencia a una ranura reusada NO resuelve, y la
     * cadena se corta en vez de morderse la cola. */
    uint32_t        generation;

    /* De que handle se derivo, o 0 si es original · con la generacion que ese
     * handle tenia.  NO se usa para nada funcional: existe para que el test y
     * la telemetria reconstruyan la cadena de derivacion, que es justo la
     * arista que el grafo de procedencia del goal necesita. */
    dave_handle_t   derived_from;
    uint32_t        derived_from_gen;

    /* Cursor de enumeracion de directorio · NtQueryDirectoryFile continua
     * desde donde quedo ESTE handle.  Vive aqui y no en el almacen porque dos
     * handles al mismo directorio enumeran por separado, que es lo que hace
     * NT; un cursor compartido haria que dos recorridos simultaneos se coman
     * entradas el uno al otro, y el sintoma seria «a veces faltan archivos». */
    uint32_t        dir_cursor;

    /* EL MODO DE E/S · `FILE_MODE_INFORMATION`.
     *
     * Son los bits de `CreateOptions` que describen COMO se hace la E/S
     * —WRITE_THROUGH, SEQUENTIAL_ONLY, NO_INTERMEDIATE_BUFFERING y los dos
     * SYNCHRONOUS_IO— y vive AQUI por la misma razon que `dir_cursor`: es una
     * propiedad del objeto-archivo que devuelve el open, no del archivo.  Dos
     * handles al mismo archivo abiertos con opciones distintas informan modos
     * distintos, y guardarlo en el almacen haria que el segundo open pisara la
     * respuesta del primero.
     *
     * Los demas bits de `CreateOptions` (DIRECTORY_FILE, DELETE_ON_CLOSE,
     * RANDOM_ACCESS…) NO son modo y no se guardan aca: informarlos seria
     * decirle al llamador que pidio algo que no pidio. */
    uint32_t        file_mode;

    /* ── LO QUE ESTE HANDLE LE PERMITE A LOS DEMAS ───────────────────────
     *
     * `ShareAccess` no es un adorno de `NtCreateFile`: es la mitad del
     * contrato de apertura.  El que abre declara DOS cosas —lo que quiere
     * hacer (`DesiredAccess`) y lo que le deja hacer a los demas
     * (`ShareAccess`)— y NT rechaza con `SHARING_VIOLATION` toda apertura
     * posterior que las contradiga, EN LAS DOS DIRECCIONES.
     *
     * Vive en la entrada de la tabla y no en el archivo por la misma razon
     * que el modo y el puntero: son dos handles al mismo archivo con dos
     * contratos distintos, y guardarlo en el almacen haria que el segundo
     * pisara al primero. */
    uint32_t        file_share;


    /* EL PUNTERO DE ARCHIVO · `FILE_POSITION_INFORMATION`.
     *
     * Era la divergencia declarada mas cara que le quedaba a daVE: sin el,
     * `NtReadFile`/`NtWriteFile` sin `ByteOffset` leian y escribian SIEMPRE
     * desde cero, asi que dos lecturas seguidas devolvian lo mismo y dos
     * escrituras seguidas se pisaban.  Casi cien aserciones de `file.c`
     * cuelgan de el, y `ReadFile`/`SetFilePointer` de Win32 no existen sin el.
     *
     * Vive en el HANDLE, como el cursor de directorio y por la misma razon:
     * dos handles al mismo archivo leen cada uno por su cuenta.  Ponerlo en el
     * almacen haria que un lector avance el puntero del otro, y el sintoma
     * seria «a veces faltan bytes». */
    uint64_t        file_pos;
} dave_handle_entry_t;

typedef struct {
    dave_handle_entry_t e[DAVE_HANDLE_MAX];
    /* Generacion POR RANURA · vive fuera de la entrada porque dave_ht_close
     * cera la entrada entera, y si viviera adentro se perderia justo cuando
     * hace falta: al reusar la ranura. */
    uint32_t            gen[DAVE_HANDLE_MAX];
    /* Contadores · la telemetria del goal los necesita y ademas hacen visible
     * el agotamiento, que si no se nota se diagnostica como otra cosa. */
    uint32_t n_open;
    uint32_t epoch;            /* numero de inicializacion · ver dave_ht_init */
    uint32_t n_exhausted;      /* veces que la tabla estaba llena */
    uint32_t n_escalation_att; /* intentos de duplicar PIDIENDO MAS derechos */
} dave_handle_table_t;

/* NTSTATUS · solo los que este modulo devuelve. */
#define DAVE_STATUS_SUCCESS               0x00000000u
#define DAVE_STATUS_INVALID_HANDLE        0xC0000008u
#define DAVE_STATUS_ACCESS_DENIED         0xC0000022u
#define DAVE_STATUS_INSUFFICIENT_RESOURCES 0xC000009Au
#define DAVE_STATUS_INVALID_PARAMETER     0xC000000Du

/* El VALOR de handle que le toca a la ranura `i`.  Lo necesita quien enumera
 * la tabla desde fuera (NtQuerySystemInformation/SystemHandleInformation).
 * Se exporta en vez de repetirse: dos copias de la misma codificacion es el
 * defecto que este arbol viene persiguiendo, y esta ademas no avisaria al
 * separarse — los handles bajos seguirian coincidiendo. */
dave_handle_t dave_ht_index_to_handle(int i);

void     dave_ht_init(dave_handle_table_t *t);

/* Expande los GENERIC_* segun el tipo.  Se aplica SIEMPRE antes de guardar. */
dave_access_t dave_ht_expand_generic(dave_obj_type_t type, dave_access_t mask);

/* El nombre NT del tipo · "Event", "Mutant", "Directory"…  UNA tabla, y vive
 * junto al enum del que es propiedad: la leen NtQueryObject (por handle),
 * NtQueryDirectoryObject (al enumerar) y el propio mapeo generico. */
const char *dave_obj_type_name(dave_obj_type_t t);

/* La fila del GENERIC_MAPPING · la genera tools/dave-gen-genmap.py.  Se
 * expone porque NtQueryObject(ObjectTypeInformation) la DEVUELVE: lo que el
 * programa lee ahi tiene que ser lo mismo que la tabla concede al abrir. */
#include "genmap.h"
const dave_genmap_t *dave_ht_genmap(dave_obj_type_t type);

/* Crea un handle original.  `access` se expande antes de guardarse.
 * Devuelve NTSTATUS y escribe el handle en `out`. */
uint32_t dave_ht_create(dave_handle_table_t *t, dave_obj_type_t type,
                        uint64_t cap, uint64_t obj_id, dave_access_t access,
                        uint32_t attrs, dave_handle_t *out);

/* Busca.  Devuelve NULL si el handle no existe.  No valida acceso: eso es
 * dave_ht_check_access, y estan separadas a proposito — fundirlas invita a
 * que un llamador use la entrada sin haber pedido derechos. */
const dave_handle_entry_t *dave_ht_lookup(const dave_handle_table_t *t,
                                          dave_handle_t h);

/* ¿El handle tiene TODOS los derechos de `want`?  STATUS_ACCESS_DENIED si no.
 * Es la unica forma correcta de preguntar: comparar por igualdad dejaria pasar
 * un handle con mas derechos y rechazaria uno con exactamente los pedidos. */
uint32_t dave_ht_check_access(const dave_handle_table_t *t, dave_handle_t h,
                              dave_access_t want);

uint32_t dave_ht_close(dave_handle_table_t *t, dave_handle_t h);

/* NtSetInformationObject(ObjectHandleFlagInformation) · pisa OBJ_INHERIT y
 * OBJ_PROTECT_CLOSE con un valor ABSOLUTO, no los combina — asi es como NT
 * define esta llamada.  La mascara del Win32 SetHandleInformation (que bits
 * tocar) la resuelve el llamador leyendo el estado viejo primero; aca solo
 * llega el resultado ya combinado. */
uint32_t dave_ht_set_flags(dave_handle_table_t *t, dave_handle_t h,
                           int inherit, int protect_close);

/* NtDuplicateObject.
 *
 * `desired` se INTERSECA con el acceso del origen · nunca lo amplia.  Con
 * DAVE_DUP_SAME_ACCESS se copia el del origen (que ya es un subconjunto de si
 * mismo, o sea que la propiedad se mantiene por construccion).
 *
 * Pedir mas derechos de los que el origen tiene NO es un error silencioso ni
 * una concesion: se cuenta en n_escalation_att y se recorta.  NT hace lo mismo
 * —recorta—, y el contador existe porque un binario que pide mas de lo que
 * tiene es exactamente la señal que el grafo de procedencia quiere ver. */
uint32_t dave_ht_duplicate(dave_handle_table_t *src_t, dave_handle_t src,
                           dave_handle_table_t *dst_t, dave_access_t desired,
                           uint32_t options, uint32_t attrs,
                           dave_handle_t *out);

/* ── invariantes ejecutables ───────────────────────────────────────────────
 * Espejo de los de docs/dave-tla/HandleTable.tla.  Devuelven 1 si se
 * sostienen.  Se llaman desde el test y —cuando daVE corra— desde el camino de
 * Nt*, igual que SOTOS_ASSERT_CAP_LIVE en lucAs. */

/* I1 · ningun handle en uso tiene acceso fuera del de su origen VIVO.
 * Un origen cuya ranura se reuso no cuenta: la generacion no coincide y la
 * cadena se corta ahi, que es lo correcto — el derecho quedo fijado al
 * duplicar y no depende de quien ocupe la ranura despues. */
int dave_ht_inv_no_escalation(const dave_handle_table_t *t);

/* I1b · TRANSITIVA · ninguna cadena de duplicaciones recupera un derecho
 * perdido en el camino.  Recorre hasta la raiz con cota, y la cota no es
 * decorativa: sin la generacion, la cadena PUEDE tener ciclos (lo encontro
 * TLC).  Con ella no deberia, y la cota esta igual porque una cota que nunca
 * se alcanza no cuesta nada y una que falta cuelga el supervisor. */
int dave_ht_inv_no_escalation_transitive(const dave_handle_table_t *t);
/* I2 · ningun handle en uso guarda un GENERIC_ sin expandir. */
int dave_ht_inv_no_generic(const dave_handle_table_t *t);
/* I3 · n_open coincide con las entradas realmente en uso. */
int dave_ht_inv_count(const dave_handle_table_t *t);

/* El modo de E/S del handle · lo fija quien abre el archivo y lo lee
 * `NtQueryInformationFile(FileModeInformation)`.  Setter porque `lookup`
 * devuelve la entrada const, igual que el cursor. */
void     dave_ht_set_file_mode(dave_handle_table_t *t, dave_handle_t h,
                               uint32_t mode);

/* Lo que este handle le permite a los demas · ver `file_share`. */
void     dave_ht_set_file_share(dave_handle_table_t *t, dave_handle_t h,
                                uint32_t share);


/* ── ¿ENTRA OTRA APERTURA? ────────────────────────────────────────────────
 *
 * Comprueba `want`/`share` contra TODOS los handles que ya hay abiertos sobre
 * `obj_id`.  Devuelve 1 si entra y 0 si choca.
 *
 * La comprobacion es SIMETRICA y ahi esta el detalle que no se adivina: no
 * alcanza con mirar si lo que quiero lo comparten los que ya estan; hay que
 * mirar TAMBIEN si lo que ellos quieren lo comparto yo.  Un handle abierto
 * para leer con `FILE_SHARE_READ` no impide otra lectura, pero SI impide una
 * apertura que quiera escribir aunque esa segunda comparta todo.
 *
 * Mirar una sola direccion deja pasar justo el caso que importa: el archivo
 * que una muestra abrio en exclusiva para que nadie —ni el analisis— lo
 * toque. */
int      dave_ht_share_ok(const dave_handle_table_t *t, dave_obj_type_t type,
                          uint64_t obj_id, uint32_t want, uint32_t share);

/* El puntero de archivo del handle · lo mueven las lecturas y escrituras sin
 * desplazamiento explicito, y `NtSetInformationFile(FilePositionInformation)`.
 * Devuelve 0 si el handle no existe, que es indistinguible de un puntero en
 * cero A PROPOSITO: quien lee esto ya valido el handle. */
uint64_t dave_ht_get_file_pos(const dave_handle_table_t *t, dave_handle_t h);
void     dave_ht_set_file_pos(dave_handle_table_t *t, dave_handle_t h,
                              uint64_t pos);

/* CUANTOS HANDLES VIVOS APUNTAN A ESE OBJETO.
 *
 * No es telemetria: es lo que distingue «el archivo existe» de «el archivo
 * esta EN USO», y NT contesta cosas distintas en cada caso.  Renombrar encima
 * de un archivo abierto es ACCESS_DENIED aunque el llamador haya pedido
 * reemplazar; encima de uno cerrado, funciona.
 *
 * Se cuenta aqui y no en el almacen de archivos porque el hecho vive aqui: un
 * archivo no sabe quien lo tiene abierto, la tabla de handles si.  Llevar un
 * contador en el archivo seria el mismo hecho en dos sitios, y se separaria
 * el dia que un handle se cierre por un camino que no lo decremente. */
uint32_t dave_ht_count_obj(const dave_handle_table_t *t, dave_obj_type_t type,
                           uint64_t obj_id);

/* Cursor de enumeracion · 0 si el handle no existe. */
uint32_t dave_ht_get_cursor(const dave_handle_table_t *t, dave_handle_t h);
void     dave_ht_set_cursor(dave_handle_table_t *t, dave_handle_t h, uint32_t v);

#endif /* DAVE_HANDLE_TABLE_H */
