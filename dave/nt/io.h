/*
 * daVE · E/S minima sobre un objeto de consola · Hito 1a
 *
 * El criterio de aceptacion del Hito 1a es «el cargador carga y el .exe
 * imprime por un NtWriteFile minimo sobre un STO de consola».  Esto es ese
 * NtWriteFile, y las dos Nt* que un programa real necesita alrededor
 * (NtClose, NtFlushBuffersFile).
 *
 * LAS FIRMAS NO SE ESCRIBEN DE MEMORIA
 *
 * `NtWriteFile` tiene NUEVE argumentos y `IO_STATUS_BLOCK` son dos campos de
 * 8 bytes.  Los dos salen de cabeceras de Microsoft en este disco
 * (`ddk/ntifs.h` y `um/winternl.h` del Windows Kit), no de la memoria: un
 * argumento de mas o de menos hace que el despachador lea basura y el error
 * aparece lejos de la causa.  Ver tools/dave-argc-check.sh, que compara la
 * columna `argc` de la tabla contra esas mismas cabeceras.
 *
 * EL ESTADO VIENE POR PARAMETRO, NO POR GLOBAL
 *
 * `dave_io_ctx_t` viaja como el `ctx` del despachador.  Es la forma que
 * `truth_get_machine(st, ...)` tomo en lucAs —la caja que pregunta, no un
 * global— y es lo que hace que dos cajas daVE en el mismo orch no compartan
 * consola ni tabla de handles sin que nadie lo haya decidido.
 *
 * LA MEMORIA DE LA CAJA SE TOCA POR UN SOLO CAMINO
 *
 * `dave_nt_mem_t` es la unica via.  En el host es un memcpy y en sotKernel apunta a
 * `lucas_copy_{to,from}_client`, que ya honran `lucas_client_page_denied`.
 * No hay —ni va a haber— una copia propia de daVE: en lucAs existian DOS
 * implementaciones de copy_from_client y la segunda dejaba que el kernel
 * leyera paginas PROT_NONE.
 */
#ifndef DAVE_IO_H
#define DAVE_IO_H

#include <stdint.h>
#include <stddef.h>
#include "../handle/handle_table.h"
#include "../telemetry/prov.h"

/* IO_STATUS_BLOCK · um/winternl.h:223
 *
 *   union { NTSTATUS Status; PVOID Pointer; };
 *   ULONG_PTR Information;
 *
 * En x64 la union ocupa 8 bytes por el puntero.  Aca se modela como dos
 * enteros de 64 para no depender de como el compilador del host empaqueta una
 * union anonima — el layout es un hecho del ABI de Windows, no del host. */
typedef struct {
    uint64_t status_ptr;   /* NTSTATUS en los 4 bytes bajos */
    uint64_t information;  /* bytes transferidos */
} dave_io_status_block_t;

_Static_assert(sizeof(dave_io_status_block_t) == 16,
    "IO_STATUS_BLOCK en x64 son 16 bytes · union de puntero + ULONG_PTR");

/* NTSTATUS que esta capa devuelve · verificados contra shared/ntstatus.h del
 * Windows Kit de este disco, no escritos de memoria. */
#define DAVE_STATUS_ACCESS_VIOLATION     0xC0000005u
/* STATUS_INVALID_CID · «ese pid/tid no existe».  NO es INVALID_PARAMETER ni
 * INVALID_HANDLE: es la respuesta propia de las llamadas que reciben un CLIENT_ID
 * en vez de un handle, y un programa las distingue — «el numero esta mal» y
 * «el proceso no esta» llevan a sitios distintos. */
#define DAVE_STATUS_INVALID_CID          0xC000000Bu
/* Las DOS direcciones del error de tipo · verificados contra
 * external/wine-tests/include/ntstatus.h:403 y :476, la cabecera contra la que
 * compila el oraculo.  Son distintos a proposito: «pedi un archivo y hay un
 * directorio» y «pedi un directorio y hay un archivo» son dos hechos. */
#define DAVE_STATUS_FILE_IS_A_DIRECTORY  0xC00000BAu
#define DAVE_STATUS_NOT_A_DIRECTORY      0xC0000103u
#define DAVE_STATUS_INFO_LENGTH_MISMATCH 0xC0000004u
#define DAVE_STATUS_PARTIAL_COPY         0x8000000Du
#define DAVE_STATUS_INVALID_INFO_CLASS   0xC0000003u
#define DAVE_STATUS_PORT_NOT_SET         0xC0000353u
/* Exito CON informacion · el bit 0x40000000 no es un error, y es justo el que
 * lee una muestra para saber si ya hay otra copia suya en la maquina. */
#define DAVE_STATUS_OBJECT_NAME_EXISTS   0x40000000u
#define DAVE_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define DAVE_STATUS_BUFFER_TOO_SMALL      0xC0000023u
/* BUFFER_OVERFLOW es un EXITO con informacion (bit alto 1, severidad 0): «te
 * di lo que cupo».  BUFFER_TOO_SMALL es un ERROR: «no te di nada».  Es la
 * diferencia entre un nombre truncado y ningun nombre. */
#define DAVE_STATUS_BUFFER_OVERFLOW       0x80000005u
/* LA SESION · un solo numero, y dos sitios lo miran.
 *
 * El programa lo lee del PEB (+0x2C0) y el espacio de nombres lo usa para
 * llamar a su directorio `\Sessions\<id>\BaseNamedObjects`.  Si los dos no
 * dicen lo mismo, el binario construye el nombre de SU sesion y no encuentra
 * nada — y el sintoma es OBJECT_PATH_NOT_FOUND sobre un directorio que existe
 * con otro numero.
 *
 * Paso: daVE dejaba el PEB a cero (sesion 0) y el namespace se sembro con 1.
 * `get_base_dir()` del oraculo abria \Sessions\0\… y fallaba la corrida
 * entera.  Es el defecto de siempre: dos registros del mismo hecho. */
#define DAVE_SESSION_ID 0u
/* De cuanto en cuanto van los ids de cliente de NT · ver `pid` mas abajo. */
#define DAVE_NT_ID_STRIDE 4u
/* LOS TIDS NO SON LOS PIDS · en NT los dos salen de la MISMA tabla de ids de cliente, asi que un hilo nunca tiene el numero de un
 * proceso.  daVE le daba al hilo principal el pid de su proceso (y RtlQueryProcessDebugInformation, que rechaza un id de hilo, lo
 * aceptaba: rtl.c:193).  Los hilos de la caja `n` van en su propio rango, lejos de todo pid (que es n*4): 0x2000 + n*0x400, de 4 en 4. */
#define DAVE_NT_TID_BASE   0x2000u
#define DAVE_NT_TID_SPAN   0x400u
/* NtCompareObjects · «son handles distintos a objetos distintos».  NO es
 * un error de handle: los dos son validos.  0xC00001AC es el valor REAL de
 * STATUS_NOT_SAME_OBJECT; 0xC0000238 era STATUS_ADDRESS_ALREADY_ASSOCIATED
 * (otro status, sin relacion) — un invitado que comprueba STATUS_NOT_SAME_OBJECT
 * tomaba la rama equivocada.  Lo encontro check-dave-argc contra ntstatus.h. */
#define DAVE_STATUS_NOT_SAME_OBJECT       0xC00001ACu
#define DAVE_STATUS_OBJECT_TYPE_MISMATCH 0xC0000024u
#define DAVE_STATUS_NOT_IMPLEMENTED      0xC0000002u
/* «tu espera se interrumpio porque habia un APC» · NO es un error: el que
 * llama tiene que reintentar.  Devolver exito haria que siga como si el
 * objeto se hubiera señalado. */
#define DAVE_STATUS_USER_APC             0x000000C0u

/* ── LOS ARGUMENTOS ESTRECHOS SE ESTRECHAN ───────────────────────────────
 *
 * El ABI pasa cada argumento en un registro o una ranura de pila de 64 bits,
 * pero un `BOOLEAN` son 8 y un `ULONG` son 32.  El llamador NO garantiza que
 * la parte alta este limpia — y un compilador de verdad la deja sucia.
 *
 * Esto lo encontro la suite de Wine, y el sintoma no se parecia a su causa:
 *
 *   NtCreateEvent args = ... EventType=0 InitialState=0x100000000
 *
 * `InitialState` valia CERO (es un BOOLEAN) pero el bit 32 estaba puesto, asi
 * que `args[4] ? 1 : 0` daba 1 y el evento nacia señalado.  El test lo vio
 * como «NtQueryEvent expected 0 0, got 0 1».
 *
 * Ninguna prueba propia lo habria encontrado: las de daVE construyen los
 * argumentos a mano y les ponen ceros arriba.  Hace falta un llamador real.
 *
 * Asi que todo argumento mas angosto que 64 bits se estrecha AL LEERLO. */
#define DAVE_ARG_BOOL(a)   (((a) & 0xFFu) != 0)
#define DAVE_ARG_U32(a)    ((uint32_t)(a))
#define DAVE_ARG_I32(a)    ((int32_t)(uint32_t)(a))

/* ── acceso a la memoria de la caja ───────────────────────────────────────*/
typedef struct {
    int (*read)(void *user, uint64_t addr, void *dst, size_t n);
    int (*write)(void *user, uint64_t addr, const void *src, size_t n);
    void *user;
} dave_nt_mem_t;

/* ── el objeto consola ────────────────────────────────────────────────────
 * `obj_id` es el id del STO que lo respalda.  La decision §3.3 del documento
 * compartido separa IDENTIDAD (todo objeto NT tiene id de STO) de
 * TRANSACCIONALIDAD (solo abre tx lo que la necesita): una consola es un
 * objeto de vida larga sin transaccion natural, asi que tiene id y no tx. */
/* ── APCs · la tercera pata de la inyeccion ───────────────────────────────
 *
 * `QueueUserAPC` sobre un hilo ajeno es el clasico, junto a
 * CreateRemoteThread y el mapeo de secciones — las tres formas de hacer que
 * OTRO proceso ejecute codigo tuyo.  daVE ya observa las dos primeras; esta
 * es la que faltaba.
 *
 * Un APC no corre cuando se encola: corre cuando el hilo entra en una espera
 * ALERTABLE (o llama a NtTestAlert).  Esa distincion es el mecanismo entero —
 * el atacante encola y espera a que la victima se duerma— y un modelo que los
 * ejecute al encolarlos no puede mostrarla.
 *
 * El tipo vive AQUI y no en except.h porque lo necesitan los dos lados: quien
 * encola y quien entrega.  Definirlo dos veces es el defecto de siempre con
 * la peor de las caras — compila. */
typedef struct {
    uint64_t tid;          /* a que hilo · 0 = ranura libre */
    uint64_t routine;
    uint64_t arg1, arg2, arg3;
} dave_apc_t;

typedef struct {
    void   (*out)(void *user, const uint8_t *buf, size_t n);
    void    *user;
    uint64_t obj_id;
    uint64_t cap;              /* la cap que respalda al objeto */
    uint64_t bytes_written;
    uint32_t n_writes;
    uint32_t mode;             /* GetConsoleMode/SetConsoleMode · 0 = sin tocar (se contesta el de fabrica) */
    uint32_t n_ioctls;
} dave_console_t;

typedef struct dave_io_ctx {
    dave_handle_table_t *ht;
    dave_console_t      *con;
    dave_prov_t         *prov;    /* puede ser NULL */
    dave_nt_mem_t        mem;
    /* EL PID Y EL TID QUE VE EL PROGRAMA · en el espacio de NT, no en el de
     * lucAs.
     *
     * NT reparte los ids de cliente DE CUATRO EN CUATRO —son indices en una
     * tabla de handles del kernel— y el oraculo lo comprueba
     * (info.c:595: `!(pid & 3)`).  El id sintetico de lucAs es consecutivo,
     * asi que la conversion es `* DAVE_NT_ID_STRIDE`, y se hace UNA VEZ al
     * armar la caja: el TEB, la lista de procesos y todo lo demas leen el
     * mismo campo.
     *
     * Hacerla aqui dentro, en cada sitio que reporta un pid, seria el defecto
     * de siempre — el TEB diria un numero y NtQuerySystemInformation otro, y
     * el programa que compara los dos concluiria que hay dos procesos. */
    uint32_t             pid, tid;

    /* Cuantas veces una escritura fallo en la fase de SONDEO · o sea, cuantas
     * veces el buffer del cliente no era legible entero.  Es un numero de
     * telemetria, no de depuracion: un binario que pasa punteros invalidos a
     * proposito esta midiendo el kernel. */
    uint32_t n_probe_faults;

    /* Identidad del proceso como OBJETO · un handle a "mi mismo" tiene que
     * poder distinguirse de uno a otro proceso, y el id vive aqui porque el
     * contexto ES la caja.  0 significa "sin objeto de proceso todavia". */
    uint64_t self_process_id;

    /* EL PROCESO HIJO · el que NtCreateUserProcess relauncha.
     *
     * daVE corre UN proceso por caja, asi que el hijo no tiene un vspace
     * propio: COMPARTE el del padre.  Es una divergencia ANOTADA —dos
     * procesos que en Windows tienen espacios de direcciones separados aqui
     * ven el mismo— y el punto es que el MAPEO de secciones y la lectura de
     * memoria entregan los MISMOS bytes, que es lo que el oraculo mide.  La
     * señal de inyeccion no se pierde: `n_cross_process` sigue contando. */
    uint64_t child_process_id;   /* 0 = no hay hijo */
    uint64_t job_obj_id;               /* el job al que se asigno este proceso (NtAssignProcessToJobObject) · 0 = ninguno */
    uint64_t clk_last_k, clk_last_q;   /* el ultimo valor entregado de cada reloj con jitter (policy.c): monotonos por caja */
    /* LA ZONA HORARIA de la persona · indice en DAVE_TZ[] (tz.h), 0 = UTC.  La leen KUSER_SHARED_DATA.TimeZoneBias, las clases
     * 44/102 y SystemTimeOfDayInformation: una sola fuente para las tres puertas. */
    uint32_t tz_index;
    /* La politica presenta un ESCRITORIO (dave_policy_desktop): la lista de procesos lleva los de dave/deception/desktop_procs.h */
    uint8_t desktop_procs;

    /* El NOMBRE del binario que corre en esta caja, sin ruta · lo pone el que
     * lanza.  Con el se arma la ruta que pide ProcessImageFileName, y por eso
     * es un puntero a algo estatico y no un buffer: el nombre vive mas que la
     * caja (esta en el binstore), y copiarlo seria una segunda copia que
     * puede quedarse vieja. */
    const char *image_name;
    /* El DIRECTORIO de la imagen, en Win32 y con barra final («C:\\Windows\\System32\\»).  NULL = DAVE_NT_WIN32_PREFIX (C:\\sotOs\\).
     * Un .exe de Windows que se corre desde su sitio (whoami.exe en System32) busca ahi su .mui y su propio archivo. */
    const char *image_dir;

    /* Donde arranca la imagen · base y punto de entrada absoluto.
     *
     * Lo pide ThreadQuerySetWin32StartAddress, y el oraculo lo comprueba
     * contra `module + AddressOfEntryPoint` leido del PE — asi que no vale un
     * valor plausible, tiene que ser el de ESTA imagen.  Ademas es el dato
     * con el que se ve una inyeccion: un hilo que empieza fuera de todo
     * modulo mapeado. */
    uint64_t image_base;
    uint64_t image_entry;

    /* Los DEFAULT de la pila de un hilo · SizeOfStackReserve/Commit del
     * OptionalHeader de la imagen.  NtCreateThreadEx los usa cuando el llamador
     * no especifica un tamaño: un binario que enlazo con una pila grande la
     * recibe, no un numero de la casa.  Los deja el cargador al parsear el PE. */
    uint64_t image_stack_reserve;
    uint64_t image_stack_commit;

    /* ── LOS MODULOS MAPEADOS, POR DIRECCION ─────────────────────────────
     *
     * Que modulo hay en una direccion.  Lo pide
     * `MemoryMappedFilenameInformation`, y es ademas la primitiva con la que
     * se ATRIBUYE codigo: una direccion de retorno, o la direccion donde
     * empieza un hilo, dicen poco sueltas y lo dicen todo cuando se sabe a
     * que modulo caen — un hilo que arranca FUERA de todo modulo mapeado es
     * la firma de una inyeccion.
     *
     * Es una tabla y no dos campos sueltos porque el numero de modulos crece
     * en cuanto haya LoadLibrary, y dos campos se convierten en cuatro y
     * despues en una tabla con la mitad de los usos sin migrar. */
    struct { uint64_t base, size; const char *name; } mod[24];
    uint32_t n_mod;

    /* ── LOS ARCHIVOS NLS, YA MAPEADOS ───────────────────────────────────
     *
     * kernelbase (la de Wine, y la de Windows) mapea locale.nls en su
     * DllMain (RtlGetLocaleFileMappingAddress → NtInitializeNlsFiles) y las
     * tablas de ordenacion, mayusculas, paginas de codigo y normalizacion
     * por NtGetNlsSectionPtr(tipo, id), y desreferencia lo que vuelve sin
     * mirar el estado.  La caja los mapea al arrancar desde el binstore y
     * aqui queda donde cayo cada uno: la syscall solo contesta. */
    struct { uint32_t type, id; uint64_t base, size; } nls[16];
    uint32_t n_nls;
    /* Lo que no esta se pide a la caja · lee el archivo del binstore, lo mapea
     * y contesta donde cayo (0 = exito).  Lo pidio msvcrt: su locale «C» usa
     * la pagina 20127 y una lista fija la dejaba afuera. */
    int  (*nls_load)(void *user, uint32_t type, uint32_t id, uint64_t *base, uint64_t *size);
    void  *nls_user;
    uint64_t locale_nls_base, locale_nls_size;

    /* Terminacion · la marca NtTerminateProcess y la consume el bucle de
     * faults, que es el unico que sabe desmontar una caja.  Matar desde el
     * handler dejaria la llamada a medio contestar y la reply cap colgada. */
    int      exit_requested;
    uint32_t exit_status;

    /* Objetos NT sincronizables · Hito 2.  Puntero y no valor porque varios
     * procesos comparten el mismo almacen: un mutex con nombre existe PARA LA
     * MAQUINA, que es justo lo que lo hace util a una muestra que quiere saber
     * si ya esta corriendo en otro proceso. */
    struct dave_nt_objstore *objs;

    /* Waits alertables pedidos sin que haya APCs que entregar (Hito 3).
     * Esperar funciona igual; lo que no se puede es decir que se entrego una
     * APC que no existe.  Se cuenta en vez de callarlo. */
    uint32_t n_alertable_ignored;

    /* Memoria virtual del proceso · dave/vm/vad.c.  Por CAJA y no global: el
     * espacio de direcciones es lo mas privado que tiene un proceso. */
    struct dave_vm *vm;

    /* ── EL VSPACE DEL HIJO · NtCreateUserProcess lo arranca ──────────────
     *
     * Antes el hijo COMPARTIA el vspace del padre (divergencia anotada): dos
     * procesos que en Windows ven espacios separados aqui veian el mismo.  El
     * oraculo lo mide con `get_zero_bits(ptr)` sobre la direccion que devuelve
     * NtMapViewOfSection para el HIJO (virtual.c:1538): una direccion alta —
     * la del bump del padre — hace que el zero_bits salga mal y la respuesta
     * se vaya a MAPPED_ALIGNMENT en vez de INVALID_PARAMETER_4.
     *
     * El hijo tiene ahora su VAD propio (arranca BAJO, como en Windows) y un
     * respaldo propio.  Como el hijo NUNCA corre —es el relaunch «sleep» de la
     * suite— el respaldo es un BUFFER, no el vspace de sotKernel: solo se mapea y se
     * lee, y `NtReadVirtualMemory` contesta desde el.  `0` = sin hijo. */
    struct dave_vm *child_vm;
    /* read/write del hijo · traducen direccion logica → child_mem_base. */
    dave_nt_mem_t   child_mem;
    uint8_t        *child_mem_base;
    size_t          child_mem_size;

    /* El RESPALDO de esa memoria.
     *
     * El modelo de VADs dice quien reservo que y con que proteccion; estas
     * funciones son las que ponen frames de verdad detras.  Estan inyectadas
     * por la misma razon que el backend del mapeador: en el host se prueban
     * contra un doble, y en sotKernel apuntan al vspace de la caja.
     *
     * Sin ellas, NtAllocateVirtualMemory devuelve una direccion PERFECTAMENTE
     * valida en el modelo y el primer acceso se lleva un VMFault — que fue
     * exactamente lo que paso la primera vez que corrio un binario con heap. */
    struct {
        int (*commit)(void *user, uint64_t base, uint64_t n_pages, int prot);
        int (*decommit)(void *user, uint64_t base, uint64_t n_pages);

        /* ── SECCIONES · las paginas son DE LA SECCION, no de la vista ────
         *
         * `commit` pone paginas nuevas.  Para una vista eso seria justo lo
         * contrario de lo que hace falta: dos vistas de la misma seccion
         * tienen que ver LAS MISMAS paginas, o compartir memoria no comparte
         * nada.  Y compartir es lo que se usa para inyectar — mapear una
         * seccion en otro proceso y escribir por la propia vista — asi que
         * una seccion que no comparte no es un detalle de compatibilidad:
         * es un patron que daVE no podria observar.
         *
         * `sec_map` mapea las paginas de `sec_id` desde el byte `off` en
         * `base`.  La primera vez las crea; despues repite las mismas.
         * `sec_unmap` quita esa vista y NO destruye las paginas.
         * `sec_free` las destruye · la llama el cierre del ultimo handle. */
        int (*sec_map)(void *user, uint64_t sec_id, uint64_t off,
                       uint64_t base, uint64_t n_pages, int prot);
        int (*sec_unmap)(void *user, uint64_t sec_id, uint64_t base,
                         uint64_t n_pages);
        int (*sec_free)(void *user, uint64_t sec_id);

        /* ── ESCRITURA VIGILADA · la parte RUNTIME de MEM_WRITE_WATCH ─────
         *
         * El modelo (VAD) dice QUE region esta vigilada; el RESPALDO es quien
         * de verdad detecta la escritura —mapeando la pagina SOLO-LECTURA y
         * despertando en el primer fault— y lleva la cuenta de las paginas
         * sucias.  `ww_get` las copia en `pages` (hasta `max`) y devuelve
         * cuantas hay; si `reset` no es cero, ademas las vuelve a vigilar
         * (las re-mapea solo-lectura y borra la cuenta). */
        uint32_t (*ww_get)(void *user, uint64_t *pages, uint32_t max, int reset);

        void *user;
    } vmback;

    /* ── EL RESPALDO DE LOS HILOS ─────────────────────────────────────────
     *
     * Poner un hilo A CORRER es del respaldo, igual que poner paginas.  La
     * SEMANTICA —el objeto, la suspension, la muerte y lo que arrastra— vive
     * en dave/nt/thread.c y se prueba en el host; esto es la traduccion.
     *
     * `start` devuelve 0 si el hilo quedo corriendo.  Si no puede, el hilo
     * queda CREADO Y SUSPENDIDO en vez de desaparecer: el handle ya se le
     * dio al programa, y retirarlo seria peor que no haberlo dado. */
    struct {
        int  (*start)(void *user, uint64_t tid, uint64_t entry,
                      uint64_t param, uint64_t stack_top);
        void (*stop)(void *user, uint64_t tid);
        void *user;
    } thrback;

    /* El proximo tid · los hilos se numeran por caja, no globalmente. */
    /* El proximo TID · avanza de DAVE_NT_ID_STRIDE en DAVE_NT_ID_STRIDE,
     * porque `NtOpenThread` redondea hacia abajo el id que recibe y tids
     * consecutivos dejarian tres de cada cuatro hilos inalcanzables. */
    uint64_t next_tid;

    /* ── LO QUE LOS HILOS HACEN OBSERVABLE ────────────────────────────────
     *
     * `n_thread_outside_module` es LA SEÑAL DE INYECCION: un hilo cuya
     * direccion de inicio cae fuera de todo modulo mapeado no esta
     * ejecutando codigo de nadie, esta ejecutando codigo que alguien
     * escribio ahi.  Es lo que paga la atribucion direccion → modulo.
     *
     * `n_mutant_abandoned` cuenta los mutants que quedaron abandonados
     * porque su dueño murio · es lo que hace que una muestra que pregunta
     * «¿ya estoy corriendo aqui?» reciba una respuesta distinta. */
    uint32_t n_thread_outside_module;
    uint32_t n_mutant_abandoned;
    uint32_t n_thread_start_refused;

    /* ── EXCEPCIONES · Hito 3 ─────────────────────────────────────────────
     *
     * `exc` es el estado (la lista de manejadores vectorizados y las
     * cuentas).  `cont_regs` es donde NtContinue deja los registros con los
     * que hay que reanudar el hilo, y `continue_requested` la señal de que
     * ahi hay algo — porque un NtContinue NO vuelve por el camino normal de
     * una syscall: hay que REESCRIBIR los registros del hilo, y eso lo sabe
     * hacer la caja, no el modelo. */
    void *exc;
    /* Donde vive KiUserExceptionDispatcher dentro del ntdll sintetizado · lo
     * resuelve la caja al construirlo.  En cero, no se despacha nada y se
     * DICE: saltar a la direccion 0 con la pila ya pisada es el peor final. */
    uint32_t exc_dispatcher_rva;
    /* Y el de APCs · misma idea, distinto despachador. */
    uint32_t apc_dispatcher_rva;
    /* Y `RtlUserThreadStart` · por donde entra TODO hilo nuevo.  Misma idea
     * que los dos de arriba: lo resuelve la caja por la tabla de
     * exportaciones del ntdll sintetizado, no se cablea.  En cero el hilo
     * entra directo en su rutina y, si esa rutina RETORNA, salta a lo que
     * haya debajo del tope de su pila — que es cero. */
    uint32_t thread_start_rva;
    void *cont_regs;
    int   continue_requested;
    /* LOS REGISTROS DE UN HILO (NtGetContextThread/NtSetContextThread) · solo la caja puede leer y escribir un TCB: lo da como callback.
     * `regs` es un dave_exc_regs_t (except.h).  Devuelve 0 si pudo; -1 si el hilo no existe o no se puede tocar (esta esperando). */
    int  (*thr_regs)(void *user, uint64_t tid, int write, void *regs);
    void *thr_regs_user;
    /* Los registros de depuracion de cada hilo · VIRTUALES: GetThreadContext los devuelve como el programa los dejo (en cero si nunca
     * los toco: un DR distinto de cero es lo que busca la deteccion de breakpoints por hardware) y no ponen ningun breakpoint real. */
    struct { uint32_t tid; uint64_t dr[6]; } dbgregs[16];

    /* Un APC LISTO PARA ENTREGAR · lo deja la espera alertable o NtTestAlert,
     * y lo consume la caja reescribiendo los registros del hilo.  Es el mismo
     * camino que NtContinue y por el mismo motivo: entregar un APC no es
     * volver de una syscall, es SALTAR a otro sitio. */
    dave_apc_t pending_apc;
    int   apc_pending;

    /* Llamadas que nombraban OTRO proceso · la inyeccion clasica es
     * NtAllocateVirtualMemory + NtWriteVirtualMemory + NtCreateThreadEx sobre
     * un proceso ajeno.  daVE no tiene modelo de procesos todavia, asi que
     * devuelve NOT_IMPLEMENTED y lo cuenta.  Decir que si sin escribir nada
     * haria que el analisis reporte una inyeccion que nunca ocurrio. */
    uint32_t n_cross_process;

    /* NtFlushInstructionCache · un binario que la invoca acaba de escribir
     * codigo que va a ejecutar.  Es la misma señal que W→X, por otro camino. */
    uint32_t n_icache_flush;

    /* Veces que el respaldo real rechazo una direccion que el modelo de VADs
     * daba por libre · mide cuanto se separan las dos contabilidades. */
    uint32_t n_vm_backend_refused;

    /* SECCIONES · dos numeros que describen la forma de la muestra.
     *
     * `n_sec_multiview` cuenta las veces que una seccion paso a tener DOS
     * vistas vivas a la vez.  Es el paso que distingue «uso memoria
     * compartida» de «tengo dos ventanas al mismo sitio», que es la forma de
     * una inyeccion.  `n_sec_image` cuenta las SEC_IMAGE, que daVE acepta
     * pero todavia no construye como imagen — contarlas es lo que impide que
     * eso se lea despues como «nadie las pide». */
    uint32_t n_sec_multiview;
    uint32_t n_sec_image;

    /* ── DEP · ProcessExecuteFlags ───────────────────────────────────────
     *
     * La VERDAD de esta caja es que NX se aplica: MEM_EXECUTE_OPTION_DISABLE.
     * Un proceso puede pedir apagarlo, y NT se lo da salvo que el flag sea
     * PERMANENT.
     *
     * Para daVE apagar DEP no es un detalle de compatibilidad: es una de las
     * cosas mas informativas que un binario puede hacer, porque lo pide justo
     * quien va a ejecutar desde una pagina de datos.  Asi que se honra —para
     * poder observar lo que hace despues— y se CUENTA. */
    uint32_t execute_flags;
    uint32_t n_dep_disabled;

    /* ── lo que daVE DICE SER ──────────────────────────────────────────────
     *
     * Estos son los valores VERDADEROS de esta caja.  La mentira, si la hay,
     * la aplica el hook F_n sobre el resultado — no se escribe aqui.  Tenerlos
     * en el contexto y no en globales es lo que permite que dos cajas mientan
     * distinto sin que una pise a la otra, que es la forma que
     * truth_get_machine(st, ...) tomo en lucAs. */
    uint64_t peb_base, teb_base;
    /* Y LOS DE 32 BITS · HITO 7.
     *
     * No son los mismos desplazados: en WoW64 un proceso tiene DOS PEB, uno
     * por ancho, y las dos direcciones son reales a la vez.  El de 32 es el
     * que `fs:[0x30]` devuelve y el que `NtQueryInformationProcess` tiene que
     * contestar cuando quien pregunta es un hilo de 32 bits — y tambien el
     * que devuelve `ProcessWow64Information` a un hilo de 64.
     *
     * Valen 0 mientras la caja no tenga un lado de 32 bits, y ese 0 es la
     * verdad: un proceso x64 nativo no tiene PEB de 32. */
    uint64_t peb32_base, teb32_base;
    /* La pila del hilo PRINCIPAL · `stack_base` es el TOPE y `stack_limit` el
     * fondo, que es al reves de lo que los nombres sugieren (convenio de NT;
     * ver peb.h).  Los pide SystemExtendedProcessInformation, y con ellos una
     * herramienta atribuye un hilo a su pila — que es la otra mitad de ver
     * una inyeccion. */
    uint64_t stack_base, stack_limit;
    uint64_t debug_port;       /* 0 · daVE no es un depurador de NT */
    uint64_t debug_object;     /* 0 · sin objeto de depuracion */
    uint32_t debug_flags;      /* bit 0 = NO heredar el depurador */
    uint32_t n_processors;
    /* LA MEMORIA FISICA que la caja presenta, en bytes · total y disponible.  Sin politica es la de la maquina (lo que mide orch:
     * orch_ram_total_bytes, y libre = total - comprometido), con politica la que ELLA declara.  Una sola fuente para
     * SystemBasicInformation, KUSER_SHARED_DATA y SystemPerformanceInformation (de donde GlobalMemoryStatusEx saca total, libre y
     * carga): decian 0 las tres, o sea «esta maquina no tiene RAM». */
    uint64_t ram_total, ram_avail;
    uint64_t boot_time_100ns, uptime_100ns;

    /* ── LA RESOLUCION DEL RELOJ QUE EL PROGRAMA PIDIO ───────────────────
     *
     * `timer_res_set` es la peticion VIVA del proceso y `timer_res` su valor.
     * Son dos campos y no uno porque «no pidio nada» y «pidio la resolucion
     * por omision» son estados distintos: el segundo se retira con exito y el
     * primero con `TIMER_RESOLUTION_NOT_SET`.
     *
     * `n_timer_res_req` es SEÑAL: pedir un reloj fino es de las primeras
     * cosas que hace un programa que va a medir tiempos, o sea uno que va a
     * intentar detectar que lo estan observando. */
    uint32_t timer_res, timer_res_set, n_timer_res_req;

    /* ── EL PARK · UNA ESPERA QUE DE VERDAD ESPERA ───────────────────────
     *
     * Hasta aqui una espera que no se podia satisfacer devolvia
     * `STATUS_PENDING` al programa, y eso es una MENTIRA con forma de codigo
     * de retorno: el programa sigue como si el objeto se hubiera señalado, y
     * lo que venga despues mide sobre un objeto que nadie solto.  El oraculo
     * lo dice en sync.c:222 («WaitForSingleObject 103»).
     *
     * Ahora el modelo deja DICHO en que esta esperando y quien, y la caja
     * PARKEA el hilo de verdad (guarda su reply cap y no lo contesta).
     * Despues de cada syscall se vuelven a mirar los parks: el que se pueda
     * satisfacer se despierta con el estado que le toca.
     *
     * El modelo no toca hilos ni caps — solo describe.  Quien sabe parar un
     * TCB es la caja, igual que con las paginas. */
    struct {
        int      active;       /* 1 = la ultima syscall pidio parkear */
        int      n;            /* cuantos objetos */
        int      wait_all;     /* WaitAll contra WaitAny */
        int      has_deadline; /* 0 = espera INFINITA */
        uint64_t deadline;     /* en uptime_100ns */
        uint64_t obj_ids[64];   /* DAVE_NT_WAIT_MAX · object.h no entra aqui */
        uint16_t nt_id;        /* para la procedencia al despertar */
    } park_req;
    /* ── CUANTO PIDIO DORMIR · es una señal, no telemetria de adorno ─────
     *
     * Una muestra que pide diez minutos de sueño antes de hacer nada esta
     * intentando sobrevivir al analisis, y eso se cuenta aparte del numero de
     * llamadas: mil sueños de un milisegundo y uno de diez minutos son la
     * misma cifra de llamadas y dos comportamientos distintos. */
    uint32_t n_sleeps;
    uint64_t slept_100ns;
    uint64_t qpc, qpc_step, qpc_freq;

    /* Clases de informacion que se pidieron y daVE no modela · se dicen con
     * INVALID_INFO_CLASS y se cuentan.  Devolver ceros con pinta de dato seria
     * el stub silencioso mas caro de todos: el binario tomaria decisiones
     * sobre una maquina que no existe. */
    /* `OtherOperationCount` de `ProcessIoCounters` · las operaciones de E/S
     * que NO son leer ni escribir: abrir, consultar, renombrar, enumerar.
     *
     * Se cuenta aqui y no en el almacen de archivos porque muchas de ellas no
     * llegan a tocar un archivo (una consulta sobre un handle invalido es una
     * operacion igual).  Y un cero ahi es una huella: ningun proceso real
     * tiene cero operaciones «otras». */
    uint64_t n_io_other;
    /* Las aperturas de archivo que FALLARON y el ultimo estado · cuando una muestra no hace lo que se espera, saber que NtCreateFile/NtOpenFile le contesto
     * es lo primero que hace falta, y sin esto habia que deducirlo del almacen vacio.  El estado es el de la ULTIMA que fallo, con la ruta canonica. */
    uint32_t n_open_failed;
    uint32_t last_open_status;
    char     last_open_path[96];
    /* ── «CUANTAS» NO ALCANZA · HACE FALTA «CUALES» ──────────────────────
     *
     * `n_info_unmodeled` cuenta las clases de informacion que daVE recibe y
     * no modela.  Es la mitad honesta de «cero stubs silenciosos»: la llamada
     * se rechaza y se cuenta en vez de inventar una respuesta.
     *
     * Pero el numero solo no sirve para trabajar.  Una corrida del oraculo
     * daba 562, y averiguar QUE clases eran esas 562 obligaba a deducirlo
     * desde las aserciones rojas — o sea, desde el efecto y no desde la causa.
     *
     * Asi que se lleva ademas un HISTOGRAMA de las distintas: quien pregunto
     * (el nombre de la Nt*), por que clase, y cuantas veces.  La tabla es
     * chica a proposito; lo que no entra se cuenta aparte en
     * `n_unmodeled_over`, porque un histograma que se llena en silencio es
     * otro stub silencioso con mas pasos. */
    struct { const char *who; uint32_t cls; uint32_t n; } unmodeled[64];
    uint32_t n_unmodeled_kinds;    /* cuantas ranuras del histograma se usan */
    uint32_t n_unmodeled_over;     /* distintas que no entraron */
    uint32_t n_info_unmodeled;
    /* ThreadHideFromDebugger · pedirlo ES la señal, aunque no haya nada que
     * ocultar. */
    uint32_t n_hide_from_debugger;

    /* LOS HILOS QUE IMPERSONAN · NtSetInformationThread(ThreadImpersonationToken) los anota y NtOpenThreadToken los consulta: un hilo
     * que no impersona NO tiene token propio (STATUS_NO_TOKEN), que es lo primero que un programa prueba antes de caer al del proceso.
     * Contestar siempre con un token era un delator.  `level` es el SECURITY_IMPERSONATION_LEVEL del token asignado. */
    struct { uint32_t tid, level; } imp[16];
    /* NtSystemDebugControl · «¿hay un depurador de KERNEL en esta maquina?».
     * La respuesta de daVE es que no, y es la verdad; la PREGUNTA es lo que
     * se cuenta.  Un binario normal no la hace nunca. */
    uint32_t n_dbg_probes;

    /* Archivos · dave/fs/store.c.  Compartido entre cajas como el almacen de
     * objetos: un archivo existe PARA LA MAQUINA, y que dos procesos vean el
     * mismo es justo lo que hace observable a un ransomware. */
    struct dave_fs *fs;

    /* Registro · dave/reg/store.c.  Compartido por el mismo motivo: una clave
     * de arranque automatico existe PARA LA MAQUINA, y que una segunda caja
     * vea la persistencia que dejo la primera es justo lo que hay que poder
     * observar. */
    struct dave_reg *reg;

    /* Ventanas · dave/nt/win.c.  POR CAJA y no de la maquina: una ventana
     * pertenece a su proceso, igual que un hilo. */
    struct dave_win *win;
    /* Donde vive el bitmap de la ventana en la memoria del cliente · daVE lo
     * devuelve como "HDC" desde BeginPaint.  Ver win.h: es una divergencia
     * anotada, y es lo minimo para que «pintar» signifique algo. */
    uint64_t wnd_bitmap;
    uint32_t n_endpaint_unbalanced;

    /* ── EL ANCHO DEL QUE LLAMA · HITO 7 ──────────────────────────────────
     *
     * `is32` vale 1 cuando quien esta del otro lado es un hilo de 32 bits.
     * NO es una propiedad del binario: es de la LLAMADA, porque en WoW64 un
     * mismo proceso tiene hilos de los dos anchos y cada llamada llega con el
     * suyo.
     *
     * Hace falta porque hay estructuras de salida cuyo TAMAÑO depende del
     * ancho del llamador, y la peor es `IO_STATUS_BLOCK`:
     *
     *     32 bits: { NTSTATUS Status; ULONG     Information; }   ·  8 bytes
     *     64 bits: { union{NTSTATUS;PVOID}; ULONG_PTR Information; } · 16
     *
     * Escribir el de 64 en el hueco de 8 que reservo un PE32 no falla: pisa
     * ocho bytes de SU pila —variables locales, o la direccion de retorno— y
     * ademas deja `Information` en el sitio equivocado.  El programa lee cero
     * bytes transferidos de una escritura que si ocurrio, y se corrompe mas
     * tarde y en otro lado.
     *
     * Es la misma familia que este arbol viene pagando: UN CAMPO CON DOS
     * SIGNIFICADOS.  La diferencia es que aca los dos significados son
     * correctos — depende de quien pregunta. */
    uint8_t  is32;
} dave_io_ctx_t;

/* Registra las implementaciones en la tabla Nt*.  Devuelve cuantas registro.
 * Se buscan POR NOMBRE: el ID interno es el indice de la tabla y cambia si
 * alguien inserta una entrada, asi que cablearlo seria fijar un numero que no
 * es estable. */
int dave_io_register(void);

/* Registra NtTerminateProcess · dave/nt/proc.c.  Aparte de dave_io_register
 * porque son familias distintas, y el numero que devuelve cada una es lo que
 * hace que la cobertura no se declare a mano. */
int dave_proc_register(void);

/* Registra las Nt* de sincronizacion · dave/nt/sync.c. */
int dave_sync_register(void);

/* Registra las Nt* de memoria virtual · dave/nt/vmem.c. */
int dave_vmem_register(void);

/* ── el espacio de nombres · dave/nt/om.c ────────────────────────────────
 *
 * `dave_om_create` y `dave_om_open` son el UNICO camino por el que un
 * OBJECT_ATTRIBUTES se convierte en un objeto.  La escalera de validacion
 * —doce pasos, en orden— esta en om.c y ahi esta el porque de cada uno.
 *
 * Que sean uno y no catorce no es economia de lineas: catorce lectores del
 * mismo formato tenian catorce ideas parciales de la regla, y el conjunto
 * fallaba ~2100 aserciones del oraculo, la mayoria sobre tipos que daVE SI
 * implementaba. */
struct dave_nt_obj;
/* El UNICO escritor de IO_STATUS_BLOCK · el ancho sale de `c->is32`.
 * Devuelve 0, o -1 si la memoria del cliente no se dejo escribir. */
int dave_nt_iosb_write(dave_io_ctx_t *c, uint64_t iosb, uint32_t status,
                       uint64_t information);

uint32_t dave_om_create(dave_io_ctx_t *c, const uint64_t *args,
                        dave_obj_type_t type, const char *ntname,
                        struct dave_nt_obj **out_obj);
/* Igual, pero exigiendo nombre · los objetos del espacio de nombres de
 * ARCHIVOS no pueden ser anonimos.  Ver om.c. */
uint32_t dave_om_create_ex(dave_io_ctx_t *c, const uint64_t *args,
                           dave_obj_type_t type, const char *ntname,
                           int need_name, struct dave_nt_obj **out_obj);
uint32_t dave_om_open(dave_io_ctx_t *c, const uint64_t *args,
                      dave_obj_type_t type, struct dave_nt_obj **out_obj);
int dave_om_register(void);

/* Registra las Nt*Query*Information · dave/nt/info.c.  Es la superficie que
 * la cadena de deception del Hito 5 transforma. */
int dave_info_register(void);

/* Registra las Nt* de archivos · dave/nt/file.c. */
int dave_file_register(void);

/* El tope de una seccion · el respaldo real son paginas de verdad, asi que
 * esto acota lo que una muestra puede pedir de un tirón.  4 MiB alcanza para
 * todo lo que la suite de conformidad hace y deja el presupuesto de la caja
 * (DAVE_BOX_MAX_PAGES) con margen. */
#define DAVE_SECTION_MAX_BYTES  (4u * 1024u * 1024u)

/* Registra las Nt* de secciones · dave/nt/section.c. */
int dave_section_register(void);

/* Registra las Nt* del registro · dave/nt/reg.c. */
int dave_reg_register(void);

/* Registra las Nt* de hilos · dave/nt/thread.c. */
int dave_thread_register(void);

/* Crea el objeto del HILO PRINCIPAL · ver el comentario en thread.c.  Sin el,
 * NtCurrentThread no resuelve a nada. */
int dave_thread_register_main(dave_io_ctx_t *c, uint64_t entry, uint64_t stack);

/* Registra NtQueryObject · dave/nt/object.c. */
int dave_object_register(void);

/* Registra las Nt* de ventanas · dave/nt/win.c. */
int dave_win_register(void);

/* Registra NtContinue y NtRaiseException · dave/nt/except.c. */
int dave_except_register(void);

/* Lo que pasa cuando un hilo muere · en UN solo sitio, porque se llega por
 * dos caminos (NtTerminateThread y el hilo acabandose).  Arrastra los mutants
 * a ABANDONADO y devuelve la pila. */
struct dave_nt_obj;
uint32_t dave_thread_died(dave_io_ctx_t *c, struct dave_nt_obj *o, uint32_t status);

/* El proceso muere · sus hilos mueren con el.  La llama el teardown de la
 * caja, que es el unico sitio por donde pasa toda la destruccion. */
int dave_threads_reap_process(dave_io_ctx_t *c);

/* Crea un objeto CON NOMBRE y le ata un handle · `args` en el layout de
 * NtCreate* (handle-out, access, OBJECT_ATTRIBUTES).  Vive en sync.c y la usan
 * tambien las secciones: dos copias se separarian justo donde importa. */
/* MEM_EXECUTE_OPTION_* · um/winnt.h. */
#define DAVE_MEM_EXECUTE_OPTION_DISABLE    0x01u
#define DAVE_MEM_EXECUTE_OPTION_ENABLE     0x02u
#define DAVE_MEM_EXECUTE_OPTION_PERMANENT  0x08u

/* La proteccion que se le pide al RESPALDO para un rango que el modelo
 * registra como `page_protect`.
 *
 * NO es lo mismo que lo que el modelo guarda, y esa diferencia es el punto:
 * `NtQueryVirtualMemory` tiene que seguir diciendo PAGE_READWRITE aunque la
 * pagina este puesta ejecutable, porque lo que el programa pidio y lo que la
 * politica del proceso permite son DOS HECHOS.  Fundirlos rompe la asercion
 * de info.c:2868, que comprueba exactamente eso despues de apagar DEP. */
uint32_t dave_nt_backend_prot(const dave_io_ctx_t *c, uint32_t page_protect);

/* Escribe una UNICODE_STRING SEGUIDA DE SU TEXTO en el buffer del cliente ·
 * es el formato de ProcessImageFileName, MemoryMappedFilenameInformation y
 * media docena mas.  `Buffer` apunta DENTRO del buffer del cliente, justo
 * detras de la estructura, asi que el puntero depende de la direccion que
 * paso el cliente y no puede calcularse antes.
 *
 * `lenw` es el ancho de ReturnLength · 4 para las Nt*Query*Information
 * (PULONG), 8 para NtQueryVirtualMemory (SIZE_T*).  UNA implementacion para
 * los dos: dos copias del mismo formato se separan, y aqui separarse
 * significa que `Buffer` apunte a otro sitio.
 *
 * Si no cabe devuelve `short_status` y NO escribe nada de la estructura. */
uint32_t dave_nt_put_unicode_string(dave_io_ctx_t *c, uint64_t buf,
                                    uint64_t buflen, uint64_t retlen_ptr,
                                    const char *ascii, int lenw);
/* Igual, con el largo EXPLICITO · un nombre NT puede llevar un NUL en medio,
 * y la version de arriba lo tomaria por el final.  Ver object.h. */
/* `NtCreateFile` sobre un DISPOSITIVO · ver el comentario en om.c.  Devuelve
 * DAVE_OM_NOT_DEVICE si el nombre no cae en uno. */
#define DAVE_OM_NOT_DEVICE  0xFFFFFFFFu
uint32_t dave_om_open_device(dave_io_ctx_t *c, const uint64_t *args);

/* `MEM_ADDRESS_REQUIREMENTS` dentro de un `MEM_EXTENDED_PARAMETER` · valida y
 * devuelve la ventana pedida (cero = sin limite por ese lado).  Ver el
 * comentario en section.c. */
/* Reevaluar un park · la caja se lo pregunta al modelo despues de cada
 * syscall.  Devuelve 1 si la espera ya se puede satisfacer, y deja en `*out`
 * el estado con el que hay que despertar al hilo.  Vive en dave/nt/sync.c.
 *
 * `tid` es el del hilo PARKEADO, no el que corre: un mutex se le entrega a
 * quien lo espera, no a quien lo solto. */
/* ── EL MODO DE UN HANDLE DE ARCHIVO · el subconjunto de `CreateOptions`
 * que NT GUARDA y devuelve en `FileModeInformation`.
 *
 * Vive aqui y no en file.c porque los dispositivos se abren por el gestor de
 * objetos y tienen el mismo modo: dos copias de la mascara se separan el dia
 * que una aprenda un bit nuevo, y entonces `\??\PIPE\` y `C:\x` contestarian
 * modos distintos a la misma pregunta. */
#define DAVE_FILE_MODE_MASK   0x0000003Eu
/* Los dos que hacen SINCRONO a un handle · ALERT y NONALERT. */
#define DAVE_FILE_MODE_SYNC   0x00000030u

/* ── LA FINALIZACION DE UNA E/S · el evento y la APC ────────────────────
 *
 * `NtReadFile` y `NtWriteFile` reciben, ademas del IOSB, DOS formas de avisar
 * que la operacion termino: un EVENTO que se señala y una APC que se encola.
 * Las dos son opcionales y las dos son la forma normal de hacer E/S
 * superpuesta, asi que ignorarlas es el stub silencioso exacto — el programa
 * espera un evento que nadie señala o una APC que nadie encola, y el cuelgue
 * aparece lejisimos de aqui.
 *
 * Sale aparte porque la lectura y la escritura tienen que hacer LO MISMO: dos
 * copias se separan, y la que se separe es la que nadie ejercita.
 *
 * `args` es el marco de `NtReadFile`/`NtWriteFile` (Handle, Event, ApcRoutine,
 * ApcContext, IoStatusBlock, …), que es el mismo en las dos. */
void dave_nt_io_complete(dave_io_ctx_t *c, const uint64_t *args);
void dave_nt_io_complete_ex(dave_io_ctx_t *c, const uint64_t *args, int with_apc);
void dave_nt_io_event_reset(dave_io_ctx_t *c, uint64_t event_handle);
/* Y la mitad que se mira ANTES · un aviso que no se va a poder dar cancela la
 * E/S en vez de dejarla ocurrir sin avisar. */
uint32_t dave_nt_io_notify_check(dave_io_ctx_t *c, const uint64_t *args);

int dave_nt_park_ready(dave_io_ctx_t *c, uint64_t tid, int n, int wait_all,
                       const uint64_t *obj_ids, uint16_t nt_id, uint32_t *out);

uint32_t dave_nt_addr_req(dave_io_ctx_t *c, uint64_t ext, uint32_t count,
                          uint64_t *out_lo, uint64_t *out_hi, uint64_t *out_align);

/* Cuenta una clase NO MODELADA · incrementa el total y anota el par
 * (quien, clase) en el histograma.  Se llama SIEMPRE en vez de tocar
 * `n_info_unmodeled` a mano: un sitio que solo incremente el total deja el
 * histograma mintiendo por omision. */
void dave_nt_unmodeled(dave_io_ctx_t *c, const char *who, uint32_t cls);

uint32_t dave_nt_put_unicode_string_n(dave_io_ctx_t *c, uint64_t buf,
                                      uint64_t buflen, uint64_t retlen_ptr,
                                      const char *ascii, uint32_t nch, int lenw);

/* Arma una ruta con prefijo · sin snprintf, que no hay libc aqui. */
/* ── EL PREFIJO DEL VOLUMEN · UNA SOLA VEZ ────────────────────────────────
 *
 * El nombre de un objeto FILE en NT es su ruta de DISPOSITIVO, no la de Win32.
 * Lo piden `NtQueryObject(ObjectNameInformation)` y
 * `NtQueryInformationProcess(ProcessImageFileName)`, y los dos tienen que dar
 * el MISMO volumen: dos sitios que lo inventen por su cuenta darian dos rutas
 * de dispositivo para la misma maquina, y un analista que las cruce concluiria
 * que hay dos volumenes. */
#define DAVE_NT_DEVICE_PREFIX   "\\Device\\HarddiskVolume1\\"
#define DAVE_NT_WIN32_PREFIX    "C:\\sotOs\\"
/* La ruta de la imagen de la caja, en UN solo sitio (antes se armaba en cuatro, y cuatro copias de un nombre son cuatro maquinas
 * posibles): Win32 «C:\\dir\\nombre» o NT «\\Device\\HarddiskVolume1\\dir\\nombre».  La de un MODULO que no es la imagen
 * (ntdll, las DLL) va en System32. */
void dave_nt_image_path(const dave_io_ctx_t *c, int nt_space, char *out, size_t cap);
void dave_nt_module_path(const dave_io_ctx_t *c, const char *name, int nt_space, char *out, size_t cap);

void dave_nt_path_join(char *out, size_t cap, const char *pfx, const char *name);

struct dave_nt_obj;
uint32_t dave_nt_create_named(dave_io_ctx_t *c, const uint64_t *args,
                              dave_obj_type_t type, const char *ntname,
                              struct dave_nt_obj **out_obj);

/* ── EL HANDLE DE PROCESO · una sola definicion ──────────────────────────
 *
 * `NtCurrentProcess()` es (HANDLE)-1.  CERO NO ES EL PROCESO ACTUAL: es un
 * handle invalido, y NT contesta STATUS_INVALID_HANDLE.
 *
 * daVE aceptaba el 0 como «yo» en dos sitios, cada uno con su propia copia de
 * la constante.  Era permisividad, no un atajo util —los binarios reales pasan
 * -1— y tenia dos costes: divergia de Windows donde el oraculo lo mide
 * (info.c espera INVALID_HANDLE), y dejaba que un error de calculo que produce
 * un 0 pasara por una llamada legitima sobre el proceso propio, que es
 * exactamente el error que uno quiere ver.
 *
 * Devuelve: 1 = es el proceso propio · 0 = es OTRO proceso · -1 = invalido. */
#define DAVE_CURRENT_PROCESS ((uint64_t)0xFFFFFFFFFFFFFFFFull)
/* Y el hilo actual es -2, no -1 · confundirlos hace que una operacion sobre
 * «este hilo» caiga sobre «este proceso», que a veces funciona y por eso es
 * peor. */
#define DAVE_CURRENT_THREAD  ((uint64_t)0xFFFFFFFFFFFFFFFEull)

/* ── LOS PSEUDO-HANDLES NO ESTAN EN LA TABLA ─────────────────────────────
 *
 * `GetCurrentProcess()` y `GetCurrentThread()` no devuelven un handle: son
 * dos constantes que el nucleo reconoce.  No hay entrada, no hay generacion y
 * no hay acceso que comprobar — y por eso cualquier camino que empiece con
 * `dave_ht_lookup` los rechaza con INVALID_HANDLE.
 *
 * Es un rechazo que no se parece a un error de diseño: la llamada es
 * legitima, el handle es valido, y lo que falta es reconocerlo.  El oraculo
 * los usa sin pensar —`NtQueryObject(GetCurrentProcess(), …)` es una linea
 * normal— y un binario de verdad tambien.
 *
 * Devuelve el TIPO del objeto al que apuntan, o DAVE_OBJ_NONE si el handle no
 * es un pseudo-handle.  Se pregunta ANTES de mirar la tabla, en los caminos
 * que puedan recibirlos. */
static inline dave_obj_type_t dave_nt_pseudo_type(uint64_t h)
{
    if (h == DAVE_CURRENT_PROCESS) return DAVE_OBJ_PROCESS;
    if (h == DAVE_CURRENT_THREAD)  return DAVE_OBJ_THREAD;
    return DAVE_OBJ_NONE;
}
int dave_nt_process_self(dave_io_ctx_t *c, uint64_t h);

/* El VAD que le toca a `who` · el del hijo (2) es el suyo, no el del padre.
 * `who` sale de dave_nt_process_self: 1 = yo, 2 = hijo, 0 = ajeno. */
static inline struct dave_vm *dave_nt_vm_of(dave_io_ctx_t *c, int who)
{
    return (who == 2 && c->child_vm) ? c->child_vm : c->vm;
}

/* La MEMORIA que le toca a `who` · la del hijo es su buffer propio.  La del
 * padre es el vspace de la caja. */
static inline const dave_nt_mem_t *dave_nt_mem_of(dave_io_ctx_t *c, int who)
{
    return (who == 2 && c->child_mem_base) ? &c->child_mem : &c->mem;
}

/* Arma el respaldo del hijo (un buffer, no el vspace) · la llama la caja. */
void dave_io_child_mem_setup(dave_io_ctx_t *c, uint8_t *base, size_t size);
/* Vuelve el vspace del hijo a cero · la llama NtCreateUserProcess. */
void dave_io_child_reset(dave_io_ctx_t *c);

/* Lee el nombre de un OBJECT_ATTRIBUTES · layout verificado contra
 * um/winternl.h.  Vive en sync.c y lo usan tambien los archivos: DOS lectores
 * del mismo formato se separan en cuanto alguien arregle uno. */
int dave_nt_read_oa_name(dave_io_ctx_t *c, uint64_t oa, char *out, size_t cap);

/* La escritura cuando el handle es un ARCHIVO · la llama NtWriteFile. */
struct dave_handle_entry;
uint32_t dave_file_write(dave_io_ctx_t *c, const dave_handle_entry_t *e,
                         const uint64_t *args);

/* Abre un handle a la consola con `access`.  Es lo que el cargador hace antes
 * de darle el control al binario, en lugar del NtCreateFile sobre
 * \Device\ConDrv que hara el Hito 2. */
uint32_t dave_io_console_open(dave_io_ctx_t *c, dave_access_t access,
                              dave_handle_t *out);

#endif /* DAVE_IO_H */
