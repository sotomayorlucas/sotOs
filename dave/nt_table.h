/*
 * daVE · la tabla Nt* · superficie unica del NT Executive
 *
 * El goal pide que CADA Nt* tenga tres cosas y que no haya excepciones:
 *
 *   1. un hook slot F_n para deception (F_0 = identidad),
 *   2. emision de un evento de procedencia,
 *   3. STATUS_NOT_IMPLEMENTED + log si no esta implementada.
 *
 * «Cero stubs silenciosos» no es una aspiracion: es lo que hace que la tabla
 * sirva de mapa.  Una funcion que devuelve exito sin hacer nada es peor que
 * una que falla — el binario sigue, se corrompe mas adelante, y el analisis
 * apunta al lugar equivocado.  Es exactamente lo que costo caro en lucAs: un
 * `newfstatat` que truncaba el camino en silencio devolvia EXITO sobre otro
 * archivo.
 *
 * LOS NUMEROS DE SYSCALL NO SE INVENTAN
 *
 * El numero de una Nt* cambia entre builds de Windows: no hay un "numero de
 * NtWriteFile", hay uno por version.  Por eso la tabla se indexa por un ID
 * INTERNO estable de daVE, y la correspondencia con los numeros reales de
 * Windows 10 22H2 vive aparte, en una tabla marcada como NO VERIFICADA hasta
 * que alguien la saque de un sistema real o de un volcado de ntdll.
 *
 * La distincion importa porque hay dos caminos de entrada:
 *
 *   · nuestra ntdll.dll (mingw-w64) llama por el ID interno · siempre correcto;
 *   · un binario que hace `syscall` crudo con un numero en rax —tecnica comun
 *     en malware para saltear hooks de userland— llega por
 *     seL4_Fault_UnknownSyscall con el numero de SU build.
 *
 * El segundo camino necesita la tabla real.  Rellenarla de memoria haria que
 * daVE despachara la funcion EQUIVOCADA para una muestra que usa syscalls
 * crudas, que es justo el caso que mas importa analizar bien.
 */
#ifndef DAVE_NT_TABLE_H
#define DAVE_NT_TABLE_H

#include <stdint.h>
#include <stddef.h>

/* Estado de cada entrada · el mapa de cobertura del proyecto. */
typedef enum {
    DAVE_NT_UNSUPPORTED = 0,  /* decidido que NO se va a implementar */
    DAVE_NT_STUB        = 1,  /* declarada · devuelve NOT_IMPLEMENTED + log */
    DAVE_NT_PARTIAL     = 2,  /* implementada para un subconjunto de casos */
    DAVE_NT_IMPL        = 3,  /* implementada */
} dave_nt_status_t;

/* Categoria de deception · el eje por el que componen los funtores F_n.
 *
 * Esta en la TABLA y no en cada implementacion a proposito: una politica dice
 * "mentir sobre timing" y afecta a todas las Nt* de esa categoria sin tener
 * que enumerarlas.  Enumerarlas seria garantizar que la proxima que se agregue
 * quede afuera en silencio. */
typedef enum {
    DAVE_HOOK_NONE     = 0,  /* sin estado observable que falsear */
    DAVE_HOOK_TIMING   = 1,  /* QPC, tick count, system time */
    DAVE_HOOK_SYSINFO  = 2,  /* QuerySystemInformation, hardware */
    DAVE_HOOK_PROCINFO = 3,  /* QueryInformationProcess/Thread, PEB flags */
    DAVE_HOOK_HANDLES  = 4,  /* la tabla de handles visible */
    DAVE_HOOK_REGISTRY = 5,  /* claves y valores */
    DAVE_HOOK_FILESYS  = 6,  /* presencia y atributos de archivos */
    DAVE_HOOK_MAX      = 7,
} dave_hook_cat_t;

/* CUANTOS ARGUMENTOS PUEDE LLEVAR UNA SYSCALL.
 *
 * Doce alcanzaba para ntdll — la mas larga es NtCreateFile con once.  NO
 * alcanza para WIN32K: `NtUserCreateWindowEx` toma quince.
 *
 * El limite estaba dimensionado para UNA de las dos tablas de NT, y el
 * sintoma de quedarse corto no fue un error legible: el decodificador
 * rechazaba el marco, la llamada devolvia ACCESS_VIOLATION, y el programa
 * seguia con un HWND que era en realidad un codigo de error — o sea con un
 * valor distinto de cero, que es justo lo que parece exito. */
#define DAVE_NT_MAX_ARGS 16

typedef struct {
    uint16_t          id;        /* ID INTERNO de daVE · estable */
    const char       *name;
    uint8_t           argc;
    dave_nt_status_t  status;
    dave_hook_cat_t   hook;
    /* ── QUE DEVUELVE ─────────────────────────────────────────────────────
     *
     * Las syscalls de ntdll devuelven un NTSTATUS en rax.  Las de WIN32K NO:
     * devuelven un VALOR — un HWND, un BOOL, un HDC.  Es una diferencia real
     * entre las dos tablas de NT y no un detalle de esta implementacion.
     *
     * Poner siempre el NTSTATUS hace que `NtUserCreateWindowEx` conteste 0 en
     * el exito, que es el valor de «fallo» para el que llama — y el programa
     * se va por su rama de error DESPUES de que la ventana se creo bien.  No
     * falla nada: hace lo contrario de lo que paso. */
    uint8_t     ret_value;      /* 1 = devuelve un valor, no un NTSTATUS */
} dave_nt_entry_t;

/* NTSTATUS que esta capa devuelve por si misma. */
#define DAVE_NT_STATUS_SUCCESS          0x00000000u
#define DAVE_NT_STATUS_NOT_IMPLEMENTED  0xC0000002u
/* El nombre de Microsoft, para que el oraculo de NTSTATUS lo pueda comprobar ·
 * un alias propio se queda fuera de la verificacion, y un valor sin verificar
 * es un valor que nadie mira. */
#define DAVE_NT_STATUS_INVALID_SYSTEM_SERVICE  0xC000001Cu
#define DAVE_NT_STATUS_INVALID_SYSCALL  DAVE_NT_STATUS_INVALID_SYSTEM_SERVICE

/* La tabla · `*n` recibe la cantidad de entradas. */
const dave_nt_entry_t *dave_nt_table(size_t *n);

/* Busca por ID interno, o NULL. */
const dave_nt_entry_t *dave_nt_by_id(uint16_t id);
/* Busca por nombre, o NULL. */
const dave_nt_entry_t *dave_nt_by_name(const char *name);

/* ── el numero de syscall de un build concreto ─────────────────────────────
 *
 * Devuelve el ID interno para un numero de syscall crudo, o 0xFFFF si ese
 * numero no esta mapeado para ese build.
 *
 * Los numeros salen de un ntdll.dll REAL, extraidos por
 * tools/dave-extract-syscalls.py, y cada tabla lleva su version y su sha256 ·
 * ver dave/nt_syscalls.h.  Despachar con numeros inventados haria que una
 * muestra que evita los hooks de userland ejecute la funcion equivocada, y eso
 * no se nota: se analiza mal. */
#define DAVE_NT_ID_NONE  ((uint16_t)0xFFFF)
uint16_t dave_nt_id_from_raw_syscall(uint32_t build, uint32_t sysno);

/* Contadores · el mapa de cobertura, y la telemetria que el goal pide. */
typedef struct {
    uint32_t calls[4];          /* por dave_nt_status_t */
    uint32_t not_implemented;   /* llamadas a STUB · cada una se loguea */
    uint32_t unknown_id;        /* ID interno inexistente */
    /* TRES resultados distintos para una syscall cruda · ver nt_syscalls.h.
     * Fundirlos en "no se pudo" perderia lo unico util: si la muestra trae
     * numeros de otra version, o si pidio algo que existe y daVE no modela. */
    uint32_t unknown_build;     /* no hay tabla de numeros para ese build */
    uint32_t unmapped_raw;      /* el numero no existe en ese build */
    uint32_t unmodeled_raw;     /* existe en Windows y no esta en esta tabla */
    uint32_t bad_frame;         /* el frame no se pudo decodificar en argumentos */
} dave_nt_stats_t;

/* El ultimo nombre de Windows que se resolvio y daVE no modela · es lo que
 * convierte "una cruda sin mapeo" en una entrada de hoja de ruta.  NULL si
 * todavia no paso ninguna. */
const char *dave_nt_last_unmodeled(void);

/* Un frame que no se pudo decodificar en argumentos.  Lo cuenta quien
 * decodifica (dave/nt/frame.c) porque el contador vive con los demas: dos
 * juegos de estadisticas del mismo despacho se separan. */
void dave_nt_count_bad_frame(void);

void dave_nt_stats_reset(void);
const dave_nt_stats_t *dave_nt_stats(void);

/* Resumen de cobertura · cuantas hay en cada estado.  Es el numero que
 * responde "¿cuanto falta?" sin que nadie tenga que contarlo a mano. */
void dave_nt_coverage(size_t out[4]);

/* ── despacho ──────────────────────────────────────────────────────────────
 *
 * Un solo camino, y es el que hace cumplir las tres reglas del goal.  Tener
 * dos —uno para ntdll y otro para las syscalls crudas— seria el defecto que
 * este arbol viene pagando: dos caminos para el mismo hecho, y solo uno recibe
 * los arreglos.
 *
 * Orden de las etapas, y el orden IMPORTA:
 *
 *   1. resolver la entrada           (ID desconocido -> INVALID_SYSCALL)
 *   2. emitir el evento de ENTRADA   (antes de ejecutar · si la Nt* cuelga o
 *                                     mata al proceso, el grafo igual la vio)
 *   3. ejecutar, o NOT_IMPLEMENTED
 *   4. aplicar el hook F_n al RESULTADO
 *   5. emitir el evento de SALIDA
 *
 * El paso 2 antes del 3 no es un detalle: un grafo de procedencia que solo
 * registra lo que TERMINO pierde exactamente las llamadas que mas dicen — la
 * que colgo, la que mato al proceso, la que disparo la evasion. */
typedef uint32_t (*dave_nt_handler_t)(void *ctx, const uint64_t *args,
                                      uint64_t *out);

/* El hook F_n · recibe el resultado y puede transformarlo.  F_0 es identidad y
 * es lo que hay por defecto: la cadena existe desde el dia uno aunque no mienta
 * todavia, porque agregarla despues obliga a tocar cada Nt*. */
/* `call_ctx` es el MISMO ctx que recibio la Nt* · sin el, un funtor solo puede
 * transformar el valor de retorno, y casi ninguna Nt* de consulta devuelve su
 * respuesta por ahi: la escriben en un buffer del cliente.  Un hook que
 * transforma algo que el binario no lee es un no-op silencioso, que es
 * exactamente el defecto que esta capa existe para no tener. */
typedef uint32_t (*dave_nt_hook_t)(void *policy, void *call_ctx,
                                   dave_hook_cat_t cat,
                                   uint16_t id, uint32_t status,
                                   const uint64_t *args, uint64_t *out);

/* Evento de procedencia · `phase` 0 = entrada, 1 = salida. */
typedef void (*dave_nt_trace_t)(void *sink, int phase, uint16_t id,
                                const char *name, const uint64_t *args,
                                uint32_t status);

void dave_nt_set_hook(dave_nt_hook_t hook, void *policy);

/* ── APLICAR LA CADENA FUERA DE UNA SYSCALL ────────────────────────────────
 *
 * Hay superficie de sistema que el programa lee SIN llamar a nadie —
 * `KUSER_SHARED_DATA` es el caso grande, y el PEB el otro—, y una politica que
 * miente por la tabla `Nt*` y deja esa memoria con la verdad se CONTRADICE a
 * si misma.  La contradiccion es mas detectable que cualquiera de las dos
 * respuestas por separado: basta comparar `NtQuerySystemTime` con la pagina.
 *
 * `id` va en 0 · no es ninguna Nt*, y darle el de una haria que la auditoria
 * («que mintio esta politica») nombre una llamada que nadie hizo.  El `name`
 * dice de donde viene.
 *
 * Devuelve el `status` transformado; `out` puede venir y salir cambiado, y el
 * funtor recibe la caja en `call_ctx` para reescribir su memoria. */
uint32_t dave_nt_apply_hook(void *call_ctx, dave_hook_cat_t cat,
                            const char *name, uint32_t status, uint64_t *out);
void dave_nt_set_trace(dave_nt_trace_t trace, void *sink);

/* Registra la implementacion de una Nt* y la marca IMPL.  Devuelve 0 si el ID
 * no existe.  Pasar NULL la devuelve a STUB · sirve para las pruebas y para
 * desactivar una implementacion sin borrarla. */
int dave_nt_register(uint16_t id, dave_nt_handler_t fn);
dave_nt_handler_t dave_nt_handler_of(uint16_t id);

/* Despacha por ID interno. */
uint32_t dave_nt_dispatch(void *ctx, uint16_t id, const uint64_t *args,
                          uint64_t *out);

/* Despacha una syscall CRUDA (numero de un build concreto).  Traduce con
 * dave_nt_id_from_raw_syscall y cae en el mismo despachador. */
uint32_t dave_nt_dispatch_raw(void *ctx, uint32_t build, uint32_t sysno,
                              const uint64_t *args, uint64_t *out);

/* El rechazo de una syscall cruda · traza el MOTIVO y devuelve INVALID_SYSCALL.
 * Publica porque la usan los dos caminos de entrada (numero suelto y frame
 * completo); tenerla copiada en cada uno seria el defecto de siempre. */
uint32_t dave_nt_reject_raw(uint32_t build, uint32_t sysno,
                            const uint64_t *args);

#endif /* DAVE_NT_TABLE_H */
