/*
 * daVE · cadena de deception · API publica
 *
 * Una politica es una composicion de FUNTORES por categoria.  El despachador
 * de nt_table.c ya llama al hook en cada Nt*; esto es lo que decide que hace
 * ese hook.
 *
 * F_0 ES IDENTIDAD, Y ESO ES UNA GARANTIA, NO UN DETALLE
 *
 * Una politica sin funtores tiene que ser EXACTAMENTE transparente: mismo
 * status, mismo `out`, ningun efecto. Eso es lo que permite que la cadena
 * exista desde el dia uno sin cambiar el comportamiento — y por lo tanto que
 * el Hito 5 sea "escribir politicas" y no "instrumentar 103 funciones".
 *
 * Es una propiedad, no una intencion, y el test la ataca.
 *
 * POR QUE POR CATEGORIA Y NO POR FUNCION
 *
 * Una politica dice «mentir sobre timing» y afecta a todas las Nt* de esa
 * categoria. Enumerarlas una por una seria garantizar que la proxima que se
 * agregue quede afuera EN SILENCIO — el defecto que este arbol viene pagando
 * en todas sus formas. La categoria vive en la tabla (dave_nt_entry_t.hook),
 * asi que agregar una Nt* la mete sola en las politicas que ya existen.
 *
 * LO QUE UNA POLITICA MIENTE, QUEDA REGISTRADO
 *
 * Cada aplicacion se cuenta por categoria. Una deception que no se puede
 * auditar es indistinguible de un bug: cuando el grafo de procedencia muestre
 * que una muestra tomo la rama de evasion, hay que poder decir QUE se le
 * mostro para que la tomara.
 */
#ifndef DAVE_POLICY_H
#define DAVE_POLICY_H

#include <stdint.h>
#include "../nt_table.h"

/* Contexto de una aplicacion · lo que el funtor necesita para decidir. */
typedef struct {
    dave_hook_cat_t  cat;
    uint16_t         id;        /* ID interno de la Nt* */
    const char      *name;
    const uint64_t  *args;      /* puede ser NULL */
    uint8_t          argc;
    /* La CAJA que pregunto (dave_io_ctx_t *) · es lo que permite a un funtor
     * reescribir el buffer donde la Nt* dejo su respuesta.  Sin esto solo se
     * puede tocar el valor de retorno, y casi ninguna consulta contesta por
     * ahi — o sea que la cadena transformaria algo que el binario no lee. */
    void            *box;
    /* Lo pone la capa, no el funtor: una escritura en el buffer del cliente
     * ES una mutacion, y la auditoria («que mintio esta politica») no puede
     * depender de que cada funtor se acuerde de declararlo.  dave_policy_apply
     * lo apunta a una variable suya y lo lee al terminar. */
    int             *wrote;
} dave_deception_ctx_t;

/* Un funtor F_n · recibe el resultado y puede transformarlo.
 *
 * Devolver el `status` que recibio y no tocar `out` es la identidad. */
typedef uint32_t (*dave_functor_t)(void *user, const dave_deception_ctx_t *ctx,
                                   uint32_t status, uint64_t *out);

#define DAVE_POLICY_MAX_PER_CAT 4

typedef struct {
    dave_functor_t fn;
    void          *user;
    const char    *name;        /* para la auditoria · QUE mintio */
} dave_functor_slot_t;

typedef struct {
    const char          *name;
    dave_functor_slot_t  f[DAVE_HOOK_MAX][DAVE_POLICY_MAX_PER_CAT];
    uint8_t              n[DAVE_HOOK_MAX];
    /* Cuantas veces se APLICO cada categoria · la auditoria de la mentira. */
    uint32_t             applied[DAVE_HOOK_MAX];
    /* Cuantas veces un funtor CAMBIO algo · distinto de "se aplico":
     * un funtor puede correr y decidir no mentir en ese caso concreto. */
    uint32_t             mutated[DAVE_HOOK_MAX];
    uint32_t             overflow;   /* funtores rechazados por falta de lugar */
    /* Los procesadores que la politica PRESENTA · 0 = la verdad de la caja.  Es UN numero para todas las puertas (PEB, pagina
     * compartida, entorno, SystemBasicInformation y su mascara, afinidad del hilo, SMBIOS): la limpia reescribia solo
     * SystemBasicInformation a 8 y las otras seguian diciendo 1, que es justo lo que cruza una muestra. */
    uint32_t             ncpu;
    /* La memoria fisica que presenta, en bytes · 0 = la verdad de la maquina.  Mismo criterio que `ncpu`. */
    uint64_t             ram_bytes;
} dave_policy_t;

/* Politica identidad · sin funtores.  Aplicarla NO cambia nada. */
void dave_policy_init(dave_policy_t *p, const char *name);

/* Agrega un funtor a una categoria.  Devuelve 0 si no habia lugar — y lo
 * CUENTA en `overflow`: una politica que silenciosamente no instala un funtor
 * miente sobre lo que miente, que es la peor clase de bug en este subsistema. */
int dave_policy_add(dave_policy_t *p, dave_hook_cat_t cat,
                    dave_functor_t fn, void *user, const char *name);

/* Aplica la cadena de `cat` en orden de insercion.  Con cero funtores es la
 * identidad exacta. */
uint32_t dave_policy_apply(dave_policy_t *p, const dave_deception_ctx_t *ctx,
                           uint32_t status, uint64_t *out);

/* Instala `p` como el hook del despachador de nt_table. */
void dave_policy_install(dave_policy_t *p);

/* ── politicas incorporadas ────────────────────────────────────────────────
 *
 * Las dos que el Hito 5 pide.  Son composiciones de funtores, no un modo
 * especial: se pueden extender con dave_policy_add como cualquier otra. */

/* «Sandbox limpio» · el sistema se ve como una maquina normal de usuario.
 * PEB.BeingDebugged = 0, NtGlobalFlag = 0, sin puerto de depuracion, sin
 * artefactos de VM en la informacion de sistema. */
void dave_policy_clean_sandbox(dave_policy_t *p);

/* «Honey environment» · el sistema se ve como la maquina de un analista, con
 * Wireshark instalado y artefactos de VM presentes.  Sirve para OBSERVAR la
 * rama de evasion, que es informacion que la politica limpia no da. */
void dave_policy_honey(dave_policy_t *p);

/* ── clases de informacion que las politicas miran ─────────────────────────
 * PROCESSINFOCLASS · los que usa un binario para saber si lo depuran. */
#define DAVE_PROCESS_DEBUG_PORT            7
#define DAVE_PROCESS_DEBUG_OBJECT_HANDLE  30
#define DAVE_PROCESS_DEBUG_FLAGS          31

/* ── valores del PEB que la politica decide ────────────────────────────────
 *
 * `BeingDebugged` y `NtGlobalFlag` se leen DIRECTAMENTE de la memoria del
 * PEB (`gs:[0x60]` → offset 2 y 0xBC), no por syscall.  Por eso la politica
 * no los puede transformar como un resultado de Nt*: tiene que decidirlos
 * ANTES de que el PEB se escriba, y el escritor del PEB los toma de aca.
 *
 * sandbox-limpio:  BeingDebugged=0, NtGlobalFlag=0 (proceso normal).
 * honey-environment:  BeingDebugged=1, NtGlobalFlag=0x70 (depurado). */
/* Los procesadores que presenta `p` (0 si no miente sobre eso) · la caja los fija ANTES de escribir el PEB. */
uint32_t dave_policy_n_processors(const dave_policy_t *p);
/* ¿La politica presenta un ESCRITORIO (el funtor «maquina-normal»)? · entonces la lista de procesos lleva los de un Windows 11 con
 * sesion abierta (desktop_procs.h) delante del propio.  Por el funtor, como dave_policy_peb_values: la analista no los trae. */
int dave_policy_desktop(const dave_policy_t *p);
/* La memoria fisica que presenta `p` en bytes (0 si no miente sobre eso). */
uint64_t dave_policy_ram_bytes(const dave_policy_t *p);

void dave_policy_peb_values(dave_policy_t *p,
                            uint8_t *being_debugged, uint32_t *nt_global_flag);

/* ── DE UNA SELECCION DE FEATURES A UNA POLITICA ───────────────────────────
 *
 * El registro de features (nombre, categoria, que miente) es metadata pura y
 * vive en features.h — lo enumera la consola del operador SIN enlazar el motor
 * NT.  Lo de aca es el binding real: enchufar el funtor de una feature a una
 * politica.  Corre del lado del box, donde los funtores existen.
 *
 * POR QUE LA CONSOLA NO LLAMA A ESTO
 *
 * La cadena se ejecuta en el dave box, no en el sotshell.  La consola arma un
 * MASK de features (un bit por fila de features.h) y ese mask viaja al box; es
 * el box quien lo convierte en una dave_policy_t con dave_policy_from_mask.
 * Asi el shell no arrastra dave/nt solo para describir un checklist. */
#include "features.h"

/* Enchufa la feature `idx` (indice de features.h) a `p`, buscando su funtor
 * por `key`.  Devuelve 0 si la agrego, o <0 si el indice no existe, no tiene
 * funtor, o no habia lugar en la categoria (dave_policy_add lo cuenta en
 * overflow). */
int  dave_policy_add_feature(dave_policy_t *p, int idx);

/* Arma `p` (init + agrega cada feature encendida en `mask`).  Con mask==0 es
 * la politica identidad — F_0 exacto. */
void dave_policy_from_mask(dave_policy_t *p, uint64_t mask);

#endif /* DAVE_POLICY_H */
