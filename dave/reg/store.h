/*
 * daVE · almacen del REGISTRO · Hito 4.
 *
 * POR QUE EL REGISTRO NO ES «UN ALMACEN CLAVE-VALOR MAS»
 *
 * Para el objetivo de daVE el registro es donde vive la mitad de lo que una
 * muestra hace y no se ve en el disco:
 *
 *   · LA PERSISTENCIA.  Escribir en `…\CurrentVersion\Run` es, en un solo
 *     acto, «esto va a volver a arrancar cuando reinicien».  Es una firma tan
 *     concreta como el cifrado masivo, y mas barata de detectar — una sola
 *     arista del grafo en vez de un patron temporal.
 *   · LA DETECCION DE ENTORNO.  `SystemBiosVersion`, `Identifier` de disco,
 *     `HARDWARE\ACPI\DSDT\VBOX__`… media evasion anti-VM es leer claves.  Por
 *     eso las Nt* del registro llevan `DAVE_HOOK_REGISTRY` desde antes de que
 *     existiera este archivo: la politica tiene que poder contestar otra cosa.
 *
 * LO QUE ES Y LO QUE NO ES
 *
 * Es una tabla PLANA de rutas completas, igual que el almacen de archivos y
 * por el mismo motivo declarado: el namespace NT completo (enlaces
 * simbolicos, `\Registry\Machine` contra `HKLM`, vistas de 32 bits) es el
 * resto del Hito 4.  Las rutas se normalizan a la entrada — mayusculas
 * plegadas, barras repetidas colapsadas — porque el registro NO distingue
 * mayusculas y tratarlo como si lo hiciera hace que `\Run` y `\run` sean dos
 * claves distintas, que es exactamente el agujero por donde se esconde una
 * persistencia.
 *
 * LA IDENTIDAD ES EL id, NO LA RUTA
 *
 * Como en los archivos: una clave renombrada sigue siendo la misma, y la
 * ranura se reusa, asi que el id lleva GENERACION.  Una referencia a una
 * ranura reusada NO resuelve.
 */
#ifndef DAVE_REG_STORE_H
#define DAVE_REG_STORE_H

#include <stdint.h>
#include <stddef.h>

/* El tope de claves tiene que dejar sitio para las que CREA el programa, no solo para las sembradas · con 48 y las 41 que siembra
 * `dave_reg_seed` (dave/nt/reg.c cuenta la ultima: el adaptador de red) quedaban 7 libres, y el oraculo de Wine (reg.c) se queda
 * sin ranuras a mitad de corrida: 1015 aserciones ejecutadas de 1091 y 208 fallos en vez de 185 — un retroceso que NO es del
 * registro sino de su tamaño.  Es el mismo riesgo que ya avisa store.c:216.  64 devuelve 23 libres, mas de las 14 que habia. */
/* 96 (eran 64) · la persona es-MX siembra Control\Nls\{Language,CodePage,Locale} y ComputerName: 48 sembradas, y reg.c del
 * oraculo necesita ranuras libres para las que crea (ver arriba). */
#define DAVE_REG_MAX_KEYS    96
/* 64 valores por clave (eran 8) · kernelbase escribe la configuracion regional entera en HKCU\Control Panel\International al
 * arrancar (~40 valores: sLongDate, sDecimal, iCountry…) y desde el noveno cada NtSetValueKey devolvia INSUFFICIENT_RESOURCES
 * (medido en el eco de syscalls de whoami.exe).  Cuesta ~600 KiB en el orquestador. */
#define DAVE_REG_MAX_VALUES  64     /* por clave */
#define DAVE_REG_PATH_MAX    128
#define DAVE_REG_NAME_MAX    48
/* 128 (eran 96) · los nombres de las zonas horarias en es-MX («(UTC-06:00) Guadalajara, Ciudad de México, Monterrey», 106 bytes en
 * UTF-16) no entraban: dave/nt/tz.h y la siembra de `Time Zones` (dave_box.c).  Cuesta ~200 KiB mas en el orquestador. */
#define DAVE_REG_DATA_MAX    128

/* REG_* · um/winnt.h. */
#define DAVE_REG_NONE        0u
#define DAVE_REG_SZ          1u
#define DAVE_REG_EXPAND_SZ   2u
#define DAVE_REG_BINARY      3u
#define DAVE_REG_DWORD       4u
#define DAVE_REG_LINK        6u
#define DAVE_REG_MULTI_SZ    7u
#define DAVE_REG_QWORD      11u

/* Disposicion de NtCreateKey · lo que distingue «la cree» de «ya estaba».
 * Una muestra lo lee para saber si ya se instalo en esta maquina. */
#define DAVE_REG_CREATED_NEW_KEY      1u
#define DAVE_REG_OPENED_EXISTING_KEY  2u

typedef struct {
    int      in_use;
    char     name[DAVE_REG_NAME_MAX];   /* "" = el valor por defecto */
    uint32_t type;
    uint32_t size;
    uint8_t  data[DAVE_REG_DATA_MAX];
} dave_reg_value_t;

typedef struct {
    int      in_use;
    char     path[DAVE_REG_PATH_MAX];   /* ruta COMPLETA, normalizada */
    /* EL LARGO VA APARTE, Y NO ES REDUNDANTE.
     *
     * Un nombre de objeto de NT es una UNICODE_STRING: lleva su `Length`, y
     * puede contener un NUL — `\Software\wine\0test` es una clave DISTINTA
     * de `\Software\wine`, y `\Software\wine_test\0` distinta de
     * `\Software\wine_test`.
     *
     * Mientras la ruta fue una cadena de C, las tres colapsaban en una sola.
     * Y no fallaba: `NtOpenKey` de la segunda devolvia la PRIMERA, con exito.
     * Para un sistema cuyo producto es la visibilidad eso es un agujero con
     * intencion — una muestra le esconde una clave a daVE poniendole un NUL
     * al nombre, y daVE informa el contenido de OTRA.
     *
     * El almacen de objetos ya llevaba su `name_stored` por esta misma razon
     * (ver object.h).  Que el registro no lo llevara era el mismo hecho
     * resuelto dos veces, y una de las dos mal. */
    uint16_t path_len;
    uint32_t generation;
    uint64_t obj_id;
    /* LAPIDA · igual que dave/fs/store.h (mismo motivo, mismo nombre).
     * `NtDeleteKey` NO cierra el handle: el handle sigue resolviendo al
     * MISMO objeto (por eso `in_use` no se toca) pero cualquier operacion
     * posterior tiene que contestar STATUS_KEY_DELETED, no
     * STATUS_INVALID_HANDLE — es lo que dlls/ntdll/tests/reg.c:test_NtDeleteKey
     * mide en NUEVE aserciones seguidas.  Sin la lapida, borrar invalidaba
     * la ranura entera y la novena llamada de la cadena ya estaba operando
     * sobre nada. */
    int      deleted;
    uint32_t n_values;
    dave_reg_value_t v[DAVE_REG_MAX_VALUES];
    /* Telemetria por clave · «esta clave se leyo» es distinto de «se
     * escribio», y para las de deteccion de entorno la lectura ES el hecho. */
    uint32_t n_reads, n_writes;
    /* ── UNA CLAVE DE ENLACE · `REG_OPTION_CREATE_LINK` ──────────────────
     *
     * Un enlace de registro es una clave que, al abrirla POR NOMBRE, devuelve
     * OTRA.  No es un alias del almacen: es un objeto propio con un valor
     * —`SymbolicLinkValue`— que dice a donde apunta, y que se puede abrir
     * tal cual con `REG_OPTION_OPEN_LINK`.
     *
     * Importa para lo que daVE cuenta: un enlace es la forma de hacer que
     * `…\CurrentVersion\Run` apunte a otra parte sin tocar `Run`.  Un sistema
     * que no los modela ve la clave original vacia y dice que no hubo
     * persistencia.
     *
     * `is_link` y el destino van juntos porque son el mismo hecho · un enlace
     * sin destino es una clave que existe y no se puede abrir, que es
     * exactamente lo que NT contesta (OBJECT_NAME_NOT_FOUND) y hay que poder
     * representar. */
    uint32_t is_link;
    uint16_t link_len;
    char     link_target[DAVE_REG_PATH_MAX];
} dave_reg_key_t;

typedef struct dave_reg {
    dave_reg_key_t k[DAVE_REG_MAX_KEYS];
    uint32_t       gen[DAVE_REG_MAX_KEYS];
    uint64_t       next_obj_id;
    uint32_t       n_live, n_exhausted, n_deleted;
    /* Cuantas veces se escribio en una clave de ARRANQUE AUTOMATICO · es la
     * firma de persistencia, y se cuenta aparte de las escrituras normales
     * porque significa otra cosa. */
    uint32_t       n_persistence;
} dave_reg_t;

void dave_reg_init(dave_reg_t *r);

/* Normaliza una ruta: pliega mayusculas, colapsa barras, quita la final.
 * Devuelve el largo, o -1 si no cabe.
 *
 * Las `_n` son las de verdad · las otras son ellas con `strlen`, y existen
 * para los llamadores que trabajan con literales, donde un NUL interior no
 * puede haber.  Un nombre que vino de un OBJECT_ATTRIBUTES SIEMPRE usa la
 * `_n`: ahi el largo es un dato del programa, no del terminador. */
/* ── LA REDIRECCION DE WoW64 ──────────────────────────────────────────────
 *
 * Un proceso de 32 bits que abre `\Registry\Machine\Software\X` NO abre esa
 * clave: el sistema lo manda a `\Registry\Machine\Software\Wow6432Node\X`.
 * Es una vista SEPARADA del registro, no un alias.
 *
 * Importa para lo que daVE cuenta: una muestra de 32 bits que se instala en
 * `CurrentVersion\Run` deja su rastro en OTRA clave, y un sistema que solo
 * mira la de 64 bits no ve la persistencia.
 *
 * Las dos banderas de acceso la fuerzan en cada sentido y GANAN sobre el ancho
 * del llamador · `KEY_WOW64_64KEY` desde un proceso de 32 pide explicitamente
 * la vista nativa, y `KEY_WOW64_32KEY` desde uno de 64 pide la de 32.  Por eso
 * la decision no se puede tomar solo con `is32`: son dos entradas.
 *
 * Devuelve el largo de la ruta redirigida (que puede ser la misma), o -1. */
#define DAVE_KEY_WOW64_64KEY  0x00000100u   /* winnt.h:5951 */
#define DAVE_KEY_WOW64_32KEY  0x00000200u   /* winnt.h:5952 */
int dave_reg_wow64(const char *in, size_t in_len, int view32,
                   char *out, size_t cap);

int dave_reg_normalize_n(const char *in, size_t in_len, char *out, size_t cap);
int dave_reg_normalize(const char *in, char *out, size_t cap);

/* Busca por ruta ya normalizada, o NULL. */
dave_reg_key_t *dave_reg_open_n(dave_reg_t *r, const char *path, size_t len);

/* Sigue los enlaces desde `path` · devuelve el largo final, o -1 si hay un
 * ciclo.  `path` se reescribe en su sitio.  El tope no es paranoia: dos
 * enlaces que se apunten entre si son un bucle, y sin tope el resolvedor se
 * queda ahi para siempre — el mismo cuelgue que el del espacio de nombres de
 * objetos, y se resuelve igual. */
#define DAVE_REG_LINK_MAX 8
int dave_reg_follow_link(dave_reg_t *r, char *path, size_t len, size_t cap);
dave_reg_key_t *dave_reg_open(dave_reg_t *r, const char *path);

/* Crea o abre.  `*created` queda en 1 si no existia.  Las claves PADRE tienen
 * que existir: NtCreateKey no crea rutas intermedias, y crearlas «por
 * comodidad» haria que un error de ruta produzca un arbol que nadie pidio. */
dave_reg_key_t *dave_reg_create_n(dave_reg_t *r, const char *path, size_t len,
                                  int *created);
dave_reg_key_t *dave_reg_create(dave_reg_t *r, const char *path, int *created);

dave_reg_key_t *dave_reg_by_id(dave_reg_t *r, uint64_t obj_id);

/* ¿Tiene subclaves?  NT se NIEGA a borrar una clave con hijas
 * (STATUS_CANNOT_DELETE) · borrarlas en cascada dejaria desaparecer un arbol
 * entero por una llamada que el programa creia acotada. */
int dave_reg_has_children_n(const dave_reg_t *r, const char *path, size_t len);
int dave_reg_has_children(const dave_reg_t *r, const char *path);

/* La subclave numero `index` de `path`, o NULL si ya no hay mas. */
const dave_reg_key_t *dave_reg_child_at_n(const dave_reg_t *r, const char *path,
                                          size_t len, uint32_t index);
const dave_reg_key_t *dave_reg_child_at(const dave_reg_t *r, const char *path,
                                        uint32_t index);

/* ── RENOMBRAR UNA CLAVE · `NtRenameKey` ──────────────────────────────────
 *
 * `leaf` es SOLO el ultimo componente: la clave se queda donde esta y cambia
 * de nombre.  Es lo que confunde el primer intento — un «rename» que acepta
 * una ruta entera moveria la clave de padre, y NT no hace eso.
 *
 * Y ARRASTRA A TODA LA DESCENDENCIA.  La ruta completa vive en cada clave,
 * asi que renombrar la de arriba y no las de abajo deja hijas colgando de un
 * padre que ya no existe: siguen resolviendo por su nombre viejo y
 * desaparecen de la enumeracion del nuevo.  Es el defecto de siempre —un
 * hecho guardado en muchos sitios— y aqui la respuesta no es dejar de
 * guardarlo, es actualizarlo entero en UNA operacion.
 *
 * Devuelve OBJECT_NAME_COLLISION si el nombre nuevo ya esta ocupado. */
uint32_t dave_reg_rename(dave_reg_t *r, dave_reg_key_t *k,
                         const char *leaf, size_t leaf_len);

/* La forma que usa `NtDeleteKey` de verdad: opera sobre el `k` YA
 * RESUELTO por el handle, no lo vuelve a buscar por ruta (una vez que hay
 * lapidas, `slot_of_n` deja de encontrar una clave borrada A PROPOSITO, y
 * researla por camino rompe justo el caso que esto arregla: borrar dos
 * veces el MISMO handle).  Borrar una clave YA borrada tiene EXITO —
 * `pNtDeleteKey` es idempotente en NT real, reg.c lo mide en la linea
 * `ok(!status, ...)` justo despues de la primera cadena de KEY_DELETED. */
uint32_t dave_reg_delete_key(dave_reg_t *r, dave_reg_key_t *k);

/* Compatibilidad · busca por ruta y delega en `dave_reg_delete_key`.  Sin
 * mas llamadores hoy que la propia store, pero queda por si alguno externo
 * borra sin pasar por un handle ya resuelto. */
uint32_t dave_reg_delete_n(dave_reg_t *r, const char *path, size_t len);
uint32_t dave_reg_delete(dave_reg_t *r, const char *path);

/* Valores. */
dave_reg_value_t *dave_reg_value_get(dave_reg_key_t *k, const char *name);
uint32_t dave_reg_value_set(dave_reg_t *r, dave_reg_key_t *k, const char *name,
                            uint32_t type, const void *data, uint32_t size);
uint32_t dave_reg_value_del(dave_reg_key_t *k, const char *name);
const dave_reg_value_t *dave_reg_value_at(const dave_reg_key_t *k, uint32_t index);

/* ¿Es una clave de ARRANQUE AUTOMATICO?  Se pregunta sobre la ruta ya
 * normalizada.  La lista esta escrita donde se puede leer y no repartida por
 * los llamadores. */
int dave_reg_is_autorun(const char *path);

#endif /* DAVE_REG_STORE_H */
