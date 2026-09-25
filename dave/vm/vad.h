/*
 * daVE · memoria virtual del proceso NT · Hito 2
 *
 * RESERVAR Y COMPROMETER SON DOS HECHOS DISTINTOS
 *
 * `MEM_RESERVE` toma espacio de DIRECCIONES; `MEM_COMMIT` le pone respaldo.
 * Fundirlos es tentador —casi todo el mundo pide los dos a la vez— y es
 * exactamente el error que hace que `VirtualQuery` mienta: una region
 * reservada y no comprometida tiene que reportar MEM_RESERVE, y un programa
 * que la lee como MEM_COMMIT escribe en ella y se lleva una violacion de
 * acceso donde no la esperaba.
 *
 * lucAs ya tiene esta distincion implementada (`lucas_resv_region`), porque
 * `mmap(PROT_NONE)` grande + `mprotect` es el mismo patron que usa
 * `pthread_create`.  Aqui es la misma idea con los nombres de NT.
 *
 * EL MODELO ES UNA PARTICION, IGUAL QUE EL PLAN DE MAPEO
 *
 * Las regiones estan ORDENADAS y NO SE SOLAPAN, y lo que no esta cubierto es
 * MEM_FREE.  El invariante es ejecutable (dave_vm_check) por la misma razon
 * que en map_plan.c: dos regiones que se solapan hacen que la segunda decida
 * el estado de la primera en silencio, y `VirtualQuery` empieza a contestar
 * cosas distintas segun por donde se pregunte.
 *
 * W -> X ES LA FIRMA DEL UNPACKER, Y SE CUENTA
 *
 * Una region que se pide RW, se rellena, y despues se cambia a RX o RWX es
 * literalmente lo que hace un packer al desempacar su carga.  daVE no lo
 * impide —existe para detonar esas muestras— pero lo CUENTA y lo emite al
 * grafo: una transicion W→X es el momento mas informativo de la corrida.
 *
 * LAS CONSTANTES SALEN DE um/winnt.h Y shared/ntstatus.h
 *
 * PAGE_*, MEM_* y los NTSTATUS estan verificados contra las cabeceras de
 * Microsoft de este disco · ver tools/dave-argc-check.py.
 */
#ifndef DAVE_VAD_H
#define DAVE_VAD_H

#include <stdint.h>
#include <stddef.h>

/* um/winnt.h:14975-14984 */
#define DAVE_PAGE_NOACCESS           0x01u
#define DAVE_PAGE_READONLY           0x02u
#define DAVE_PAGE_READWRITE          0x04u
#define DAVE_PAGE_WRITECOPY          0x08u
#define DAVE_PAGE_EXECUTE            0x10u
#define DAVE_PAGE_EXECUTE_READ       0x20u
#define DAVE_PAGE_EXECUTE_READWRITE  0x40u
#define DAVE_PAGE_EXECUTE_WRITECOPY  0x80u
#define DAVE_PAGE_GUARD             0x100u
#define DAVE_PAGE_NOCACHE           0x200u
#define DAVE_PAGE_WRITECOMBINE      0x400u

#define DAVE_PAGE_BASE_MASK   0xFFu     /* los ocho excluyentes */
#define DAVE_PAGE_MOD_MASK    0x700u    /* GUARD | NOCACHE | WRITECOMBINE */

/* um/winnt.h:15003-15111 */
#define DAVE_MEM_COMMIT      0x00001000u
#define DAVE_MEM_RESERVE     0x00002000u
#define DAVE_MEM_DECOMMIT    0x00004000u
#define DAVE_MEM_RELEASE     0x00008000u
#define DAVE_MEM_FREE        0x00010000u
#define DAVE_MEM_PRIVATE     0x00020000u
#define DAVE_MEM_MAPPED      0x00040000u
#define DAVE_MEM_TOP_DOWN    0x00100000u
#define DAVE_MEM_WRITE_WATCH 0x00200000u
#define DAVE_MEM_IMAGE       0x01000000u

/* shared/ntstatus.h · verificados */
#define DAVE_STATUS_CONFLICTING_ADDRESSES   0xC0000018u
#define DAVE_STATUS_UNABLE_TO_FREE_VM       0xC000001Au
#define DAVE_STATUS_ALREADY_COMMITTED       0xC0000021u
#define DAVE_STATUS_NOT_COMMITTED           0xC000002Du
#define DAVE_STATUS_INVALID_PAGE_PROTECTION 0xC0000045u
#define DAVE_STATUS_FREE_VM_NOT_AT_BASE     0xC000009Fu
#define DAVE_STATUS_MEMORY_NOT_ALLOCATED    0xC00000A0u
#define DAVE_STATUS_NO_MEMORY               0xC0000017u
/* La familia de INVALID_PARAMETER_n · el `n` nombra el ARGUMENTO que fallo.
 * El oraculo los distingue (virtual.c:508, :532, :2297, :2310, :2326). */
#define DAVE_STATUS_INVALID_PARAMETER_2     0xC00000F0u
#define DAVE_STATUS_INVALID_PARAMETER_3     0xC00000F1u
#define DAVE_STATUS_INVALID_PARAMETER_4     0xC00000F2u
#define DAVE_STATUS_INVALID_PARAMETER_5     0xC00000F3u
#define DAVE_STATUS_INVALID_PARAMETER_6     0xC00000F4u

#define DAVE_VM_PAGE        0x1000u
/* La granularidad de reserva de NT · SYSTEM_INFO.dwAllocationGranularity.
 * Vale 64 KiB en x86 y x64 y NO es lo mismo que el tamaño de pagina: una
 * reserva se alinea a 64 KiB y un commit a 4 KiB.  Confundirlos hace que dos
 * reservas seguidas se solapen y que VirtualQuery devuelva bases que el
 * programa no reconoce. */
#define DAVE_VM_GRANULARITY 0x10000u

#define DAVE_VM_MAX_REGIONS 256

/* Los bits de placeholder · winnt.h:831, :832 y :840 de las cabeceras del
 * oraculo, no de memoria.  Notar que `MEM_PRESERVE_PLACEHOLDER` vale 2 y vive
 * en el juego de `FreeType`, no en el de `AllocationType`: son dos espacios de
 * banderas distintos que casualmente comparten funcion. */
#define DAVE_MEM_REPLACE_PLACEHOLDER   0x00004000u
#define DAVE_MEM_RESERVE_PLACEHOLDER   0x00040000u
#define DAVE_MEM_PRESERVE_PLACEHOLDER  0x00000002u
/* `MEM_COALESCE_PLACEHOLDERS` (1) y `MEM_SPLIT_PLACEHOLDER` (0x20) viven en el
 * juego de `FreeType` · el oraculo los mide en virtual.c:528-557 y :813. */
#define DAVE_MEM_COALESCE_PLACEHOLDERS 0x00000001u
#define DAVE_MEM_SPLIT_PLACEHOLDER     0x00000020u

/* De handle_table.h · los comparte toda la superficie Nt*. */
#ifndef DAVE_STATUS_SUCCESS
#define DAVE_STATUS_SUCCESS                0x00000000u
#define DAVE_STATUS_INVALID_PARAMETER      0xC000000Du
#define DAVE_STATUS_INSUFFICIENT_RESOURCES 0xC000009Au
#endif

typedef struct {
    uint64_t base, size;
    uint64_t alloc_base;      /* la RESERVA a la que pertenece */
    uint32_t alloc_protect;   /* la proteccion pedida al reservar */
    uint32_t state;           /* DAVE_MEM_RESERVE | DAVE_MEM_COMMIT */
    uint32_t protect;         /* 0 si solo esta reservada */
    uint32_t type;            /* DAVE_MEM_PRIVATE | DAVE_MEM_IMAGE ... */

    /* VISTA DE UNA SECCION · 0 si no lo es.
     *
     * Vive aqui y no en una tabla aparte porque «este rango es una vista de
     * la seccion S, a partir del byte N» es una propiedad DEL RANGO.  Una
     * tabla de vistas al lado seria un segundo registro del mismo hecho, y el
     * dia que una region se parta (NtProtectVirtualMemory sobre media vista)
     * la tabla no se entera. */
    uint64_t sec_id;
    uint64_t sec_off;

    /* ── PLACEHOLDER · una reserva que se puede OCUPAR despues ────────────
     *
     * Es como los asignadores modernos piden espacio de direcciones: se
     * reserva un bloque con `MEM_RESERVE_PLACEHOLDER` —que exige
     * PAGE_NOACCESS— y despues se ocupa con `MEM_REPLACE_PLACEHOLDER`,
     * volviendo a la reserva vacia al liberar con `MEM_PRESERVE_PLACEHOLDER`.
     *
     * NO es «reservada» a secas, y por eso hace falta el estado: sobre una
     * reserva normal, `MEM_REPLACE_PLACEHOLDER` tiene que FALLAR.  Sin
     * distinguirlas, daVE dejaria ocupar cualquier reserva ajena, que es
     * justamente la confusion que el mecanismo existe para evitar.
     *
     * Son TRES estados, no un bit:
     *   0 · reserva NORMAL · nunca fue placeholder
     *   1 · placeholder PURO · hueco apartado, sin ocupar
     *   2 · placeholder OCUPADO · reemplazado con MEM_REPLACE_PLACEHOLDER
     *
     * El tercero existe porque `MEM_PRESERVE_PLACEHOLDER` devuelve al estado
     * PURO un placeholder ocupado, pero tiene que RECHAZAR una reserva normal:
     * con un bit no se distinguen (los dos dirian 0), y el oraculo los separa
     * (virtual.c:354 contra :455).
     *
     * El estado NO se le muestra al programa · `VirtualQuery` sobre un
     * placeholder dice MEM_RESERVE y PAGE_NOACCESS, que es lo que Windows
     * contesta.  Es estado del modelo, no del ABI. */
    uint8_t  placeholder;   /* 0 normal · 1 puro · 2 ocupado */
    /* ESCRITURA VIGILADA · `MEM_WRITE_WATCH`.  La pagina esta comprometida con
     * su proteccion normal, pero el sistema CUENTA si se escribio.  En daVE se
     * emula mapeandola SOLO-LECTURA en el respaldo y despertando en el primer
     * fault de escritura: el fault la marca sucia, la vuelve escribible y la
     * anota para `NtGetWriteWatch`.  Es estado del MODELO, no del ABI: la
     * proteccion que ve VirtualQuery es la pedida, no «solo lectura». */
    uint8_t  write_watch;
} dave_vm_region_t;

/* LOS TOTALES QUE `ProcessVmCounters` INFORMA · salen del modelo, no de un
 * contador aparte.
 *
 *   `virt`     bytes de espacio de direcciones RESERVADO (lo que NT llama
 *              VirtualSize) · incluye lo reservado sin comprometer
 *   `commit`   bytes COMPROMETIDOS · lo que de verdad tiene respaldo
 *   `priv`     de los comprometidos, los que son PRIVATE · ni imagen ni
 *              vista de seccion.  Es lo que NT informa como PagefileUsage,
 *              y es el numero que crece cuando un binario se desempaqueta en
 *              memoria.
 *
 * Tres numeros y no uno porque son tres hechos distintos, y el interesante
 * para el analisis es el tercero: un proceso cuyo `priv` es varias veces su
 * imagen se desempaqueto. */
/* La etiqueta SE DECLARA ANTES · un `struct` nombrado por primera vez dentro
 * de una lista de parametros es un tipo NUEVO con el alcance del prototipo, y
 * el compilador lo dice como «tipos en conflicto» sobre dos firmas que se
 * imprimen identicas. */
struct dave_vm;
void dave_vm_counters(const struct dave_vm *v, uint64_t *virt,
                      uint64_t *commit, uint64_t *priv);

typedef struct dave_vm {
    dave_vm_region_t r[DAVE_VM_MAX_REGIONS];   /* ORDENADAS · sin solapes */
    int      n;
    uint64_t bump;            /* donde se coloca una reserva sin base pedida */
    uint64_t lo, hi;          /* el espacio que este modelo administra */

    /* Telemetria · describe la forma de la muestra, no el estado del modelo. */
    uint32_t n_wx_transition;  /* una region escribible paso a ejecutable */
    uint32_t n_rwx_alloc;      /* se pidio RWX de entrada */
    uint32_t n_guard;          /* paginas de guarda · deteccion de stack o trampa */
    uint32_t n_exhausted;
} dave_vm_t;

void dave_vm_init(dave_vm_t *v, uint64_t lo, uint64_t hi);

/* 1 si `protect` es una combinacion valida · exactamente UNO de los ocho
 * excluyentes, mas modificadores opcionales.  Lo demas es
 * STATUS_INVALID_PAGE_PROTECTION, que NT devuelve y los programas comprueban. */
int dave_vm_prot_valid(uint32_t protect);

/* PAGE_* → DAVE_PROT_* · la traduccion vive AQUI y no en cada llamador.
 * Repetida en dos sitios se separa, y el sintoma seria una region con la
 * proteccion de otra. */
int dave_vm_prot_to_page(uint32_t protect);

/* ── REGISTRAR UNA CORRIDA DE UNA IMAGEN MAPEADA ──────────────────────────
 *
 * Igual que `dave_vm_register`, pero con `alloc_base` y `alloc_protect`
 * PROPIOS.  Una imagen no es una region: es MUCHAS, una por seccion, con
 * protecciones distintas —el codigo ejecutable, los datos de solo lectura, la
 * tabla de importaciones escribible— y todas pertenecen a la MISMA
 * asignacion.
 *
 * `VirtualQuery` cuenta las dos cosas por separado y el oraculo las compara
 * por separado (info.c:2962 y :2964): `AllocationProtect` es la proteccion
 * con la que se MAPEO la imagen entera —siempre `PAGE_EXECUTE_WRITECOPY`,
 * porque asi es como el cargador mapea una seccion de imagen— y `Protect` es
 * la de ESTA pagina.
 *
 * daVE registraba la imagen como UNA region con EXECUTE_READ en todo, y eso
 * dice dos mentiras a la vez: que los datos de solo lectura son ejecutables,
 * y que el modulo se mapeo con una proteccion que ningun cargador usa.  La
 * primera importa mas de lo que parece — un analisis que busque paginas
 * ejecutables inesperadas las encuentra TODAS. */
uint32_t dave_vm_register_run(dave_vm_t *v, uint64_t alloc_base,
                              uint32_t alloc_protect, uint64_t base,
                              uint64_t size, uint32_t protect, uint32_t type);

/* NtAllocateVirtualMemory.  `*base` 0 = que elija el sistema.  `*base` y
 * `*size` se devuelven redondeados como los redondea NT.
 *
 * `zero_bits` restringe DONDE puede caer una direccion elegida por el sistema:
 * la direccion tiene que entrar en (32 - zero_bits) bits.  La semantica sale
 * del propio oraculo, que la afirma sin ambiguedad:
 *
 *     ok(((UINT_PTR)addr >> (32 - zero_bits)) == 0, ...)   virtual.c:139
 *
 * Ignorarlo no falla: devuelve una direccion ALTA a un programa que pidio una
 * baja —tipicamente por compatibilidad de 32 bits— y el error aparece cuando
 * ese programa trunca el puntero.  Si no hay hueco que cumpla, NT devuelve
 * STATUS_NO_MEMORY, y el test lo acepta como respuesta valida. */
/* ── LA VENTANA DE DIRECCIONES · `MEM_ADDRESS_REQUIREMENTS` ──────────────
 *
 * Un llamador puede pedir que la reserva caiga DENTRO de un rango, y eso no
 * es un capricho: es como un asignador moderno consigue que todos sus bloques
 * queden a distancia de un salto relativo de 32 bits, y como algunos packers
 * se colocan donde su codigo generado espera estar.
 *
 * `lo`/`hi` en cero significan «sin limite por ese lado».  `hi` es el ULTIMO
 * BYTE UTILIZABLE, no el primero que sobra — confundirlos corre el limite una
 * pagina entera, y el oraculo lo comprueba rechazando `n*PAGINA` y aceptando
 * `n*PAGINA - 1`.
 *
 * NO PODER COLOCARLA NO ES LO MISMO QUE UN RANGO IMPOSIBLE: si el rango es
 * mas chico que lo pedido, la peticion se contradice y es INVALID_PARAMETER;
 * si entra pero no hay hueco, es CONFLICTING_ADDRESSES.  Fundirlos hace que
 * quien reintenta con otro rango no sepa si vale la pena. */
uint32_t dave_vm_alloc_in(dave_vm_t *v, uint64_t *base, uint64_t *size,
                          uint64_t zero_bits, uint32_t type, uint32_t protect,
                          uint64_t lo, uint64_t hi, uint64_t align);

uint32_t dave_vm_alloc(dave_vm_t *v, uint64_t *base, uint64_t *size,
                       uint64_t zero_bits, uint32_t alloc_type,
                       uint32_t protect);

/* Registra una region que YA esta mapeada por fuera del modelo · la imagen,
 * ntdll, la pila, el PEB.
 *
 * Sin esto el modelo solo conoce lo que pidio NtAllocateVirtualMemory, asi que
 * `VirtualQuery` sobre la propia imagen del proceso devuelve MEM_FREE — una
 * huella enorme, porque no hay proceso real donde eso pase — y ademas una
 * reserva del sistema puede elegir una direccion que ya esta ocupada. */
uint32_t dave_vm_register(dave_vm_t *v, uint64_t base, uint64_t size,
                          uint32_t protect, uint32_t type);

/* NtFreeVirtualMemory.  Con MEM_RELEASE, `*base` tiene que ser la base EXACTA
 * de la reserva y `*size` 0 · NT lo exige, y aceptar otra cosa dejaria media
 * reserva viva con el programa creyendo que la solto entera. */
uint32_t dave_vm_free(dave_vm_t *v, uint64_t *base, uint64_t *size,
                      uint32_t free_type);

/* NtProtectVirtualMemory.  `*old` recibe la proteccion de la PRIMERA pagina
 * del rango, que es lo que devuelve NT. */
uint32_t dave_vm_protect(dave_vm_t *v, uint64_t *base, uint64_t *size,
                         uint32_t newprot, uint32_t *old);

/* NtQueryVirtualMemory · MemoryBasicInformation.  Rellena los campos de
 * MEMORY_BASIC_INFORMATION para `addr`.  Una direccion no cubierta devuelve
 * MEM_FREE con el tamaño del hueco: reportar 0 haria que un programa que
 * recorre el espacio se quede en bucle. */
typedef struct {
    uint64_t base, alloc_base, size;
    uint32_t alloc_protect, state, protect, type;
    uint8_t  write_watch;
} dave_vm_query_t;

uint32_t dave_vm_query(const dave_vm_t *v, uint64_t addr, dave_vm_query_t *q);

/* Registra una VISTA de seccion · un rango comprometido de tipo MEM_MAPPED
 * que recuerda de que seccion viene y desde que byte.  Es lo mismo que
 * dave_vm_register salvo por esos dos datos, y existe separada para que no se
 * pueda crear una vista «sin querer» pasando un tipo. */
uint32_t dave_vm_register_view(dave_vm_t *v, uint64_t base, uint64_t size,
                               uint32_t protect, uint64_t sec_id,
                               uint64_t sec_off);

/* Convierte en VISTA un rango que dave_vm_alloc acaba de colocar.
 *
 * Existe para no tener que hacer el baile de reservar, liberar y volver a
 * registrar: quien sabe COLOCAR (base pedida o no, ZeroBits, granularidad de
 * 64 KiB) es dave_vm_alloc, y repetir esa logica en el mapeador de secciones
 * seria una segunda colocadora que se separa de la primera.  El rango tiene
 * que coincidir EXACTAMENTE con una region existente; si no, se rechaza en
 * vez de partir nada. */
uint32_t dave_vm_mark_view(dave_vm_t *v, uint64_t base, uint64_t size,
                           uint64_t sec_id, uint64_t sec_off);

/* La vista que CONTIENE `addr`, o NULL.
 *
 * Contiene, no empieza en.  Yo habia escrito lo contrario —exigir la base
 * exacta, razonando que desmapear desde el medio dejaria media vista viva— y
 * el oraculo dijo que no: `info.c:2874` desmapea con `addr + 0x1050`, sin
 * alinear siquiera, y espera STATUS_SUCCESS.  NT busca el VAD que contiene la
 * direccion y suelta la vista ENTERA.
 *
 * El razonamiento estaba bien y la premisa mal: no hay media vista que soltar
 * porque no se suelta un trozo.  Es exactamente para lo que existe el
 * oraculo — la parte cara de un ABI no son los casos raros que uno imagina,
 * son los que uno da por obvios. */
const dave_vm_region_t *dave_vm_view_at(const dave_vm_t *v, uint64_t addr);

/* Invariante ejecutable · 1 si las regiones estan ordenadas, no se solapan,
 * ninguna esta vacia y cada una cae dentro del espacio administrado. */
int dave_vm_check(const dave_vm_t *v);

#endif /* DAVE_VAD_H */
