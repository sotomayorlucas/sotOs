/*
 * daVE · el ntdll.dll que daVE le presenta a la caja
 *
 * POR QUE HACE FALTA, Y POR QUE LO DIJO EL ORACULO
 *
 * La suite de conformidad de Wine no IMPORTA las Nt*: las resuelve en tiempo
 * de ejecucion con `GetModuleHandleA("ntdll.dll")` + `GetProcAddress`.  Los
 * dieciocho binarios, sin excepcion (ver docs/dave-oracle.md).  O sea que sin
 * un modulo ntdll con una TABLA DE EXPORTACIONES DE VERDAD en la memoria de la
 * caja, ni uno solo de los tests puede empezar.
 *
 * Y no es solo el oraculo: una muestra que camina la tabla de exportaciones a
 * mano —para no dejar rastro en su IAT— es tecnica de rutina en malware.  Un
 * ntdll sin exportaciones reales la deja ciega, y lo que se pierde es
 * justamente el analisis de la muestra que mas se esconde.
 *
 * QUE SE SINTETIZA
 *
 * Una imagen PE32+ minima pero VALIDA: cabeceras DOS y PE, una seccion de
 * codigo con un stub por funcion, y un IMAGE_EXPORT_DIRECTORY con nombres
 * ordenados, ordinales y RVAs.  Cada stub es el de ntdll de verdad, copiado
 * byte a byte:
 *
 *     4c 8b d1        mov r10, rcx
 *     b8 NN 00 00 00  mov eax, <numero de syscall del build>
 *     0f 05           syscall
 *     c3              ret
 *
 * LO QUE **NO** SE EXPORTA, Y POR QUE ESO IMPORTA
 *
 * Solo se exportan las funciones que SON syscalls en el build elegido.
 * `NtGetTickCount` y `NtQuerySystemTime` estan en ntdll pero NO son syscalls
 * en x64 — son `jmp` a codigo de usuario que lee KUSER_SHARED_DATA (hallazgo
 * F1, docs/dave-findings.md).  Exportarlas como stubs de syscall seria
 * inventar una diferencia observable: un binario que compare el codigo de
 * ntdll veria una syscall donde Windows tiene una lectura de memoria.
 *
 * Se quedan fuera y se cuentan.  Implementarlas pide codigo de usuario de
 * verdad, que es el trabajo que el hallazgo F1 ya anticipo.
 *
 * LOS NOMBRES VAN ORDENADOS
 *
 * `AddressOfNames` esta ordenado alfabeticamente en todo PE real, y hay codigo
 * —empezando por el propio cargador de Windows— que hace BUSQUEDA BINARIA
 * sobre el.  Emitirlo sin ordenar funciona con quien recorre linealmente y
 * falla con quien no, que es la peor clase de fallo: intermitente y dependiente
 * de quien pregunte.
 */
#ifndef DAVE_MODULE_H
#define DAVE_MODULE_H

#include <stdint.h>
#include <stddef.h>

#define DAVE_MODULE_STUB_SIZE   16      /* 12 bytes de codigo, alineado a 16 */
#define DAVE_MODULE_TEXT_RVA    0x1000
#define DAVE_MODULE_EDATA_RVA   0x4000
/* La imagen crece porque ahora lleva el trozo COMPILADO de ntdll · ver
 * dave/nt/native/.  El blob va en DAVE_MODULE_NATIVE_RVA, que esta escrito
 * tambien en tools/dave-build-native.sh porque es donde se ENLAZA — y el
 * test lo COMPRUEBA, que es lo unico que impide que los dos se separen. */
#define DAVE_MODULE_NATIVE_RVA  0x00020000
/* EL TAMAÑO SE DERIVA DEL BLOB, no se escribe a mano.
 *
 * Era 0x28000, elegido cuando el blob medía 12 KB.  Al entrar la tabla
 * completa de RtlNtStatusToDosError creció a 37 KB y el total se pasó — y lo
 * que se vio NO fue «no cabe»: fue `0 exportaciones · 0 bytes`, o sea un
 * ntdll vacío, porque el constructor aborta entero cuando el blob no entra.
 *
 * Un número escrito al lado de otro que lo determina es el defecto de esta
 * casa en su forma más chica.  Ahora sale del blob y se redondea a 64 KB. */
#include "native/ntdll_native_blob.h"
#define DAVE_MODULE_MIN_SIZE \
    (((DAVE_MODULE_NATIVE_RVA + DAVE_NATIVE_BLOB_VSIZE) + 0xFFFFu) & ~0xFFFFu)

typedef struct {
    uint32_t n_exported;     /* TODAS las exportaciones con nombre */
    uint32_t n_stubs;        /* las que son stubs de syscall */
    /* De esas, las que daVE NO modela (K1): existen en el build, la DLL que las
     * importa las encuentra, y el despacho las rechaza con INVALID_SYSCALL
     * trazado como «sin modelar».  Solo en 64 bits. */
    uint32_t n_unmodeled;
    uint32_t n_native;       /* las que son CODIGO · Rtl*, y las de F1 */
    uint32_t n_no_syscall;
    /* Entradas de la tabla que son de WIN32K · no estan en ntdll y eso es
     * CORRECTO: viven en win32u.dll.  Separado de n_no_syscall porque son dos
     * hechos distintos y juntarlos da un numero con dos significados. */
    uint32_t n_win32k;   /* en la tabla Nt* pero NO son syscalls (ver F1) */
    uint32_t size;           /* SizeOfImage del modulo sintetizado */

    /* ── HITO 7 · LA PUERTA DE WoW64 · solo en el ntdll de 32 bits ────────
     *
     * `wow64_transition_rva` es el RVA del trampolin de transicion, y
     * `wow64_var_rva` el de la VARIABLE `Wow64Transition` que lo apunta.
     *
     * Son dos cosas distintas y confundirlas es el error clasico: en Windows
     * `ntdll!Wow64Transition` NO es codigo, es un `PVOID` que CONTIENE la
     * direccion del trampolin.  El codigo hace `call dword ptr [Wow64Transition]`
     * —una llamada INDIRECTA— y quien exporte el trampolin bajo ese nombre
     * hace que el binario llame a la direccion del puntero como si fuera
     * codigo.
     *
     * Valen 0 en el ntdll de 64 bits, donde no hay transicion que hacer. */
    uint32_t wow64_transition_rva;
    uint32_t wow64_var_rva;
} dave_module_info_t;

/* Sintetiza ntdll.dll en `img` (>= DAVE_MODULE_MIN_SIZE), para cargarse en
 * `base`.  Devuelve 0 o negativo. */
int dave_module_build_ntdll(uint8_t *img, size_t cap, uint64_t base,
                            uint32_t build, dave_module_info_t *out);

/* ── EL MISMO CONSTRUCTOR, DOS ANCHOS · daVE Hito 7 ───────────────────────
 *
 * `bits` es 64 (PE32+) o 32 (PE32).  Un segundo constructor para el ntdll de
 * 32 bits seria una segunda implementacion del mismo formato, y la que se
 * separe es la que nadie ejercita: la tabla de exportaciones, el orden
 * alfabetico de los nombres, la busqueda binaria que el cargador hace sobre
 * ella y el relleno con `int3` son IDENTICOS en los dos.
 *
 * Lo que de verdad cambia son tres cosas:
 *
 *   · la CABECERA · Machine, Magic, el tamaño de la opcional, donde va el
 *     ImageBase (opt+28 de cuatro bytes vs opt+24 de ocho) y donde empiezan
 *     los directorios (opt+96 vs opt+112);
 *
 *   · el STUB · en 64 bits es `mov r10,rcx; mov eax,N; syscall; ret`; en 32
 *     es `mov eax,N; lea edx,[esp+4]; int 0x2E; ret argc*4` — otra puerta,
 *     otra convencion, y un `ret` que limpia la pila porque stdcall lo exige;
 *
 *   · el BLOB COMPILADO no va · `ntdll_native.c` se compila para x86-64, asi
 *     que el ntdll de 32 bits lleva SOLO los stubs de syscall.  Eso significa
 *     que un PE32 que importe `RtlInitUnicodeString` recibira el stub de «no
 *     implementada», y esta DICHO aqui en vez de descubrirse en una corrida.
 */
int dave_module_build_ntdll_ex(uint8_t *img, size_t cap, uint64_t base,
                               uint32_t build, int bits,
                               dave_module_info_t *out);

/* El RVA del stub «no implementada» · devuelve STATUS_NOT_IMPLEMENTED y nada
 * mas.  El cargador ata ahi toda importacion que no sepa resolver.
 *
 * Windows haria otra cosa: se NIEGA a arrancar el proceso si le falta una
 * importacion.  daVE diverge a proposito, y esta dicho — un proceso que no
 * arranca no dice NADA sobre la muestra, mientras que uno que arranca y falla
 * en una funcion concreta dice exactamente cual falta.  La divergencia se
 * CUENTA (n_import_stubs) para que nadie la confunda con compatibilidad. */
uint32_t dave_module_notimpl_rva(void);

/* ALIAS · si `name` es otro nombre de una exportacion que ya existe, devuelve
 * el nombre apuntado; si no, NULL.  Existe para que NADIE MAS tenga que
 * llevar su propia copia de la lista — que dos registros del mismo hecho se
 * separen es el defecto que este proyecto viene persiguiendo. */
const char *dave_module_alias_of(const char *name);

/* El numero de syscall que lleva el stub de `rva`, o -1 si ahi no hay un stub
 * con la forma esperada.  Es lo que permite comprobar el modulo con su propio
 * lector en vez de con una copia de la misma aritmetica. */
long dave_module_stub_sysno(const uint8_t *img, size_t cap, uint32_t rva);

#endif /* DAVE_MODULE_H */
