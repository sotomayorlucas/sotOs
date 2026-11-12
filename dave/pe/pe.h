/*
 * daVE · lector de imagen PE32+ · Hito 1a
 *
 * Analiza un PE32+ x64 y produce un PLAN de carga: que secciones van a que
 * RVA con que proteccion, que relocations hay que aplicar y que importaciones
 * hay que resolver.  No mapea nada: eso lo hace el cargador, que necesita sotKernel.
 *
 * POR QUE ESTA PARTIDO ASI
 *
 * La aritmetica es donde los defectos son silenciosos.  Un offset mal leido no
 * falla: carga OTRA cosa.  Partido en un modulo de tipos planos, se prueba en
 * el host contra PEs REALES en un segundo — el mismo patron que vma_table y
 * reclock_table, que en el frente de syscalls atraparon defectos que al oraculo
 * le costaban corridas de cincuenta minutos.
 *
 * TODO OFFSET VIENE DEL ARCHIVO Y EL ARCHIVO ES HOSTIL
 *
 * daVE existe para detonar malware.  Un PE de entrada puede tener
 * NumberOfSections = 0xFFFF, PointerToRawData apuntando fuera del buffer,
 * SizeOfBlock = 0 en una relocation (bucle infinito) o un nombre de import sin
 * NUL.  Cada lectura de este modulo esta acotada contra el largo del buffer y
 * cada iteracion tiene cota superior.  No es paranoia: es la superficie de
 * ataque mas expuesta de todo daVE, porque corre ANTES de que exista la caja.
 *
 * Referencia: PE/COFF Specification v8.3 (Microsoft).  Los offsets estan
 * verificados contra `objdump -p` sobre src/test/sotOs-wine/hello.exe, no
 * escritos de memoria.
 */
#ifndef DAVE_PE_H
#define DAVE_PE_H

#include <stdint.h>
#include <stddef.h>

/* ── proteccion de una seccion ─────────────────────────────────────────────
 * Bits propios, traducidos por el cargador a derechos de sotKernel.  Se mantienen
 * separados de LX_PROT_* a proposito: son el mismo concepto en dos ABIs, y
 * fundirlos seria el defecto que este repo viene pagando — un hecho con dos
 * significados en un campo. */
#define DAVE_PROT_READ   0x1
#define DAVE_PROT_WRITE  0x2
#define DAVE_PROT_EXEC   0x4

/* Caracteristicas de seccion (PE/COFF §4.1). */
#define DAVE_SCN_CNT_CODE               0x00000020u
#define DAVE_SCN_CNT_INITIALIZED_DATA   0x00000040u
#define DAVE_SCN_CNT_UNINITIALIZED_DATA 0x00000080u
#define DAVE_SCN_MEM_DISCARDABLE        0x02000000u
#define DAVE_SCN_MEM_EXECUTE            0x20000000u
#define DAVE_SCN_MEM_READ               0x40000000u
#define DAVE_SCN_MEM_WRITE              0x80000000u

/* Tipos de relocation base (PE/COFF §5.6.2) · solo los que existen en x64. */
#define DAVE_REL_ABSOLUTE  0   /* relleno · se ignora */
#define DAVE_REL_DIR64    10   /* suma el delta a un uint64 */

#define DAVE_PE_MAX_SECTIONS  96   /* el limite practico de link.exe */

typedef struct {
    char     name[9];          /* NUL-terminado aunque el campo del PE no lo este */
    uint32_t rva;              /* VirtualAddress */
    uint32_t virtual_size;     /* VirtualSize · puede ser > raw (BSS) */
    uint32_t raw_off;          /* PointerToRawData · 0 = sin bytes en archivo */
    uint32_t raw_size;         /* SizeOfRawData */
    uint32_t characteristics;
    int      prot;             /* DAVE_PROT_* derivado · ver dave_pe_section_prot */
} dave_pe_section_t;

typedef struct {
    /* cabecera */
    uint64_t image_base;       /* ImageBase pedido */
    uint32_t entry_rva;        /* AddressOfEntryPoint */
    uint32_t size_of_image;    /* span virtual total, alineado a seccion */
    uint32_t size_of_headers;
    uint32_t section_align;
    uint32_t file_align;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint16_t file_characteristics;   /* las de la cabecera COFF · 0x0001 = IMAGE_FILE_RELOCS_STRIPPED */
    int      is_dll;

    /* directorios que el Hito 1a necesita · 0 = ausente */
    uint32_t import_rva,  import_size;
    uint32_t reloc_rva,   reloc_size;
    uint32_t tls_rva,     tls_size;
    uint32_t export_rva,  export_size;
    /* ── QUE CLASE DE PE ES · Hitos 7 y 8 ────────────────────────────────
     *
     * Un cargador que solo sabe decir «no es PE32+» sobre un binario de 32
     * bits o sobre un ensamblado .NET esta tirando informacion que el
     * analisis necesita: «no lo puedo correr» y «no lo puedo correr PORQUE
     * ES .NET» son dos veredictos distintos, y el segundo es el unico util.
     *
     * `is_pe32` · PE32 de 32 bits (magic 0x10B).  Correrlo pide WoW64, y eso
     * esta bloqueado mas abajo en la pila — ver docs/dave-oracle.md.
     *
     * `is_dotnet` · lleva el directorio COM (indice 14).  Su punto de entrada
     * nativo es un trampolin de tres instrucciones; el codigo de verdad es
     * IL y lo ejecuta el CLR.  Analizarlo como nativo mide el trampolin. */
    int      is_pe32;
    int      is_dotnet;
    uint32_t clr_rva, clr_size;

    int               n_sections;
    dave_pe_section_t sections[DAVE_PE_MAX_SECTIONS];

    /* Lo que el enlazador pidio para la PILA de un hilo · SizeOfStackReserve y
     * SizeOfStackCommit del OptionalHeader.  Son los DEFAULT que NtCreateThreadEx
     * usa cuando el llamador no dice un tamaño: un binario que enlazo con una
     * pila de 2 MiB tiene que recibir esa, no un numero inventado.  El oraculo
     * los compara (virtual.c:1264). */
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
} dave_pe_image_t;

/* Errores · negativos, y cada uno dice QUE estaba mal, no solo que fallo.
 * Un "PE invalido" generico sobre una muestra de malware no sirve para nada:
 * el motivo del rechazo es telemetria. */
typedef enum {
    DAVE_PE_OK              =  0,
    DAVE_PE_E_SHORT         = -1,  /* el buffer se corta antes de una cabecera */
    DAVE_PE_E_NOT_MZ        = -2,
    DAVE_PE_E_NOT_PE        = -3,
    DAVE_PE_E_NOT_X64       = -4,  /* Machine != IMAGE_FILE_MACHINE_AMD64 */
    DAVE_PE_E_NOT_PE32PLUS  = -5,  /* Magic != 0x20B y tampoco 0x10B */
    /* SEPARADO de «no es PE32+» a proposito · un PE32 de 32 bits SE ENTIENDE,
     * simplemente no se puede correr todavia.  Fundirlo con «magic
     * desconocido» pierde la unica parte util del veredicto. */
    DAVE_PE_E_PE32_WOW64    = -13,
    DAVE_PE_E_SECTIONS      = -6,  /* NumberOfSections absurdo o no entra */
    DAVE_PE_E_SECTION_RANGE = -7,  /* una seccion apunta fuera del archivo */
    DAVE_PE_E_ALIGN         = -8,  /* SectionAlignment/FileAlignment invalidos */
    DAVE_PE_E_IMAGE_SIZE    = -9,  /* una seccion se sale de SizeOfImage */
    DAVE_PE_E_NO_RELOC      = -10, /* hay que rebasar y no hay .reloc */
    DAVE_PE_E_IMAGE_BUF     = -11, /* el buffer de imagen es menor que SizeOfImage */
    DAVE_PE_E_RELOC_TYPE    = -12, /* tipo de relocation no soportado en x64 */
} dave_pe_err_t;

const char *dave_pe_strerror(int err);

/* La proteccion que corresponde a `characteristics`.
 *
 * Una seccion SIN ninguno de los tres bits de acceso es legible: es lo que
 * hace Windows, y varios linkers emiten .reloc asi.  Devolver 0 la dejaria
 * inaccesible y el proceso moriria leyendo sus propias relocations. */
int dave_pe_section_prot(uint32_t characteristics);

/* El span VIRTUAL de una seccion, en bytes.
 *
 * `VirtualSize == 0` no significa «seccion vacia»: en imagenes emitidas por
 * linkers viejos significa «usar SizeOfRawData», y es lo que hace Windows.
 * Tratarlo como cero dejaria la seccion sin paginas y el proceso saltaria a
 * memoria no mapeada.
 *
 * Esta como funcion y no repetido en cada lugar porque ya estaba escrito dos
 * veces en pe.c y una tercera copia en el planificador de mapeo lo habria
 * convertido en lo de siempre: el mismo hecho en tres registros que se
 * separan cuando alguien arregla uno. */
static inline uint32_t dave_pe_vsize(const dave_pe_section_t *s)
{
    return s->virtual_size ? s->virtual_size : s->raw_size;
}

/* Analiza y valida.  `out` queda completo solo si devuelve DAVE_PE_OK. */
int dave_pe_parse(const uint8_t *buf, size_t len, dave_pe_image_t *out);

/* ── relocations ───────────────────────────────────────────────────────────
 * Se recorren con callback en vez de devolver una lista: son decenas de miles
 * en un binario grande y reservarlas seria un array que hay que acotar (y por
 * lo tanto truncar) sin necesidad.
 *
 * `apply(user, rva, type)` se llama por cada entrada NO-ABSOLUTE.  Devolver
 * != 0 corta el recorrido y ese valor se propaga.
 *
 * Devuelve el numero de entradas recorridas, o un dave_pe_err_t negativo. */
int dave_pe_relocs_foreach(const uint8_t *buf, size_t len,
                           const dave_pe_image_t *img,
                           int (*apply)(void *user, uint32_t rva, int type),
                           void *user);

/* ── importaciones ─────────────────────────────────────────────────────────
 * `bind(user, dll, name, ordinal, iat_rva)` se llama por cada entrada.
 * `name` es NULL cuando la importacion es por ordinal (y entonces `ordinal`
 * vale); `iat_rva` es donde hay que escribir la direccion resuelta.
 *
 * Devuelve el numero de importaciones, o un dave_pe_err_t negativo. */
int dave_pe_imports_foreach(const uint8_t *buf, size_t len,
                            const dave_pe_image_t *img,
                            int (*bind)(void *user, const char *dll,
                                        const char *name, uint16_t ordinal,
                                        uint32_t iat_rva),
                            void *user);

/* ── exportaciones ─────────────────────────────────────────────────────────
 *
 * IMAGE_EXPORT_DIRECTORY · um/winnt.h:20959 · 40 bytes:
 *   Characteristics(4) TimeDateStamp(4) Major(2) Minor(2) Name(4) Base(4)
 *   NumberOfFunctions(4) NumberOfNames(4) AddressOfFunctions(4)
 *   AddressOfNames(4) AddressOfNameOrdinals(4)
 *
 * Hace falta por dos caminos distintos y los dos importan:
 *
 *   · `GetProcAddress` · que es COMO los tests de conformidad de Wine
 *     resuelven las Nt* · no las importan, las buscan en tiempo de ejecucion;
 *   · una muestra que camina la tabla de exportaciones a mano para no dejar
 *     rastro en la IAT · tecnica de rutina en malware.
 *
 * `visit(user, name, ordinal, rva)` por cada exportacion CON NOMBRE.  Las que
 * solo tienen ordinal se cuentan aparte: fingir un nombre para ellas haria que
 * una busqueda por nombre encuentre algo que en Windows no encontraria.
 *
 * Devuelve el numero de exportaciones con nombre, o un dave_pe_err_t negativo. */
int dave_pe_exports_foreach(const uint8_t *buf, size_t len,
                            const dave_pe_image_t *img,
                            int (*visit)(void *user, const char *name,
                                         uint16_t ordinal, uint32_t rva),
                            void *user);

/* Traduce un RVA a offset de archivo.  Devuelve 0 si el RVA no cae en ninguna
 * seccion con bytes en el archivo (p. ej. .bss), o si el rango [rva, rva+need)
 * se sale de los bytes crudos de su seccion.
 *
 * `need` no es opcional: sin el, el llamador leeria desde un offset valido
 * hasta mas alla del final de la seccion, que es como se lee memoria de otra
 * seccion creyendo que es la propia. */
size_t dave_pe_rva_to_off(const dave_pe_image_t *img, uint32_t rva, uint32_t need);

/* ── materializar la imagen ────────────────────────────────────────────────
 *
 * Convierte el archivo en la IMAGEN que el proceso va a ver: secciones en su
 * RVA, cola virtual en cero, relocations aplicadas y IAT resuelta.
 *
 * Trabaja sobre un buffer plano de `image_len` bytes (>= SizeOfImage).  Eso es
 * a proposito: TODO el cargador menos el mapeo final es aritmetica, y en un
 * buffer se prueba en el host contra PEs reales.  Lo unico que necesita sotKernel
 * despues es reservar el span, copiar este buffer y poner las protecciones.
 *
 * `resolve(user, dll, name, ordinal)` devuelve la direccion con la que se
 * llena cada entrada de la IAT.  Devolver 0 es legal y significa "no
 * resuelta": el Hito 1 la deja apuntando a un stub que registra
 * STATUS_NOT_IMPLEMENTED en vez de saltar a cero, porque el goal pide CERO
 * stubs silenciosos.
 *
 * `load_base` puede diferir de img->image_base: el delta se aplica por
 * relocations.  Si el PE no tiene .reloc y load_base != image_base, se
 * rechaza con DAVE_PE_E_NO_RELOC — cargarlo igual dejaria punteros absolutos
 * apuntando a memoria ajena, que es peor que no cargarlo.
 */
int dave_pe_layout(const uint8_t *file, size_t file_len,
                   const dave_pe_image_t *img,
                   uint8_t *image, size_t image_len,
                   uint64_t load_base,
                   uint64_t (*resolve)(void *user, const char *dll,
                                       const char *name, uint16_t ordinal),
                   void *user);

#endif /* DAVE_PE_H */
