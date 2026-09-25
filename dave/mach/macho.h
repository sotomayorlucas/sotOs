/*
 * maCH · HITO 9 · el reconocedor de Mach-O.
 *
 * QUE ES UN PLACEHOLDER AQUI, Y QUE NO
 *
 * El Hito 9 pide un placeholder para la tercera personalidad: despues de
 * lucAs (Linux) y daVE (NT), un ejecutable de Darwin.  «Placeholder» en este
 * arbol NO quiere decir una funcion vacia con un TODO: quiere decir lo mismo
 * que ya se hizo con el Hito 8 (.NET) — RECONOCER el artefacto, decir QUE es
 * con sus datos de verdad, y decir QUE FALTA para correrlo.
 *
 * La diferencia es medible.  Un binario de Darwin que llega al spawn de sotOs
 * hoy falla en `lucas_elf_validate` y sale por «ELF validation failed», que es
 * cierto y no sirve: no dice que el binario ES valido, ni de que arquitectura,
 * ni que le falta al sistema.  Un analista que ve esa linea concluye que el
 * archivo esta roto.
 *
 * LO QUE SE LEE, Y POR QUE ESO
 *
 * Solo la cabecera y la lista de comandos de carga.  Con eso se contesta:
 *
 *   · si es de 64 o de 32 bits, y si viene en un «fat» con varias;
 *   · para que CPU · x86_64 y arm64 son dos respuestas MUY distintas sobre
 *     esta maquina, y fundirlas en «Mach-O» las pierde;
 *   · si trae LC_MAIN (un ejecutable moderno) o LC_UNIXTHREAD (uno viejo);
 *   · si esta FIRMADO · en Darwin una firma no es un adorno: sin ella el
 *     kernel no lo ejecuta, asi que su ausencia es parte del veredicto;
 *   · cuantos segmentos hay que mapear.
 *
 * NO se mapea nada y no se ejecuta nada.  Lo que falta esta dicho en
 * `dave_macho_verdict()` y es mucho: el cargador de dyld, los `LC_LOAD_DYLIB`,
 * las trampas de Mach (`mach_msg_trap` y compania, que NO son syscalls de BSD
 * y viajan por otro camino) y el lado BSD de XNU.  Decirlo con nombre y
 * apellido es la diferencia entre un hito cumplido y uno fingido.
 *
 * EL BYTE ORDER, Y POR QUE SE MIRA
 *
 * `0xFEEDFACF` y `0xCFFAEDFE` son el mismo magic leido al derecho y al reves.
 * Un Mach-O de PowerPC es big-endian y lo unico que lo distingue de basura es
 * ese orden; tratarlos igual haria que el numero de comandos de carga se lea
 * al reves y el recorrido se fuera del archivo en la primera vuelta.
 */
#ifndef DAVE_MACHO_H
#define DAVE_MACHO_H

#include <stdint.h>
#include <stddef.h>

/* Los magics · mach-o/loader.h y mach-o/fat.h de Darwin. */
#define DAVE_MH_MAGIC_64    0xFEEDFACFu   /* 64 bits, orden nativo   */
#define DAVE_MH_CIGAM_64    0xCFFAEDFEu   /* 64 bits, orden invertido */
#define DAVE_MH_MAGIC_32    0xFEEDFACEu
#define DAVE_MH_CIGAM_32    0xCEFAEDFEu
#define DAVE_FAT_MAGIC      0xCAFEBABEu   /* varias arquitecturas    */
#define DAVE_FAT_CIGAM      0xBEBAFECAu

typedef enum {
    DAVE_MACHO_NONE = 0,   /* no es un Mach-O */
    DAVE_MACHO_64,
    DAVE_MACHO_32,
    DAVE_MACHO_FAT,
} dave_macho_kind_t;

#define DAVE_MACHO_MAX_SEGS   16
#define DAVE_MACHO_MAX_DYLIBS 16
#define DAVE_MACHO_NAME_MAX   64

typedef struct {
    dave_macho_kind_t kind;
    int      swapped;        /* la cabecera esta en el orden contrario */
    uint32_t cputype;        /* CPU_TYPE_* · 0x01000007 = x86_64 */
    uint32_t cpusubtype;
    uint32_t filetype;       /* MH_EXECUTE = 2, MH_DYLIB = 6, … */
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    /* Lo que la lista de comandos de carga dijo. */
    uint32_t n_segments;
    uint64_t entry_off;      /* LC_MAIN · offset desde el inicio del archivo */
    int      has_main;       /* LC_MAIN      · ejecutable moderno */
    int      has_unixthread; /* LC_UNIXTHREAD · ejecutable viejo   */
    int      has_dyld;       /* LC_LOAD_DYLINKER · necesita dyld   */
    int      has_signature;  /* LC_CODE_SIGNATURE                  */
    uint32_t n_dylibs;       /* LC_LOAD_DYLIB · cuantas bibliotecas */
    uint32_t n_arch;         /* solo para FAT */

    /* Los SEGMENTOS con nombre · LC_SEGMENT_64.  Dicen que se mapea donde. */
    struct {
        char     name[16];   /* "__TEXT", "__DATA", … */
        uint64_t vmaddr;
        uint64_t vmsize;
        uint64_t fileoff;
        uint64_t filesize;
        uint32_t maxprot;
        uint32_t initprot;
    } segs[DAVE_MACHO_MAX_SEGS];
    uint32_t n_segs_parsed;

    /* Los DYLIBS con nombre · LC_LOAD_DYLIB.  Dicen de que depende. */
    struct {
        char name[DAVE_MACHO_NAME_MAX];
    } dylibs[DAVE_MACHO_MAX_DYLIBS];
    uint32_t n_dylibs_parsed;

    /* Para FAT · la primera arquitectura (la que elegiria dyld en x86_64). */
    uint32_t fat_cputype;
    uint32_t fat_cpusubtype;
    uint32_t fat_offset;
    uint32_t fat_size;
} dave_macho_t;

/* ¿Es un Mach-O?  Devuelve el tipo sin leer mas que los cuatro primeros
 * bytes · separado del parseo porque el sniffer del spawn solo necesita esto
 * y leerle la cabecera entera a cada ELF que pasa seria caro y ademas
 * mentiroso: «no es Mach-O» es una respuesta de cuatro bytes. */
dave_macho_kind_t dave_macho_sniff(const void *buf, size_t len);

/* Lee la cabecera y recorre los comandos de carga.  Devuelve 0 si la cabecera
 * es coherente, negativo si no.  NO mapea ni ejecuta nada. */
int dave_macho_parse(const void *buf, size_t len, dave_macho_t *out);

/* El nombre de la CPU · "x86_64", "arm64"…  Nunca NULL. */
const char *dave_macho_cpu_name(uint32_t cputype, uint32_t cpusubtype);
/* El nombre del tipo de archivo · "ejecutable", "biblioteca"… */
const char *dave_macho_filetype_name(uint32_t filetype);

/* QUE FALTA para correrlo en esta maquina · una frase, la mas informativa que
 * se pueda decir con lo que se leyo.  Nunca NULL. */
const char *dave_macho_verdict(const dave_macho_t *m);

/* ── EL LAYOUT · mapear los segmentos en un buffer de imagen ───────────────
 *
 * Igual que `dave_pe_layout` para PE: toma el archivo, los segmentos
 * parseados, y un buffer de salida.  Copia cada segmento desde su `fileoff`
 * hasta su `vmaddr` relativo a `load_base`.
 *
 * Mach-O NO usa relocations como PE · los punteros son relativos o se
 * arreglan en tiempo de carga por dyld.  Por eso no hay callback de resolve.
 *
 * Devuelve 0 si el layout es correcto, negativo si no. */
int dave_macho_layout(const uint8_t *file, size_t file_len,
                      const dave_macho_t *m,
                      uint8_t *image, size_t image_len,
                      uint64_t load_base);

#endif /* DAVE_MACHO_H */
