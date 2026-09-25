/*
 * maCH · HITO 9 · el reconocedor de Mach-O · el porque esta en macho.h.
 */
#include "macho.h"
#include <string.h>

/* Los comandos de carga que importan · mach-o/loader.h. */
#define LC_REQ_DYLD        0x80000000u
#define LC_SEGMENT         0x01u
#define LC_SEGMENT_64      0x19u
#define LC_LOAD_DYLIB      0x0Cu
#define LC_LOAD_DYLINKER   0x0Eu
#define LC_UNIXTHREAD      0x05u
#define LC_CODE_SIGNATURE  0x1Du
#define LC_MAIN           (0x28u | LC_REQ_DYLD)

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint32_t bswap32(uint32_t v) {
    return (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

dave_macho_kind_t dave_macho_sniff(const void *buf, size_t len)
{
    if (!buf || len < 4) return DAVE_MACHO_NONE;
    uint32_t m = rd32((const uint8_t *)buf);
    switch (m) {
    case DAVE_MH_MAGIC_64: case DAVE_MH_CIGAM_64: return DAVE_MACHO_64;
    case DAVE_MH_MAGIC_32: case DAVE_MH_CIGAM_32: return DAVE_MACHO_32;
    case DAVE_FAT_MAGIC:   case DAVE_FAT_CIGAM:   return DAVE_MACHO_FAT;
    default: return DAVE_MACHO_NONE;
    }
}

int dave_macho_parse(const void *buf, size_t len, dave_macho_t *out)
{
    if (!buf || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->kind = dave_macho_sniff(buf, len);
    if (out->kind == DAVE_MACHO_NONE) return -1;

    const uint8_t *p = (const uint8_t *)buf;
    uint32_t magic = rd32(p);

    /* EL FAT NO ES UN EJECUTABLE · es un sobre con varios adentro.
     *
     * Decir «Mach-O de 64 bits» sobre un fat seria adivinar cual de los que
     * trae, y la eleccion depende de la maquina que lo abra.  Se cuenta
     * cuantos hay y se dice que es un sobre; el que elige es dyld. */
    if (out->kind == DAVE_MACHO_FAT) {
        out->swapped = (magic == DAVE_FAT_CIGAM);
        if (len < 8) return -1;
        /* El encabezado fat va SIEMPRE en big-endian · es el unico campo del
         * formato con orden fijo, y leerlo al derecho en una maquina little
         * da un numero de arquitecturas absurdo. */
        uint32_t n = bswap32(rd32(p + 4));
        if (n > 64) return -1;          /* ninguna imagen real trae tantas */
        out->n_arch = n;
        /* La primera entrada fat · la que dyld elegiria en x86_64.
         * fat_arch: cputype(4) cpusubtype(4) offset(4) size(4) align(4) */
        if (len >= 8 + 20) {
            out->fat_cputype    = bswap32(rd32(p + 8));
            out->fat_cpusubtype = bswap32(rd32(p + 12));
            out->fat_offset     = bswap32(rd32(p + 16));
            out->fat_size       = bswap32(rd32(p + 20));
        }
        return 0;
    }

    out->swapped = (magic == DAVE_MH_CIGAM_64 || magic == DAVE_MH_CIGAM_32);
    const size_t hdr = (out->kind == DAVE_MACHO_64) ? 32 : 28;
    if (len < hdr) return -1;

#define F(off) (out->swapped ? bswap32(rd32(p + (off))) : rd32(p + (off)))
    out->cputype    = F(4);
    out->cpusubtype = F(8);
    out->filetype   = F(12);
    out->ncmds      = F(16);
    out->sizeofcmds = F(20);
    out->flags      = F(24);
#undef F

    /* La lista de comandos tiene que CABER · un `sizeofcmds` que se pasa del
     * archivo es un Mach-O truncado o fabricado, y recorrerlo igual leeria
     * memoria de al lado.  Se dice que la cabecera no es coherente en vez de
     * devolver una cuenta de segmentos inventada. */
    if (out->ncmds > 4096) return -1;
    if (out->sizeofcmds > len - hdr) return -1;

    size_t at = hdr;
    for (uint32_t i = 0; i < out->ncmds; ++i) {
        if (at + 8 > len) return -1;
        uint32_t cmd     = out->swapped ? bswap32(rd32(p + at))     : rd32(p + at);
        uint32_t cmdsize = out->swapped ? bswap32(rd32(p + at + 4)) : rd32(p + at + 4);
        /* Un `cmdsize` de cero es un bucle infinito, y uno que se pasa del
         * archivo es una lectura fuera de rango.  Los dos son la MISMA
         * defensa y por eso van juntos. */
        if (cmdsize < 8 || cmdsize > len - at) return -1;

        switch (cmd) {
        case LC_SEGMENT: case LC_SEGMENT_64: {
            out->n_segments++;
            /* LC_SEGMENT_64: cmd(4) cmdsize(4) segname(16) vmaddr(8)
             *   vmsize(8) fileoff(8) filesize(8) maxprot(4) initprot(4)
             *   nsects(4) flags(4) */
            if (out->n_segs_parsed < DAVE_MACHO_MAX_SEGS && cmdsize >= 72) {
                int si = (int)out->n_segs_parsed;
                for (int k = 0; k < 15; ++k)
                    out->segs[si].name[k] = (char)p[at + 8 + k];
                out->segs[si].name[15] = 0;
                if (cmd == LC_SEGMENT_64) {
                    out->segs[si].vmaddr  = out->swapped ? ((uint64_t)bswap32((uint32_t)rd64(p+at+24)) | ((uint64_t)bswap32((uint32_t)(rd64(p+at+24)>>32)) << 32)) : rd64(p+at+24);
                    out->segs[si].vmsize  = out->swapped ? ((uint64_t)bswap32((uint32_t)rd64(p+at+32)) | ((uint64_t)bswap32((uint32_t)(rd64(p+at+32)>>32)) << 32)) : rd64(p+at+32);
                    out->segs[si].fileoff = out->swapped ? ((uint64_t)bswap32((uint32_t)rd64(p+at+40)) | ((uint64_t)bswap32((uint32_t)(rd64(p+at+40)>>32)) << 32)) : rd64(p+at+40);
                    out->segs[si].filesize= out->swapped ? ((uint64_t)bswap32((uint32_t)rd64(p+at+48)) | ((uint64_t)bswap32((uint32_t)(rd64(p+at+48)>>32)) << 32)) : rd64(p+at+48);
                    out->segs[si].maxprot = out->swapped ? bswap32(rd32(p+at+56)) : rd32(p+at+56);
                    out->segs[si].initprot= out->swapped ? bswap32(rd32(p+at+60)) : rd32(p+at+60);
                }
                out->n_segs_parsed++;
            }
            break;
        }
        case LC_LOAD_DYLIB: {
            out->n_dylibs++;
            /* LC_LOAD_DYLIB: cmd(4) cmdsize(4) name_offset(4) timestamp(4)
             *   current_version(4) compatibility_version(4) name_string... */
            if (out->n_dylibs_parsed < DAVE_MACHO_MAX_DYLIBS && cmdsize >= 24) {
                uint32_t name_off = out->swapped ? bswap32(rd32(p+at+8)) : rd32(p+at+8);
                if (name_off < cmdsize) {
                    size_t ni = at + name_off;
                    size_t k = 0;
                    while (ni + k < at + cmdsize && k + 1 < DAVE_MACHO_NAME_MAX
                           && p[ni + k])
                    { out->dylibs[out->n_dylibs_parsed].name[k] = (char)p[ni+k]; k++; }
                    out->dylibs[out->n_dylibs_parsed].name[k] = 0;
                    out->n_dylibs_parsed++;
                }
            }
            break;
        }
        case LC_LOAD_DYLINKER:               out->has_dyld = 1;  break;
        case LC_UNIXTHREAD:                  out->has_unixthread = 1; break;
        case LC_CODE_SIGNATURE:              out->has_signature = 1;  break;
        case LC_MAIN:
            out->has_main = 1;
            /* entryoff en +8 · es un offset DESDE EL ARCHIVO, no una
             * direccion virtual.  Confundirlos es el error clasico con este
             * comando y da un punto de entrada que cae en otro segmento. */
            if (cmdsize >= 16 && at + 16 <= len) {
                uint64_t e = rd64(p + at + 8);
                out->entry_off = out->swapped
                    ? ((uint64_t)bswap32((uint32_t)(e >> 32))
                       | ((uint64_t)bswap32((uint32_t)e) << 32))
                    : e;
            }
            break;
        default: break;
        }
        at += cmdsize;
    }
    return 0;
}

const char *dave_macho_cpu_name(uint32_t cputype, uint32_t cpusubtype)
{
    (void)cpusubtype;
    switch (cputype) {
    case 0x01000007u: return "x86_64";
    case 0x00000007u: return "i386";
    case 0x0100000Cu: return "arm64";
    case 0x0000000Cu: return "arm";
    case 0x01000012u: return "ppc64";
    case 0x00000012u: return "ppc";
    default:          return "CPU desconocida";
    }
}

const char *dave_macho_filetype_name(uint32_t filetype)
{
    switch (filetype) {
    case 1:  return "objeto";
    case 2:  return "ejecutable";
    case 6:  return "biblioteca (dylib)";
    case 7:  return "el enlazador dinamico (dyld)";
    case 8:  return "bundle";
    case 10: return "volcado (core)";
    default: return "tipo desconocido";
    }
}

const char *dave_macho_verdict(const dave_macho_t *m)
{
    if (!m) return "sin cabecera";
    if (m->kind == DAVE_MACHO_FAT)
        return "es un sobre con varias arquitecturas · quien elige es dyld, "
               "y sotOs todavia no tiene quien elija";
    /* EL VEREDICTO MAS INFORMATIVO PRIMERO.
     *
     * El orden no es cosmetico: a un analista le sirve saber que el binario
     * es de OTRA arquitectura ANTES que saber que le falta dyld, porque lo
     * primero no se arregla escribiendo codigo. */
    if (m->cputype != 0x01000007u)
        return "es de otra arquitectura · esta maquina es x86-64 y eso no se "
               "arregla con un cargador: haria falta emulacion";
    if (m->filetype != 2)
        return "no es un ejecutable · un dylib o un bundle los carga dyld "
               "dentro de un proceso que ya existe";
    if (m->has_dyld || m->n_dylibs)
        return "necesita dyld · el cargador dinamico de Darwin, que ademas "
               "resuelve los dylibs del sistema; sotOs no lo tiene";
    return "estatico y de esta arquitectura · lo que falta son las TRAMPAS DE "
           "MACH (mach_msg_trap y compania, que no son syscalls de BSD y "
           "viajan por otro camino) y el lado BSD de XNU";
}

/* ── EL LAYOUT · mapear los segmentos ──────────────────────────────────────
 *
 * Copia cada segmento desde su `fileoff` en el archivo hasta su `vmaddr`
 * relativo a `load_base` en el buffer de imagen.
 *
 * Mach-O NO usa relocations como PE · los punteros son relativos o los
 * arregla dyld en tiempo de carga.  Por eso no hay callback de resolve.
 *
 * El `initprot` de cada segmento dice que permisos tiene al arrancar:
 *   0x1 = leer, 0x2 = escribir, 0x4 = ejecutar.
 * Se copia el CONTENIDO del archivo; los permisos los pone la caja. */
int dave_macho_layout(const uint8_t *file, size_t file_len,
                      const dave_macho_t *m,
                      uint8_t *image, size_t image_len,
                      uint64_t load_base)
{
    if (!file || !m || !image) return -1;
    if (m->kind != DAVE_MACHO_64 && m->kind != DAVE_MACHO_32) return -1;

    /* Limpiar la imagen de destino · las secciones que no se llenan quedan
     * en cero, igual que hace el cargador de Windows con las secciones BSS. */
    memset(image, 0, image_len);

    for (uint32_t i = 0; i < m->n_segs_parsed; ++i) {
        const typeof(m->segs[0]) *s = &m->segs[i];
        /* Solo los segmentos con contenido en el archivo · los BSS tienen
         * filesize=0 y vmsize>0, y ya quedaron en cero por el memset. */
        if (!s->filesize) continue;
        /* El offset y el tamano tienen que CABER en el archivo. */
        if (s->fileoff + s->filesize > file_len) return -1;
        /* La direccion destino tiene que caber en la imagen. */
        uint64_t dst = s->vmaddr - load_base;
        if (dst + s->filesize > image_len) return -1;
        memcpy(image + dst, file + s->fileoff, (size_t)s->filesize);
    }
    return 0;
}
