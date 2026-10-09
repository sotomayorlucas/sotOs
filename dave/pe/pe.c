/*
 * daVE · lector de imagen PE32+ · el porque y el contrato estan en pe.h.
 *
 * Sin dependencias de sotOs ni de sotKernel: se compila igual dentro de daVE y en
 * el test de host (src/test/dave_pe_unit/).
 */
#include "pe.h"
#include <string.h>

/* ── lecturas acotadas ─────────────────────────────────────────────────────
 *
 * TODA lectura del archivo pasa por aca.  No es ceremonia: el PE lo elige el
 * atacante, y un `*(uint32_t*)(buf + off)` con `off` sacado del propio archivo
 * es exactamente como se lee fuera del buffer.
 *
 * Devuelven 0 y dejan el destino intacto cuando la lectura no entra; el
 * llamador trata eso como truncamiento. */
static int rd8(const uint8_t *b, size_t len, size_t off, uint8_t *v)
{ if (off + 1 > len) return 0; *v = b[off]; return 1; }

static int rd16(const uint8_t *b, size_t len, size_t off, uint16_t *v)
{
    if (off + 2 > len || off + 2 < off) return 0;
    *v = (uint16_t)(b[off] | ((uint16_t)b[off+1] << 8));
    return 1;
}
static int rd32(const uint8_t *b, size_t len, size_t off, uint32_t *v)
{
    if (off + 4 > len || off + 4 < off) return 0;
    *v = (uint32_t)b[off] | ((uint32_t)b[off+1] << 8)
       | ((uint32_t)b[off+2] << 16) | ((uint32_t)b[off+3] << 24);
    return 1;
}
static int rd64(const uint8_t *b, size_t len, size_t off, uint64_t *v)
{
    uint32_t lo, hi;
    if (!rd32(b, len, off, &lo) || !rd32(b, len, off + 4, &hi)) return 0;
    *v = (uint64_t)lo | ((uint64_t)hi << 32);
    return 1;
}

/* Cadena NUL-terminada dentro del buffer, copiada acotada.
 *
 * El limite superior importa: un nombre de import sin NUL hasta el final del
 * archivo haria que el llamador imprima o compare megabytes. */
static int rd_cstr(const uint8_t *b, size_t len, size_t off, char *out, size_t cap)
{
    if (off >= len || cap == 0) return 0;
    size_t n = 0;
    while (off + n < len && n < cap - 1 && b[off + n] != 0) { out[n] = (char)b[off + n]; n++; }
    if (off + n >= len && (off + n < len ? 0 : 1) && n == cap - 1) { /* truncado por cap */ }
    if (off + n >= len) return 0;        /* se acabo el buffer antes del NUL */
    out[n] = '\0';
    return 1;
}

const char *dave_pe_strerror(int err)
{
    switch (err) {
        case DAVE_PE_OK:              return "ok";
        case DAVE_PE_E_SHORT:         return "el archivo se corta antes de una cabecera";
        case DAVE_PE_E_NOT_MZ:        return "sin firma MZ";
        case DAVE_PE_E_NOT_PE:        return "sin firma PE\\0\\0";
        case DAVE_PE_E_NOT_X64:       return "Machine no es AMD64";
        case DAVE_PE_E_NOT_PE32PLUS:  return "Magic desconocido · ni PE32 ni PE32+";
        case DAVE_PE_E_PE32_WOW64:    return "PE32 de 32 bits · hace falta WoW64 (Hito 7)";
        case DAVE_PE_E_SECTIONS:      return "NumberOfSections invalido";
        case DAVE_PE_E_SECTION_RANGE: return "una seccion apunta fuera del archivo";
        case DAVE_PE_E_ALIGN:         return "alineacion invalida";
        case DAVE_PE_E_IMAGE_SIZE:    return "una seccion se sale de SizeOfImage";
        case DAVE_PE_E_NO_RELOC:      return "hay que rebasar y el PE no tiene .reloc";
        case DAVE_PE_E_IMAGE_BUF:     return "el buffer de imagen es menor que SizeOfImage";
        case DAVE_PE_E_RELOC_TYPE:    return "tipo de relocation no soportado en x64";
        default:                      return "error desconocido";
    }
}

int dave_pe_section_prot(uint32_t ch)
{
    int p = 0;
    if (ch & DAVE_SCN_MEM_READ)    p |= DAVE_PROT_READ;
    if (ch & DAVE_SCN_MEM_WRITE)   p |= DAVE_PROT_WRITE;
    if (ch & DAVE_SCN_MEM_EXECUTE) p |= DAVE_PROT_EXEC;
    /* Sin ningun bit de acceso, Windows la deja LEGIBLE · ver pe.h.  Varios
     * linkers emiten .reloc asi y dejarla inaccesible mata al proceso leyendo
     * sus propias relocations. */
    if (p == 0) p = DAVE_PROT_READ;
    return p;
}

size_t dave_pe_rva_to_off(const dave_pe_image_t *img, uint32_t rva, uint32_t need)
{
    if (!img) return 0;
    for (int i = 0; i < img->n_sections; ++i) {
        const dave_pe_section_t *s = &img->sections[i];
        if (s->raw_size == 0) continue;                 /* .bss · sin bytes */
        if (rva < s->rva) continue;
        uint32_t delta = rva - s->rva;
        if (delta >= s->raw_size) continue;             /* cae en la cola virtual */
        /* El rango pedido tiene que entrar ENTERO en los bytes crudos de esta
         * seccion · sin esto se lee la seccion siguiente creyendo que es esta. */
        if (need > s->raw_size - delta) return 0;
        return (size_t)s->raw_off + delta;
    }
    return 0;
}

int dave_pe_parse(const uint8_t *buf, size_t len, dave_pe_image_t *out)
{
    if (!buf || !out) return DAVE_PE_E_SHORT;
    memset(out, 0, sizeof(*out));

    uint16_t mz;
    if (!rd16(buf, len, 0, &mz)) return DAVE_PE_E_SHORT;
    if (mz != 0x5A4D) return DAVE_PE_E_NOT_MZ;          /* 'MZ' */

    uint32_t e_lfanew;
    if (!rd32(buf, len, 0x3C, &e_lfanew)) return DAVE_PE_E_SHORT;

    uint32_t sig;
    if (!rd32(buf, len, e_lfanew, &sig)) return DAVE_PE_E_SHORT;
    if (sig != 0x00004550) return DAVE_PE_E_NOT_PE;     /* "PE\0\0" */

    const size_t coff = (size_t)e_lfanew + 4;
    uint16_t machine, n_sec, opt_size, characteristics;
    if (!rd16(buf, len, coff + 0,  &machine)) return DAVE_PE_E_SHORT;
    if (!rd16(buf, len, coff + 2,  &n_sec))   return DAVE_PE_E_SHORT;
    if (!rd16(buf, len, coff + 16, &opt_size)) return DAVE_PE_E_SHORT;
    if (!rd16(buf, len, coff + 18, &characteristics)) return DAVE_PE_E_SHORT;

    /* i386 SE NOMBRA APARTE.
     *
     * Un binario de 32 bits de Windows es Machine=0x14C, y falla aqui ANTES
     * de que nadie mire el Magic — asi que el veredicto «PE32, hace falta
     * WoW64» habria sido inalcanzable para un binario real si no se dijera
     * aqui.  Las dos respuestas son ciertas; esta es la accionable.
     *
     * Comprobado contra un artefacto de verdad: AddInProcess32.exe del .NET
     * Framework de este disco es Machine=0x14C, Magic=0x10B. */
    /* i386 YA SE PUEDE CARGAR · el Hito 7 desbloqueo el modo compatibilidad.
     *
     * Lo que sigue siendo verdad es que NO es lo mismo que un PE32+: la
     * cabecera opcional tiene otro tamaño en dos sitios, la imagen tiene que
     * ir por DEBAJO de 4 GiB y el hilo tiene que correr con otro CS.  Por eso
     * se marca y se sigue, en vez de rechazarse.
     *
     * Comprobado contra un artefacto de verdad: AddInProcess32.exe del .NET
     * Framework de este disco es Machine=0x14C, Magic=0x10B. */
    if (machine == 0x014C) out->is_pe32 = 1;
    else if (machine != 0x8664) return DAVE_PE_E_NOT_X64;
    if (n_sec == 0 || n_sec > DAVE_PE_MAX_SECTIONS) return DAVE_PE_E_SECTIONS;

    const size_t opt = coff + 20;
    uint16_t magic;
    if (!rd16(buf, len, opt, &magic)) return DAVE_PE_E_SHORT;
    /* PE32 de 32 bits · SE ENTIENDE, no se puede correr.  Devolver el mismo
     * error que para un magic desconocido tira la unica parte util del
     * veredicto: «no lo puedo correr» y «es de 32 bits» son cosas distintas,
     * y la segunda le dice al analista que le hace falta WoW64. */
    /* EL MAGIC Y LA MAQUINA TIENEN QUE DECIR LO MISMO.
     *
     * Un PE32+ con Machine=i386, o un PE32 con Machine=AMD64, es una cabecera
     * que se contradice: ningun enlazador los produce y el cargador de
     * Windows los rechaza.  Aceptar uno significaria decodificar la cabecera
     * opcional con el ancho equivocado — y eso no falla: da un ImageBase y un
     * directorio de importaciones leidos del sitio de al lado. */
    if (magic == 0x010B) {
        if (!out->is_pe32) return DAVE_PE_E_NOT_PE32PLUS;
    } else if (magic == 0x020B) {
        if (out->is_pe32) return DAVE_PE_E_NOT_X64;
    } else {
        return DAVE_PE_E_NOT_PE32PLUS;
    }

    /* Optional header · PE/COFF §3.4.
     *
     * LA MISMA LECTURA PARA LOS DOS ANCHOS, con dos offsets que cambian.  Un
     * segundo parser para PE32 seria una segunda implementacion del mismo
     * formato, y la que se separe es la que nadie ejercita:
     *
     *   ImageBase        · PE32+ en opt+24 (8 bytes) · PE32 en opt+28 (4)
     *   NumberOfRvaAndSizes · PE32+ en opt+108 · PE32 en opt+92
     *   los directorios  · PE32+ en opt+112 · PE32 en opt+96
     *
     * Todo lo demas —entry, alineaciones, SizeOfImage, subsistema— cae en el
     * MISMO offset en los dos, que es lo que hace que compartir el lector no
     * sea un atajo sino la lectura correcta. */
    const size_t off_base  = out->is_pe32 ? 28  : 24;
    const size_t off_ndirs = out->is_pe32 ? 92  : 108;
    const size_t off_dirs  = out->is_pe32 ? 96  : 112;
    uint32_t entry = 0, sec_align = 0, file_align = 0, img_size = 0, hdr_size = 0;
    uint64_t base = 0;
    uint16_t subsys = 0, dllch = 0;
    uint32_t n_dirs = 0;
    if (!rd32(buf, len, opt + 16, &entry))      return DAVE_PE_E_SHORT;
    if (out->is_pe32) {
        uint32_t b32 = 0;
        if (!rd32(buf, len, opt + off_base, &b32)) return DAVE_PE_E_SHORT;
        base = b32;
    } else {
        if (!rd64(buf, len, opt + off_base, &base)) return DAVE_PE_E_SHORT;
    }
    if (!rd32(buf, len, opt + 32, &sec_align))  return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, opt + 36, &file_align)) return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, opt + 56, &img_size))   return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, opt + 60, &hdr_size))   return DAVE_PE_E_SHORT;
    if (!rd16(buf, len, opt + 68, &subsys))     return DAVE_PE_E_SHORT;
    if (!rd16(buf, len, opt + 70, &dllch))      return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, opt + off_ndirs, &n_dirs)) return DAVE_PE_E_SHORT;

    /* SizeOfStackReserve y SizeOfStackCommit · los DEFAULT de la pila de un
     * hilo.  Viven en el MISMO offset (+72) en los dos anchos, pero SizeOfStackReserve
     * mide 8 bytes en PE32+ y 4 en PE32 — y SizeOfStackCommit arranca justo
     * despues (+80 en PE32+, +76 en PE32).  Leer con el ancho equivocado no
     * falla: da el numero del campo de al lado. */
    out->size_of_stack_reserve = 0;
    out->size_of_stack_commit  = 0;
    if (out->is_pe32) {
        uint32_t r32 = 0, c32 = 0;
        if (!rd32(buf, len, opt + 72, &r32)) return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, opt + 76, &c32)) return DAVE_PE_E_SHORT;
        out->size_of_stack_reserve = r32;
        out->size_of_stack_commit  = c32;
    } else {
        if (!rd64(buf, len, opt + 72, &out->size_of_stack_reserve)) return DAVE_PE_E_SHORT;
        if (!rd64(buf, len, opt + 80, &out->size_of_stack_commit))  return DAVE_PE_E_SHORT;
    }

    /* Alineaciones: potencias de dos, y la de seccion nunca menor que la de
     * archivo.  Un SectionAlignment de 0 haria division por cero rio abajo; uno
     * que no es potencia de dos rompe todo el redondeo del cargador. */
    if (sec_align == 0 || (sec_align & (sec_align - 1)) != 0) return DAVE_PE_E_ALIGN;
    if (file_align == 0 || (file_align & (file_align - 1)) != 0) return DAVE_PE_E_ALIGN;
    if (sec_align < file_align) return DAVE_PE_E_ALIGN;

    out->image_base     = base;
    out->entry_rva      = entry;
    out->size_of_image  = img_size;
    out->size_of_headers= hdr_size;
    out->section_align  = sec_align;
    out->file_align     = file_align;
    out->subsystem      = subsys;
    out->dll_characteristics = dllch;
    out->is_dll         = (characteristics & 0x2000) ? 1 : 0;  /* IMAGE_FILE_DLL */
    out->file_characteristics = (uint16_t)characteristics;

    /* Directorios · el array arranca en opt+112 y cada entrada son 8 bytes.
     * n_dirs viene del archivo, asi que se acota: 16 es el maximo del formato
     * y un valor mayor solo puede ser basura o un intento de lectura larga. */
    const size_t dirs = opt + off_dirs;
    if (n_dirs > 16) n_dirs = 16;
    struct { uint32_t *rva, *size; int idx; } want[] = {
        { &out->export_rva, &out->export_size, 0 },
        { &out->import_rva, &out->import_size, 1 },
        { &out->reloc_rva,  &out->reloc_size,  5 },
        { &out->tls_rva,    &out->tls_size,    9 },
        /* El directorio COM · indice 14.  Su presencia ES la definicion de
         * «ensamblado .NET», y saberlo cambia el veredicto entero: el punto
         * de entrada nativo de uno de estos es un trampolin de tres
         * instrucciones al CLR, asi que analizarlo como nativo mide el
         * trampolin y no la muestra. */
        { &out->clr_rva,    &out->clr_size,   14 },
    };
    for (size_t k = 0; k < sizeof(want)/sizeof(want[0]); ++k) {
        if ((uint32_t)want[k].idx >= n_dirs) continue;
        size_t d = dirs + (size_t)want[k].idx * 8;
        if (!rd32(buf, len, d, want[k].rva))     return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, d + 4, want[k].size)) return DAVE_PE_E_SHORT;
    }

    out->is_dotnet = (out->clr_rva != 0 && out->clr_size != 0);

    /* Tabla de secciones · arranca DESPUES del optional header, cuyo tamaño lo
     * declara la COFF.  No se asume 240: un optional header mas corto o mas
     * largo es legal y asumirlo leeria la tabla del lugar equivocado. */
    const size_t sects = opt + opt_size;
    out->n_sections = 0;
    for (int i = 0; i < (int)n_sec; ++i) {
        size_t sh = sects + (size_t)i * 40;
        dave_pe_section_t *s = &out->sections[i];

        for (int c = 0; c < 8; ++c) {
            uint8_t ch;
            if (!rd8(buf, len, sh + (size_t)c, &ch)) return DAVE_PE_E_SHORT;
            s->name[c] = (char)ch;
        }
        s->name[8] = '\0';           /* el campo del PE NO garantiza el NUL */

        if (!rd32(buf, len, sh + 8,  &s->virtual_size))    return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, sh + 12, &s->rva))             return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, sh + 16, &s->raw_size))        return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, sh + 20, &s->raw_off))         return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, sh + 36, &s->characteristics)) return DAVE_PE_E_SHORT;

        /* Los bytes crudos tienen que estar DENTRO del archivo.  Un
         * PointerToRawData que apunta afuera es el caso clasico de PE
         * malformado, y sin esto el cargador copiaria desde memoria ajena. */
        if (s->raw_size > 0) {
            if ((size_t)s->raw_off > len) return DAVE_PE_E_SECTION_RANGE;
            if ((size_t)s->raw_size > len - (size_t)s->raw_off)
                return DAVE_PE_E_SECTION_RANGE;
        }
        /* Y el span virtual tiene que entrar en SizeOfImage: el cargador
         * reserva ese span y nada mas. */
        {
            uint32_t vsz = dave_pe_vsize(s);
            if (vsz > 0) {
                uint64_t end = (uint64_t)s->rva + vsz;
                if (end > (uint64_t)img_size) return DAVE_PE_E_IMAGE_SIZE;
            }
        }

        s->prot = dave_pe_section_prot(s->characteristics);
        out->n_sections++;
    }

    return DAVE_PE_OK;
}

int dave_pe_relocs_foreach(const uint8_t *buf, size_t len,
                           const dave_pe_image_t *img,
                           int (*apply)(void *, uint32_t, int), void *user)
{
    if (!buf || !img || !apply) return DAVE_PE_E_SHORT;
    if (img->reloc_rva == 0 || img->reloc_size == 0) return 0;   /* sin .reloc */

    size_t off = dave_pe_rva_to_off(img, img->reloc_rva, img->reloc_size);
    if (off == 0) return DAVE_PE_E_SECTION_RANGE;

    const size_t end = off + img->reloc_size;
    int count = 0;
    while (off + 8 <= end) {
        uint32_t page_rva, block_size;
        if (!rd32(buf, len, off, &page_rva))      return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, off + 4, &block_size)) return DAVE_PE_E_SHORT;

        /* COTA INFERIOR OBLIGATORIA.  Un SizeOfBlock de 0 —o menor que la
         * propia cabecera de 8 bytes— deja el offset quieto y el bucle gira
         * para siempre sobre un PE de 40 bytes.  Es el DoS mas barato contra
         * un cargador de PE y no cuesta nada cerrarlo. */
        if (block_size < 8) return DAVE_PE_E_SECTION_RANGE;
        if (off + block_size > end) return DAVE_PE_E_SECTION_RANGE;

        const uint32_t n = (block_size - 8) / 2;
        for (uint32_t i = 0; i < n; ++i) {
            uint16_t e;
            if (!rd16(buf, len, off + 8 + (size_t)i * 2, &e)) return DAVE_PE_E_SHORT;
            int type = (int)(e >> 12);
            if (type == DAVE_REL_ABSOLUTE) continue;     /* relleno de alineacion */
            uint32_t rva = page_rva + (uint32_t)(e & 0x0FFF);
            int rc = apply(user, rva, type);
            if (rc != 0) return rc;
            count++;
        }
        off += block_size;
    }
    return count;
}

int dave_pe_imports_foreach(const uint8_t *buf, size_t len,
                            const dave_pe_image_t *img,
                            int (*bind)(void *, const char *, const char *,
                                        uint16_t, uint32_t),
                            void *user)
{
    if (!buf || !img || !bind) return DAVE_PE_E_SHORT;
    if (img->import_rva == 0) return 0;                 /* sin importaciones */

    int count = 0;
    /* Cada descriptor son 20 bytes y la tabla termina con uno todo en cero.
     * La cota de 4096 descriptores no es decorativa: sin ella, una tabla sin
     * terminador recorre el archivo entero. */
    for (int d = 0; d < 4096; ++d) {
        size_t doff = dave_pe_rva_to_off(img, img->import_rva + (uint32_t)d * 20, 20);
        if (doff == 0) return DAVE_PE_E_SECTION_RANGE;

        uint32_t orig_thunk, name_rva, first_thunk;
        if (!rd32(buf, len, doff + 0,  &orig_thunk))  return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, doff + 12, &name_rva))    return DAVE_PE_E_SHORT;
        if (!rd32(buf, len, doff + 16, &first_thunk)) return DAVE_PE_E_SHORT;
        if (orig_thunk == 0 && name_rva == 0 && first_thunk == 0) break;  /* fin */

        char dll[128] = {0};
        {
            size_t noff = dave_pe_rva_to_off(img, name_rva, 1);
            if (noff == 0 || !rd_cstr(buf, len, noff, dll, sizeof(dll)))
                return DAVE_PE_E_SECTION_RANGE;
        }

        /* La INT (OriginalFirstThunk) es la lista de nombres; la IAT
         * (FirstThunk) es donde va la direccion resuelta.  Si no hay INT se usa
         * la IAT para leer los nombres — es legal y algunos linkers lo hacen. */
        uint32_t names = orig_thunk ? orig_thunk : first_thunk;
        if (names == 0 || first_thunk == 0) continue;

        /* EL THUNK MIDE LO QUE MIDE UN PUNTERO · ocho bytes en PE32+ y
         * CUATRO en PE32, y el bit de «por ordinal» es el mas alto de los dos
         * anchos: 0x8000000000000000 contra 0x80000000.
         *
         * Leer ocho bytes en una tabla de PE32 no falla: junta DOS entradas
         * en una, y el resultado es un RVA de nombre que apunta al medio de
         * otra cosa.  El sintoma fue «una seccion apunta fuera del archivo»
         * sobre un PE32 perfectamente bien formado. */
        const uint32_t tsz = img->is_pe32 ? 4u : 8u;
        const uint64_t ordflag = img->is_pe32 ? 0x80000000ull
                                              : 0x8000000000000000ull;
        for (int i = 0; i < 65536; ++i) {
            uint32_t t_rva   = names       + (uint32_t)i * tsz;
            uint32_t iat_rva = first_thunk + (uint32_t)i * tsz;
            size_t toff = dave_pe_rva_to_off(img, t_rva, tsz);
            if (toff == 0) return DAVE_PE_E_SECTION_RANGE;

            uint64_t thunk;
            if (img->is_pe32) {
                uint32_t t32;
                if (!rd32(buf, len, toff, &t32)) return DAVE_PE_E_SHORT;
                thunk = t32;
            } else {
                if (!rd64(buf, len, toff, &thunk)) return DAVE_PE_E_SHORT;
            }
            if (thunk == 0) break;                       /* fin de esta DLL */

            int rc;
            if (thunk & ordflag) {
                /* Por ordinal · los 16 bits bajos.  No hay nombre que buscar. */
                rc = bind(user, dll, NULL, (uint16_t)(thunk & 0xFFFF), iat_rva);
            } else {
                /* IMAGE_IMPORT_BY_NAME: Hint(2 bytes) + nombre NUL-terminado. */
                char fn[256] = {0};
                size_t hoff = dave_pe_rva_to_off(img, (uint32_t)thunk, 3);
                if (hoff == 0 || !rd_cstr(buf, len, hoff + 2, fn, sizeof(fn)))
                    return DAVE_PE_E_SECTION_RANGE;
                rc = bind(user, dll, fn, 0, iat_rva);
            }
            if (rc != 0) return rc;
            count++;
        }
    }
    return count;
}

/* ── materializar la imagen ─────────────────────────────────────────────────
 * El contrato esta en pe.h.  Todo lo de aca es aritmetica sobre dos buffers:
 * se prueba en el host, y lo unico que queda para sotKernel es reservar el span,
 * copiar y poner protecciones.
 */

struct reloc_ctx {
    uint8_t *image;
    size_t   image_len;
    int64_t  delta;
    int      applied;
};

static int reloc_apply_cb(void *user, uint32_t rva, int type)
{
    struct reloc_ctx *c = user;

    /* En x64 el linker solo emite DIR64 (y ABSOLUTE de relleno, que el
     * recorredor ya filtro).  Cualquier otro tipo en un PE de 64 bits es un
     * archivo malformado o un intento de que escribamos donde no debemos:
     * se rechaza con nombre propio en vez de ignorarse en silencio. */
    if (type != DAVE_REL_DIR64) return DAVE_PE_E_RELOC_TYPE;

    /* El sitio tiene que entrar ENTERO en la imagen.  Un rva cerca del final
     * pasaria un chequeo de "rva < image_len" y despues escribiria 8 bytes
     * afuera · por eso la resta se hace del lado del limite, que ademas no
     * puede desbordar. */
    if ((size_t)rva > c->image_len || (size_t)8 > c->image_len - (size_t)rva)
        return DAVE_PE_E_SECTION_RANGE;

    uint8_t *p = c->image + rva;
    uint64_t v = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16)
               | ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32)
               | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48)
               | ((uint64_t)p[7] << 56);
    v = (uint64_t)((int64_t)v + c->delta);
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
    c->applied++;
    return 0;
}

struct bind_ctx {
    uint8_t *image;
    size_t   image_len;
    uint64_t (*resolve)(void *, const char *, const char *, uint16_t);
    void    *user;
    int      bound;
    int      unresolved;
    /* EL ANCHO DE LA ENTRADA DE LA IAT · cuatro bytes en PE32, ocho en
     * PE32+.  Escribir ocho en una IAT de 32 bits pisa la entrada SIGUIENTE
     * con los bytes altos de la anterior — y como la direccion de un ntdll de
     * 32 bits cabe en cuatro, esos bytes altos son cero: la segunda
     * importacion queda en NULL y el programa salta a 0 al usarla. */
    uint32_t ent;
};

static int bind_apply_cb(void *user, const char *dll, const char *name,
                         uint16_t ordinal, uint32_t iat_rva)
{
    struct bind_ctx *c = user;
    if ((size_t)iat_rva > c->image_len ||
        (size_t)c->ent > c->image_len - (size_t)iat_rva)
        return DAVE_PE_E_SECTION_RANGE;

    uint64_t addr = c->resolve ? c->resolve(c->user, dll, name, ordinal) : 0;
    if (addr == 0) c->unresolved++;

    uint8_t *p = c->image + iat_rva;
    for (uint32_t i = 0; i < c->ent; ++i) p[i] = (uint8_t)(addr >> (8 * i));
    c->bound++;
    return 0;
}

int dave_pe_layout(const uint8_t *file, size_t file_len,
                   const dave_pe_image_t *img,
                   uint8_t *image, size_t image_len,
                   uint64_t load_base,
                   uint64_t (*resolve)(void *, const char *, const char *, uint16_t),
                   void *user)
{
    if (!file || !img || !image) return DAVE_PE_E_SHORT;
    if (image_len < (size_t)img->size_of_image) return DAVE_PE_E_IMAGE_BUF;

    const int64_t delta = (int64_t)(load_base - img->image_base);

    /* Rebasar sin .reloc deja todo puntero absoluto del binario apuntando a
     * memoria que no es suya.  Cargarlo igual es peor que rechazarlo: el
     * proceso arranca y se corrompe en el primer uso de una direccion
     * absoluta, lejos de la causa. */
    /* LA REGLA DE WINDOWS · lo que impide rebasar es la bandera IMAGE_FILE_RELOCS_STRIPPED, no la falta de directorio: una imagen
     * sin direcciones absolutas (todo relativo a RIP, como el user32 propio de daVE) no tiene NADA que reubicar y el enlazador omite
     * la seccion vacia.  Con la bandera puesta, si: rechazarla.  Y un EXE sin .reloc tambien (dave_pe_unit grupo 17: hello.exe tiene
     * punteros absolutos sin la bandera; un EXE se carga en su base, asi que rebasarlo es la excepcion que se paga cara). */
    if (delta != 0 && (img->reloc_rva == 0 || img->reloc_size == 0) &&
        ((img->file_characteristics & 0x0001) || !img->is_dll))
        return DAVE_PE_E_NO_RELOC;

    /* CERO PRIMERO, y es lo que garantiza dos cosas distintas: la cola virtual
     * de cada seccion (.bss) y el relleno entre secciones.  Sin esto el
     * proceso veria lo que hubiera en el buffer — que en un cargador que
     * detona malware es memoria de la muestra ANTERIOR. */
    memset(image, 0, image_len);

    /* Las cabeceras se mapean · el propio binario las lee (un PE que busca su
     * PEB->ImageBaseAddress y camina su tabla de secciones es lo normal, no
     * una rareza de malware). */
    if (img->size_of_headers > 0) {
        size_t n = img->size_of_headers;
        if (n > file_len) n = file_len;
        if (n > image_len) n = image_len;
        memcpy(image, file, n);
    }

    for (int i = 0; i < img->n_sections; ++i) {
        const dave_pe_section_t *s = &img->sections[i];
        if (s->raw_size == 0) continue;               /* .bss · queda en cero */

        /* Se copia el MINIMO entre raw y virtual.  raw_size esta redondeado a
         * FileAlignment y suele ser MAYOR que virtual_size: copiar raw_size
         * entero pisaria el principio de la seccion siguiente con relleno. */
        uint32_t vsz = dave_pe_vsize(s);
        uint32_t n   = (s->raw_size < vsz) ? s->raw_size : vsz;

        if ((size_t)s->raw_off > file_len || (size_t)n > file_len - (size_t)s->raw_off)
            return DAVE_PE_E_SECTION_RANGE;
        if ((size_t)s->rva > image_len || (size_t)n > image_len - (size_t)s->rva)
            return DAVE_PE_E_IMAGE_SIZE;

        memcpy(image + s->rva, file + s->raw_off, n);
    }

    if (delta != 0) {
        struct reloc_ctx rc = { image, image_len, delta, 0 };
        int r = dave_pe_relocs_foreach(file, file_len, img, reloc_apply_cb, &rc);
        if (r < 0) return r;
    }

    {
        struct bind_ctx bc = { image, image_len, resolve, user, 0, 0,
                               img->is_pe32 ? 4u : 8u };
        int r = dave_pe_imports_foreach(file, file_len, img, bind_apply_cb, &bc);
        if (r < 0) return r;
    }

    return DAVE_PE_OK;
}

/* ── exportaciones · el porque esta en pe.h ───────────────────────────────*/
int dave_pe_exports_foreach(const uint8_t *buf, size_t len,
                            const dave_pe_image_t *img,
                            int (*visit)(void *user, const char *name,
                                         uint16_t ordinal, uint32_t rva),
                            void *user)
{
    if (!buf || !img || !visit) return DAVE_PE_E_SHORT;
    if (img->export_rva == 0 || img->export_size == 0) return 0;

    size_t d = dave_pe_rva_to_off(img, img->export_rva, 40);
    if (!d) return DAVE_PE_E_SECTION_RANGE;

    uint32_t base = 0, nfun = 0, nname = 0, afun = 0, anam = 0, aord = 0;
    if (!rd32(buf, len, d + 16, &base))  return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, d + 20, &nfun))  return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, d + 24, &nname)) return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, d + 28, &afun))  return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, d + 32, &anam))  return DAVE_PE_E_SHORT;
    if (!rd32(buf, len, d + 36, &aord))  return DAVE_PE_E_SHORT;

    /* Cota superior · el archivo es hostil.
     *
     * MEDIDO: quitarla no deja leer fuera del buffer.  `rd32` acota cada
     * lectura y `dave_pe_rva_to_off` acota los arrays, asi que un
     * NumberOfNames de 0xFFFFFFFF —y hasta el de 0x40000000, que desborda la
     * multiplicacion por 4 y le pasa un `need` de cero a rva_to_off— termina
     * en E_SHORT igual.  El test lo comprueba con los dos valores.
     *
     * Se queda porque convierte O(tamaño del archivo) en O(1): sin ella, un PE
     * grande con NumberOfNames absurdo hace que el cargador ejecute cientos de
     * miles de lecturas acotadas antes de rendirse, una vez por cada recorrido
     * de exportaciones.  No es memoria ajena, es trabajo regalado a quien trae
     * el archivo. */
    if (nname > 0x10000u || nfun > 0x10000u) return DAVE_PE_E_SECTIONS;

    size_t on = nname ? dave_pe_rva_to_off(img, anam, nname * 4) : 0;
    size_t oo = nname ? dave_pe_rva_to_off(img, aord, nname * 2) : 0;
    size_t of = nfun  ? dave_pe_rva_to_off(img, afun, nfun * 4)  : 0;
    if (nname && (!on || !oo)) return DAVE_PE_E_SECTION_RANGE;
    if (nfun && !of)           return DAVE_PE_E_SECTION_RANGE;

    int seen = 0;
    for (uint32_t i = 0; i < nname; ++i) {
        uint32_t nrva = 0;
        uint16_t ord_idx = 0;
        if (!rd32(buf, len, on + i * 4, &nrva)) return DAVE_PE_E_SHORT;
        if (!rd16(buf, len, oo + i * 2, &ord_idx)) return DAVE_PE_E_SHORT;

        size_t noff = dave_pe_rva_to_off(img, nrva, 1);
        if (!noff) return DAVE_PE_E_SECTION_RANGE;
        /* El nombre tiene que terminar DENTRO del buffer · un nombre sin NUL
         * es otro clasico, y copiarlo hasta el primer cero que aparezca lee
         * mas alla del archivo. */
        size_t e = noff;
        while (e < len && buf[e]) ++e;
        if (e >= len) return DAVE_PE_E_SECTION_RANGE;

        if (ord_idx >= nfun) continue;      /* indice fuera de la tabla */
        uint32_t frva = 0;
        if (!rd32(buf, len, of + (size_t)ord_idx * 4, &frva)) return DAVE_PE_E_SHORT;
        if (frva == 0) continue;            /* hueco */

        int r = visit(user, (const char *)(buf + noff),
                      (uint16_t)(base + ord_idx), frva);
        if (r) return r;
        seen++;
    }
    return seen;
}
