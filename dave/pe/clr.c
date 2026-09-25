/*
 * daVE · HITO 8 · el lector del encabezado .NET · el porque esta en clr.h.
 */
#include "clr.h"
#include <string.h>

static uint32_t rd32(const uint8_t *p)
{ return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
       | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint16_t rd16(const uint8_t *p)
{ return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }

#define DAVE_META_SIG 0x424A5342u   /* "BSJB" · little-endian */

int dave_clr_parse(const uint8_t *buf, size_t len, uint32_t clr_rva,
                   size_t (*rva_to_off)(void *, uint32_t, uint32_t), void *user,
                   dave_clr_t *out)
{
    if (!buf || !out || !rva_to_off || !clr_rva) return -1;
    memset(out, 0, sizeof(*out));

    size_t o = rva_to_off(user, clr_rva, 72);
    if (o == 0 || o + 72 > len) return -1;

    const uint8_t *h = buf + o;
    out->cb = rd32(h + 0);
    /* EL TAMAÑO DECLARADO TIENE QUE SER 72.
     *
     * Es el unico campo del COR20 que no depende del contenido, asi que es el
     * unico que puede decir «esto no es un COR20» antes de creerle al resto.
     * Sin la comprobacion, un directorio COM que apunta a basura produce una
     * version de runtime y un token perfectamente plausibles — y eso no
     * falla: da un informe equivocado. */
    if (out->cb != 72) return -1;

    out->runtime_major = rd16(h + 4);
    out->runtime_minor = rd16(h + 6);
    out->meta_rva      = rd32(h + 8);
    out->meta_size     = rd32(h + 12);
    out->flags         = rd32(h + 16);
    out->entry_token   = rd32(h + 20);
    out->resources_rva = rd32(h + 24);
    out->resources_size= rd32(h + 28);
    out->strongname_rva  = rd32(h + 32);
    out->strongname_size = rd32(h + 36);
    out->vtfixups_rva    = rd32(h + 48);
    out->vtfixups_size   = rd32(h + 52);

    /* ── el encabezado de METADATOS ───────────────────────────────────────
     *
     * Es OPCIONAL de leer: un COR20 coherente ya dice mucho, y un ensamblado
     * con los metadatos truncados sigue siendo un ensamblado.  Por eso su
     * fallo no invalida el resultado — se marca `meta_ok` y se sigue.
     *
     * La VERSION no esta en el COR20: los campos `runtime_major/minor` dicen
     * la version del FORMATO (2.5 desde .NET 2.0), no la del runtime.  La del
     * runtime es una cadena aqui adentro, y confundirlas hace que todo .NET
     * moderno se reporte como «v2.5». */
    if (!out->meta_rva || !out->meta_size) return 0;
    size_t mo = rva_to_off(user, out->meta_rva, 16);
    if (mo == 0 || mo + 16 > len) return 0;
    if (rd32(buf + mo) != DAVE_META_SIG) return 0;

    uint32_t vlen = rd32(buf + mo + 12);
    if (vlen > 256 || mo + 16 + vlen > len) return 0;
    {
        size_t k = 0;
        while (k < vlen && k + 1 < sizeof(out->version) && buf[mo + 16 + k])
        { out->version[k] = (char)buf[mo + 16 + k]; k++; }
        out->version[k] = 0;
    }
    /* La cadena viene ALINEADA A CUATRO · `vlen` ya lo incluye (por eso puede
     * traer NULs de relleno detras), y saltar `strlen` en vez de `vlen`
     * dejaria el puntero a mitad de camino. */
    size_t at = mo + 16 + vlen;
    if (at + 4 > len) return 0;
    uint32_t ns = rd16(buf + at + 2);
    at += 4;
    if (ns > DAVE_CLR_MAX_STREAMS) ns = DAVE_CLR_MAX_STREAMS;
    for (uint32_t i = 0; i < ns; ++i) {
        if (at + 8 > len) return 0;
        out->stream[i].off  = rd32(buf + at);
        out->stream[i].size = rd32(buf + at + 4);
        at += 8;
        size_t k = 0;
        while (at < len && buf[at]) {
            if (k + 1 < sizeof(out->stream[i].name)) out->stream[i].name[k++] = (char)buf[at];
            at++;
        }
        out->stream[i].name[k] = 0;
        at++;                       /* el NUL */
        at = (at + 3u) & ~(size_t)3u;  /* …y el nombre tambien va alineado */
        out->n_streams++;
    }
    out->meta_ok = 1;
    return 0;
}

const char *dave_clr_token_table(uint32_t token)
{
    /* El byte ALTO es la tabla · el resto es la fila.  Que el entry point
     * apunte a `MethodDef` es lo normal; que apunte a `File` significa que
     * esta en OTRO modulo del mismo ensamblado, y eso cambia donde hay que
     * mirar. */
    switch (token >> 24) {
    case 0x00: return "Module";
    case 0x01: return "TypeRef";
    case 0x02: return "TypeDef";
    case 0x04: return "Field";
    case 0x06: return "MethodDef";
    case 0x0A: return "MemberRef";
    case 0x20: return "Assembly";
    case 0x23: return "AssemblyRef";
    case 0x26: return "File";
    default:   return "tabla desconocida";
    }
}

const char *dave_clr_verdict(const dave_clr_t *c)
{
    if (!c) return "sin cabecera";
    /* EL ORDEN ES POR LO QUE LE SIRVE A QUIEN LEE · igual que en maCH.
     *
     * Que el ensamblado sea MIXTO importa antes que cualquier otra cosa: un
     * ensamblado con codigo nativo adentro puede hacer cosas que el IL no, y
     * ademas su punto de entrada PUEDE ser nativo — o sea que analizarlo como
     * «solo IL» mide la mitad. */
    if (c->flags & DAVE_COMIMAGE_NATIVE_ENTRYPOINT)
        return "el punto de entrada es NATIVO, no IL · el ensamblado es mixto "
               "y esa parte si se puede ejecutar";
    if (!(c->flags & DAVE_COMIMAGE_ILONLY))
        return "NO es de IL puro · lleva codigo nativo adentro, que es una "
               "superficie que el IL no tiene";
    if (c->flags & DAVE_COMIMAGE_IL_LIBRARY)
        return "es una biblioteca de IL · no tiene punto de entrada propio";
    return "IL puro · lo que falta es CoreCLR entero (JIT, GC y la superficie "
           "de Win32 que el framework usa); el punto de entrada de verdad es "
           "el token, no la cabecera del PE";
}

/* ── LAS TABLAS DE METADATOS ─────────────────────────────────────────────
 *
 * El flujo `#~` es un indice de tablas con filas de tamano fijo.  Muchas
 * columnas son indices a `#Strings` (los nombres) o `#Blob` (las firmas).
 * Leerlos es la diferencia entre «es .NET» y «define estos tipos, tiene estos
 * metodos y referencia estas bibliotecas».
 *
 * Los indices son de 2 o 4 bytes segun el byte `HeapSizes` del header del
 * `#~`: bit 0 → #Strings, bit 1 → #GUID, bit 2 → #Blob.  Los indices a
 * TABLAS son de 2 bytes si todas las tablas tienen < 65536 filas (que es el
 * caso de cualquier ensamblado real de una aplicacion).  Los indices
 * CODIFICADOS (como `Extends`) son de 2 o 4 bytes segun las filas maximas de
 * las tablas que referencian.
 *
 * Se leen SOLO las tres tablas que dicen que hace el ensamblado: TypeDef,
 * MethodDef y AssemblyRef.  Las otras 20+ tablas se cuentan pero no se
 * parsean — no aportan al veredicto de «que es esto». */

/* El tamano de un indice a un flujo (Strings/GUID/Blob): 2 o 4 bytes. */
static uint32_t heap_idx_size(uint8_t heap_sizes, int bit)
{ return (heap_sizes & (1u << bit)) ? 4u : 2u; }

/* El tamano de un indice a una tabla: 2 bytes si todas tienen < 65536 filas. */
static uint32_t table_idx_size(const uint32_t *rows, int ntabs)
{
    for (int i = 0; i < ntabs; ++i)
        if (rows[i] >= 65536) return 4;
    return 2;
}

/* El tamano de un indice codificado · el tag se guarda en los bits bajos.
 * `tag_bits` es cuantos bits necesita el tag, `ntables` cuantas tablas puede
 * referenciar. */
static uint32_t coded_idx_size(const uint32_t *rows, int ntabs,
                               const uint8_t *tables, int nrefs, int tag_bits)
{
    uint32_t max = 0;
    for (int i = 0; i < nrefs; ++i) {
        int t = tables[i];
        if (t < ntabs && rows[t] > max) max = rows[t];
    }
    uint32_t limit = 1u << (16 - tag_bits);
    return (max >= limit) ? 4 : 2;
}

static uint32_t rd_idx(const uint8_t *p, uint32_t sz)
{ return sz == 4 ? rd32(p) : rd16(p); }

/* Lee una cadena de `#Strings` por su indice (offset dentro del flujo). */
static void read_str(const uint8_t *str_base, size_t str_len, uint32_t idx,
                     char *out, size_t cap)
{
    out[0] = 0;
    if (!str_base || idx >= str_len) return;
    size_t k = 0;
    while (idx + k < str_len && str_base[idx + k] && k + 1 < cap)
    { out[k] = (char)str_base[idx + k]; k++; }
    out[k] = 0;
}

int dave_clr_parse_tables(const uint8_t *buf, size_t len,
                          const dave_clr_t *clr,
                          size_t (*rva_to_off)(void *, uint32_t, uint32_t),
                          void *user, dave_clr_tables_t *out)
{
    if (!buf || !clr || !out || !rva_to_off) return -1;
    memset(out, 0, sizeof(*out));
    if (!clr->meta_ok) return -1;

    /* Buscar los flujos `#~` (o `#-`) y `#Strings`. */
    const uint8_t *tilde = NULL;  size_t tilde_len = 0;
    const uint8_t *strings = NULL; size_t strings_len = 0;
    for (uint32_t i = 0; i < clr->n_streams; ++i) {
        const char *nm = clr->stream[i].name;
        if (!strcmp(nm, "#~") || !strcmp(nm, "#-")) {
            size_t off = rva_to_off(user, clr->meta_rva + clr->stream[i].off,
                                    clr->stream[i].size);
            if (off && off + clr->stream[i].size <= len) {
                tilde = buf + off;
                tilde_len = clr->stream[i].size;
            }
        }
        if (!strcmp(nm, "#Strings")) {
            size_t off = rva_to_off(user, clr->meta_rva + clr->stream[i].off,
                                    clr->stream[i].size);
            if (off && off + clr->stream[i].size <= len) {
                strings = buf + off;
                strings_len = clr->stream[i].size;
            }
        }
    }
    if (!tilde || tilde_len < 24) return -1;

    /* ── el header del `#~` ────────────────────────────────────────────────
     *  +0  reserved(4)  +4  major(1)  +5  minor(1)
     *  +6  heap_sizes(1) +7  reserved(1)
     *  +8  valid(8)     +16 sorted(8)
     *  +24 rows[N]      — un uint32 por cada tabla presente, en orden. */
    uint8_t heap_sizes = tilde[6];
    uint32_t str_sz = heap_idx_size(heap_sizes, 0);
    uint32_t guid_sz = heap_idx_size(heap_sizes, 1);
    uint32_t blob_sz = heap_idx_size(heap_sizes, 2);

    uint64_t valid = (uint64_t)rd32(tilde + 8) | ((uint64_t)rd32(tilde + 12) << 32);

    /* Contar tablas presentes y leer sus filas. */
    int ntabs = 0;
    uint8_t present[64];
    uint32_t rows[64];
    memset(rows, 0, sizeof(rows));
    for (int t = 0; t < 64; ++t) {
        if (valid & (1ull << t)) present[ntabs++] = (uint8_t)t;
    }
    size_t at = 24;
    for (int i = 0; i < ntabs; ++i) {
        if (at + 4 > tilde_len) return -1;
        rows[present[i]] = rd32(tilde + at);
        out->table_rows[present[i]] = rows[present[i]];
        at += 4;
    }

    uint32_t tid_sz = table_idx_size(rows, 64);

    /* ── localizar el inicio de cada tabla ─────────────────────────────────
     *
     * Las tablas van en orden de id, y cada una ocupa `rows[id] * row_size`.
     * Hay que calcular el tamano de TODAS las anteriores para llegar a la
     * que nos interesa. */
    size_t data = at;   /* inicio de las tablas */

    /* Indices codificados que usan las tablas que parseamos. */
    static const uint8_t typedef_or_ref[] = { 0x02, 0x01, 0x1B };
    uint32_t extends_sz = coded_idx_size(rows, 64, typedef_or_ref, 3, 2);

    static const uint8_t res_scope[] = { 0x00, 0x1A, 0x23, 0x01 };
    uint32_t res_scope_sz = coded_idx_size(rows, 64, res_scope, 4, 2);

    static const uint8_t member_ref_parent[] = { 0x02, 0x01, 0x1A, 0x06, 0x1B };
    uint32_t mrp_sz = coded_idx_size(rows, 64, member_ref_parent, 5, 3);

    static const uint8_t has_constant[] = { 0x04, 0x08, 0x17 };
    uint32_t hc_sz = coded_idx_size(rows, 64, has_constant, 3, 2);

    static const uint8_t has_custom_attr[] = {
        0x06,0x04,0x01,0x02,0x08,0x09,0x0A,0x00,0x0E,0x17,0x14,0x11,
        0x1A,0x1B,0x20,0x23,0x26,0x27,0x28,0x2A,0x2C,0x2B };
    uint32_t hca_sz = coded_idx_size(rows, 64, has_custom_attr, 22, 5);

    static const uint8_t custom_attr_type[] = { 0x06, 0x0A };
    uint32_t cat_sz = coded_idx_size(rows, 64, custom_attr_type, 2, 3);

    static const uint8_t has_field_marshal[] = { 0x04, 0x08 };
    uint32_t hfm_sz = coded_idx_size(rows, 64, has_field_marshal, 2, 1);

    static const uint8_t has_decl_security[] = { 0x02, 0x06, 0x20 };
    uint32_t hds_sz = coded_idx_size(rows, 64, has_decl_security, 3, 2);

    static const uint8_t member_forwarded[] = { 0x04, 0x06 };
    uint32_t mf_sz = coded_idx_size(rows, 64, member_forwarded, 2, 1);

    static const uint8_t has_semantics[] = { 0x14, 0x17 };
    uint32_t hs_sz = coded_idx_size(rows, 64, has_semantics, 2, 1);

    static const uint8_t method_def_or_ref[] = { 0x06, 0x0A };
    uint32_t mdr_sz = coded_idx_size(rows, 64, method_def_or_ref, 2, 1);

    static const uint8_t type_or_method_def[] = { 0x02, 0x06 };
    uint32_t tom_sz = coded_idx_size(rows, 64, type_or_method_def, 2, 1);

    static const uint8_t implementation[] = { 0x26, 0x23, 0x27 };
    uint32_t impl_sz = coded_idx_size(rows, 64, implementation, 3, 2);

    /* Tabla 0x03/0x05/0x07/0x13/0x16 · solo existen en `#-` (sin comprimir).
     * Su fila es un solo indice de tabla. */
    uint32_t ptr_rowsz = tid_sz;

    size_t pos = data;
    size_t typedef_off = 0, methoddef_off = 0, assemblyref_off = 0;
    uint32_t typedef_rowsz = 0, methoddef_rowsz = 0, assemblyref_rowsz = 0;

    for (int t = 0; t < 64; ++t) {
        if (!rows[t]) continue;
        uint32_t rowsz = 0;
        switch (t) {
        case 0x00: rowsz = 2 + str_sz + guid_sz * 3; break;                    /* Module */
        case 0x01: rowsz = res_scope_sz + str_sz * 2; break;                   /* TypeRef */
        case 0x02: rowsz = 4 + str_sz * 2 + extends_sz + tid_sz * 2;           /* TypeDef */
                   typedef_off = pos; typedef_rowsz = rowsz; break;
        case 0x03: rowsz = ptr_rowsz; break;                                   /* FieldPtr */
        case 0x04: rowsz = 2 + str_sz + blob_sz; break;                        /* Field */
        case 0x05: rowsz = ptr_rowsz; break;                                   /* MethodPtr */
        case 0x06: rowsz = 4 + 2 + 2 + str_sz + blob_sz + tid_sz;              /* MethodDef */
                   methoddef_off = pos; methoddef_rowsz = rowsz; break;
        case 0x07: rowsz = ptr_rowsz; break;                                   /* ParamPtr */
        case 0x08: rowsz = 2 + 2 + str_sz; break;                              /* Param */
        case 0x09: rowsz = tid_sz + extends_sz; break;                         /* InterfaceImpl */
        case 0x0A: rowsz = mrp_sz + str_sz + blob_sz; break;                   /* MemberRef */
        case 0x0B: rowsz = 2 + hc_sz + blob_sz; break;                         /* Constant */
        case 0x0C: rowsz = hca_sz + cat_sz + blob_sz; break;                   /* CustomAttribute */
        case 0x0D: rowsz = hfm_sz + blob_sz; break;                            /* FieldMarshal */
        case 0x0E: rowsz = 2 + hds_sz + blob_sz; break;                        /* DeclSecurity */
        case 0x0F: rowsz = 2 + 4 + tid_sz; break;                              /* ClassLayout */
        case 0x10: rowsz = 4 + tid_sz; break;                                  /* FieldLayout */
        case 0x11: rowsz = blob_sz; break;                                     /* StandAloneSig */
        case 0x12: rowsz = tid_sz * 2; break;                                  /* EventMap */
        case 0x13: rowsz = ptr_rowsz; break;                                   /* EventPtr */
        case 0x14: rowsz = 2 + str_sz + extends_sz; break;                     /* Event */
        case 0x15: rowsz = tid_sz * 2; break;                                  /* PropertyMap */
        case 0x16: rowsz = ptr_rowsz; break;                                   /* PropertyPtr */
        case 0x17: rowsz = 2 + str_sz + blob_sz; break;                        /* Property */
        case 0x18: rowsz = 2 + tid_sz + hs_sz; break;                          /* MethodSemantics */
        case 0x19: rowsz = tid_sz + mdr_sz * 2; break;                         /* MethodImpl */
        case 0x1A: rowsz = str_sz; break;                                      /* ModuleRef */
        case 0x1B: rowsz = blob_sz; break;                                     /* TypeSpec */
        case 0x1C: rowsz = 2 + mf_sz + str_sz + tid_sz; break;                 /* ImplMap */
        case 0x1D: rowsz = 4 + tid_sz; break;                                  /* FieldRVA */
        case 0x20: rowsz = 4 + 8 + 4 + blob_sz + str_sz * 2; break;            /* Assembly */
        case 0x21: rowsz = 4; break;                                           /* AssemblyProcessor */
        case 0x22: rowsz = 12; break;                                          /* AssemblyOS */
        case 0x23: rowsz = 8 + 4 + blob_sz + str_sz * 2 + blob_sz;             /* AssemblyRef */
                   assemblyref_off = pos; assemblyref_rowsz = rowsz; break;
        case 0x24: rowsz = 4 + tid_sz; break;                                  /* AssemblyRefProcessor */
        case 0x25: rowsz = 12 + tid_sz; break;                                 /* AssemblyRefOS */
        case 0x26: rowsz = 4 + str_sz + blob_sz; break;                        /* File */
        case 0x27: rowsz = 8 + str_sz * 2 + impl_sz; break;                    /* ExportedType */
        case 0x28: rowsz = 8 + str_sz + impl_sz; break;                        /* ManifestResource */
        case 0x29: rowsz = tid_sz * 2; break;                                  /* NestedClass */
        case 0x2A: rowsz = 2 + 2 + tom_sz + str_sz; break;                     /* GenericParam */
        case 0x2B: rowsz = mdr_sz + blob_sz; break;                            /* MethodSpec */
        case 0x2C: rowsz = tid_sz + extends_sz; break;                         /* GenericParamConstraint */
        default:
            /* Tabla desconocida · no se puede saltar sin el tamano.
             * Se para aca: mejor fallar que inventar un informe. */
            return -1;
        }
        pos += (size_t)rows[t] * rowsz;
    }

    /* ── leer las tres tablas que importan ───────────────────────────────── */

    /* TypeDef · los tipos que DEFINE este ensamblado. */
    if (typedef_off && typedef_rowsz) {
        uint32_t n = rows[0x02];
        if (n > DAVE_CLR_MAX_ROWS) n = DAVE_CLR_MAX_ROWS;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t *r = tilde + typedef_off + (size_t)i * typedef_rowsz;
            if (r + typedef_rowsz > tilde + tilde_len) break;
            uint32_t name_idx = rd_idx(r + 4, str_sz);
            uint32_t ns_idx   = rd_idx(r + 4 + str_sz, str_sz);
            read_str(strings, strings_len, name_idx,
                     out->typedefs[out->n_typedefs].name,
                     DAVE_CLR_NAME_MAX);
            read_str(strings, strings_len, ns_idx,
                     out->typedefs[out->n_typedefs].ns,
                     DAVE_CLR_NAME_MAX);
            out->n_typedefs++;
        }
    }

    /* MethodDef · los metodos que DEFINE este ensamblado.
     * Ademas del nombre, se lee el RVA para poder parsear el cuerpo IL. */
    if (methoddef_off && methoddef_rowsz) {
        uint32_t n = rows[0x06];
        if (n > DAVE_CLR_MAX_ROWS) n = DAVE_CLR_MAX_ROWS;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t *r = tilde + methoddef_off + (size_t)i * methoddef_rowsz;
            if (r + methoddef_rowsz > tilde + tilde_len) break;
            uint32_t rva = rd32(r);
            uint32_t name_idx = rd_idx(r + 8, str_sz);
            read_str(strings, strings_len, name_idx,
                     out->methods[out->n_methods].name,
                     DAVE_CLR_NAME_MAX);
            out->methods[out->n_methods].rva = rva;

            /* El cuerpo IL · si el RVA no es cero, el header dice el
             * tamano del codigo y la profundidad de la pila.  Tiny header:
             *   byte 0: bits 7-2 = code_size (max 63), bits 1-0 = 0x2
             * Fat header:
             *   byte 0-1: flags, byte 2: header size en dwords*4
             *   byte 2-3: max_stack, byte 4-7: code_size, byte 8-11: local var sig */
            if (rva) {
                size_t body_off = rva_to_off(user, rva, 1);
                if (body_off && body_off < len) {
                    uint8_t hdr = buf[body_off];
                    if ((hdr & 0x3) == 0x2) {
                        /* Tiny */
                        out->methods[out->n_methods].code_size = (hdr >> 2) & 0x3F;
                        out->methods[out->n_methods].max_stack = 8;
                    } else if ((hdr & 0x3) == 0x3) {
                        /* Fat */
                        if (body_off + 12 <= len) {
                            out->methods[out->n_methods].max_stack =
                                rd16(buf + body_off + 2);
                            out->methods[out->n_methods].code_size =
                                rd32(buf + body_off + 4);
                        }
                    }
                }
            }
            out->n_methods++;
        }
    }

    /* MemberRef · las APIs que LLAMA este ensamblado (metodos externos).
     * Fila: Class(coded MemberRefParent) + Name(str) + Signature(blob) */
    {
        /* Buscar la tabla MemberRef (0x0A) y calcular su offset. */
        size_t mrp_pos = data;
        size_t memberref_off = 0;
        uint32_t memberref_rowsz = 0;
        for (int t = 0; t <= 0x0A; ++t) {
            if (!rows[t]) continue;
            uint32_t rowsz = 0;
            switch (t) {
            case 0x00: rowsz = 2 + str_sz + guid_sz * 3; break;
            case 0x01: rowsz = res_scope_sz + str_sz * 2; break;
            case 0x02: rowsz = 4 + str_sz * 2 + extends_sz + tid_sz * 2; break;
            case 0x03: rowsz = tid_sz; break;
            case 0x04: rowsz = 2 + str_sz + blob_sz; break;
            case 0x05: rowsz = tid_sz; break;
            case 0x06: rowsz = 4 + 2 + 2 + str_sz + blob_sz + tid_sz; break;
            case 0x07: rowsz = tid_sz; break;
            case 0x08: rowsz = 2 + 2 + str_sz; break;
            case 0x09: rowsz = tid_sz + extends_sz; break;
            case 0x0A: rowsz = mrp_sz + str_sz + blob_sz;
                       memberref_off = mrp_pos; memberref_rowsz = rowsz; break;
            }
            mrp_pos += (size_t)rows[t] * rowsz;
        }
        if (memberref_off && memberref_rowsz) {
            uint32_t n = rows[0x0A];
            if (n > DAVE_CLR_MAX_ROWS) n = DAVE_CLR_MAX_ROWS;
            for (uint32_t i = 0; i < n; ++i) {
                const uint8_t *r = tilde + memberref_off + (size_t)i * memberref_rowsz;
                if (r + memberref_rowsz > tilde + tilde_len) break;
                uint32_t name_idx = rd_idx(r + mrp_sz, str_sz);
                read_str(strings, strings_len, name_idx,
                         out->memberrefs[out->n_memberrefs].name,
                         DAVE_CLR_NAME_MAX);
                out->n_memberrefs++;
            }
        }
    }

    /* #US · las cadenas de USUARIO · el IOC mas rico de un ensamblado .NET.
     *
     * El flujo `#US` es una secuencia de cadenas con prefijo de longitud:
     *   compressed_length (1-4 bytes) + datos UTF-16 + byte final
     * El byte final es 0x01 si la cadena termina en NUL, 0x00 si no.
     * La longitud comprimida usa el mismo esquema que ECMA-335 II.23.2. */
    for (uint32_t i = 0; i < clr->n_streams; ++i) {
        if (strcmp(clr->stream[i].name, "#US") != 0) continue;
        size_t off = rva_to_off(user, clr->meta_rva + clr->stream[i].off,
                                clr->stream[i].size);
        if (!off || off + clr->stream[i].size > len) break;
        const uint8_t *us = buf + off;
        size_t us_len = clr->stream[i].size;
        size_t at = 0;
        while (at < us_len && out->n_us_strings < DAVE_CLR_US_MAX) {
            /* Longitud comprimida · ECMA-335 II.23.2:
             *   0xxxxxxx         → 1 byte
             *   10xxxxxx xxxxxxxx → 2 bytes
             *   110xxxxx ...      → 4 bytes */
            uint32_t slen = 0;
            if (!(us[at] & 0x80)) {
                slen = us[at];
                at += 1;
            } else if ((us[at] & 0xC0) == 0x80) {
                if (at + 2 > us_len) break;
                slen = ((uint32_t)(us[at] & 0x3F) << 8) | us[at+1];
                at += 2;
            } else if ((us[at] & 0xE0) == 0xC0) {
                if (at + 4 > us_len) break;
                slen = ((uint32_t)(us[at] & 0x1F) << 24) |
                       ((uint32_t)us[at+1] << 16) |
                       ((uint32_t)us[at+2] << 8) | us[at+3];
                at += 4;
            } else {
                break;  /* formato desconocido */
            }
            if (at + slen > us_len) break;
            if (slen == 0) {
                /* La cadena vacía · el primer byte de `#US` es siempre
                 * un 0x00 que la representa.  Se registra y se sigue. */
                out->us_strings[out->n_us_strings].str[0] = 0;
                out->n_us_strings++;
                continue;
            }
            /* Los datos son UTF-16 + un byte final de flags. */
            uint32_t nchars = (slen - 1) / 2;
            if (nchars >= DAVE_CLR_US_STR_MAX) nchars = DAVE_CLR_US_STR_MAX - 1;
            for (uint32_t k = 0; k < nchars; ++k) {
                uint16_t w = rd16(us + at + k * 2);
                out->us_strings[out->n_us_strings].str[k] =
                    w < 0x80 ? (char)w : '?';
            }
            out->us_strings[out->n_us_strings].str[nchars] = 0;
            out->n_us_strings++;
            at += slen;
        }
        break;
    }

    /* AssemblyRef · las bibliotecas que REFERENCIA este ensamblado.
     *
     * Fila: Major(2)+Minor(2)+Build(2)+Rev(2) + Flags(4) +
     *       PublicKeyOrToken(blob) + Name(str) + Culture(str) + HashValue(blob)
     * El Name esta en offset 12 + blob_sz, NO en 16. */
    if (assemblyref_off && assemblyref_rowsz) {
        uint32_t n = rows[0x23];
        if (n > DAVE_CLR_MAX_ROWS) n = DAVE_CLR_MAX_ROWS;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t *r = tilde + assemblyref_off + (size_t)i * assemblyref_rowsz;
            if (r + assemblyref_rowsz > tilde + tilde_len) break;
            uint32_t name_off = 12 + blob_sz;
            uint32_t name_idx = rd_idx(r + name_off, str_sz);
            uint32_t cult_idx = rd_idx(r + name_off + str_sz, str_sz);
            read_str(strings, strings_len, name_idx,
                     out->assemblyrefs[out->n_assemblyrefs].name,
                     DAVE_CLR_NAME_MAX);
            read_str(strings, strings_len, cult_idx,
                     out->assemblyrefs[out->n_assemblyrefs].culture,
                     sizeof(out->assemblyrefs[0].culture));
            out->n_assemblyrefs++;
        }
    }

    return 0;
}

/* ── EL DECODER DE IL ──────────────────────────────────────────────────────
 *
 * ECMA-335 III · la máquina de pila del CLR.  Cada instrucción tiene un
 * opcode de 1 o 2 bytes y un operando de 0/1/2/4/8 bytes.  El decoder solo
 * dice QUÉ hay, no lo ejecuta. */

/* Nombres de los opcodes de 1 byte · ECMA-335 III. */
static const char *g_il_name_1[256] = {
    /* 0x00 */ "nop", "break", "ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3",
    /* 0x06 */ "ldloc.0", "ldloc.1", "ldloc.2", "ldloc.3", "stloc.0", "stloc.1",
    /* 0x0C */ "stloc.2", "stloc.3", "ldarg.s", "ldarga.s",
    /* 0x10 */ "starg.s", "ldloc.s", "ldloca.s", "stloc.s", "ldnull", "ldc.i4.m1",
    /* 0x16 */ "ldc.i4.0", "ldc.i4.1", "ldc.i4.2", "ldc.i4.3", "ldc.i4.4", "ldc.i4.5",
    /* 0x1C */ "ldc.i4.6", "ldc.i4.7", "ldc.i4.8", "ldc.i4.s", "ldc.i4", "ldc.i8",
    /* 0x22 */ "ldc.r4", "ldc.r8", "dup", "pop", "jmp", "call",
    /* 0x28 */ "calli", "ret", "br.s", "brfalse.s", "brtrue.s", "beq.s",
    /* 0x2E */ "bge.s", "bgt.s", "ble.s", "blt.s", "bne.un.s", "bge.un.s",
    /* 0x34 */ "bgt.un.s", "ble.un.s", "blt.un.s", "br", "brfalse", "brtrue",
    /* 0x3A */ "beq", "bge", "bgt", "ble", "blt", "bne.un",
    /* 0x40 */ "bge.un", "bgt.un", "ble.un", "blt.un", "switch", "ldind.i1",
    /* 0x46 */ "ldind.u1", "ldind.i2", "ldind.u2", "ldind.i4", "ldind.u4", "ldind.i8",
    /* 0x4C */ "ldind.i", "ldind.r4", "ldind.r8", "ldind.ref", "stind.ref", "stind.i1",
    /* 0x52 */ "stind.i2", "stind.i4", "stind.i8", "stind.r4", "stind.r8", "add",
    /* 0x58 */ "sub", "mul", "div", "div.un", "rem", "rem.un",
    /* 0x5E */ "and", "or", "xor", "neg", "not", "shl",
    /* 0x64 */ "shr", "shr.un", "neg", "conv.i1", "conv.i2", "conv.i4",
    /* 0x6A */ "conv.i8", "conv.r4", "conv.r8", "conv.u4", "conv.u8", "callvirt",
    /* 0x70 */ "cpobj", "ldobj", "ldstr", "newobj", "castclass", "isinst",
    /* 0x76 */ "conv.r.un", "unbox", "throw", "ldfld", "ldflda", "stfld",
    /* 0x7C */ "ldsfld", "ldsflda", "stsfld", "stobj", "conv.ovf.i1.un", "conv.ovf.i2.un",
    /* 0x82 */ "conv.ovf.i4.un", "conv.ovf.i8.un", "conv.ovf.u1.un", "conv.ovf.u2.un",
    /* 0x86 */ "conv.ovf.u4.un", "conv.ovf.u8.un", "conv.ovf.i.un", "conv.ovf.u.un",
    /* 0x8A */ "box", "newarr", "ldlen", "ldelema", "ldelem.i1", "ldelem.u1",
    /* 0x90 */ "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4", "ldelem.i8",
    /* 0x95 */ "ldelem.i", "ldelem.r4", "ldelem.r8", "ldelem.ref", "stelem.i", "stelem.i1",
    /* 0x9B */ "stelem.i2", "stelem.i4", "stelem.i8", "stelem.r4", "stelem.r8", "stelem.ref",
    /* 0xA1 */ "ldelem", "stelem", "unbox.any", "conv.ovf.i1", "conv.ovf.u1",
    /* 0xA6 */ "conv.ovf.i2", "conv.ovf.u2", "conv.ovf.i4", "conv.ovf.u4",
    /* 0xAA */ "conv.ovf.i8", "conv.ovf.u8", "refanyval", "ckfinite", "mkrefany", "ldftn",
    /* 0xB0 */ "ldvirtftn", "ldarg", "ldarga", "starg", "ldloc", "ldloca",
    /* 0xB6 */ "stloc", "localloc", "endfilter", "unaligned.", "volatile.", "tail.",
    /* 0xBC */ "initobj", "constrained.", "cpblk", "initblk", "no.", "rethrow",
    /* 0xC2 */ "sizeof", "refanytype", "readonly.", NULL, NULL, "arglist",
    /* 0xC8 */ "ceq", "cgt", "cgt.un", "clt", "clt.un", "ldftn",
    /* 0xCE */ "ldvirtftn", "ldarg", "ldarga", "starg", "ldloc", "ldloca",
    /* 0xD4 */ "stloc", "localloc", "endfilter", "unaligned.", "volatile.", "tail.",
    /* 0xDA */ "initobj", "constrained.", "cpblk", "initblk", "no.", "rethrow",
    /* 0xE0 */ "sizeof", "refanytype", "readonly.", NULL, NULL, NULL,
    /* 0xE6 */ NULL, NULL, NULL, NULL, NULL, NULL,
    /* 0xEC */ NULL, NULL, NULL, NULL, NULL, NULL,
    /* 0xF2 */ NULL, NULL, NULL, NULL, NULL, NULL,
    /* 0xF8 */ NULL, NULL, NULL, NULL, NULL, NULL, NULL,
};

/* Opcodes de 2 byte (0xFE xx) · ECMA-335 III. */
static const char *g_il_name_2[32] = {
    /* 0xFE 0x00 */ "arglist", "ceq", "cgt", "cgt.un", "clt", "clt.un",
    /* 0xFE 0x06 */ "ldftn", "ldvirtftn", "ldarg", "ldarga", "starg", "ldloc",
    /* 0xFE 0x0C */ "ldloca", "stloc", "localloc", "endfilter",
    /* 0xFE 0x10 */ "unaligned.", "volatile.", "tail.", "initobj",
    /* 0xFE 0x14 */ "constrained.", "cpblk", "initblk", "no.",
    /* 0xFE 0x18 */ "rethrow", "sizeof", "refanytype", "readonly.",
    /* 0xFE 0x1C */ NULL, NULL, NULL, NULL,
};

const char *dave_il_opcode_name(uint8_t op1, uint8_t op2)
{
    if (op1 == 0xFE) {
        if (op2 < 32 && g_il_name_2[op2]) return g_il_name_2[op2];
        return "?";
    }
    if (g_il_name_1[op1]) return g_il_name_1[op1];
    return "?";
}

dave_il_operand_kind_t dave_il_operand_kind(uint8_t op1, uint8_t op2)
{
    /* La mayoria de los opcodes de 4 bytes de operando son tokens de
     * metadatos (ldstr, call, callvirt, newobj, ldfld, box, newarr…).
     * Los branches de 1 byte (br.s, brtrue.s…) usan DAVE_IL_OP_BR1.
     * Los branches de 4 bytes (br, brtrue…) usan DAVE_IL_OP_BR4. */
    if (op1 == 0xFE) {
        /* 0xFE xx: la mayoria no lleva operando, los de 0x10–0x1F llevan 1-4 */
        if (op2 >= 0x10 && op2 <= 0x1F) return DAVE_IL_OP_I8;
        return DAVE_IL_OP_NONE;
    }
    /* OpCodes de 1 byte con operando de 1 byte (entero con signo) */
    if (op1 == 0x0E || op1 == 0x0F || op1 == 0x10 ||  /* ldarg.s, ldarga.s, starg.s */
        op1 == 0x11 || op1 == 0x12 || op1 == 0x13 ||  /* ldloc.s, ldloca.s, stloc.s */
        op1 == 0x1B)                                    /* ldc.i4.s */
        return DAVE_IL_OP_I8;
    /* Branches de 1 byte */
    if (op1 >= 0x2B && op1 <= 0x36) return DAVE_IL_OP_BR1;
    /* OpCodes de 1 byte con operando de 2 bytes */
    if (op1 == 0x82 || op1 == 0x83) return DAVE_IL_OP_U16;  /* ldarg, ldarga */
    /* OpCodes de 1 byte con operando de 4 bytes */
    if (op1 == 0x20) return DAVE_IL_OP_I32;   /* ldc.i4 */
    if (op1 == 0x38 || op1 == 0x39 || op1 == 0x3A || op1 == 0x3B ||
        op1 == 0x3C || op1 == 0x3D || op1 == 0x3E || op1 == 0x3F ||
        op1 == 0x40 || op1 == 0x41 || op1 == 0x42 || op1 == 0x43)
        return DAVE_IL_OP_BR4;   /* br, brfalse, brtrue, beq, bge, … */
    if (op1 == 0x44) return DAVE_IL_OP_SWITCH;
    /* Tokens de metadatos (4 bytes) */
    if (op1 == 0x26 || op1 == 0x27 ||  /* jmp, calli */
        op1 == 0x28 ||                  /* call */
        op1 == 0x6F ||                  /* callvirt */
        op1 == 0x70 || op1 == 0x71 ||   /* cpobj, ldobj */
        op1 == 0x72 ||                  /* ldstr */
        op1 == 0x73 ||                  /* newobj */
        op1 == 0x74 || op1 == 0x75 ||   /* castclass, isinst */
        op1 == 0x79 ||                  /* unbox */
        op1 == 0x7A || op1 == 0x7B || op1 == 0x7C ||  /* ldfld, ldflda, stfld */
        op1 == 0x7E || op1 == 0x7F ||   /* ldsfld, ldsflda */
        op1 == 0x81 ||                  /* stobj */
        op1 == 0x8A || op1 == 0x8B ||   /* box, newarr */
        op1 == 0x8D ||                  /* ldelema */
        op1 == 0xA3 ||                  /* ldelem */
        op1 == 0xA4 ||                  /* stelem */
        op1 == 0xC2 ||                  /* sizeof */
        op1 == 0xD0)                    /* ldtoken */
        return DAVE_IL_OP_TOKEN;
    /* 8 bytes */
    if (op1 == 0x21) return DAVE_IL_OP_I64;   /* ldc.i8 */
    return DAVE_IL_OP_NONE;
}

int dave_il_decode(const uint8_t *code, uint32_t code_size,
                   dave_il_instr_t *out, int max_out)
{
    if (!code || !out || !code_size) return -1;
    uint32_t at = 0;
    int n = 0;
    while (at < code_size && n < max_out) {
        uint8_t op1 = code[at];
        uint8_t op2 = 0;
        uint32_t opc_len = 1;
        if (op1 == 0xFE) {
            if (at + 1 >= code_size) return -1;
            op2 = code[at + 1];
            opc_len = 2;
        }
        uint32_t operand_start = at + opc_len;
        dave_il_operand_kind_t kind = dave_il_operand_kind(op1, op2);
        uint32_t operand_size = 0;
        switch (kind) {
        case DAVE_IL_OP_NONE:   operand_size = 0; break;
        case DAVE_IL_OP_I8:     operand_size = 1; break;
        case DAVE_IL_OP_U16:    operand_size = 2; break;
        case DAVE_IL_OP_TOKEN:  operand_size = 4; break;
        case DAVE_IL_OP_I32:    operand_size = 4; break;
        case DAVE_IL_OP_BR1:    operand_size = 1; break;
        case DAVE_IL_OP_BR4:    operand_size = 4; break;
        case DAVE_IL_OP_I64:    operand_size = 8; break;
        case DAVE_IL_OP_SWITCH: {
            if (operand_start + 4 > code_size) return -1;
            uint32_t nc = (uint32_t)code[operand_start]
                        | ((uint32_t)code[operand_start+1] << 8)
                        | ((uint32_t)code[operand_start+2] << 16)
                        | ((uint32_t)code[operand_start+3] << 24);
            operand_size = 4 + nc * 4;
            break;
        }
        }
        if (operand_start + operand_size > code_size) return -1;

        dave_il_instr_t *ins = &out[n];
        ins->offset = at;
        ins->opcode = op1;
        ins->opcode2 = op2;
        ins->operand_size = (uint8_t)(operand_size > 255 ? 255 : operand_size);
        ins->name = dave_il_opcode_name(op1, op2);
        ins->operand_i32 = 0;
        ins->operand_token = 0;
        if (operand_size == 1) {
            ins->operand_i32 = (int8_t)code[operand_start];
        } else if (operand_size == 2) {
            ins->operand_i32 = (int16_t)(code[operand_start]
                                        | ((uint16_t)code[operand_start+1] << 8));
        } else if (operand_size == 4) {
            uint32_t v = (uint32_t)code[operand_start]
                       | ((uint32_t)code[operand_start+1] << 8)
                       | ((uint32_t)code[operand_start+2] << 16)
                       | ((uint32_t)code[operand_start+3] << 24);
            ins->operand_i32 = (int32_t)v;
            ins->operand_token = v;
        }
        n++;
        at = operand_start + operand_size;
    }
    return n;
}

/* ── RESOLUCIÓN DE TOKENS ────────────────────────────────────────────────── */

int dave_clr_resolve_token(uint32_t token,
                           const dave_clr_tables_t *tabs,
                           char *out, size_t cap)
{
    if (!tabs || !out || !cap) return -1;
    out[0] = 0;
    uint8_t table_id = (uint8_t)(token >> 24);
    uint32_t row = token & 0xFFFFFF;

    switch (table_id) {
    case DAVE_CLR_TOKEN_USERSTRING: {
        /* ldstr · el índice es el offset en #US, no una fila.
         * Se busca la entrada cuyo offset coincida. */
        /* Simplificación: se busca por índice de fila (0-based). */
        if (row < tabs->n_us_strings) {
            size_t k = 0;
            for (size_t i = 0; tabs->us_strings[row].str[i] && k + 1 < cap; ++i)
                out[k++] = tabs->us_strings[row].str[i];
            out[k] = 0;
            return 0;
        }
        break;
    }
    case DAVE_CLR_TOKEN_METHODDEF: {
        if (row > 0 && row <= tabs->n_methods) {
            size_t k = 0;
            for (size_t i = 0; tabs->methods[row-1].name[i] && k + 1 < cap; ++i)
                out[k++] = tabs->methods[row-1].name[i];
            out[k] = 0;
            return 0;
        }
        break;
    }
    case DAVE_CLR_TOKEN_MEMBERREF: {
        if (row > 0 && row <= tabs->n_memberrefs) {
            size_t k = 0;
            for (size_t i = 0; tabs->memberrefs[row-1].name[i] && k + 1 < cap; ++i)
                out[k++] = tabs->memberrefs[row-1].name[i];
            out[k] = 0;
            return 0;
        }
        break;
    }
    case DAVE_CLR_TOKEN_TYPEDEF: {
        if (row > 0 && row <= tabs->n_typedefs) {
            size_t k = 0;
            for (size_t i = 0; tabs->typedefs[row-1].name[i] && k + 1 < cap; ++i)
                out[k++] = tabs->typedefs[row-1].name[i];
            out[k] = 0;
            return 0;
        }
        break;
    }
    case DAVE_CLR_TOKEN_TYPEREF: {
        /* TypeRef no está en dave_clr_tables_t · se usa el nombre de la tabla. */
        const char *n = dave_clr_token_table(token);
        size_t k = 0;
        for (size_t i = 0; n[i] && k + 1 < cap; ++i) out[k++] = n[i];
        out[k] = 0;
        return 0;
    }
    case DAVE_CLR_TOKEN_FIELD: {
        /* Field no está en dave_clr_tables_t · se usa el nombre de la tabla. */
        const char *n = dave_clr_token_table(token);
        size_t k = 0;
        for (size_t i = 0; n[i] && k + 1 < cap; ++i) out[k++] = n[i];
        out[k] = 0;
        return 0;
    }
    default: {
        /* Tabla no modelada · no se puede resolver el nombre.
         * Se devuelve -1 en vez de inventar un nombre. */
        return -1;
    }
    }
    return -1;
}

/* ── EL EVALUATOR DE IL ────────────────────────────────────────────────────
 *
 * Una máquina de pila que ejecuta las instrucciones decodificadas.  Las
 * operaciones aritméticas y de control de flujo funcionan de verdad; las que
 * tocan objetos (call, newobj, box) se saltan con un valor sintético.
 *
 * La pila es LIFO de enteros de 64 bits · el IL no distingue tipos en la
 * pila (el CLR lo hace en tiempo de compilación). */

void dave_il_eval_init(dave_il_eval_t *e, const int64_t *args, int n_args)
{
    if (!e) return;
    memset(e, 0, sizeof(*e));
    e->max_steps = 10000;
    if (args && n_args > 0) {
        if (n_args > DAVE_IL_ARGS_MAX) n_args = DAVE_IL_ARGS_MAX;
        memcpy(e->args, args, (size_t)n_args * sizeof(int64_t));
        e->n_args = n_args;
    }
}

/* Empuja un valor a la pila.  Devuelve 0 si no hay sitio. */
static int push(dave_il_eval_t *e, int64_t v)
{
    if (e->sp >= DAVE_IL_STACK_MAX) return 0;
    e->stack[e->sp++] = v;
    return 1;
}

/* Saca un valor de la pila.  Devuelve 0 si está vacía. */
static int pop(dave_il_eval_t *e, int64_t *v)
{
    if (e->sp <= 0) return 0;
    *v = e->stack[--e->sp];
    return 1;
}

int dave_il_eval_run(dave_il_eval_t *e, const dave_il_instr_t *ins, int n_ins)
{
    if (!e || !ins || n_ins <= 0) return -1;
    e->ip = 0;
    e->returned = 0;
    e->steps = 0;

    while (e->ip < (uint32_t)n_ins && !e->returned) {
        if (e->steps++ >= e->max_steps) return -2;
        const dave_il_instr_t *i = &ins[e->ip];
        int64_t a = 0, b = 0;

        switch (i->opcode) {
        /* ── nop / break ── */
        case 0x00: case 0x01: break;

        /* ── ldarg.* · empuja un argumento ── */
        case 0x02: case 0x03: case 0x04: case 0x05: {
            int idx = i->opcode - 0x02;
            if (idx < e->n_args && !push(e, e->args[idx])) return -1;
            break;
        }
        case 0x0E: {  /* ldarg.s */
            int idx = (uint8_t)i->operand_i32;
            if (idx < e->n_args && !push(e, e->args[idx])) return -1;
            break;
        }

        /* ── ldloc.* · empuja una variable local ── */
        case 0x06: case 0x07: case 0x08: case 0x09: {
            int idx = i->opcode - 0x06;
            if (idx < DAVE_IL_LOCALS_MAX && !push(e, e->locals[idx])) return -1;
            break;
        }
        case 0x11: {  /* ldloc.s */
            int idx = (uint8_t)i->operand_i32;
            if (idx < DAVE_IL_LOCALS_MAX && !push(e, e->locals[idx])) return -1;
            break;
        }

        /* ── stloc.* · guarda en una variable local ── */
        case 0x0A: case 0x0B: case 0x0C: case 0x0D: {
            int idx = i->opcode - 0x0A;
            if (!pop(e, &a)) return -1;
            if (idx < DAVE_IL_LOCALS_MAX) e->locals[idx] = a;
            break;
        }
        case 0x13: {  /* stloc.s */
            int idx = (uint8_t)i->operand_i32;
            if (!pop(e, &a)) return -1;
            if (idx < DAVE_IL_LOCALS_MAX) e->locals[idx] = a;
            break;
        }

        /* ── ldc.* · empuja una constante ── */
        case 0x15: push(e, -1); break;           /* ldc.i4.m1 */
        case 0x16: case 0x17: case 0x18: case 0x19:
        case 0x1A: case 0x1B: case 0x1C: case 0x1D:
            push(e, i->opcode - 0x16); break;     /* ldc.i4.0 .. ldc.i4.8 */
        case 0x1F: push(e, i->operand_i32); break; /* ldc.i4.s */
        case 0x20: push(e, i->operand_i32); break; /* ldc.i4 */
        case 0x21: push(e, i->operand_i32); break; /* ldc.i8 */
        case 0x14: push(e, 0); break;             /* ldnull */

        /* ── dup / pop ── */
        case 0x25: if (!pop(e, &a) || !push(e, a) || !push(e, a)) return -1; break;
        case 0x26: if (!pop(e, &a)) return -1; break;

        /* ── aritmética ── */
        case 0x58: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a + b)) return -1; break;
        case 0x59: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a - b)) return -1; break;
        case 0x5A: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a * b)) return -1; break;
        case 0x5B: case 0x5C: {  /* div, div.un */
            if (!pop(e, &b) || !pop(e, &a)) return -1;
            if (b == 0) return -1;
            if (!push(e, a / b)) return -1;
            break;
        }
        case 0x5D: case 0x5E: {  /* rem, rem.un */
            if (!pop(e, &b) || !pop(e, &a)) return -1;
            if (b == 0) return -1;
            if (!push(e, a % b)) return -1;
            break;
        }
        case 0x5F: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a & b)) return -1; break;
        case 0x60: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a | b)) return -1; break;
        case 0x61: if (!pop(e, &b) || !pop(e, &a)) return -1; if (!push(e, a ^ b)) return -1; break;
        case 0x62: if (!pop(e, &a)) return -1; if (!push(e, -a)) return -1; break;
        case 0x63: if (!pop(e, &a)) return -1; if (!push(e, ~a)) return -1; break;
        case 0x64: case 0x65: {  /* shl, shr */
            if (!pop(e, &b) || !pop(e, &a)) return -1;
            if (!push(e, (i->opcode == 0x64) ? (a << b) : (a >> b))) return -1;
            break;
        }
        case 0x66: {  /* shr.un */
            if (!pop(e, &b) || !pop(e, &a)) return -1;
            if (!push(e, (int64_t)((uint64_t)a >> b))) return -1;
            break;
        }

        /* ── comparaciones ── */
        case 0xFE: {
            if (i->opcode2 == 0x01) {  /* ceq */
                if (!pop(e, &b) || !pop(e, &a)) return -1;
                if (!push(e, a == b ? 1 : 0)) return -1;
            } else if (i->opcode2 == 0x02 || i->opcode2 == 0x03) {  /* cgt, cgt.un */
                if (!pop(e, &b) || !pop(e, &a)) return -1;
                if (!push(e, a > b ? 1 : 0)) return -1;
            } else if (i->opcode2 == 0x04 || i->opcode2 == 0x05) {  /* clt, clt.un */
                if (!pop(e, &b) || !pop(e, &a)) return -1;
                if (!push(e, a < b ? 1 : 0)) return -1;
            }
            break;
        }

        /* ── control de flujo ── */
        case 0x2A: {  /* ret */
            if (!pop(e, &a)) return -1;
            e->result = a;
            e->returned = 1;
            break;
        }
        case 0x2B: {  /* br.s */
            int32_t off = i->operand_i32;
            e->ip = (uint32_t)((int32_t)e->ip + off);
            continue;
        }
        case 0x2C: {  /* brfalse.s */
            if (!pop(e, &a)) return -1;
            if (a == 0) { e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32); continue; }
            break;
        }
        case 0x2D: {  /* brtrue.s */
            if (!pop(e, &a)) return -1;
            if (a != 0) { e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32); continue; }
            break;
        }
        case 0x38: {  /* br */
            e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32);
            continue;
        }
        case 0x39: {  /* brfalse */
            if (!pop(e, &a)) return -1;
            if (a == 0) { e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32); continue; }
            break;
        }
        case 0x3A: {  /* brtrue */
            if (!pop(e, &a)) return -1;
            if (a != 0) { e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32); continue; }
            break;
        }
        /* beq.s, bge.s, bgt.s, ble.s, blt.s, bne.un.s */
        case 0x2E: case 0x2F: case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x34: case 0x35: case 0x36: {
            if (!pop(e, &b) || !pop(e, &a)) return -1;
            int take = 0;
            switch (i->opcode) {
            case 0x2E: take = (a == b); break;  /* beq.s */
            case 0x2F: take = (a >= b); break;  /* bge.s */
            case 0x30: take = (a > b);  break;  /* bgt.s */
            case 0x31: take = (a <= b); break;  /* ble.s */
            case 0x32: take = (a < b);  break;  /* blt.s */
            case 0x33: take = (a != b); break;  /* bne.un.s */
            case 0x34: take = ((uint64_t)a >= (uint64_t)b); break;
            case 0x35: take = ((uint64_t)a > (uint64_t)b);  break;
            case 0x36: take = ((uint64_t)a <= (uint64_t)b); break;
            }
            if (take) { e->ip = (uint32_t)((int32_t)e->ip + i->operand_i32); continue; }
            break;
        }

        /* ── instrucciones que se saltan (call, newobj, box, etc.) ──
         * Empujan un valor sintético para que la pila no se desequilibre. */
        case 0x28:  /* call */
        case 0x6F:  /* callvirt */
        case 0x73:  /* newobj */
        case 0x72:  /* ldstr */
        case 0x7A:  /* ldfld */
        case 0x7E:  /* ldsfld */
        case 0x8A:  /* box */
        case 0x8B:  /* newarr */
        case 0x8C:  /* ldlen */
        case 0x74:  /* castclass */
        case 0x75:  /* isinst */
            if (!push(e, 0)) return -1;
            break;

        /* ── todo lo demás se ignora ── */
        default:
            break;
        }
        e->ip++;
    }
    return e->returned ? 0 : -1;
}
