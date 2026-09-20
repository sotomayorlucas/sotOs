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
