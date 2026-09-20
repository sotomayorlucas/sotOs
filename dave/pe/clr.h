/*
 * daVE · HITO 8 · el lector del encabezado .NET.
 *
 * DE «ES .NET» A «QUE .NET ES»
 *
 * La tanda anterior dejaba el Hito 8 en «reconocido y declarado»: daVE veia el
 * directorio COM (indice 14), decia que era un ensamblado y explicaba que su
 * punto de entrada nativo es un trampolin de tres instrucciones al CLR.
 *
 * Eso es cierto y se queda corto.  «Es .NET» no distingue un troyano de 2012
 * de uno compilado la semana pasada, ni un ensamblado firmado de uno que no,
 * ni uno de IL puro de uno con codigo nativo adentro.  Y las tres cosas estan
 * escritas en la misma cabecera de 72 bytes que ya se estaba leyendo a medias.
 *
 * QUE SE LEE, Y POR QUE ESO
 *
 *   · la VERSION DEL RUNTIME · la cadena del encabezado de metadatos —
 *     "v4.0.30319", "v2.0.50727"— dice contra que .NET se compilo.  Es lo
 *     primero que un analista quiere y lo que decide que herramientas sirven;
 *
 *   · las BANDERAS · `ILONLY` separa un ensamblado puro de uno mixto (que
 *     lleva codigo NATIVO adentro y por lo tanto puede hacer cosas que el IL
 *     no); `STRONGNAMESIGNED` dice si esta firmado; `NATIVE_ENTRYPOINT` dice
 *     que el punto de entrada NO es IL;
 *
 *   · el TOKEN DEL PUNTO DE ENTRADA · su byte alto es la tabla de metadatos
 *     (0x06 = MethodDef) y el resto la fila.  Un token de tabla 0x23
 *     (AssemblyRef) significa que el entry point esta en OTRO ensamblado;
 *
 *   · los FLUJOS DE METADATOS · `#~` (tablas), `#Strings`, `#US` (las cadenas
 *     de usuario, donde vive medio IOC de un ensamblado), `#Blob`, `#GUID`.
 *     Sus tamaños solos ya dicen si el ensamblado es un stub o algo grande.
 *
 * LO QUE SIGUE SIN HACERSE, Y ESTA DICHO: ejecutar el IL.  Eso pide CoreCLR
 * entero —un JIT, un GC, y la superficie de Win32 que el framework usa— y no
 * cabe detras de un lector de cabeceras.  Lo que este archivo cambia es que
 * daVE deje de decir «no puedo» y empiece a decir «esto es, y esto falta».
 */
#ifndef DAVE_CLR_H
#define DAVE_CLR_H

#include <stdint.h>
#include <stddef.h>

/* COMIMAGE_FLAGS_* · corhdr.h. */
#define DAVE_COMIMAGE_ILONLY            0x00000001u
#define DAVE_COMIMAGE_32BITREQUIRED     0x00000002u
#define DAVE_COMIMAGE_IL_LIBRARY        0x00000004u
#define DAVE_COMIMAGE_STRONGNAMESIGNED  0x00000008u
#define DAVE_COMIMAGE_NATIVE_ENTRYPOINT 0x00000010u
#define DAVE_COMIMAGE_TRACKDEBUGDATA    0x00010000u
#define DAVE_COMIMAGE_32BITPREFERRED    0x00020000u

#define DAVE_CLR_MAX_STREAMS 8
#define DAVE_CLR_VER_MAX     32

typedef struct {
    uint32_t cb;                 /* tiene que ser 72 · si no, no es un COR20 */
    uint16_t runtime_major, runtime_minor;
    uint32_t meta_rva, meta_size;
    uint32_t flags;
    uint32_t entry_token;        /* o RVA, si NATIVE_ENTRYPOINT */
    uint32_t resources_rva, resources_size;
    uint32_t strongname_rva, strongname_size;
    uint32_t vtfixups_rva, vtfixups_size;

    /* Del encabezado de metadatos (BSJB). */
    int      meta_ok;
    char     version[DAVE_CLR_VER_MAX];   /* "v4.0.30319" */
    uint32_t n_streams;
    struct { char name[12]; uint32_t off, size; } stream[DAVE_CLR_MAX_STREAMS];
} dave_clr_t;

/* Lee el encabezado COR20 y, si se puede, el de metadatos.  `rva_to_off`
 * traduce RVA a offset de archivo (la da el lector de PE, que es quien tiene
 * la tabla de secciones).  Devuelve 0 si el COR20 es coherente.
 *
 * Se le pasa la funcion en vez de la imagen a proposito: asi el mismo lector
 * sirve para un archivo en disco y para una imagen ya mapeada, que son los
 * dos casos, y no hay una segunda version para el segundo. */
int dave_clr_parse(const uint8_t *buf, size_t len, uint32_t clr_rva,
                   size_t (*rva_to_off)(void *, uint32_t, uint32_t), void *user,
                   dave_clr_t *out);

/* El nombre de la tabla de metadatos de un token · "MethodDef", "File"…
 * Nunca NULL. */
const char *dave_clr_token_table(uint32_t token);

/* Una frase con lo que hace falta para EJECUTARLO · nunca NULL. */
const char *dave_clr_verdict(const dave_clr_t *c);

#endif /* DAVE_CLR_H */
