/* daVE · K1 · EL CARGADOR DE DLL · lo que hasta hoy no habia.
 *
 * daVE sintetiza ntdll y mapea la imagen principal; toda importacion de otra
 * DLL se ataba a un stub NOT_IMPLEMENTED, asi que un .exe de Windows normal
 * (whoami.exe: kernel32, msvcrt, advapi32…) moria en su segunda syscall.
 * Esto carga las DLL PE que haya en el binstore —hoy las de Wine, escenificadas
 * por tools/dave-stage-windlls.sh— en el orden que NT las carga: primero las
 * dependencias (recorrido en postorden del directorio de importaciones), cada
 * una en una base propia por debajo de ntdll, con relocaciones, con su IAT
 * resuelta contra ntdll y contra las ya cargadas, con reenvios
 * (`KERNEL32.CreateFileW → KERNELBASE.CreateFileW`) y por ordinal.  Lo que no
 * resuelve se ata al mismo stub de siempre y SE NOMBRA: la lista de faltantes
 * de cada DLL es la medida de lo que ntdll de daVE todavia no exporta.
 *
 * La entrada (DllMain) NO se llama desde aqui: eso es trabajo de ntdll dentro
 * de la caja (LdrInitializeThunk recorre InInitializationOrder y llama a cada
 * una), igual que en NT.  Aqui solo se mapea y se describe.
 *
 * Memoria: el orquestador no tiene malloc.  Los bytes del archivo y la imagen
 * en construccion van en la region de staging de spawn (28 MiB), por tramos,
 * y de cada DLL cargada queda en el host SOLO su directorio de exportaciones
 * (para resolver las que la importen), en un arena fijo. */
#ifndef DAVE_DLL_H
#define DAVE_DLL_H
#include <stdint.h>
#include <stddef.h>
#include "../../dave/nt/io.h"
#include "../../dave/vm/mapper.h"
#include "../../dave/pe/pe.h"

#define DAVE_DLL_MAX       14
#define DAVE_DLL_NAME_MAX  32
#define DAVE_DLL_EDATA_MAX (768u * 1024u)
#define DAVE_DLL_MISS_MAX  12

typedef struct {
    char     name[DAVE_DLL_NAME_MAX];   /* «kernel32.dll» · minusculas */
    uint64_t base, size, entry;         /* en la caja */
    uint32_t export_rva, export_size;
    uint32_t edata_off;                 /* su directorio de exportaciones, copiado al arena */
    uint32_t bound, missing;
    char     miss[DAVE_DLL_MISS_MAX][48];
    uint32_t n_miss;
} dave_dll_mod_t;

typedef struct {
    dave_io_ctx_t        *ctx;     /* lectura/escritura de la caja */
    dave_map_backend_t   *be;      /* el mapeador de la caja */
    /* ntdll: donde esta y como se busca un nombre en el (es la del host) */
    uint64_t (*ntdll_lookup)(void *user, const char *name);
    void     *user;
    uint64_t  notimpl;             /* el stub NOT_IMPLEMENTED de ntdll */
    uint8_t  *stage; size_t stage_len;   /* la region de staging de spawn */
    uint64_t  next_base;           /* bases hacia abajo desde aqui */
    dave_dll_mod_t mod[DAVE_DLL_MAX];
    uint32_t  n_mod;
    uint8_t   edata[DAVE_DLL_EDATA_MAX];
    uint32_t  edata_used;
    int       depth;
} dave_dll_loader_t;

/* Carga la clausura de DLL que la imagen principal importa (y lo que esas
 * importen), en postorden.  Devuelve cuantas cargo.  Una DLL que no esta en el
 * binstore no es un error: sus importaciones quedaran en el stub, nombradas. */
int dave_dll_load_closure(dave_dll_loader_t *L, const uint8_t *pe, size_t len,
                          const dave_pe_image_t *img);

/* La direccion de `dll!name` (o `dll!#ordinal` si name es NULL) entre ntdll y
 * las DLL cargadas, siguiendo reenvios; 0 si no esta. */
uint64_t dave_dll_resolve(dave_dll_loader_t *L, const char *dll,
                          const char *name, uint16_t ordinal);

/* ¿La clausura de este PE va a cargar DLL?  1 si es PE32+ e importa alguna DLL
 * (que no sea ntdll) presente en el binstore.  Lo pregunta el lanzador ANTES
 * del spawn para pedir el arena pesado: la clausura de whoami.exe son ~3.700
 * paginas de DLL mas ~1.100 de NLS, y en un arena regular (32 MiB, 8192
 * cslots) la caja se quedaba colgada a mitad del mapeo. */
int dave_dll_wants_heavy(const uint8_t *pe, size_t len);

#endif
