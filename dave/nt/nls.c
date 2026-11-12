/* daVE · los NLS · lo que kernelbase pide al arrancar.
 *
 * NtInitializeNlsFiles entrega locale.nls (y el LCID del sistema, que
 * kernelbase saca de ahi); NtGetNlsSectionPtr entrega las tablas por tipo e
 * id con los numeros de Windows (9 ordenacion, 10 mayusculas, 11 pagina de
 * codigos con el numero de pagina, 12 normalizacion con la forma).  Los
 * archivos ya estan mapeados en la caja (dave_box.c los pone al arrancar,
 * desde el binstore); aqui solo se contesta donde cayeron.  Un tipo/id que no
 * esta es OBJECT_NAME_NOT_FOUND, que es lo que Windows contesta cuando no
 * existe la seccion \NLS\NlsSection… correspondiente.
 *
 * NtQueryDefaultLocale / NtQueryDefaultUILanguage / NtQueryInstallUILanguage:
 * la persona es un Windows en ESPAÑOL DE MEXICO (0x080A), MEDIDO en la instalacion de la que sale el arbol de archivos
 * (Control\Nls\Language: InstallLanguage 080A, Default 080a; MUI completos de es-MX y es-ES; OEM 850).  Antes decia en-US
 * (0x0409) y contradecia a los directorios de idioma del arbol: una muestra que los compare lo ve.  La zona horaria sigue en UTC
 * (dave/nt/kuser.c), que no depende de la persona. */
#include "io.h"
#include "../nt_table.h"
#include "nls.h"
#include <string.h>

#define NLS_LCID_PERSONA 0x080Au   /* es-MX */

static uint16_t id_of(const char *name)
{
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    return e ? e->id : DAVE_NT_ID_NONE;
}

static uint32_t nt_initialize_nls_files(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    if (!c->locale_nls_base) return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
    uint64_t addr = c->locale_nls_base;
    if (c->mem.write(c->mem.user, args[0], &addr, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[1]) { uint32_t lcid = NLS_LCID_PERSONA;
                   if (c->mem.write(c->mem.user, args[1], &lcid, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION; }
    if (args[2]) { uint64_t sz = c->locale_nls_size;
                   if (c->mem.write(c->mem.user, args[2], &sz, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION; }
    return DAVE_STATUS_SUCCESS;
}

static uint32_t nt_get_nls_section_ptr(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[3]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t type = DAVE_ARG_U32(args[0]), id = DAVE_ARG_U32(args[1]);
    for (uint32_t i = 0; i < c->n_nls; ++i) {
        if (c->nls[i].type != type || c->nls[i].id != id) continue;
        uint64_t addr = c->nls[i].base, sz = c->nls[i].size;
        if (c->mem.write(c->mem.user, args[3], &addr, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (args[4] && c->mem.write(c->mem.user, args[4], &sz, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    /* No estaba mapeada · se pide a la caja (la tabla crece; lo que no existe
     * en el binstore sigue siendo OBJECT_NAME_NOT_FOUND, como en Windows
     * cuando no hay seccion \NLS\NlsSection… para ese id). */
    uint64_t addr = 0, sz = 0;
    if (c->nls_load && c->n_nls < 16 && c->nls_load(c->nls_user, type, id, &addr, &sz) == 0) {
        c->nls[c->n_nls].type = type; c->nls[c->n_nls].id = id;
        c->nls[c->n_nls].base = addr; c->nls[c->n_nls].size = sz;
        c->n_nls++;
        if (c->mem.write(c->mem.user, args[3], &addr, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (args[4] && c->mem.write(c->mem.user, args[4], &sz, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    return DAVE_STATUS_OBJECT_NAME_NOT_FOUND;
}

static uint32_t nt_query_default_locale(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[1]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t lcid = NLS_LCID_PERSONA;
    return c->mem.write(c->mem.user, args[1], &lcid, 4) == 0 ? DAVE_STATUS_SUCCESS
                                                               : DAVE_STATUS_ACCESS_VIOLATION;
}

static uint32_t nt_query_ui_language(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args || !args[0]) return DAVE_STATUS_INVALID_PARAMETER;
    uint16_t lang = NLS_LCID_PERSONA;
    return c->mem.write(c->mem.user, args[0], &lang, 2) == 0 ? DAVE_STATUS_SUCCESS
                                                               : DAVE_STATUS_ACCESS_VIOLATION;
}

int dave_nls_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtInitializeNlsFiles",     nt_initialize_nls_files },
        { "NtGetNlsSectionPtr",       nt_get_nls_section_ptr },
        { "NtQueryDefaultLocale",     nt_query_default_locale },
        { "NtQueryDefaultUILanguage", nt_query_ui_language },
        { "NtQueryInstallUILanguage", nt_query_ui_language },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
