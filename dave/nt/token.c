/*
 * daVE · NtOpenProcessToken, NtOpenThreadToken, NtDuplicateToken,
 * NtQueryInformationToken (TokenOwner) y NtAdjustPrivilegesToken.
 *
 * Ver el comentario de cabecera en token.h para el alcance —lo que la suite
 * mide hoy, no el modelo de seguridad completo.
 *
 * UN SOLO obj_id PARA TODOS LOS TOKENS DE ESTA CAJA
 *
 * daVE modela UNA identidad por caja (la que persona_active() declara), y un
 * token —sea el primario o uno duplicado con NtDuplicateToken— no cambia esa
 * identidad: cambia el TIPO (primario vs impersonacion) y los derechos del
 * HANDLE, que ya vive en dave_handle_entry_t.  Guardar un objeto por handle
 * seria DOS registros del mismo hecho (la identidad) — el defecto que este
 * arbol viene pagando cada vez que alguien lo comete. `obj_id = 1` es una
 * constante, no un indice: no hace falta una tabla de objetos token porque
 * no hay nada por-instancia que guardar todavia (ver token.h).
 */
#include "io.h"
#include "../nt_table.h"
#include <persona/persona.h>
#include <string.h>

#define DAVE_STATUS_NOT_ALL_ASSIGNED 0x00000106u
#define DAVE_TOKEN_OBJ_ID            1u

/* TOKEN_INFORMATION_CLASS · winnt.h:4192. Solo la que algo pide. */
#define DAVE_TokenOwner 4

static uint16_t id_of(const char *name)
{
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    return e ? e->id : DAVE_NT_ID_NONE;
}

/* Un SID de dominio local sintetico: Revision(1) SubAuthorityCount(1)
 * IdentifierAuthority(6)=NT_AUTHORITY(5) SubAuthority[5]={21,d0,d1,d2,RID}.
 * `d0..d2` salen de un FNV1a sobre el hostname de la persona activa -- el
 * MISMO hecho declarativo que dave_peb.c ya usa para COMPUTERNAME (ver su
 * comentario de cabecera) -- asi que dos cajas con distinta persona declaran
 * SIDs de dominio distintos, y la misma persona siempre el mismo.  El RID es
 * 1000 + uid, que es donde Windows real empieza a numerar cuentas locales:
 * no es un valor capturado de una maquina de verdad, es la CONVENCION de
 * numeracion, que es dato publico y documentado (no semantica inventada).
 *
 * Devuelve el largo en bytes escrito en `out` (28, fijo para 5 subauthorities)
 * o 0 si `cap` no alcanza. */
static uint32_t build_owner_sid(uint8_t *out, uint32_t cap)
{
    const uint32_t len = 8 + 5 * 4;
    if (cap < len) return 0;

    uint32_t h = 2166136261u;
    const Persona *pa = persona_active();
    const char *hn = (pa && pa->hostname[0]) ? pa->hostname : "sotos";
    for (const char *p = hn; *p; ++p) { h ^= (uint8_t)*p; h *= 16777619u; }
    uint32_t d0 = h;
    h ^= 0x9e3779b9u; h *= 16777619u; uint32_t d1 = h;
    h ^= 0x85ebca6bu; h *= 16777619u; uint32_t d2 = h;
    uint32_t rid = 1000u + (uint32_t)(pa ? pa->uid : 0);

    memset(out, 0, len);
    out[0] = 1;                    /* Revision */
    out[1] = 5;                    /* SubAuthorityCount */
    out[7] = 5;                    /* IdentifierAuthority = NT_AUTHORITY */
    uint32_t subs[5] = { 21, d0, d1, d2, rid };
    memcpy(out + 8, subs, sizeof(subs));
    return len;
}

/* ¿`h` nombra ESTE proceso (pseudo o real)? Mismo criterio que
 * dave_nt_process_self, repetido aca solo para el caso hilo -- no hay un
 * dave_nt_thread_self hoy y agregar uno para una sola llamada seria la
 * abstraccion que nadie mas usa. */
static int thread_is_self(dave_io_ctx_t *c, uint64_t h)
{
    if (h == DAVE_CURRENT_THREAD) return 1;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    return (e && e->type == DAVE_OBJ_THREAD) ? 1 : -1;
}

/* NtOpenProcessToken(ProcessHandle, DesiredAccess, *TokenHandle) */
static uint32_t nt_open_process_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[2]) return DAVE_STATUS_ACCESS_VIOLATION;

    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) return DAVE_STATUS_NOT_IMPLEMENTED;  /* token ajeno */

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[2], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, *TokenHandle) */
static uint32_t nt_open_thread_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[3]) return DAVE_STATUS_ACCESS_VIOLATION;

    if (thread_is_self(c, args[0]) < 0) return DAVE_STATUS_INVALID_HANDLE;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[3], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtDuplicateToken(ExistingTokenHandle, DesiredAccess, ObjectAttributes,
 *                  EffectiveOnly, TokenType, *NewTokenHandle)
 *
 * `ObjectAttributes` no se lee -- un token sin nombre en el espacio de
 * objetos (el unico caso que la suite ejercita) no necesita nada de ahi, y
 * leerlo sin que ningun test lo pida seria superficie sin medir. */
static uint32_t nt_duplicate_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[5]) return DAVE_STATUS_ACCESS_VIOLATION;

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (c->mem.write(c->mem.user, args[5], &h, sizeof(h)) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationToken(TokenHandle, Class, Info, InfoLen, *RetLen)
 *
 * Solo TokenOwner · es lo unico que info.c:2214-2223 pide.  El resto de las
 * ~15 clases de TOKEN_INFORMATION_CLASS quedan en NOT_IMPLEMENTED (el
 * despachador ya lo hace por default) hasta que algo las mida. */
static uint32_t nt_query_information_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (args[1] != DAVE_TokenOwner) return DAVE_STATUS_NOT_IMPLEMENTED;
    if (!args[4]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* TOKEN_OWNER = { PSID Owner }, seguido del SID mismo -- el patron
     * "estructura + datos pegados atras" que dave_nt_put_unicode_string ya
     * usa para las clases de cadena; aca es el mismo patron con un SID en
     * vez de un UNICODE_STRING. */
    uint8_t sid[28];
    uint32_t sidlen = build_owner_sid(sid, sizeof(sid));
    uint32_t need = 8 + sidlen;   /* PSID (8, x64) + el SID */

    if (c->mem.write(c->mem.user, args[4], &need, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;

    if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;

    uint64_t sid_at = args[2] + 8;
    if (c->mem.write(c->mem.user, args[2], &sid_at, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, sid_at, sid, sidlen) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState,
 *                         BufferLength, PreviousState, *ReturnLength)
 *
 * El token sintetico arranca SIN privilegios habilitados (ver token.h): pedir
 * que se habilite uno que no se tiene es SE_PRIVILEGE_NOT_ALL_ASSIGNED, la
 * respuesta que NT real da en el mismo caso -- no es una mentira por omision,
 * es lo que corresponde. Apagar TODO (`DisableAllPrivileges`) siempre sale
 * bien: apagar lo que ya esta apagado no puede fallar. */
static uint32_t nt_adjust_privileges_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;

    if (args[1]) return DAVE_STATUS_SUCCESS;   /* DisableAllPrivileges */
    if (!args[2]) return DAVE_STATUS_INVALID_PARAMETER;   /* NewState nulo */
    return DAVE_STATUS_NOT_ALL_ASSIGNED;
}

int dave_token_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtOpenProcessToken",      nt_open_process_token },
        { "NtOpenThreadToken",       nt_open_thread_token },
        { "NtDuplicateToken",        nt_duplicate_token },
        { "NtQueryInformationToken", nt_query_information_token },
        { "NtAdjustPrivilegesToken", nt_adjust_privileges_token },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
