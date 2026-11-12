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
#include "dave_persona.h"
#include "object.h"
#include <string.h>

#define DAVE_STATUS_NOT_ALL_ASSIGNED 0x00000106u
#define DAVE_TOKEN_OBJ_ID            1u
#define DAVE_STATUS_NO_TOKEN         0xC000007Cu
#define DAVE_STATUS_BAD_IMP_LEVEL    0xC00000A5u

/* EL TIPO DEL TOKEN VIVE EN EL HANDLE · un solo objeto token por caja (ver arriba), pero un handle puede ser del token PRIMARIO o de
 * una copia de IMPERSONACION (NtDuplicateToken con TokenImpersonation, la que RtlImpersonateSelf asigna al hilo).  Se guarda en
 * `file_mode` del handle —un campo por handle que solo los archivos usan, y que NtDuplicateObject ya copia—: 0 = primario,
 * DAVE_TOKEN_IMP | (nivel << 8) = impersonacion con ese SECURITY_IMPERSONATION_LEVEL. */
#define DAVE_TOKEN_IMP               2u
#define DAVE_TOKEN_ANON              0x10000u     /* en file_mode: el token de NtImpersonateAnonymousToken (S-1-5-7) */
static int tok_is_imp(const dave_handle_entry_t *e) { return (e->file_mode & 0xFFu) == DAVE_TOKEN_IMP; }

/* El tid de un handle de hilo · el pseudo-handle es el hilo que llama (c->tid lo fija el despachador en cada syscall); un handle
 * real lleva el objeto hilo en `cap` (thread.c) o, el del hijo de NtCreateUserProcess, el tid en obj_id (proc.c). */
static int thread_tid(dave_io_ctx_t *c, uint64_t h, uint32_t *tid)
{
    if (h == DAVE_CURRENT_THREAD) { *tid = c->tid; return 0; }
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)h);
    if (!e || e->type != DAVE_OBJ_THREAD) return -1;
    *tid = e->cap ? (uint32_t)((const dave_nt_obj_t *)(uintptr_t)e->cap)->thr_tid : (uint32_t)e->obj_id;
    return 0;
}

static int imp_slot(dave_io_ctx_t *c, uint32_t tid)
{
    for (int i = 0; i < 16; ++i) if (c->imp[i].tid == tid) return i;
    return -1;
}

/* NtSetInformationThread(ThreadImpersonationToken) · info.c lo delega aca.  Handle 0 = RevertToSelf; un token de impersonacion se
 * asigna con su nivel; uno PRIMARIO no se puede asignar a un hilo (STATUS_BAD_TOKEN_TYPE, como NT). */
uint32_t dave_token_set_thread(dave_io_ctx_t *c, uint64_t thread, uint64_t token)
{
    uint32_t tid;
    if (thread_tid(c, thread, &tid) < 0) return DAVE_STATUS_INVALID_HANDLE;
    int i = imp_slot(c, tid);
    if (!token) { if (i >= 0) c->imp[i].tid = 0; return DAVE_STATUS_SUCCESS; }
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)token);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (!tok_is_imp(e)) return 0xC00000A8u;                       /* STATUS_BAD_TOKEN_TYPE */
    if (i < 0) i = imp_slot(c, 0);
    if (i < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    c->imp[i].tid = tid; c->imp[i].level = ((e->file_mode >> 8) & 0xFFu) | ((e->file_mode & DAVE_TOKEN_ANON) ? 0x100u : 0);
    return DAVE_STATUS_SUCCESS;
}

/* TOKEN_INFORMATION_CLASS · winnt.h:4192. Solo la que algo pide. */
#define DAVE_TokenUser 1
#define DAVE_TokenGroups 2
#define DAVE_TokenPrivileges 3
#define DAVE_TokenOwner 4
#define DAVE_TokenPrimaryGroup 5
#define DAVE_TokenDefaultDacl 6
#define DAVE_TokenType 8
#define DAVE_TokenImpersonationLevel 9
#define DAVE_TokenSessionId 12
#define DAVE_TokenElevationType 18
#define DAVE_TokenElevation 20
#define DAVE_TokenIntegrityLevel 25
#define DAVE_TokenUserClaimAttributes 33
#define DAVE_TokenDeviceClaimAttributes 34

static uint16_t id_of(const char *name)
{
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    return e ? e->id : DAVE_NT_ID_NONE;
}

/* Un SID de dominio local sintetico: Revision(1) SubAuthorityCount(1)
 * IdentifierAuthority(6)=NT_AUTHORITY(5) SubAuthority[5]={21,d0,d1,d2,RID}.
 * `d0..d2` salen de un FNV1a sobre el hostname de la persona Windows (dave_persona()) -- el
 * MISMO hecho declarativo que dave_peb.c ya usa para COMPUTERNAME -- asi que dos cajas con
 * distinta persona declaran SIDs de dominio distintos, y la misma persona siempre el mismo.  El
 * RID sale de dave_token_rid() (el uid de la persona; 1000 es donde Windows empieza a numerar
 * cuentas locales: la CONVENCION de numeracion, dato publico, no un valor capturado).
 *
 * Devuelve el largo en bytes escrito en `out` (28, fijo para 5 subauthorities)
 * o 0 si `cap` no alcanza. */
void dave_token_domain(uint32_t d[3])
{
    uint32_t h = 2166136261u;
    const Persona *pa = dave_persona();
    const char *hn = (pa && pa->hostname[0]) ? pa->hostname : "sotos";
    for (const char *p = hn; *p; ++p) { h ^= (uint8_t)*p; h *= 16777619u; }
    d[0] = h;
    h ^= 0x9e3779b9u; h *= 16777619u; d[1] = h;
    h ^= 0x85ebca6bu; h *= 16777619u; d[2] = h;
}

uint32_t dave_token_rid(void)
{
    /* Linux tambien numera desde 1000 al primer usuario: un uid >= 1000 pasa TAL CUAL a RID (la persona Windows declara 1001, la
     * primera cuenta real de Windows 11).  Con «1000 + uid» la persona Linux de siempre (uid 1000) daba RID 2000, inverosimil. */
    const Persona *pa = dave_persona();
    uint32_t uid = (uint32_t)(pa ? pa->uid : 0);
    return uid >= 1000u ? uid : 1000u + uid;
}

static uint32_t build_owner_sid(uint8_t *out, uint32_t cap)
{
    const uint32_t len = 8 + 5 * 4;
    if (cap < len) return 0;

    uint32_t d[3]; dave_token_domain(d);
    uint32_t d0 = d[0], d1 = d[1], d2 = d[2];
    uint32_t rid = dave_token_rid();

    memset(out, 0, len);
    out[0] = 1;                    /* Revision */
    out[1] = 5;                    /* SubAuthorityCount */
    out[7] = 5;                    /* IdentifierAuthority = NT_AUTHORITY */
    uint32_t subs[5] = { 21, d0, d1, d2, rid };
    memcpy(out + 8, subs, sizeof(subs));
    return len;
}

/* LOS GRUPOS DEL TOKEN · los de un usuario ESTANDAR con cuenta local en Windows 11, en el orden de `whoami /groups`: Ninguno (RID 513
 * del dominio), Todos, Usuarios, INTERACTIVO, INICIO DE SESION EN CONSOLA, Usuarios autentificados, Esta compania, Cuenta local, LOCAL,
 * Autenticacion NTLM, la sesion de inicio (S-1-5-5-0-x, SE_GROUP_LOGON_ID) y la etiqueta de integridad media.  UNA sola lista: la
 * contestan TokenGroups y la usa NtAccessCheck para decidir; si fueran dos, un archivo «de Usuarios» se abriria o no segun quien
 * pregunte. */
static uint32_t token_groups(const uint8_t *sid, uint32_t sl, uint8_t sids[13][28], uint32_t lens[13], uint32_t attrs[13])
{
    uint32_t n = 0;
    #define G(a, ...) do { static const uint32_t sub_[] = { __VA_ARGS__ }; uint32_t k_ = sizeof(sub_) / 4; \
        memset(sids[n], 0, 8); sids[n][0] = 1; sids[n][1] = (uint8_t)k_; sids[n][7] = (a); \
        memcpy(sids[n] + 8, sub_, 4 * k_); lens[n] = 8 + 4 * k_; attrs[n] = 7; ++n; } while (0)
    memcpy(sids[n], sid, sl); { uint32_t g = 513; memcpy(sids[n] + 8 + 16, &g, 4); } lens[n] = sl; attrs[n] = 7; ++n;
    G(1, 0); G(5, 32, 545); G(5, 4); G(2, 1); G(5, 11); G(5, 15); G(5, 113); G(2, 0); G(5, 64, 10);
    G(5, 5, 0, 0x0001D3A7u); attrs[n - 1] = 0xC0000007u;          /* SE_GROUP_LOGON_ID | MANDATORY | ENABLED(_BY_DEFAULT) */
    G(16, 8192); attrs[n - 1] = 0x60;                             /* SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED */
    #undef G
    return n;
}

/* ¿`h` nombra ESTE proceso (pseudo o real)? Mismo criterio que
 * dave_nt_process_self, repetido aca solo para el caso hilo -- no hay un
 * dave_nt_thread_self hoy y agregar uno para una sola llamada seria la
 * abstraccion que nadie mas usa. */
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

    uint32_t tid;
    if (thread_tid(c, args[0], &tid) < 0) return DAVE_STATUS_INVALID_HANDLE;
    int i = imp_slot(c, tid);
    if (i < 0) return DAVE_STATUS_NO_TOKEN;                       /* el hilo no impersona: no tiene token propio */

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_ht_set_file_mode(c->ht, h, DAVE_TOKEN_IMP | ((c->imp[i].level & 0xFFu) << 8) | ((c->imp[i].level & 0x100u) ? DAVE_TOKEN_ANON : 0));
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

    /* TokenType (args[4]) · 1 primario, 2 impersonacion; el nivel de la impersonacion viene en la SECURITY_QUALITY_OF_SERVICE de
     * los ObjectAttributes (+40 · { Length; ImpersonationLevel }), y sin ella es SecurityAnonymous. */
    uint32_t kind = 0;
    if (DAVE_ARG_U32(args[4]) == 2) {
        uint32_t level = 0; uint64_t sqos = 0;
        if (args[2] && c->mem.read(c->mem.user, args[2] + 40, &sqos, 8) == 0 && sqos)
            (void)c->mem.read(c->mem.user, sqos + 4, &level, 4);
        if (level > 3) return DAVE_STATUS_BAD_IMP_LEVEL;
        kind = DAVE_TOKEN_IMP | (level << 8);
    } else if (DAVE_ARG_U32(args[4]) != 1) return DAVE_STATUS_INVALID_PARAMETER;

    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID,
                                 (dave_access_t)args[1], 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_ht_set_file_mode(c->ht, h, kind);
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
    if (!args[4]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* LAS CLASES QUE UN PROGRAMA PIDE PRIMERO · whoami.exe pide TokenUser y sin el no tiene nada que imprimir (medido: NOT_IMPLEMENTED
     * en el eco de syscalls).  Un usuario ESTANDAR de la persona: su SID, el grupo primario «Usuarios del dominio» (RID 513 del mismo
     * dominio), token primario, sesion 1, NO elevado (TokenElevationTypeDefault, UAC sin dividir), integridad MEDIA (S-1-16-8192). */
    {
        uint8_t buf[64]; uint32_t need = 0;
        uint8_t sid[28]; uint32_t sl = build_owner_sid(sid, sizeof(sid));
        switch (args[1]) {
        case DAVE_TokenUser: case DAVE_TokenIntegrityLevel: {     /* SID_AND_ATTRIBUTES { PSID; DWORD; pad } + el SID */
            uint8_t il[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0 };   /* S-1-16-8192 */
            static const uint8_t anon[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0 };   /* S-1-5-7 · ANONYMOUS LOGON */
            int is_anon = (e->file_mode & DAVE_TOKEN_ANON) && args[1] == DAVE_TokenUser;
            const uint8_t *src = is_anon ? anon : (args[1] == DAVE_TokenUser) ? sid : il;
            uint32_t len = is_anon ? 12u : (args[1] == DAVE_TokenUser) ? sl : sizeof(il);
            uint32_t attrs = (args[1] == DAVE_TokenUser) ? 0 : 0x60;  /* SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED */
            need = 16 + len;
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            uint64_t at = args[2] + 16;
            memset(buf, 0, 16); memcpy(buf, &at, 8); memcpy(buf + 8, &attrs, 4);
            if (c->mem.write(c->mem.user, args[2], buf, 16) != 0 || c->mem.write(c->mem.user, at, src, len) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            return DAVE_STATUS_SUCCESS; }
        case DAVE_TokenPrimaryGroup: {
            uint32_t g = 513; memcpy(sid + 8 + 4 * 4, &g, 4);     /* mismo dominio, RID 513 */
            need = 8 + sl;
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            uint64_t at = args[2] + 8;
            if (c->mem.write(c->mem.user, args[2], &at, 8) != 0 || c->mem.write(c->mem.user, at, sid, sl) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            return DAVE_STATUS_SUCCESS; }
        case DAVE_TokenType: case DAVE_TokenSessionId: case DAVE_TokenElevationType: case DAVE_TokenElevation: {
            uint32_t v = (args[1] == DAVE_TokenType) ? (tok_is_imp(e) ? 2u : 1u) : (args[1] == DAVE_TokenSessionId) ? 1u
                       : (args[1] == DAVE_TokenElevationType) ? 1u /*TokenElevationTypeDefault*/ : 0u /*no elevado*/;
            need = 4;
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < 4) return DAVE_STATUS_BUFFER_TOO_SMALL;
            return c->mem.write(c->mem.user, args[2], &v, 4) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION; }
        case DAVE_TokenGroups: {
            /* TOKEN_GROUPS { DWORD GroupCount; pad; SID_AND_ATTRIBUTES Groups[n] } + los SID atras.  Los de un usuario ESTANDAR con
             * cuenta local en Windows 11, en el orden en que los lista `whoami /groups`: Ninguno (RID 513 del dominio), Todos,
             * Usuarios, INTERACTIVO, INICIO DE SESION EN CONSOLA, Usuarios autentificados, Esta compania, Cuenta local, LOCAL,
             * Autenticacion NTLM, la sesion de inicio (S-1-5-5-0-x, SE_GROUP_LOGON_ID) y la etiqueta de integridad media. */
            uint8_t sids[13][28]; uint32_t lens[13], attrs[13];
            uint32_t n = token_groups(sid, sl, sids, lens, attrs);
            need = 8 + 16 * n;
            for (uint32_t i = 0; i < n; ++i) need += lens[i];
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            uint64_t cnt = n, at = args[2] + 8 + 16 * n;
            if (c->mem.write(c->mem.user, args[2], &cnt, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            for (uint32_t i = 0; i < n; ++i) {
                uint8_t ea[16] = { 0 }; memcpy(ea, &at, 8); memcpy(ea + 8, &attrs[i], 4);
                if (c->mem.write(c->mem.user, args[2] + 8 + 16 * i, ea, 16) != 0 || c->mem.write(c->mem.user, at, sids[i], lens[i]) != 0)
                    return DAVE_STATUS_ACCESS_VIOLATION;
                at += lens[i];
            }
            return DAVE_STATUS_SUCCESS; }
        case DAVE_TokenPrivileges: {
            /* TOKEN_PRIVILEGES { DWORD Count; LUID_AND_ATTRIBUTES[n] (12 c/u) }.  Los cinco de un usuario estandar; solo
             * SeChangeNotifyPrivilege (23) habilitado.  Coherente con NtAdjustPrivilegesToken: habilitar otro da NOT_ALL_ASSIGNED. */
            static const uint32_t P[5][2] = { { 19, 0 }, { 23, 3 }, { 25, 0 }, { 33, 0 }, { 34, 0 } };
            uint8_t b[4 + 5 * 12]; uint32_t k = 5; memcpy(b, &k, 4);
            for (uint32_t i = 0; i < 5; ++i) { uint32_t hi = 0; memcpy(b + 4 + 12 * i, &P[i][0], 4); memcpy(b + 8 + 12 * i, &hi, 4); memcpy(b + 12 + 12 * i, &P[i][1], 4); }
            need = sizeof(b);
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            return c->mem.write(c->mem.user, args[2], b, sizeof(b)) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION; }
        case DAVE_TokenUserClaimAttributes: case DAVE_TokenDeviceClaimAttributes: {
            /* CLAIM_SECURITY_ATTRIBUTES_INFORMATION { WORD Version=1; WORD Reserved; DWORD AttributeCount=0; PVOID pAttributeV1=NULL }:
             * una cuenta local no tiene claims, y whoami.exe sale con «ERROR:» si la clase no existe (medido). */
            uint8_t b[16] = { 1, 0 };
            need = sizeof(b);
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            return c->mem.write(c->mem.user, args[2], b, sizeof(b)) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION; }
        case DAVE_TokenImpersonationLevel: {
            /* Solo existe en un token de impersonacion; preguntarselo al primario es INVALID_INFO_CLASS (NT). */
            if (!tok_is_imp(e)) return DAVE_STATUS_INVALID_INFO_CLASS;
            uint32_t v = (e->file_mode >> 8) & 0xFFu; need = 4;
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < 4) return DAVE_STATUS_BUFFER_TOO_SMALL;
            return c->mem.write(c->mem.user, args[2], &v, 4) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION; }
        case DAVE_TokenDefaultDacl: {
            /* TOKEN_DEFAULT_DACL { PACL } + la ACL: la de un inicio de sesion interactivo de Windows 11 —GENERIC_ALL al usuario y a
             * SYSTEM, GENERIC_READ|GENERIC_EXECUTE a la sesion de inicio (el mismo S-1-5-5-0-x de TokenGroups)—.  Es la que
             * CreatePrivateObjectSecurity y todo objeto creado sin descriptor heredan. */
            uint8_t acl[8 + (8 + 28) + (8 + 12) + (8 + 16)]; uint32_t o = 8;
            uint8_t sys[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
            uint8_t ses[16] = { 1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0 };
            uint32_t lid = 0x0001D3A7u; memcpy(ses + 12, &lid, 4);
            #define ACE(m, p, l) do { uint32_t m_ = (m); acl[o] = 0; acl[o + 1] = 0; acl[o + 2] = (uint8_t)(8 + (l)); acl[o + 3] = 0; \
                memcpy(acl + o + 4, &m_, 4); memcpy(acl + o + 8, (p), (l)); o += 8 + (l); } while (0)
            ACE(0x10000000u, sid, sl); ACE(0x10000000u, sys, 12u); ACE(0xA0000000u, ses, 16u);
            #undef ACE
            acl[0] = 2; acl[1] = 0; acl[2] = (uint8_t)o; acl[3] = (uint8_t)(o >> 8); acl[4] = 3; acl[5] = 0; acl[6] = 0; acl[7] = 0;
            need = 8 + o;
            if (c->mem.write(c->mem.user, args[4], &need, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] < need) return DAVE_STATUS_BUFFER_TOO_SMALL;
            uint64_t at = args[2] + 8;
            if (c->mem.write(c->mem.user, args[2], &at, 8) != 0 || c->mem.write(c->mem.user, at, acl, o) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            return DAVE_STATUS_SUCCESS; }
        case DAVE_TokenOwner: break;
        default: return DAVE_STATUS_NOT_IMPLEMENTED;
        }
    }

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

/* ══ LA SEGURIDAD QUE kernelbase PIDE (etapa 4) ══════════════════════════════════════════════════════════════════════════════════
 *
 * AccessCheck, PrivilegeCheck, ImpersonateAnonymousToken, AllocateLocallyUniqueId, Get/SetKernelObjectSecurity y compania eran el stub
 * de la tabla 26100: NOT_IMPLEMENTED.  Un programa que pregunta «¿puedo?» antes de abrir algo —un instalador, un servicio, la muestra que
 * mira si es admin con AccessCheck sobre un descriptor de Administradores— recibia un error que ningun Windows da. */
#define DAVE_STATUS_NO_IMPERSONATION_TOKEN 0xC000005Cu
#define DAVE_STATUS_PRIVILEGE_NOT_HELD     0xC0000061u

/* Los SID de un token, para decidir · el usuario y sus grupos habilitados (token_groups), o el ANONIMO (S-1-5-7) solo. */
static uint32_t token_sids(const dave_handle_entry_t *e, uint8_t sids[14][28], uint32_t lens[14])
{
    if (e && (e->file_mode & DAVE_TOKEN_ANON)) {
        static const uint8_t anon[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0 };
        memcpy(sids[0], anon, 12); lens[0] = 12;
        return 1;
    }
    uint8_t sid[28]; uint32_t sl = build_owner_sid(sid, sizeof sid);
    memcpy(sids[0], sid, sl); lens[0] = sl;
    uint32_t attrs[13];
    uint32_t n = token_groups(sid, sl, (uint8_t (*)[28])sids[1], lens + 1, attrs);
    uint32_t k = 1;
    for (uint32_t i = 0; i < n; ++i) if ((attrs[i] & 0x4u) && !(attrs[i] & 0x60u)) {   /* habilitados · la etiqueta no es un grupo */
        if (k != i + 1) { memcpy(sids[k], sids[i + 1], lens[i + 1]); lens[k] = lens[i + 1]; }
        ++k;
    }
    return k;
}
static int sid_in(const uint8_t *sid, uint32_t len, uint8_t sids[14][28], const uint32_t *lens, uint32_t n)
{ for (uint32_t i = 0; i < n; ++i) if (lens[i] == len && memcmp(sids[i], sid, len) == 0) return 1; return 0; }

/* Un descriptor de seguridad del espacio del programa · autorrelativo (offsets) o absoluto (punteros); devuelve el dueño y la DACL
 * copiados.  dacl_len = 0 y has_dacl = 0: sin DACL (todo permitido); has_dacl = 1 y dacl_len = 0: DACL NULA (tambien todo). */
typedef struct { uint8_t owner[68]; uint32_t owner_len; int has_dacl; uint8_t dacl[4096]; uint32_t dacl_len; } sd_t;
static uint32_t read_sid(dave_io_ctx_t *c, uint64_t at, uint8_t *out, uint32_t cap)
{
    uint8_t h[8];
    if (!at || c->mem.read(c->mem.user, at, h, 8) != 0 || h[0] != 1 || h[1] > 15) return 0;
    uint32_t len = 8u + 4u * h[1];
    if (len > cap || c->mem.read(c->mem.user, at, out, len) != 0) return 0;
    return len;
}
static uint32_t read_sd(dave_io_ctx_t *c, uint64_t at, sd_t *sd)
{
    memset(sd, 0, sizeof *sd);
    uint8_t h[40];
    if (!at) return DAVE_STATUS_INVALID_PARAMETER;
    if (c->mem.read(c->mem.user, at, h, 20) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (h[0] != 1) return 0xC0000079u;                               /* STATUS_INVALID_SECURITY_DESCR */
    uint16_t ctl = (uint16_t)(h[2] | (h[3] << 8));
    uint64_t own = 0, dacl = 0;
    if (ctl & 0x8000u) {                                             /* SE_SELF_RELATIVE */
        uint32_t o, d; memcpy(&o, h + 4, 4); memcpy(&d, h + 16, 4);
        own = o ? at + o : 0; dacl = d ? at + d : 0;
    } else {
        if (c->mem.read(c->mem.user, at, h, 40) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        memcpy(&own, h + 8, 8); memcpy(&dacl, h + 32, 8);
    }
    sd->owner_len = read_sid(c, own, sd->owner, sizeof sd->owner);
    if (ctl & 0x0004u) {                                             /* SE_DACL_PRESENT */
        sd->has_dacl = 1;
        if (dacl) {
            uint8_t ah[8];
            if (c->mem.read(c->mem.user, dacl, ah, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            uint16_t sz = (uint16_t)(ah[2] | (ah[3] << 8));
            if (sz < 8 || sz > sizeof sd->dacl) return 0xC0000077u;  /* STATUS_INVALID_ACL */
            if (c->mem.read(c->mem.user, dacl, sd->dacl, sz) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            sd->dacl_len = sz;
        }
    }
    return DAVE_STATUS_SUCCESS;
}
static uint32_t map_generic(uint32_t m, const uint32_t *gm)
{
    if (m & 0x80000000u) m |= gm[0];
    if (m & 0x40000000u) m |= gm[1];
    if (m & 0x20000000u) m |= gm[2];
    if (m & 0x10000000u) m |= gm[3];
    return m & ~0xF0000000u;
}

/* NtAccessCheck(SD, ClientToken, DesiredAccess, GenericMapping, PrivilegeSet, PrivilegeSetLength*, GrantedAccess*, AccessStatus*)
 * El algoritmo de NT, en el orden de las ACE: una DENEGACION que toca un bit todavia no concedido lo niega; una CONCESION concede lo
 * que nadie nego antes.  El dueño tiene READ_CONTROL|WRITE_DAC implicitos; DACL nula o ausente = todo; MAXIMUM_ALLOWED pide lo
 * maximo que el token puede; ACCESS_SYSTEM_SECURITY exige SeSecurityPrivilege, que un usuario estandar no tiene. */
static uint32_t nt_access_check(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[1]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (!tok_is_imp(e)) return DAVE_STATUS_NO_IMPERSONATION_TOKEN;  /* NT exige el token de un hilo que impersona */
    if (!args[3] || !args[5] || !args[6] || !args[7]) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t gm[4];
    if (c->mem.read(c->mem.user, args[3], gm, 16) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t plen = 0;
    if (c->mem.read(c->mem.user, args[5], &plen, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (plen < 8) { uint32_t need = 8; c->mem.write(c->mem.user, args[5], &need, 4); return DAVE_STATUS_BUFFER_TOO_SMALL; }
    static sd_t sd;
    uint32_t st = read_sd(c, args[0], &sd);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if (!sd.owner_len) return 0xC0000079u;                          /* sin dueño: descriptor invalido para AccessCheck */
    uint8_t sids[14][28]; uint32_t lens[14];
    uint32_t ns = token_sids(e, sids, lens);
    uint32_t desired = DAVE_ARG_U32(args[2]);
    int maximum = (desired & 0x02000000u) != 0;
    desired = map_generic(desired & ~0x02000000u, gm);
    uint32_t granted = 0, status = DAVE_STATUS_SUCCESS;
    uint64_t z = 0; c->mem.write(c->mem.user, args[4], &z, 8);       /* PRIVILEGE_SET vacio: no se uso ningun privilegio */
    if (desired & 0x01000000u) { status = DAVE_STATUS_PRIVILEGE_NOT_HELD; goto done; }
    uint32_t owner_bits = sid_in(sd.owner, sd.owner_len, sids, lens, ns) ? (0x00020000u | 0x00040000u) : 0;
    if (!sd.has_dacl || !sd.dacl_len) {                              /* sin DACL o DACL nula: todo */
        granted = maximum ? (map_generic(0x10000000u, gm) | desired) : desired;
        goto done;
    }
    uint32_t allowed = owner_bits, denied = 0;
    uint16_t cnt = (uint16_t)(sd.dacl[4] | (sd.dacl[5] << 8));
    uint32_t off = 8;
    for (uint16_t i = 0; i < cnt && off + 8 <= sd.dacl_len; ++i) {
        uint8_t type = sd.dacl[off], fl = sd.dacl[off + 1];
        uint16_t asz = (uint16_t)(sd.dacl[off + 2] | (sd.dacl[off + 3] << 8));
        if (asz < 8 || off + asz > sd.dacl_len) break;
        if (!(fl & 0x08u) && (type == 0 || type == 1) && asz >= 16) {   /* INHERIT_ONLY no cuenta para el objeto */
            uint32_t m; memcpy(&m, sd.dacl + off + 4, 4); m = map_generic(m, gm);
            const uint8_t *sid = sd.dacl + off + 8; uint32_t sl = 8u + 4u * sid[1];
            if (sl <= (uint32_t)asz - 8u && sid_in(sid, sl, sids, lens, ns)) {
                if (type == 1) denied |= m & ~allowed;
                else           allowed |= m & ~denied;
            }
        }
        off += asz;
    }
    if (maximum) {
        granted = allowed | (desired & allowed);
        if ((desired & ~allowed) || !granted) { status = DAVE_STATUS_ACCESS_DENIED; granted = 0; }
    } else {
        if ((desired & allowed) == desired && desired) granted = desired;
        else if (!desired) { status = DAVE_STATUS_ACCESS_DENIED; }     /* pedir nada no concede nada */
        else status = DAVE_STATUS_ACCESS_DENIED;
    }
done:
    if (c->mem.write(c->mem.user, args[6], &granted, 4) != 0 || c->mem.write(c->mem.user, args[7], &status, 4) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtPrivilegeCheck(ClientToken, PRIVILEGE_SET*, BOOLEAN *Result) · solo SeChangeNotifyPrivilege (23) esta habilitado (ver TokenPrivileges).
 * Los que se tienen y estan habilitados se marcan SE_PRIVILEGE_USED_FOR_ACCESS en el conjunto, como NT. */
static uint32_t nt_privilege_check(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (!tok_is_imp(e)) return DAVE_STATUS_NO_IMPERSONATION_TOKEN;
    uint32_t hdr[2];
    if (!args[1] || c->mem.read(c->mem.user, args[1], hdr, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t n = hdr[0], all = hdr[1] & 1u, have = 0;
    if (n > 64) return DAVE_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t la[3];
        if (c->mem.read(c->mem.user, args[1] + 8 + 12 * i, la, 12) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (la[0] == 23 && la[1] == 0 && !(e->file_mode & DAVE_TOKEN_ANON)) {
            la[2] |= 0x80000000u; ++have;
            (void)c->mem.write(c->mem.user, args[1] + 8 + 12 * i, la, 12);
        }
    }
    uint8_t r = all ? (have == n && n) : (have > 0);
    return c->mem.write(c->mem.user, args[2], &r, 1) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* NtAllocateLocallyUniqueId(LUID*) · monotono, desde un valor de un equipo que lleva un rato encendido (no desde 1: un LUID chico
 * delata una maquina recien arrancada, y los LUID de la sesion de inicio ya rondan 0x1D3A7). */
static uint64_t g_luid = 0x00000000000A31E4ull;
static uint32_t nt_allocate_luid(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t v = ++g_luid;
    return c->mem.write(c->mem.user, args[0], &v, 8) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* NtQuerySecurityObject(Handle, SecurityInformation, SD*, Length, LengthNeeded*) · el descriptor de un objeto del usuario: dueño el
 * usuario, grupo el primario (513), DACL usuario y SYSTEM con todo y Administradores con todo.  Solo las partes pedidas
 * (OWNER 1, GROUP 2, DACL 4); la SACL (8) exige ACCESS_SYSTEM_SECURITY en el handle, que un usuario estandar no puede tener.
 * DIVERGENCIA ANOTADA: los archivos del arbol de Windows (de TrustedInstaller en un Windows real) contestan este mismo descriptor. */
static uint32_t nt_query_security_object(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e && args[0] != (uint64_t)-1 && args[0] != (uint64_t)-2) return DAVE_STATUS_INVALID_HANDLE;
    uint32_t si = DAVE_ARG_U32(args[1]);
    if (si & 0x8u) return DAVE_STATUS_PRIVILEGE_NOT_HELD;
    uint8_t user[28]; uint32_t ul = build_owner_sid(user, sizeof user);
    uint8_t grp[28]; memcpy(grp, user, ul); { uint32_t g = 513; memcpy(grp + 8 + 16, &g, 4); }
    static const uint8_t sys[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    static const uint8_t adm[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };   /* S-1-5-32-544 */
    uint8_t acl[8 + (8 + 28) + (8 + 12) + (8 + 16)]; uint32_t ao = 8;
    #define ACE(m, p, l) do { uint32_t m_ = (m); acl[ao] = 0; acl[ao + 1] = 0; acl[ao + 2] = (uint8_t)(8 + (l)); acl[ao + 3] = 0; \
        memcpy(acl + ao + 4, &m_, 4); memcpy(acl + ao + 8, (p), (l)); ao += 8 + (l); } while (0)
    ACE(0x001F01FFu, user, ul); ACE(0x001F01FFu, sys, 12u); ACE(0x001F01FFu, adm, 16u);
    #undef ACE
    acl[0] = 2; acl[1] = 0; acl[2] = (uint8_t)ao; acl[3] = (uint8_t)(ao >> 8); acl[4] = 3; acl[5] = 0; acl[6] = 0; acl[7] = 0;
    uint8_t sd[20 + 28 + 28 + sizeof acl]; uint32_t at = 20; uint16_t ctl = 0x8000u;
    memset(sd, 0, 20); sd[0] = 1;
    if (si & 0x1u) { uint32_t o = at; memcpy(sd + 4, &o, 4); memcpy(sd + at, user, ul); at += ul; }
    if (si & 0x2u) { uint32_t o = at; memcpy(sd + 8, &o, 4); memcpy(sd + at, grp, ul); at += ul; }
    if (si & 0x4u) { uint32_t o = at; memcpy(sd + 16, &o, 4); memcpy(sd + at, acl, ao); at += ao; ctl |= 0x0004u; }
    memcpy(sd + 2, &ctl, 2);
    if (args[4] && c->mem.write(c->mem.user, args[4], &at, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    if (DAVE_ARG_U32(args[3]) < at) return DAVE_STATUS_BUFFER_TOO_SMALL;
    return c->mem.write(c->mem.user, args[2], sd, at) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* NtSetSecurityObject(Handle, SecurityInformation, SD) · se acepta si el handle tiene WRITE_DAC (DACL) / WRITE_OWNER (dueño) y el
 * descriptor es legible; la SACL exige el privilegio.  DIVERGENCIA ANOTADA: no se guarda (la consulta sigue contestando el de siempre). */
static uint32_t nt_set_security_object(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e) return DAVE_STATUS_INVALID_HANDLE;
    uint32_t si = DAVE_ARG_U32(args[1]);
    if (si & 0x8u) return DAVE_STATUS_PRIVILEGE_NOT_HELD;
    static sd_t sd;
    uint32_t st = read_sd(c, args[2], &sd);
    if (st != DAVE_STATUS_SUCCESS) return st;
    if ((si & 0x4u) && dave_ht_check_access(c->ht, (dave_handle_t)args[0], 0x00040000u) != DAVE_STATUS_SUCCESS) return DAVE_STATUS_ACCESS_DENIED;
    if ((si & 0x3u) && dave_ht_check_access(c->ht, (dave_handle_t)args[0], 0x00080000u) != DAVE_STATUS_SUCCESS) return DAVE_STATUS_ACCESS_DENIED;
    return DAVE_STATUS_SUCCESS;
}

/* NtSetInformationToken(Token, Class, Info, Length) · dueño, grupo primario y DACL por omision se pueden cambiar con
 * TOKEN_ADJUST_DEFAULT (0x80); la sesion exige SeTcbPrivilege; lo demas no se puede escribir. */
static uint32_t nt_set_information_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_TokenOwner: case DAVE_TokenPrimaryGroup: case DAVE_TokenDefaultDacl:
        if (DAVE_ARG_U32(args[3]) < 8) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        return dave_ht_check_access(c->ht, (dave_handle_t)args[0], 0x0080u) == DAVE_STATUS_SUCCESS ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_DENIED;
    case DAVE_TokenSessionId:
        return DAVE_STATUS_PRIVILEGE_NOT_HELD;
    default:
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtFilterToken(Existing, Flags, SidsToDisable, PrivilegesToDelete, RestrictedSids, NewToken*) · un token restringido es otro handle
 * al mismo token (la identidad no cambia), del mismo tipo.  DIVERGENCIA ANOTADA: los SID deshabilitados no se recuerdan. */
static uint32_t nt_filter_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (!args[5]) return DAVE_STATUS_ACCESS_VIOLATION;
    uint32_t kind = e->file_mode;
    dave_handle_t h = 0;
    uint32_t st = dave_ht_create(c->ht, DAVE_OBJ_TOKEN, 0, DAVE_TOKEN_OBJ_ID, (dave_access_t)0x000F01FFu, 0, &h);
    if (st != DAVE_STATUS_SUCCESS) return st;
    dave_ht_set_file_mode(c->ht, h, kind);
    return c->mem.write(c->mem.user, args[5], &h, sizeof h) == 0 ? DAVE_STATUS_SUCCESS : DAVE_STATUS_ACCESS_VIOLATION;
}

/* NtAdjustGroupsToken(Token, ResetToDefault, NewState, BufferLength, PreviousState, ReturnLength*) · los grupos de un usuario estandar
 * son OBLIGATORIOS (SE_GROUP_MANDATORY): deshabilitar uno es STATUS_CANT_DISABLE_MANDATORY; volver al estado por omision no cambia nada. */
static uint32_t nt_adjust_groups_token(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
    if (!e || e->type != DAVE_OBJ_TOKEN) return DAVE_STATUS_INVALID_HANDLE;
    if (args[5]) { uint32_t z = 0; (void)c->mem.write(c->mem.user, args[5], &z, 4); }
    if (DAVE_ARG_BOOL(args[1])) return DAVE_STATUS_SUCCESS;
    if (!args[2]) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t n = 0;
    if (c->mem.read(c->mem.user, args[2], &n, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
    for (uint32_t i = 0; i < n && i < 64; ++i) {
        uint32_t attr = 0;
        if (c->mem.read(c->mem.user, args[2] + 8 + 16 * i + 8, &attr, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (!(attr & 0x4u)) return 0xC000005Du;                     /* STATUS_CANT_DISABLE_MANDATORY */
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtImpersonateAnonymousToken(Thread) · el hilo pasa a impersonar al ANONIMO (S-1-5-7): su token de hilo lo dice en TokenUser y no tiene
 * los grupos del usuario.  RevertToSelf lo quita como a cualquier otro. */
static uint32_t nt_impersonate_anonymous(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    uint32_t tid;
    if (thread_tid(c, args[0], &tid) < 0) return DAVE_STATUS_INVALID_HANDLE;
    int i = imp_slot(c, tid);
    if (i < 0) i = imp_slot(c, 0);
    if (i < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    c->imp[i].tid = tid; c->imp[i].level = 0x100u | 2u;              /* anonimo, SecurityImpersonation */
    return DAVE_STATUS_SUCCESS;
}

int dave_token_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtOpenProcessToken",      nt_open_process_token },
        { "NtOpenThreadToken",       nt_open_thread_token },
        { "NtDuplicateToken",        nt_duplicate_token },
        { "NtQueryInformationToken", nt_query_information_token },
        { "NtAdjustPrivilegesToken", nt_adjust_privileges_token },
        { "NtAccessCheck",           nt_access_check },
        { "NtPrivilegeCheck",        nt_privilege_check },
        { "NtAllocateLocallyUniqueId", nt_allocate_luid },
        { "NtQuerySecurityObject",   nt_query_security_object },
        { "NtSetSecurityObject",     nt_set_security_object },
        { "NtSetInformationToken",   nt_set_information_token },
        { "NtFilterToken",           nt_filter_token },
        { "NtAdjustGroupsToken",     nt_adjust_groups_token },
        { "NtImpersonateAnonymousToken", nt_impersonate_anonymous },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
