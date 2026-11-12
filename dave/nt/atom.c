/*
 * daVE · LOS ATOMOS GLOBALES Y LA HORA DEL SISTEMA · NtAddAtom, NtFindAtom, NtDeleteAtom, NtQueryInformationAtom, NtSetSystemTime
 *
 * kernelbase los importa (GlobalAddAtom/GlobalFindAtom/GlobalGetAtomName, SetSystemTime) y eran el stub NOT_IMPLEMENTED.  Un atomo
 * global en Windows es del SISTEMA (de la sesion): dos procesos que agregan el mismo nombre reciben el MISMO atomo, y un proceso puede
 * leer el de otro.  Por eso la tabla vive aca, del lado de daVE, una sola para todas las cajas — y no en el ntdll de cada una, que es
 * donde estan las tablas LOCALES (RtlCreateAtomTable).
 *
 * Reglas (las de NT, medidas por atom.c del oraculo en su forma Rtl):
 *   · un atomo ENTERO es < 0xC000 (MAXINTATOM) y se nombra «#n» · «#0» o «#49152» no son validos;
 *   · los de nombre se numeran desde 0xC000, sin distinguir mayusculas, con cuenta de referencias;
 *   · el nombre se pasa con su largo en BYTES y tiene a lo sumo 255 caracteres.
 */
#include "io.h"
#include "../nt_table.h"
#include <string.h>

#define ATOM_MAXINT    0xC000u
#define ATOM_MAX_LEN   255u
#define ATOM_MAX       512u
#define ST_INVALID_PARAMETER   0xC000000Du
#define ST_INVALID_HANDLE      0xC0000008u
#define ST_NOT_FOUND           0xC0000034u
#define ST_NAME_INVALID        0xC0000033u
#define ST_NO_MEMORY           0xC0000017u
#define ST_ACCESS_VIOLATION    0xC0000005u
#define ST_INFO_LENGTH         0xC0000004u
#define ST_INVALID_INFO_CLASS  0xC0000003u
#define ST_BUFFER_TOO_SMALL    0xC0000023u
#define ST_PRIVILEGE_NOT_HELD  0xC0000061u

static struct { uint8_t used; uint16_t refs; uint16_t len; uint16_t name[ATOM_MAX_LEN]; } g_atoms[ATOM_MAX];

static uint16_t up(uint16_t c) { return (c >= 'a' && c <= 'z') ? (uint16_t)(c - 32) : c; }   /* ASCII · los nombres de atomo que se ven */

/* Lee el nombre de la caja.  0 = ok; si no, el NTSTATUS. */
static uint32_t read_name(dave_io_ctx_t *c, uint64_t p, uint32_t bytes, uint16_t *out, uint32_t *len)
{
    if (!p) return ST_INVALID_PARAMETER;
    if (bytes / 2 > ATOM_MAX_LEN) return ST_INVALID_PARAMETER;
    *len = bytes / 2;
    if (*len && c->mem.read(c->mem.user, p, out, *len * 2) != 0) return ST_ACCESS_VIOLATION;
    return 0;
}
/* ¿Es un atomo entero («#n»)?  1 si lo es (en *atom), 0 si es un nombre, o el NTSTATUS de error. */
static uint32_t integral(const uint16_t *n, uint32_t len, uint16_t *atom)
{
    if (!len) return ST_NAME_INVALID;
    if (n[0] == '#' && len > 1) {
        uint32_t v = 0, i = 1;
        while (i < len && n[i] >= '0' && n[i] <= '9') v = v * 10 + (uint32_t)(n[i++] - '0');
        if (i == len) { if (!v || v >= ATOM_MAXINT) return ST_INVALID_PARAMETER; *atom = (uint16_t)v; return 1; }
    }
    return 0;
}
static int find(const uint16_t *n, uint32_t len)
{
    for (unsigned i = 0; i < ATOM_MAX; ++i) {
        if (!g_atoms[i].used || g_atoms[i].len != len) continue;
        unsigned k = 0; while (k < len && up(g_atoms[i].name[k]) == up(n[k])) ++k;
        if (k == len) return (int)i;
    }
    return -1;
}
static uint32_t put_atom(dave_io_ctx_t *c, uint64_t p, uint16_t a)
{ return (p && c->mem.write(c->mem.user, p, &a, 2) != 0) ? ST_ACCESS_VIOLATION : 0; }

/* NtAddAtom(Name, Length, *Atom) */
static uint32_t nt_add_atom(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx; uint16_t n[ATOM_MAX_LEN]; uint32_t len; uint16_t a = 0;
    uint32_t st = read_name(c, args[0], DAVE_ARG_U32(args[1]), n, &len); if (st) return st;
    st = integral(n, len, &a);
    if (st == 1) return put_atom(c, args[2], a);
    if (st) return st;
    int i = find(n, len);
    if (i < 0) {
        for (i = 0; i < (int)ATOM_MAX && g_atoms[i].used; ++i) ;
        if (i >= (int)ATOM_MAX) return ST_NO_MEMORY;
        g_atoms[i].used = 1; g_atoms[i].refs = 0; g_atoms[i].len = (uint16_t)len;
        memcpy(g_atoms[i].name, n, len * 2);
    }
    g_atoms[i].refs++;
    return put_atom(c, args[2], (uint16_t)(ATOM_MAXINT + i));
}
/* NtFindAtom(Name, Length, *Atom) */
static uint32_t nt_find_atom(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx; uint16_t n[ATOM_MAX_LEN]; uint32_t len; uint16_t a = 0;
    uint32_t st = read_name(c, args[0], DAVE_ARG_U32(args[1]), n, &len); if (st) return st;
    st = integral(n, len, &a);
    if (st == 1) return put_atom(c, args[2], a);
    if (st) return st;
    int i = find(n, len);
    return i < 0 ? ST_NOT_FOUND : put_atom(c, args[2], (uint16_t)(ATOM_MAXINT + i));
}
/* NtDeleteAtom(Atom) · un entero no se borra (y no es error); uno de nombre baja su cuenta */
static uint32_t nt_delete_atom(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)ctx; (void)out;
    uint16_t a = (uint16_t)args[0];
    if (a < ATOM_MAXINT) return a ? 0 : ST_INVALID_HANDLE;
    unsigned i = a - ATOM_MAXINT;
    if (i >= ATOM_MAX || !g_atoms[i].used) return ST_INVALID_HANDLE;
    if (!--g_atoms[i].refs) g_atoms[i].used = 0;
    return 0;
}
/* NtQueryInformationAtom(Atom, Class, Buffer, Length, *ReturnLength) · AtomBasicInformation (0):
 * { USHORT ReferenceCount; USHORT Pinned; USHORT NameLength (bytes); WCHAR Name[] } · el nombre se corta a lo que entre. */
static uint32_t nt_query_information_atom(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out; dave_io_ctx_t *c = ctx;
    uint16_t a = (uint16_t)args[0];
    uint32_t cls = DAVE_ARG_U32(args[1]), blen = DAVE_ARG_U32(args[3]);
    if (cls != 0) return ST_INVALID_INFO_CLASS;
    if (blen < 6) return ST_INFO_LENGTH;
    uint16_t name[ATOM_MAX_LEN + 8]; uint32_t nlen = 0; uint16_t refs = 1, pin = 0;
    if (a && a < ATOM_MAXINT) {
        char d[6]; unsigned k = 0, v = a; do { d[k++] = (char)('0' + v % 10); v /= 10; } while (v);
        name[nlen++] = '#'; while (k) name[nlen++] = (uint16_t)d[--k];
        pin = 1;
    } else {
        unsigned i = a - ATOM_MAXINT;
        if (!a || i >= ATOM_MAX || !g_atoms[i].used) return ST_INVALID_HANDLE;
        refs = g_atoms[i].refs; nlen = g_atoms[i].len; memcpy(name, g_atoms[i].name, nlen * 2);
    }
    /* `room` cuenta el NUL (Name[1] de la estructura ya lo trae): si no entra ni UN caracter es BUFFER_TOO_SMALL y NameLength dice el
     * largo entero; si entra alguno, NT CORTA el nombre y contesta exito, con NameLength = lo que copio (atom.c:458-477). */
    uint32_t room = (blen - 6) / 2;
    uint16_t hdr[3] = { refs, pin, (uint16_t)(nlen * 2) };
    if (nlen && room <= 1) {
        if (c->mem.write(c->mem.user, args[2], hdr, 6) != 0) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    uint32_t w = nlen < room ? nlen : room - 1;
    hdr[2] = (uint16_t)(w * 2);
    name[w] = 0;
    if (c->mem.write(c->mem.user, args[2], hdr, 6) != 0) return ST_ACCESS_VIOLATION;
    if (c->mem.write(c->mem.user, args[2] + 6, name, (w + 1) * 2) != 0) return ST_ACCESS_VIOLATION;
    uint64_t rl = 6 + (uint64_t)(w + 1) * 2;
    if (args[4] && c->mem.write(c->mem.user, args[4], &rl, 4) != 0) return ST_ACCESS_VIOLATION;
    return 0;
}
/* NtSetSystemTime · pide SeSystemtimePrivilege, que el usuario estandar de la persona NO tiene (dave/nt/token.c, TokenPrivileges). */
static uint32_t nt_set_system_time(void *ctx, const uint64_t *args, uint64_t *out)
{ (void)ctx; (void)args; (void)out; return ST_PRIVILEGE_NOT_HELD; }

int dave_atom_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtAddAtom",              nt_add_atom },
        { "NtFindAtom",             nt_find_atom },
        { "NtDeleteAtom",           nt_delete_atom },
        { "NtQueryInformationAtom", nt_query_information_atom },
        { "NtSetSystemTime",        nt_set_system_time },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        const dave_nt_entry_t *e = dave_nt_by_name(m[i].n);
        if (e && dave_nt_register(e->id, m[i].f)) n++;
    }
    return n;
}
