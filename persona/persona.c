/*
 * sotOs · Persona · lectura del texto declarativo.
 *
 * Un lector acotado a proposito: claves `nombre = valor` y tablas repetidas
 * `[[seccion]]`.  Valor es una cadena entre comillas o un entero decimal.
 * No hay anidamiento, ni expresiones, ni inclusiones.
 *
 * Es deliberado.  Un formato que puede expresar poco se puede verificar
 * entero, y lo que se guarda aqui son HECHOS: no hay nada que calcular.
 */
#include "persona.h"

static int s_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

static void s_cpy(char *dst, const char *src, int n)
{
    int i = 0;
    while (src[i] && i < n - 1) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r'; }

/* Un entero decimal con signo · sin desbordar en silencio. */
static int64_t to_i64(const char *s, int *ok)
{
    int64_t v = 0; int neg = 0; int any = 0;
    if (*s == '-') { neg = 1; ++s; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); ++s; any = 1; }
    if (ok) *ok = any;
    return neg ? -v : v;
}

/* Parte una linea en clave y valor.  Devuelve 0 si la linea no es un par. */
static int split_kv(char *line, char **key, char **val)
{
    char *eq = 0, *p = line;
    while (*p) { if (*p == '=') { eq = p; break; } ++p; }
    if (!eq) return 0;
    *eq = 0;
    char *k = line;  while (is_space(*k)) ++k;
    char *ke = eq - 1; while (ke >= k && is_space(*ke)) *ke-- = 0;
    char *v = eq + 1; while (is_space(*v)) ++v;
    int n = 0; while (v[n]) ++n;
    while (n > 0 && (is_space(v[n-1]) || v[n-1] == '\n')) v[--n] = 0;
    if (v[0] == '"') { ++v; n = 0; while (v[n] && v[n] != '"') ++n; v[n] = 0; }
    *key = k; *val = v;
    return k[0] != 0;
}

#define SEC_ROOT 0
#define SEC_IFACE 1
#define SEC_PROC 2
#define SEC_FILE 3
#define SEC_DECOY 4

int persona_parse(const char *text, uint32_t len, Persona *out)
{
    if (!text || !out) return -1;
    { char *z = (char *)out; for (uint32_t i = 0; i < sizeof(Persona); ++i) z[i] = 0; }

    char line[512];
    uint32_t i = 0;
    int sec = SEC_ROOT;

    while (i < len) {
        uint32_t j = 0;
        while (i < len && text[i] != '\n' && j < sizeof(line) - 1) line[j++] = text[i++];
        while (i < len && text[i] != '\n') ++i;      /* linea mas larga que el buffer */
        if (i < len) ++i;                            /* consumir el salto */
        line[j] = 0;

        char *p = line; while (is_space(*p)) ++p;
        if (*p == 0 || *p == '#') continue;

        if (p[0] == '[' && p[1] == '[') {
            if      (s_eq(p, "[[interfaces]]")) { sec = SEC_IFACE; if (out->n_iface < PERSONA_MAX_IFACES) out->n_iface++; }
            else if (s_eq(p, "[[processes]]"))  { sec = SEC_PROC;  if (out->n_proc  < PERSONA_MAX_PROCS)  out->n_proc++;  }
            else if (s_eq(p, "[[files]]"))      { sec = SEC_FILE;  if (out->n_file  < PERSONA_MAX_FILES)  out->n_file++;  }
            else if (s_eq(p, "[[decoys]]"))     { sec = SEC_DECOY; if (out->n_decoy < PERSONA_MAX_DECOYS) out->n_decoy++; }
            else return -2;                      /* una seccion que no se conoce NO se ignora */
            continue;
        }

        char *k, *v;
        if (!split_kv(p, &k, &v)) continue;
        int ok = 0;
        int64_t num = to_i64(v, &ok);

        if (sec == SEC_ROOT) {
            if      (s_eq(k, "name"))          s_cpy(out->name, v, PERSONA_STR_MAX);
            else if (s_eq(k, "os"))            s_cpy(out->os, v, PERSONA_STR_MAX);
            else if (s_eq(k, "distro"))        s_cpy(out->distro, v, PERSONA_STR_MAX);
            else if (s_eq(k, "timezone"))      s_cpy(out->timezone, v, PERSONA_STR_MAX);
            else if (s_eq(k, "hostname"))      s_cpy(out->hostname, v, PERSONA_STR_MAX);
            else if (s_eq(k, "user"))          s_cpy(out->user, v, PERSONA_STR_MAX);
            else if (s_eq(k, "home"))          s_cpy(out->home, v, PERSONA_STR_MAX);
            else if (s_eq(k, "shell"))         s_cpy(out->shell, v, PERSONA_STR_MAX);
            else if (s_eq(k, "uid"))           out->uid = (int32_t)num;
            else if (s_eq(k, "gid"))           out->gid = (int32_t)num;
            else if (s_eq(k, "boot_time"))     out->boot_time = num;
            else if (s_eq(k, "wall_clock"))    out->wall_clock = num;
            else if (s_eq(k, "ncpu"))          out->ncpu = (int32_t)num;
            else if (s_eq(k, "affinity_mask")) out->affinity_mask = (uint64_t)num;
            else if (s_eq(k, "ram_bytes"))     out->ram_bytes = num;
        } else if (sec == SEC_IFACE && out->n_iface > 0) {
            PersonaIface *f = &out->iface[out->n_iface - 1];
            if      (s_eq(k, "name"))    s_cpy(f->name, v, PERSONA_STR_MAX);
            else if (s_eq(k, "ip"))      s_cpy(f->ip, v, PERSONA_STR_MAX);
            else if (s_eq(k, "gw"))      s_cpy(f->gw, v, PERSONA_STR_MAX);
            else if (s_eq(k, "dns"))     s_cpy(f->dns, v, PERSONA_STR_MAX);
            else if (s_eq(k, "netmask")) s_cpy(f->netmask, v, PERSONA_STR_MAX);
        } else if (sec == SEC_PROC && out->n_proc > 0) {
            PersonaProc *f = &out->proc[out->n_proc - 1];
            if      (s_eq(k, "pid"))        f->pid = (int32_t)num;
            else if (s_eq(k, "ppid"))       f->ppid = (int32_t)num;
            else if (s_eq(k, "start_time")) f->start_time = num;
            else if (s_eq(k, "cmd"))        s_cpy(f->cmd, v, PERSONA_STR_MAX);
            else if (s_eq(k, "owner"))      s_cpy(f->owner, v, PERSONA_STR_MAX);
        } else if (sec == SEC_FILE && out->n_file > 0) {
            PersonaFile *f = &out->file[out->n_file - 1];
            if      (s_eq(k, "path"))  s_cpy(f->path, v, PERSONA_STR_MAX);
            else if (s_eq(k, "owner")) s_cpy(f->owner, v, PERSONA_STR_MAX);
            else if (s_eq(k, "mtime")) f->mtime = num;
            else if (s_eq(k, "size"))  f->size = num;
        } else if (sec == SEC_DECOY && out->n_decoy > 0) {
            PersonaDecoy *f = &out->decoy[out->n_decoy - 1];
            if      (s_eq(k, "path"))  s_cpy(f->path, v, PERSONA_STR_MAX);
            else if (s_eq(k, "owner")) s_cpy(f->owner, v, PERSONA_STR_MAX);
            else if (s_eq(k, "mtime")) f->mtime = num;
            else if (s_eq(k, "size"))  f->size = num;
        }
    }
    return 0;
}

int persona_is_decoy(const Persona *p, const char *path)
{
    if (!p || !path) return 0;
    for (int i = 0; i < p->n_decoy && i < PERSONA_MAX_DECOYS; ++i) {
        const char *d = p->decoy[i].path;
        int k = 0;
        while (d[k] && d[k] == path[k]) ++k;
        if (d[0] && d[k] == 0 && path[k] == 0) return 1;
    }
    return 0;
}
