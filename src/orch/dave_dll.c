/* daVE · K1 · el cargador de DLL · ver dave_dll.h. */
#include "dave_dll.h"
#include "../../dave/vm/map_plan.h"
#include "../../dave/nt/token.h"
#include <sotfs/binstore.h>
#include <string.h>
#include <stdio.h>

/* La region de staging, por tramos: [8 MiB, 20 MiB) la imagen en construccion,
 * [20 MiB, 28 MiB) los bytes del archivo.  Por encima de los primeros 8 MiB
 * porque ahi puede estar el .exe principal mientras se carga (un .exe de mas
 * de 2 MiB vive en el staging) y su imagen se materializa DESPUES de esto. */
#define DLL_IMG_OFF   (8u  * 1024u * 1024u)
#define DLL_IMG_MAX   (12u * 1024u * 1024u)
#define DLL_FILE_OFF  (20u * 1024u * 1024u)
#define DLL_FILE_MAX  (8u  * 1024u * 1024u)

static void lower_name(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    for (; src[i] && i + 1 < cap; ++i) {
        char c = src[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        dst[i] = c;
    }
    dst[i] = 0;
}

/* «KERNEL32» → «kernel32.dll» · los reenvios y algunos importadores vienen sin
 * extension. */
static void dll_canon(char *dst, size_t cap, const char *src)
{
    lower_name(dst, cap, src);
    size_t n = strlen(dst);
    if (n < 4 || strcmp(dst + n - 4, ".dll") != 0) {
        if (n + 4 < cap) strcpy(dst + n, ".dll");
    }
}

static dave_dll_mod_t *find_mod(dave_dll_loader_t *L, const char *canon)
{
    for (uint32_t i = 0; i < L->n_mod; ++i)
        if (strcmp(L->mod[i].name, canon) == 0) return &L->mod[i];
    return 0;
}

static unsigned atoi_simple(const char *s) { unsigned v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (unsigned)(*s++ - '0'); return v; }

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

/* Busca `name` (o el ordinal) en el directorio de exportaciones copiado de un
 * modulo.  Devuelve el RVA, o 0; y si es un REENVIO deja la cadena en `fwd`.
 * Los nombres estan ordenados en el PE (es un requisito del formato), asi que
 * se busca por biseccion. */
static uint32_t edata_find(const dave_dll_loader_t *L, const dave_dll_mod_t *m,
                           const char *name, uint16_t ordinal, char *fwd, size_t fwdcap)
{
    const uint8_t *e = L->edata + m->edata_off;
    uint32_t sz = m->export_size, erva = m->export_rva;
    if (sz < 40) return 0;
    uint32_t base = rd32(e + 16), nfun = rd32(e + 20), nname = rd32(e + 24);
    uint32_t afun = rd32(e + 28), anam = rd32(e + 32), aord = rd32(e + 36);
#define IN(rva, n) ((rva) >= erva && (rva) - erva + (n) <= sz)
    if (!IN(afun, nfun * 4u)) return 0;
    uint32_t idx = 0xFFFFFFFFu;
    if (name) {
        if (!IN(anam, nname * 4u) || !IN(aord, nname * 2u)) return 0;
        uint32_t lo = 0, hi = nname;
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            uint32_t nrva = rd32(e + (anam - erva) + mid * 4);
            if (!IN(nrva, 1)) return 0;
            int c = strcmp((const char *)e + (nrva - erva), name);
            if (c == 0) { idx = rd16(e + (aord - erva) + mid * 2); break; }
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        if (idx == 0xFFFFFFFFu) return 0;
    } else {
        if (ordinal < base) return 0;
        idx = (uint32_t)ordinal - base;
    }
    if (idx >= nfun) return 0;
    uint32_t rva = rd32(e + (afun - erva) + idx * 4);
    if (!rva) return 0;
    if (rva >= erva && rva < erva + sz) {            /* reenvio: «DLL.Nombre» */
        const char *s = (const char *)e + (rva - erva);
        size_t n = 0; while (s[n] && n + 1 < fwdcap && rva - erva + n < sz) { fwd[n] = s[n]; ++n; }
        fwd[n] = 0;
        return 0xFFFFFFFFu;
    }
#undef IN
    return rva;
}

uint64_t dave_dll_resolve(dave_dll_loader_t *L, const char *dll,
                          const char *name, uint16_t ordinal)
{
    char canon[DAVE_DLL_NAME_MAX];
    dll_canon(canon, sizeof(canon), dll ? dll : "ntdll.dll");
    if (++L->depth > 8) { L->depth--; return 0; }    /* reenvios en circulo */
    uint64_t out = 0;
    if (strcmp(canon, "ntdll.dll") == 0) {
        if (name && L->ntdll_lookup) out = L->ntdll_lookup(L->user, name);
    } else {
        dave_dll_mod_t *m = find_mod(L, canon);
        if (m) {
            char fwd[96];
            uint32_t rva = edata_find(L, m, name, ordinal, fwd, sizeof(fwd));
            if (rva == 0xFFFFFFFFu) {
                char *dot = strchr(fwd, '.');
                if (dot) {
                    *dot = 0;
                    if (dot[1] == '#') out = dave_dll_resolve(L, fwd, 0, (uint16_t)atoi_simple(dot + 2));
                    else               out = dave_dll_resolve(L, fwd, dot + 1, 0);
                }
            } else if (rva) out = m->base + rva;
        }
    }
    L->depth--;
    return out;
}

/* ── carga de UNA DLL ────────────────────────────────────────────────────── */
struct bind_ctx { dave_dll_loader_t *L; dave_dll_mod_t *m; };

static uint64_t resolve_cb(void *user, const char *dll, const char *name, uint16_t ordinal)
{
    struct bind_ctx *c = user;
    uint64_t a = dave_dll_resolve(c->L, dll, name, ordinal);
    if (a) { c->m->bound++; return a; }
    c->m->missing++;
    if (c->m->n_miss < DAVE_DLL_MISS_MAX) {
        char *d = c->m->miss[c->m->n_miss++];
        if (name) snprintf(d, 48, "%s!%s", dll ? dll : "?", name);
        else      snprintf(d, 48, "%s!#%u", dll ? dll : "?", (unsigned)ordinal);
    }
    return c->L->notimpl;
}

/* Las DLL que importa un PE · solo los nombres, una vez cada una. */
struct deps_ctx { char names[24][DAVE_DLL_NAME_MAX]; uint32_t n; };
static int deps_cb(void *user, const char *dll, const char *name, uint16_t ordinal, uint32_t iat_rva)
{
    (void)name; (void)ordinal; (void)iat_rva;
    struct deps_ctx *d = user;
    if (!dll) return 0;
    char canon[DAVE_DLL_NAME_MAX];
    dll_canon(canon, sizeof(canon), dll);
    for (uint32_t i = 0; i < d->n; ++i) if (strcmp(d->names[i], canon) == 0) return 0;
    if (d->n < 24) strcpy(d->names[d->n++], canon);
    return 0;
}

static long read_file(dave_dll_loader_t *L, const char *canon, const uint8_t **out)
{
    uint64_t off;
    long sz = binstore_lookup(canon, &off);
    if (sz <= 0 || (size_t)sz > DLL_FILE_MAX || DLL_FILE_OFF + (size_t)sz > L->stage_len) return -1;
    uint8_t *buf = L->stage + DLL_FILE_OFF;
    if (binstore_read(canon, buf, (size_t)sz) != sz) return -1;
    *out = buf;
    return sz;
}

static int load_one(dave_dll_loader_t *L, const char *canon);

static int load_deps(dave_dll_loader_t *L, const uint8_t *file, size_t len, const dave_pe_image_t *img)
{
    struct deps_ctx d; d.n = 0;
    dave_pe_imports_foreach(file, len, img, deps_cb, &d);
    for (uint32_t i = 0; i < d.n; ++i) {
        if (strcmp(d.names[i], "ntdll.dll") == 0) continue;
        if (find_mod(L, d.names[i])) continue;
        uint64_t off;
        if (binstore_lookup(d.names[i], &off) <= 0) continue;   /* no esta: se nombra al atar */
        load_one(L, d.names[i]);
    }
    return 0;
}

/* LA PILA DEL ORQUESTADOR ES CHICA · load_one es recursivo (whoami → advapi32
 * → kernel32 → kernelbase: tres niveles) y cada nivel llevaba en la pila un
 * dave_pe_image_t (3,5 KiB) y un dave_map_plan_t (11 KiB).  En el host —8 MiB
 * de pila— no se nota; en la caja el spawn se quedaba colgado sin imprimir
 * nada.  Las dos son estaticas: la imagen se vuelve a parsear DESPUES de
 * cargar las dependencias (los hijos pisan el tramo de archivo igual) y el
 * plan solo se usa al final.  En la pila queda la lista de nombres de
 * load_deps (768 B), que si tiene que sobrevivir a la recursion. */
static dave_pe_image_t s_img;
static dave_map_plan_t s_plan;

static int load_one(dave_dll_loader_t *L, const char *canon)
{
    if (find_mod(L, canon)) return 0;
    if (L->n_mod >= DAVE_DLL_MAX) { printf("[dave] dll · sin ranura para %s\n", canon); return -1; }
    if (++L->depth > 12) { L->depth--; return -1; }
    const uint8_t *file;
    dave_pe_image_t *const imgp = &s_img;
#define img (*imgp)
    long len = read_file(L, canon, &file);
    if (len < 0) { L->depth--; return -1; }
    if (dave_pe_parse(file, (size_t)len, &img) != DAVE_PE_OK || img.is_pe32) {
        printf("[dave] dll · %s no es un PE32+ cargable\n", canon); L->depth--; return -1; }
    /* primero lo que importa · el archivo se vuelve a leer despues porque los
     * hijos pisan el tramo */
    load_deps(L, file, (size_t)len, &img);
    if (find_mod(L, canon)) { L->depth--; return 0; }   /* un hijo lo trajo (circulo) */
    len = read_file(L, canon, &file);
    if (len < 0 || dave_pe_parse(file, (size_t)len, &img) != DAVE_PE_OK) { L->depth--; return -1; }
    if (img.size_of_image > DLL_IMG_MAX || DLL_IMG_OFF + img.size_of_image > L->stage_len ||
        img.export_size > DAVE_DLL_EDATA_MAX - L->edata_used) {
        printf("[dave] dll · %s no cabe (imagen %u, exportaciones %u)\n", canon,
               img.size_of_image, img.export_size); L->depth--; return -1; }

    dave_dll_mod_t *m = &L->mod[L->n_mod];
    memset(m, 0, sizeof(*m));
    strcpy(m->name, canon);
    uint64_t span = ((uint64_t)img.size_of_image + 0xFFFFu) & ~0xFFFFull;
    L->next_base -= span + 0x10000u;
    m->base = L->next_base; m->size = img.size_of_image;
    m->entry = img.entry_rva ? m->base + img.entry_rva : 0;
    m->export_rva = img.export_rva; m->export_size = img.export_size;

    uint8_t *image = L->stage + DLL_IMG_OFF;
    memset(image, 0, img.size_of_image);
    L->n_mod++;                       /* visible ya: sus reenvios a si misma resuelven */
    struct bind_ctx bc = { L, m };
    int rc = dave_pe_layout(file, (size_t)len, &img, image, img.size_of_image,
                            m->base, resolve_cb, &bc);
    if (rc != DAVE_PE_OK) {
        printf("[dave] dll · %s · materializar fallo · %s\n", canon, dave_pe_strerror(rc));
        L->n_mod--; L->depth--; return -1; }
    /* EL DOMINIO DE LA MAQUINA EN advapi32 · LookupAccountSidW de Wine solo nombra las cuentas del dominio local, y lo tiene FIJO en
     * S-1-5-21-0-0-0 (un SID estatico en sus datos).  El token de daVE trae el dominio de la persona (dave/nt/token.c), asi que el
     * usuario quedaba sin nombre y whoami.exe imprimia «   » (medido).  Se reescriben las tres subautoridades con las del token: un
     * solo hecho, y sin el 0-0-0, que no existe en ninguna instalacion real. */
    if (!strcmp(canon, "advapi32.dll")) {
        static const uint8_t WINE_DOM[24] = { 1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0 };
        uint32_t d[3]; dave_token_domain(d);
        int n = 0;
        for (uint32_t o = 0; o + 24 <= img.size_of_image; o += 4)
            if (!memcmp(image + o, WINE_DOM, 24)) { memcpy(image + o + 12, d, 12); n++; }
        /* Y LA CUENTA · LookupAccountSidW nombra con GetUserNameW solo al RID 1000 (`case 1000:` · `cmp $0x3e8,%eax; jne`, y enseguida
         * el malloc de (UNLEN+1)*2 = `mov $0x202,%ecx`).  La persona Windows es la 1001: se pone su RID en el inmediato.  Patron
         * EXACTO y unico; si no aparece se dice y no se toca nada. */
        uint32_t rid = dave_token_rid();
        int nr = 0; uint32_t at = 0;
        for (uint32_t o = 0; o + 24 <= img.size_of_image; ++o)
            if (image[o] == 0x3d && image[o + 1] == 0xe8 && image[o + 2] == 0x03 && image[o + 3] == 0 && image[o + 4] == 0 &&
                image[o + 5] == 0x0f && image[o + 6] == 0x85) {
                for (uint32_t j = o + 11; j + 5 <= o + 24; ++j)
                    if (image[j] == 0xb9 && image[j + 1] == 0x02 && image[j + 2] == 0x02 && !image[j + 3] && !image[j + 4]) { nr++; at = o; break; }
            }
        if (nr == 1) memcpy(image + at + 1, &rid, 4);
        printf("[dave] dll · advapi32 · dominio de la maquina = el del token (%d) · cuenta RID %u (%s)\n", n, rid,
               nr == 1 ? "puesta" : "patron NO encontrado · queda 1000");
    }
    /* el directorio de exportaciones, al arena: es lo unico que queda en el host */
    if (img.export_size) {
        size_t eo = dave_pe_rva_to_off(&img, img.export_rva, img.export_size);
        if (!eo) { printf("[dave] dll · %s · exportaciones fuera de rango\n", canon); L->n_mod--; L->depth--; return -1; }
        m->edata_off = L->edata_used;
        memcpy(L->edata + L->edata_used, file + eo, img.export_size);
        L->edata_used += (img.export_size + 15u) & ~15u;
    }
    if (dave_map_plan(&img, m->base, &s_plan) != DAVE_MAP_OK ||
        dave_map_apply(&s_plan, image, img.size_of_image, L->be, NULL) != DAVE_MAPPER_OK) {
        printf("[dave] dll · %s · no se pudo mapear en 0x%llx\n", canon, (unsigned long long)m->base);
        L->n_mod--; L->depth--; return -1; }
    printf("[dave] dll · %s en 0x%llx · %u KiB · IAT %u resueltas · %u al stub",
           canon, (unsigned long long)m->base, (unsigned)(m->size / 1024), m->bound, m->missing);
    for (uint32_t i = 0; i < m->n_miss; ++i) printf("%s%s", i ? ", " : " · faltan: ", m->miss[i]);
    if (m->missing > m->n_miss) printf(", +%u mas", m->missing - m->n_miss);
    printf("\n");
    L->depth--;
    return 0;
#undef img
}

int dave_dll_load_closure(dave_dll_loader_t *L, const uint8_t *pe, size_t len,
                          const dave_pe_image_t *img)
{
    L->depth = 0;
    uint32_t before = L->n_mod;
    load_deps(L, pe, len, img);
    return (int)(L->n_mod - before);
}

struct wh_ctx { int hit; };
static int wants_cb(void *user, const char *dll, const char *name, uint16_t ordinal, uint32_t iat_rva)
{
    (void)name; (void)ordinal; (void)iat_rva;
    struct wh_ctx *w = user;
    if (!dll || w->hit) return 0;
    char canon[DAVE_DLL_NAME_MAX];
    dll_canon(canon, sizeof(canon), dll);
    if (strcmp(canon, "ntdll.dll") == 0) return 0;
    uint64_t off;
    if (binstore_lookup(canon, &off) > 0) w->hit = 1;
    return 0;
}

int dave_dll_wants_heavy(const uint8_t *pe, size_t len)
{
    if (!pe || dave_pe_parse(pe, len, &s_img) != DAVE_PE_OK || s_img.is_pe32) return 0;
    struct wh_ctx w = { 0 };
    dave_pe_imports_foreach(pe, len, &s_img, wants_cb, &w);
    return w.hit;
}
