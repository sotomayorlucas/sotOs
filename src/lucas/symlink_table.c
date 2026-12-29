/* sotOs · enlaces simbolicos por vista · el contrato esta en include/lucas/symlink_table.h */
#include <lucas/symlink_table.h>
#include <lucas/cow_overlay.h>      /* LUCAS_COW_GROUP */
#include <string.h>

#define SLINK_MAX   1024 /* git de Alpine: ~150 enlaces en libexec/git-core */  /* a multi-package `apk add` records many soname/applet
                          * links (libncursesw.so.6, rnano, …) per install · 64
                          * overflowed for larger closures · 256·520 B ≈ 133 KiB BSS */
#define SLINK_PATH  256

enum { FREE = 0, LINK = 1, GONE = 2 };   /* GONE · el de la verdad, tachado para esta vista */
typedef struct {
    uint8_t  used;
    uint32_t session;
    char     path[SLINK_PATH];     /* absolute link path (the key) */
    char     target[SLINK_PATH];   /* verbatim symlink target (what readlink returns) */
} slink_t;

static slink_t g_slinks[SLINK_MAX];

/* errno values (Linux x86_64) returned as negatives. */
#define SL_EINVAL        22
#define SL_EEXIST        17
#define SL_ENOSPC        28
#define SL_ENAMETOOLONG  36

static slink_t *own(uint32_t view, const char *path)
{
    for (int i = 0; i < SLINK_MAX; ++i)
        if (g_slinks[i].used && g_slinks[i].session == view && strcmp(g_slinks[i].path, path) == 0) return &g_slinks[i];
    return 0;
}

/* Lo que hay debajo de una vista: la verdad para un grupo caido, nada para una sesion. */
static slink_t *under(uint32_t view, const char *path)
{
    return (view & LUCAS_COW_GROUP) ? own(0, path) : 0;
}

static slink_t *vacant(uint32_t view)
{
    int mine = 0;
    slink_t *s = 0;
    for (int i = 0; i < SLINK_MAX; ++i) {
        if (!g_slinks[i].used) { if (!s) s = &g_slinks[i]; }
        else if (g_slinks[i].session == view) ++mine;
    }
#ifndef MUT_SLINK_NO_RESERVE
    if ((view & LUCAS_COW_GROUP) && mine >= LUCAS_SYMLINK_GROUP_MAX) return 0;
#endif
    return s;
}

static void fill(slink_t *s, uint8_t what, uint32_t view, const char *path, const char *target)
{
    s->used = what;
    s->session = view;
    strncpy(s->path,   path,   SLINK_PATH - 1); s->path[SLINK_PATH - 1]   = '\0';
    strncpy(s->target, target, SLINK_PATH - 1); s->target[SLINK_PATH - 1] = '\0';
}

const char *lucas_symlink_get(uint32_t session, const char *linkpath) {
    if (!linkpath) return 0;
    const slink_t *s = own(session, linkpath);
    if (!s) s = under(session, linkpath);
    return s && s->used == LINK ? s->target : 0;
}

int lucas_symlink_add(uint32_t session, const char *linkpath, const char *target) {
    if (!linkpath || !target) return -SL_EINVAL;
    if (strlen(linkpath) >= SLINK_PATH || strlen(target) >= SLINK_PATH)
        return -SL_ENAMETOOLONG;
    if (lucas_symlink_get(session, linkpath)) return -SL_EEXIST;
    slink_t *s = own(session, linkpath);          /* uno tachado se vuelve a escribir */
    if (!s) s = vacant(session);
    if (!s) return -SL_ENOSPC;
    fill(s, LINK, session, linkpath, target);
    return 0;
}

int lucas_symlink_del(uint32_t session, const char *linkpath) {
    if (!linkpath) return -SL_EINVAL;
    if (!lucas_symlink_get(session, linkpath)) return -2; /* -ENOENT */
    slink_t *s = own(session, linkpath);
#ifndef MUT_SLINK_DEL_TRUTH
    if (under(session, linkpath)) {               /* el de la verdad no se toca: se tacha */
        if (!s) s = vacant(session);
        if (!s) return -SL_ENOSPC;
        fill(s, GONE, session, linkpath, "");
        return 0;
    }
#else
    if (!s) s = under(session, linkpath);
#endif
    s->used = FREE;
    return 0;
}

void lucas_symlink_reap(uint32_t session) {
    for (int i = 0; i < SLINK_MAX; ++i)
        if (g_slinks[i].used && g_slinks[i].session == session) g_slinks[i].used = FREE;
}

/* Recorrer los enlaces que ve una vista con un cursor (indice de la tabla): devuelve
 * 1 y llena path/target con la siguiente entrada a partir de *cursor, que queda
 * apuntando despues de ella; 0 al terminar. */
int lucas_symlink_next(uint32_t session, int *cursor, const char **path, const char **target) {
    for (int i = (cursor && *cursor > 0) ? *cursor : 0; i < SLINK_MAX; ++i) {
        const slink_t *s = &g_slinks[i];
        if (s->used != LINK) continue;
        if (s->session != session &&
            !((session & LUCAS_COW_GROUP) && s->session == 0 && !own(session, s->path))) continue;
        *path = s->path; *target = s->target;
        if (cursor) *cursor = i + 1;
        return 1;
    }
    return 0;
}
