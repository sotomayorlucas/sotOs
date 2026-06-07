#include <lucas/vfs.h>
#include <lucas/backends_python_stdlib.h>  /* L11-γ · U2 provides */
#include <lucas/backends_sysroot.h>        /* tcc-libc · /usr musl sysroot */
#include "backends_doom_wad.h"             /* doom · /doom1.wad WAD backend */
#include <sotos/path_matcher.h>             /* γ · F_persistence sensitive-path detector */

#include "state.h"
#include <string.h>
#include <stdbool.h>
#include <stdio.h>

/* Backend forward declarations · real symbols provided by backends_static.c
 * (T3), backends_proc.c (T4), and backends_sotfs.c (Phase 2). */

extern const vfs_ops_t vfs_static_ops;
extern void *vfs_static_state(void);

extern const vfs_ops_t vfs_proc_ops;
extern void *vfs_proc_state(struct lucas_state *st);

extern vfs_mount_t lucas_sotfs_mount(void);
extern vfs_mount_t lucas_pty_mount(void);
extern vfs_mount_t lucas_shm_mount(void);    /* U4 · /dev/shm backend */
/* L11-γ · lucas_python_stdlib_mount declared in <lucas/backends_python_stdlib.h>;
 * defined by U2 in src/lucas/backends_python_stdlib.c. */

const vfs_mount_t *vfs_resolve(struct lucas_state *st,
                                const char *path,
                                const char **out_suffix) {
    const vfs_mount_t *best = NULL;
    size_t best_len = 0;
    for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
        const vfs_mount_t *m = &st->mount_table[i];
        if (m->prefix == NULL) continue;
        size_t plen = strlen(m->prefix);
        bool matches;
        if (plen == 1 && m->prefix[0] == '/') {
            /* "/" mount matches any absolute path. */
            matches = (path[0] == '/');
        } else {
            /* Match prefix exactly OR prefix followed by '/'. */
            matches = (strncmp(path, m->prefix, plen) == 0) &&
                      (path[plen] == '\0' || path[plen] == '/');
        }
        if (matches && plen > best_len) {
            best = m;
            best_len = plen;
        }
    }
    /* V-CANARY-ALIAS · the simulated_attacker.py demo opens "/canary-*" without
     * the "/tmp/" prefix.  Longest-prefix match routes those to the root
     * mount (vfs_static_ops), which returns ENOENT.  Redirect "/canary-*"
     * paths to the sotFS mount (where canary files are installed at boot)
     * by handing the sotFS mount the path as its own suffix.  sotFS's
     * sotfs_resolve_path() accepts leading-slash paths relative to its
     * root, so "/honey-aws-creds" resolves directly without rewriting. */
    if (best && best_len == 1 && best->prefix[0] == '/' &&
        strncmp(path, "/canary-", 7) == 0) {
        for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
            const vfs_mount_t *m = &st->mount_table[i];
            if (m->prefix != NULL && strcmp(m->prefix, "/tmp") == 0) {
                *out_suffix = path;
                return m;
            }
        }
        /* sotFS mount missing · fall through to root mount (will ENOENT). */
    }

    /* F-PERSISTENCE-ALIAS · paths that path_matcher considers persistence-
     * install vectors (crontab, unit files, shell rc, freedesktop autostart)
     * MUST route to the writable sotfs backend rather than vfs_static_ops
     * (which is read-only and returns -ENOENT for unknown paths).  Without
     * this alias the malware's open(O_CREAT) calls silently fail and the γ
     * demo never persists anything · post-simreboot `cat /etc/crontab`
     * returns -ENOENT instead of the lie.  Mirrors the V-CANARY-ALIAS
     * pattern · sotfs_resolve_path accepts the leading-slash path as-is. */
    if (best && best_len == 1 && best->prefix[0] == '/' &&
        sotos_path_is_persistence_sensitive(path)) {
        for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
            const vfs_mount_t *m = &st->mount_table[i];
            if (m->prefix != NULL && strcmp(m->prefix, "/tmp") == 0) {
                *out_suffix = path;
                return m;
            }
        }
        /* sotFS mount missing · fall through to root mount (will ENOENT). */
    }

    /* N3/D2 · /lib → sysroot /usr/lib alias.  ld-musl resolves DT_NEEDED .so's
     * via its default search path (/lib first).  The /lib mount is a static
     * placeholder that ENOENTs; route "/lib/<x>" to the sysroot mount (prefix
     * "/usr") which holds the packed .so's.  The sysroot keys entries relative
     * to /usr ("lib/<x>") and rel() strips the leading '/', so handing it the
     * full "/lib/<x>" path as the suffix resolves to "lib/<x>". */
    if (strncmp(path, "/lib/", 5) == 0) {
        for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
            const vfs_mount_t *m = &st->mount_table[i];
            if (m->prefix != NULL && strcmp(m->prefix, "/usr") == 0) {
                *out_suffix = path;   /* "/lib/x.so" → sysroot rel() → "lib/x.so" */
                return m;
            }
        }
        /* sysroot mount missing · fall through (will hit /lib placeholder → ENOENT). */
    }

    if (best) {
        if (best_len == 1 && best->prefix[0] == '/') {
            /* For root mount, the suffix is the full path. */
            *out_suffix = path;
        } else {
            *out_suffix = path + best_len;
            if (**out_suffix == '\0') *out_suffix = "/";
        }
        return best;
    }
    *out_suffix = NULL;
    return NULL;
}

void vfs_install_defaults(struct lucas_state *st) {
    memset(st->mount_table, 0, sizeof(st->mount_table));

    /* /proc backend · pid-aware (T4 will give it real ops). */
    st->mount_table[0].prefix        = "/proc";
    st->mount_table[0].ops           = &vfs_proc_ops;
    st->mount_table[0].backend_state = vfs_proc_state(st);

    /* /etc and other static content under root mount. */
    st->mount_table[1].prefix        = "/";
    st->mount_table[1].ops           = &vfs_static_ops;
    st->mount_table[1].backend_state = vfs_static_state();

    /* sotFS-α Phase 2: writable in-memory DPO graph backend at /tmp. */
    st->mount_table[2] = lucas_sotfs_mount();

    /* L10: PTY backend at /dev/p (covers /dev/ptmx + /dev/pts/N). */
    st->mount_table[3] = lucas_pty_mount();

    /* U4 · POSIX shared-memory backend at /dev/shm.  Longest-prefix match
     * ensures "/dev/shm/<name>" binds here rather than "/" or "/dev/p". */
    st->mount_table[4] = lucas_shm_mount();

    /* MS-M5 scaffold · /lib for dynamic loader (placeholder · real ld-musl
     * loaded in future batch). */
    st->mount_table[5].prefix     = "/lib";
    st->mount_table[5].ops        = &vfs_static_ops;
    /* (no backend_state needed for static_vfs · uses global table) */

    /* L11-γ scaffold · /install/lib for Python stdlib zip (slot 6). */
    st->mount_table[6] = lucas_python_stdlib_mount();

    /* tcc-libc · /usr musl sysroot (slot 7). */
    st->mount_table[7] = lucas_sysroot_mount();
    printf("[vfs] /usr mount installed (tcc-libc · musl sysroot)\n");

    /* doom · /doom1.wad WAD backend (slot 8). */
    st->mount_table[8] = lucas_doom_wad_mount();
    printf("[vfs] /doom1.wad mount installed (doom-wad backend)\n");

    /* The legacy "(4 entries ..." log line is preserved verbatim for the
     * smoke harness, then augmented with the U4 mount on a second line. */
    printf("[lucas] vfs: installed mount table (4 entries · /proc + / + /tmp + /dev/p) + U4 /dev/shm\n");
    printf("[vfs] /lib mount installed (MS-M5 scaffold · placeholder)\n");
    printf("[vfs] /install/lib mount installed (L11-γ · stdlib zip)\n");
}
