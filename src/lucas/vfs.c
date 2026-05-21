#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdbool.h>
#include <stdio.h>

/* Backend forward declarations · T3 / T4 will define these. For now we
 * provide empty stubs in this same file so the link succeeds. The
 * empty stubs are REMOVED in T3/T4 when the real backends land. */

/* Temporary empty stubs · T3 (static_vfs) replaces. */
const vfs_ops_t vfs_static_ops = { 0 };
void *vfs_static_state(void) { return NULL; }

/* Temporary empty stubs · T4 (proc_vfs) replaces. */
const vfs_ops_t vfs_proc_ops = { 0 };
void *vfs_proc_state(struct lucas_state *st) { (void)st; return NULL; }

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

    printf("[lucas] vfs: installed mount table (2 entries · /proc + /)\n");
}
