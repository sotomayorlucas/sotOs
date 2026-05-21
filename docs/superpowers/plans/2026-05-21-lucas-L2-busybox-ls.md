# LUCAS L2 (busybox ls /etc) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A static Linux x86_64 busybox binary runs `busybox ls /etc` on sotOs, lists the fake_fs entries (`/etc/passwd`, `/etc/hostname`, `/etc/os-release`), and exits cleanly.

**Architecture:** Add a `vfs_ops_t` / `vfs_mount_t` abstraction inside the LUCAS library. `lucas_state_t` gains a `mount_table[]` populated by `lucas_run_l1` with three backends: `static_vfs` (hardcoded /etc/*), `proc_vfs` (dynamic /proc/* per pid), and a placeholder for `dev_vfs` (L3 work). The fs syscalls (open/close/stat/fstat/getdents64/access/lseek/readlink/ioctl) resolve paths via prefix-match into the mount table and dispatch to the backend `vfs_ops_t`. The fd_table inside `lucas_state_t` becomes real (handle → backend handle, cursor, flags).

**Tech Stack:** Same as L1 (C11, seL4 + sel4utils + libcpio). Added: Alpine prebuilt static busybox (~800KB committed), QEMU `-m 1024` (was 512).

**Spec reference:** `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` Section 7 (VFS abstraction), 6.3 (handler subdivision), 7.5 (indistinguishable Linux principles), 8 (identity profile · using Alpine 3.18 for L2 since the userland IS Alpine busybox), 12 (milestone L2).

**Identity choice for L2:** since we ship Alpine's busybox as the userland, the `/etc/os-release`, `/etc/hostname`, `/etc/passwd`, and `uname` strings should be Alpine-coherent. Mismatched (Ubuntu-saying `os-release` + Alpine `busybox` in `/bin`) is a sandbox-detection marker per Section 7.5. Profile becomes a configurable knob at L5; for L2 we hardcode Alpine.

---

## File Structure

**New files:**
```
include/lucas/
└── vfs.h                       [T1] vfs_ops_t, vfs_mount_t, vfs_resolve

src/lucas/
├── vfs.c                       [T2] mount table, path resolution
├── backends_static.c           [T3] /etc/passwd, hostname, os-release, /proc/version
├── backends_proc.c             [T4] /proc/self/cmdline, /proc/self/exe, /proc/<pid>/...

src/test/lucas_busybox/
├── busybox-static.bin          [T14] Alpine prebuilt, stripped, committed
├── README.md                   [T14] rebuild instructions
└── CMakeLists.txt              [T14] LUCAS_BUSYBOX_BIN cache var
```

**Modified files:**
```
src/lucas/state.h               [T5] real fd_table entries, mount_table[]
src/lucas/lucas_l1.c            [T5] initialize mount_table after vspace setup
src/lucas/handlers_fs.c         [T6-T11] extend with open/close/lseek/stat/fstat/getdents64/access/readlink
src/lucas/handlers_proc.c       [T12] update lucas_sys_uname to Alpine-coherent strings
src/lucas/CMakeLists.txt        [T2, T3, T4] add new sources
src/lucas/dispatch.c            [T6+] add forward decls + cases for new syscalls
include/lucas/syscalls.h        [T6+] ensure all new syscall numbers defined
src/lucas/handlers_mem.c        [T11] ioctl stubs (or new file?) · keep in handlers_proc.c for L2
src/test/CMakeLists.txt         [T14] add_subdirectory(lucas_busybox)
src/root/CMakeLists.txt         [T15] add LUCAS_BUSYBOX_BIN to CHILD_BINS
src/root/main.c                 [T15] switch from hello-linux.bin to busybox-static (or both)
justfile                        [T15] bump `just run` to -m 1024
```

---

## Naming · "sotBox"

After L1 closed, the integrated concept of LUCAS+STAR+tier-state-machine was bautized **sotBox** (see spec Section 1 and Glossary). Every Linux process running on sotOs is, formally, a "sotBox". Tier 0 / Tier 1 / Tier 2 are sotBox states. LUCAS remains the ABI translator subsystem inside each sotBox; STAR remains the anomaly-response infrastructure.

**For L2**: we keep the L1 code's existing identifiers (no rename churn). New code in L2 may use `sotbox` in comments and docs where natural. The orchestrator API in L3+ will adopt `sotbox_*` opcodes directly (e.g., `SOTBOX_PROMOTE`, `SOTBOX_PLANT_HONEY`).

## Global revision note

L1 architectural decisions still hold:
- LUCAS is a static library linked into root (lucas-in-root pattern). The orchestrator extraction happens at L3.
- The companion's seL4 environment (vka/vspace/simple) is borrowed from root via `lucas_state_t` pointers.
- Handler names use the `lucas_sys_` prefix (avoids libc symbol collision).
- ELF loading uses `sel4utils_elf_load`.
- Auxv includes AT_PLATFORM, AT_CLKTCK, AT_PAGESZ, AT_RANDOM, AT_NULL.

L2 builds directly on this with no architectural change.

---

## Conventions

- Build: `just -d /home/lkz/sotOs --justfile /home/lkz/sotOs/justfile build`
- Smoke: `timeout 12 qemu-system-x86_64 -m 1024 -display none -serial stdio -enable-kvm -cpu host -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 2>&1 | tail -50` (note: `-m 1024`, not 512 — bumped in T15).
- Commits: atomic Conventional Commits.
- Comments: Rioplatense + English; commit messages in English.

---

### Task 1: VFS interface (`include/lucas/vfs.h`)

**Files:**
- Create: `include/lucas/vfs.h`

- [ ] **Step 1: Create the header**

```c
/*
 * sotOs · LUCAS L2 · Virtual filesystem interface.
 *
 * Pluggable backend pattern: each backend implements vfs_ops_t and
 * registers a mount point (path prefix) in the companion's mount_table.
 * Path resolution is longest-prefix match.
 *
 * L2 ships three backends: static_vfs (/etc and similar hardcoded
 * content), proc_vfs (per-pid /proc entries synthesized from state),
 * and dev_vfs (placeholder for L3).
 *
 * When sotFS arrives (Phase 2 of the roadmap), a sto_vfs backend
 * is added without touching this interface.
 */

#ifndef SOTOS_LUCAS_VFS_H
#define SOTOS_LUCAS_VFS_H

#include <stdint.h>
#include <stddef.h>

/* Linux struct stat (x86_64). Fields we populate. */
struct lx_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    uint64_t st_atime;
    uint64_t st_atime_nsec;
    uint64_t st_mtime;
    uint64_t st_mtime_nsec;
    uint64_t st_ctime;
    uint64_t st_ctime_nsec;
    int64_t  unused[3];
};

/* Linux struct linux_dirent64 (used by getdents64). */
struct lx_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];   /* null-terminated */
};

#define LX_DT_REG  8
#define LX_DT_DIR  4
#define LX_DT_LNK  10
#define LX_DT_CHR  2

/* Linux stat mode bits */
#define LX_S_IFREG  0100000
#define LX_S_IFDIR  0040000
#define LX_S_IFLNK  0120000
#define LX_S_IFCHR  0020000
#define LX_S_IRUSR  0400
#define LX_S_IWUSR  0200
#define LX_S_IXUSR  0100
#define LX_S_IRGRP  0040
#define LX_S_IROTH  0004

/* Open flags subset */
#define LX_O_RDONLY    0
#define LX_O_WRONLY    1
#define LX_O_RDWR      2
#define LX_O_DIRECTORY 0200000
#define LX_O_NOFOLLOW  0400000
#define LX_O_CLOEXEC   02000000

/* Forward */
struct lucas_state;

/* Per-backend operations. Each function returns 0 on success or a
 * negative Linux errno (so handlers can pass the value straight to
 * the client). */
typedef struct vfs_ops {
    int     (*open)     (void *backend, const char *path, int flags,
                          uint32_t mode, void **out_handle);
    int     (*close)    (void *backend, void *handle);
    int64_t (*read)     (void *backend, void *handle, void *buf,
                          size_t count, int64_t cursor);
    int64_t (*write)    (void *backend, void *handle, const void *buf,
                          size_t count, int64_t cursor);
    int     (*stat)     (void *backend, const char *path,
                          struct lx_stat *out);
    int     (*fstat)    (void *backend, void *handle,
                          struct lx_stat *out);
    int64_t (*getdents) (void *backend, void *handle, void *dirp,
                          size_t count, int64_t *cursor);
    int     (*readlink) (void *backend, const char *path, char *buf,
                          size_t size);
} vfs_ops_t;

/* Mount entry. The prefix is matched against the open()/stat()
 * path; the longest matching prefix wins. The path passed to the
 * backend is the SUFFIX (after the mount point), with a leading "/"
 * for paths inside the mount, "/" for the mount root itself. */
typedef struct vfs_mount {
    const char     *prefix;       /* e.g. "/etc", "/proc", "/" */
    const vfs_ops_t *ops;
    void           *backend_state;
} vfs_mount_t;

/* Resolve a client-side absolute path to (mount, suffix).
 * Returns a pointer into the state's mount_table, or NULL if no
 * mount matches (which is a "ENOENT" condition). On success,
 * *out_suffix points into `path` to the matching suffix. */
const vfs_mount_t *vfs_resolve(struct lucas_state *st,
                                const char *path,
                                const char **out_suffix);

/* Install the L2 default mounts (static, proc) into st->mount_table.
 * Called from lucas_run_l1 right after client_setup. */
void vfs_install_defaults(struct lucas_state *st);

#endif /* SOTOS_LUCAS_VFS_H */
```

- [ ] **Step 2: gcc syntax check**

```bash
gcc -fsyntax-only -I/home/lkz/sotOs/include -x c /home/lkz/sotOs/include/lucas/vfs.h && echo OK
```

- [ ] **Step 3: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): VFS interface header (L2 groundwork)

include/lucas/vfs.h declares vfs_ops_t (open/close/read/write/stat/
fstat/getdents/readlink), vfs_mount_t (prefix + ops + backend state),
and the resolve/install API. Also includes lx_stat, lx_dirent64,
mode bits, and open flags needed by L2 syscall handlers.

Backends (static, proc) and the vfs.c resolver land in T2-T4."
```

---

### Task 2: VFS resolver + mount table (`src/lucas/vfs.c`)

**Files:**
- Create: `src/lucas/vfs.c`
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Create vfs.c**

```c
#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdio.h>

/* Backend forward declarations · defined in backends_static.c, backends_proc.c. */
extern const vfs_ops_t vfs_static_ops;
extern void *vfs_static_state(void);
extern const vfs_ops_t vfs_proc_ops;
extern void *vfs_proc_state(struct lucas_state *st);

const vfs_mount_t *vfs_resolve(struct lucas_state *st,
                                const char *path,
                                const char **out_suffix) {
    const vfs_mount_t *best = NULL;
    size_t best_len = 0;
    for (size_t i = 0; i < LUCAS_MAX_MOUNTS; ++i) {
        const vfs_mount_t *m = &st->mount_table[i];
        if (m->prefix == NULL) continue;
        size_t plen = strlen(m->prefix);
        /* Match when path == prefix OR path starts with prefix + '/'.
         * "/" is a valid root mount that matches everything not
         * already taken by a longer prefix. */
        bool matches;
        if (plen == 1 && m->prefix[0] == '/') {
            matches = (path[0] == '/');
        } else {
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
            *out_suffix = path;        /* "/" mount sees the full path */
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
    /* /proc backend · pid-aware so it needs the state pointer. */
    st->mount_table[0].prefix        = "/proc";
    st->mount_table[0].ops           = &vfs_proc_ops;
    st->mount_table[0].backend_state = vfs_proc_state(st);
    /* /etc and other static content under root.  The static backend
     * decides what to serve from its internal table. */
    st->mount_table[1].prefix        = "/";
    st->mount_table[1].ops           = &vfs_static_ops;
    st->mount_table[1].backend_state = vfs_static_state();

    printf("[lucas] vfs: installed %d default mount(s) (/proc, /)\n", 2);
}
```

- [ ] **Step 2: Add to CMakeLists**

```cmake
add_library(sotOs-lucas STATIC
    lucas_l1.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_fs.c
    handlers_proc.c
    handlers_mem.c
    vfs.c
)
```

- [ ] **Step 3: Build** — expect errors about `vfs_static_ops` etc. (undefined) since T3 hasn't run yet. Skip this step or write `#if 0` guards if needed.

For now, comment out the bodies of `vfs_install_defaults` (just `memset(...)`) and leave the body of `vfs_resolve` intact. T3/T4 fill in the references.

Actually simpler: include T3/T4 stubs in this task as forward declarations referencing globals defined in those files. Build will then fail at link time only after T2 — we accept that as known intermediate state.

To keep the working tree compiling, instead of comments use a different approach: define `vfs_static_ops`, `vfs_proc_ops` as `static const` empty stubs in vfs.c for now, with `vfs_static_state`/`vfs_proc_state` returning `NULL`. T3/T4 replace these with real backends.

Replace the `extern` block at the top of vfs.c with:

```c
/* Temporary empty stubs. T3 / T4 provide real backends. */
const vfs_ops_t vfs_static_ops = { 0 };
void *vfs_static_state(void) { return NULL; }
const vfs_ops_t vfs_proc_ops = { 0 };
void *vfs_proc_state(struct lucas_state *st) { (void)st; return NULL; }
```

Then T3/T4 will replace these placeholders by defining them in backends_static.c / backends_proc.c (and removing from vfs.c).

- [ ] **Step 4: Build** — should succeed now.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): VFS mount table + resolver

vfs.c: implements vfs_resolve (longest-prefix match against mount
table) and vfs_install_defaults (mounts / and /proc on companion
startup).

Backends are temporary empty stubs in this commit; T3 (static_vfs)
and T4 (proc_vfs) provide real backends in dedicated files."
```

---

### Task 3: `backends_static.c` — hardcoded /etc and /proc/version

**Files:**
- Create: `src/lucas/backends_static.c`
- Modify: `src/lucas/vfs.c` (remove the placeholder `vfs_static_*` definitions)
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Create backends_static.c**

```c
/*
 * sotOs · LUCAS L2 · static VFS backend.
 *
 * Hardcoded content for /etc/passwd, /etc/hostname, /etc/os-release,
 * /etc/group, /proc/version, etc. Identity is Alpine-coherent for L2
 * (the userland we ship in L2 is Alpine busybox). The profile system
 * (L5) will let us switch to Ubuntu/Debian later.
 */

#include <lucas/vfs.h>
#include <string.h>
#include <stdio.h>
#include <stddef.h>

/* === Static entries (path, content, size). === */
typedef struct {
    const char *path;
    const char *content;
    size_t      size;
    uint32_t    mode;
    uint8_t     dirent_type;
} static_entry_t;

static const char etc_passwd[] =
    "root:x:0:0:root:/root:/bin/ash\n"
    "lucas:x:1000:1000:Linux user:/home/lucas:/bin/ash\n";

static const char etc_hostname[] = "alpine-host\n";

static const char etc_group[] =
    "root:x:0:\n"
    "wheel:x:10:root\n"
    "users:x:100:lucas\n";

static const char etc_os_release[] =
    "NAME=\"Alpine Linux\"\n"
    "ID=alpine\n"
    "VERSION_ID=3.18.4\n"
    "PRETTY_NAME=\"Alpine Linux v3.18\"\n"
    "HOME_URL=\"https://alpinelinux.org/\"\n"
    "BUG_REPORT_URL=\"https://gitlab.alpinelinux.org/alpine/aports/issues\"\n";

static const char etc_resolv_conf[] =
    "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";

static const char proc_version[] =
    "Linux version 6.1.0 (root@build) (gcc) "
    "#1 SMP PREEMPT_DYNAMIC Wed May 21 2026\n";

static const char proc_cpuinfo[] =
    "processor\t: 0\n"
    "vendor_id\t: GenuineIntel\n"
    "model name\t: Intel(R) Xeon(R) CPU E5-2680 v3 @ 2.50GHz\n"
    "cpu family\t: 6\n"
    "cpu MHz\t\t: 2500.000\n"
    "cache size\t: 30720 KB\n"
    "siblings\t: 1\n"
    "cpu cores\t: 1\n"
    "\n";

static const char proc_meminfo[] =
    "MemTotal:        2097152 kB\n"
    "MemFree:         1572864 kB\n"
    "MemAvailable:    1572864 kB\n"
    "Buffers:               0 kB\n"
    "Cached:                0 kB\n";

static const char etc_alpine_release[] = "3.18.4\n";
static const char etc_shells[]         = "/bin/sh\n/bin/ash\n";

#define ENTRY(path_, content_, mode_, type_) \
    { (path_), (content_), sizeof(content_) - 1, (mode_), (type_) }

static const static_entry_t entries[] = {
    /* Directories first · listed for getdents on their parents. */
    ENTRY("/etc",                    "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/proc",                   "",                 LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/bin",                    "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/sbin",                   "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home",                   "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home/lucas",             "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    /* Files. */
    ENTRY("/etc/passwd",             etc_passwd,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/group",              etc_group,          LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/hostname",           etc_hostname,       LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/os-release",         etc_os_release,     LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/alpine-release",     etc_alpine_release, LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/resolv.conf",        etc_resolv_conf,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shells",             etc_shells,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/proc/version",           proc_version,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/cpuinfo",           proc_cpuinfo,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/meminfo",           proc_meminfo,       LX_S_IFREG | 0444, LX_DT_REG),
};
#define ENTRIES_COUNT (sizeof(entries) / sizeof(entries[0]))

/* Open handle: pointer to the matched entry · cursor lives in fd_table. */
typedef struct {
    const static_entry_t *entry;
    /* getdents iterator state for directories */
    size_t                next_child_idx;
} static_handle_t;

/* Bounded pool of open handles. */
#define LUCAS_STATIC_MAX_OPEN  16
static static_handle_t handle_pool[LUCAS_STATIC_MAX_OPEN];

static const static_entry_t *find_entry(const char *path) {
    for (size_t i = 0; i < ENTRIES_COUNT; ++i) {
        if (strcmp(entries[i].path, path) == 0) return &entries[i];
    }
    return NULL;
}

/* For directory iteration: enumerate entries whose path is "<dir>/X"
 * where X has no further '/'. */
static bool is_direct_child_of(const char *parent, const char *path) {
    size_t plen = strlen(parent);
    /* parent might be "/" in which case any top-level path counts */
    if (plen == 1 && parent[0] == '/') {
        if (path[0] != '/') return false;
        /* path is "/X" with no further '/' */
        const char *rest = path + 1;
        return *rest != '\0' && strchr(rest, '/') == NULL;
    }
    if (strncmp(path, parent, plen) != 0) return false;
    if (path[plen] != '/') return false;
    const char *rest = path + plen + 1;
    return *rest != '\0' && strchr(rest, '/') == NULL;
}

static const char *basename_of(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)backend; (void)flags; (void)mode;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    for (size_t i = 0; i < LUCAS_STATIC_MAX_OPEN; ++i) {
        if (handle_pool[i].entry == NULL) {
            handle_pool[i].entry = e;
            handle_pool[i].next_child_idx = 0;
            *out_handle = &handle_pool[i];
            return 0;
        }
    }
    return -24;  /* -EMFILE */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    h->entry = NULL;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    const static_entry_t *e = h->entry;
    if ((uint32_t)(e->mode & LX_S_IFMT_MASK_OR_0()) == LX_S_IFDIR) {
        return -21;  /* -EISDIR · client must use getdents */
    }
    if (cursor >= (int64_t)e->size) return 0;
    size_t avail = e->size - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, e->content + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    (void)backend;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    memset(out, 0, sizeof(*out));
    out->st_mode    = e->mode;
    out->st_size    = (int64_t)e->size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)e->size + 511) / 512;
    out->st_nlink   = 1;
    out->st_uid     = 0;
    out->st_gid     = 0;
    out->st_dev     = 1;
    out->st_ino     = (uint64_t)(e - entries) + 1;
    return 0;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    return op_stat(backend, h->entry->path, out);
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    if ((h->entry->mode & 0170000) != LX_S_IFDIR) return -20;  /* -ENOTDIR */

    uint8_t *out = dirp;
    size_t written = 0;

    while (h->next_child_idx < ENTRIES_COUNT) {
        const static_entry_t *child = &entries[h->next_child_idx];
        if (!is_direct_child_of(h->entry->path, child->path)) {
            ++h->next_child_idx;
            continue;
        }
        const char *name = basename_of(child->path);
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = (uint64_t)(child - entries) + 1;
        de->d_off    = (int64_t)(h->next_child_idx + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = child->dirent_type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->next_child_idx;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    (void)backend; (void)path; (void)buf; (void)size;
    return -22;  /* -EINVAL · no symlinks in static_vfs L2 */
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -1;  /* read-only */
}

const vfs_ops_t vfs_static_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_static_state(void) {
    /* Backend state is global · handle_pool/entries are file-scope. */
    return (void *)1;  /* non-NULL so 'absent backend' checks pass */
}
```

> **Note on `LX_S_IFMT_MASK_OR_0`**: that name was a placeholder — I'll fix in the actual code to just use `(e->mode & 0170000) == LX_S_IFDIR`. (Same expression used in `op_getdents`.) Replace `(uint32_t)(e->mode & LX_S_IFMT_MASK_OR_0())` with `(e->mode & 0170000)` and the comparison `== LX_S_IFDIR`.

- [ ] **Step 2: Remove placeholder definitions from vfs.c**

In `src/lucas/vfs.c`, delete the four temporary stub lines:
```c
const vfs_ops_t vfs_static_ops = { 0 };
void *vfs_static_state(void) { return NULL; }
const vfs_ops_t vfs_proc_ops = { 0 };
void *vfs_proc_state(struct lucas_state *st) { (void)st; return NULL; }
```

And restore the original `extern` block at the top:
```c
extern const vfs_ops_t vfs_static_ops;
extern void *vfs_static_state(void);
extern const vfs_ops_t vfs_proc_ops;
extern void *vfs_proc_state(struct lucas_state *st);
```

T4 will provide the `vfs_proc_*` symbols; until then keep T2's `vfs_proc_ops = {0}` stub line in vfs.c temporarily, but make `vfs_proc_state` return NULL (so calls from `vfs_install_defaults` don't crash). Or skip T4-related stubs and just register only the `/` mount in `vfs_install_defaults` for now (move the `/proc` slot init to T4). The pragmatic choice: **only register `/` in T3**; T4 adds `/proc`.

Edit `vfs_install_defaults` to comment out the `/proc` block:
```c
    /* /proc backend added in T4. */
    /* st->mount_table[0].prefix = "/proc"; ... */
    st->mount_table[1].prefix        = "/";
    st->mount_table[1].ops           = &vfs_static_ops;
    st->mount_table[1].backend_state = vfs_static_state();
    printf("[lucas] vfs: installed default mount (/) · /proc lands in T4\n");
```

- [ ] **Step 3: Add backends_static.c to `src/lucas/CMakeLists.txt`**

```cmake
add_library(sotOs-lucas STATIC
    lucas_l1.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_fs.c
    handlers_proc.c
    handlers_mem.c
    vfs.c
    backends_static.c
)
```

- [ ] **Step 4: Build** — clean. (Behavior unchanged at runtime since handlers don't use VFS yet.)

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): static VFS backend with Alpine-coherent fake content

backends_static.c registers hardcoded entries for /etc/{passwd,group,
hostname,os-release,alpine-release,resolv.conf,shells} and /proc/
{version,cpuinfo,meminfo} plus the parent directories /etc, /proc,
/bin, /sbin, /home, /home/lucas.

Identity is Alpine 3.18 throughout · matches the busybox userland
we ship in T14. Per spec Section 7.5, identity mismatch across
files would be a sandbox-detection marker.

Backend uses a bounded handle pool (16 open files) and a single
contiguous entry table. No malloc."
```

---

### Task 4: `backends_proc.c` — minimal /proc per-pid backend

**Files:**
- Create: `src/lucas/backends_proc.c`
- Modify: `src/lucas/vfs.c` (uncomment the `/proc` mount registration)
- Modify: `src/lucas/CMakeLists.txt`

- [ ] **Step 1: Create backends_proc.c**

```c
/*
 * sotOs · LUCAS L2 · proc VFS backend.
 *
 * Synthesizes per-pid entries under /proc.  In L2 we only support a
 * handful: /proc/self/cmdline, /proc/self/exe (symlink), /proc/<pid>
 * directory listing.  More entries arrive in L3 with the orchestrator.
 *
 * IMPORTANT (per spec Section 7.5): /proc/self/maps will be synthesized
 * to look like a credible Linux process map · NOT exposing seL4 frames.
 * That's L3 work; L2 returns ENOSYS for /proc/self/maps so we don't
 * fingerprint sotOs accidentally.
 */

#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdio.h>
#include <stddef.h>

/* L2 keeps state-per-companion light · just need a pointer to lucas_state. */
typedef struct {
    struct lucas_state *st;
} proc_state_t;

typedef struct {
    /* Which logical entry the handle refers to. */
    int   kind;        /* 1 = cmdline, 2 = exe symlink target, 3 = self dir */
    int64_t  inode;
    /* Buffered content for read · sized per opening. */
    char  buf[256];
    size_t buf_len;
    size_t cursor_dir;   /* getdents iterator for "self" dir */
} proc_handle_t;

#define LUCAS_PROC_MAX_OPEN 8
static proc_handle_t proc_pool[LUCAS_PROC_MAX_OPEN];
static proc_state_t  proc_state_singleton;

/* The "self" dir lists these children. */
static const struct { const char *name; uint8_t type; } proc_self_children[] = {
    { "cmdline", LX_DT_REG },
    { "exe",     LX_DT_LNK },
    { "status",  LX_DT_REG },
};
#define PROC_SELF_CHILDREN_N (sizeof(proc_self_children)/sizeof(proc_self_children[0]))

static int alloc_handle(int kind, proc_handle_t **out) {
    for (size_t i = 0; i < LUCAS_PROC_MAX_OPEN; ++i) {
        if (proc_pool[i].kind == 0) {
            proc_pool[i].kind = kind;
            proc_pool[i].cursor_dir = 0;
            proc_pool[i].buf_len = 0;
            *out = &proc_pool[i];
            return 0;
        }
    }
    return -24;  /* -EMFILE */
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)backend; (void)flags; (void)mode;
    proc_handle_t *h = NULL;

    /* path is the suffix after "/proc"; e.g. "/", "/self", "/self/cmdline". */
    if (strcmp(path, "/") == 0) {
        /* /proc itself · we don't support listing all pids in L2. */
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 1000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self") == 0 || strcmp(path, "/self/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* synthesize "busybox\0ls\0/etc\0" · for L2 we just hardcode
         * "busybox\0" so any reader gets a plausible name.  When the
         * orchestrator lands we read this from the client's argv. */
        const char synth[] = "busybox\0";
        memcpy(h->buf, synth, sizeof(synth));
        h->buf_len = sizeof(synth);
        *out_handle = h;
        return 0;
    }
    /* /self/exe is a symlink · client should call readlink, not open. */
    return -2;  /* -ENOENT */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    h->kind = 0;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h || h->kind != 1) return -9;  /* only cmdline is readable for now */
    if (cursor >= (int64_t)h->buf_len) return 0;
    size_t avail = h->buf_len - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, h->buf + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    (void)backend;
    memset(out, 0, sizeof(*out));
    if (strcmp(path, "/") == 0 || strcmp(path, "/self") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0 ||
        strcmp(path, "/self/status")  == 0) {
        out->st_mode = LX_S_IFREG | 0444;
        out->st_size = 0;  /* unknown · /proc files often report 0 */
        out->st_blksize = 4096;
        out->st_nlink = 1;
        return 0;
    }
    if (strcmp(path, "/self/exe") == 0) {
        out->st_mode = LX_S_IFLNK | 0777;
        out->st_size = 16;  /* placeholder */
        out->st_blksize = 4096;
        out->st_nlink = 1;
        return 0;
    }
    return -2;  /* -ENOENT */
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    memset(out, 0, sizeof(*out));
    if (h->kind == 1) {
        out->st_mode = LX_S_IFREG | 0444;
    } else {
        out->st_mode = LX_S_IFDIR | 0555;
    }
    out->st_nlink = 1;
    out->st_blksize = 4096;
    return 0;
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    proc_handle_t *h = handle;
    if (!h || h->kind != 3) return -20;  /* -ENOTDIR */

    /* L2 only lists children of /proc/self. */
    uint8_t *out = dirp;
    size_t written = 0;
    while (h->cursor_dir < PROC_SELF_CHILDREN_N) {
        const char *name = proc_self_children[h->cursor_dir].name;
        uint8_t type     = proc_self_children[h->cursor_dir].type;
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = 3000 + h->cursor_dir;
        de->d_off    = (int64_t)(h->cursor_dir + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->cursor_dir;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    (void)backend;
    if (strcmp(path, "/self/exe") != 0) return -22;
    const char *target = "/bin/busybox";
    size_t tlen = strlen(target);
    if (tlen > size) tlen = size;
    memcpy(buf, target, tlen);
    return (int)tlen;
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -22;  /* -EINVAL · /proc is read-only */
}

const vfs_ops_t vfs_proc_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_proc_state(struct lucas_state *st) {
    proc_state_singleton.st = st;
    return &proc_state_singleton;
}
```

- [ ] **Step 2: Remove the temporary `vfs_proc_ops`/`vfs_proc_state` stubs from vfs.c**

In `vfs.c`, delete the lines that defined the empty `vfs_proc_ops` and `vfs_proc_state` stubs (if you left them from T2/T3). Keep only the `extern` declarations.

In `vfs_install_defaults`, uncomment the `/proc` registration:
```c
    st->mount_table[0].prefix        = "/proc";
    st->mount_table[0].ops           = &vfs_proc_ops;
    st->mount_table[0].backend_state = vfs_proc_state(st);

    st->mount_table[1].prefix        = "/";
    st->mount_table[1].ops           = &vfs_static_ops;
    st->mount_table[1].backend_state = vfs_static_state();

    printf("[lucas] vfs: installed mounts /proc, /\n");
```

- [ ] **Step 3: Add backends_proc.c to CMakeLists** (similar to T3).

- [ ] **Step 4: Build** — clean.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): minimal /proc VFS backend

backends_proc.c: synthesizes /proc/self/cmdline, /proc/self/exe (symlink
to /bin/busybox), and the /proc/self directory listing. Per spec Section
7.5, /proc/self/maps is deliberately deferred to L3 to avoid leaking
seL4 frame addresses while the synthesis logic is still incomplete.

vfs.c now installs both /proc and / mounts. The companion's mount_table
has 2 active entries · resolve() picks longest-prefix."
```

---

### Task 5: Wire mount_table into `lucas_state_t` + initialize fd_table

**Files:**
- Modify: `src/lucas/state.h`
- Modify: `src/lucas/lucas_l1.c`

- [ ] **Step 1: Extend `src/lucas/state.h`** with `mount_table[]` and real `fd_table[]`

Add to lucas_state_t (in the appropriate section · just below the Linux process state block):

```c
    /* VFS · borrowed-pointer mount entries, populated by lucas_run_l1 */
    #define LUCAS_MAX_MOUNTS 8
    vfs_mount_t mount_table[LUCAS_MAX_MOUNTS];

    /* Real fd table · maps Linux fd index → (mount, backend handle, cursor, flags).
     * fd_table[0..2] pre-installed at startup for stdin/stdout/stderr · they don't
     * use vfs (write goes straight to seL4_DebugPutChar). */
    typedef struct lucas_fd {
        const vfs_mount_t *mount;
        void              *handle;
        int64_t            cursor;
        int                flags;
        bool               is_std;   /* true for fd 0/1/2 · short-circuit write */
    } lucas_fd_t;
    lucas_fd_t fds[LUCAS_MAX_FDS];
```

The pre-existing `int fd_table[LUCAS_MAX_FDS];` declared in T2's state.h is REPLACED by `lucas_fd_t fds[LUCAS_MAX_FDS];`. Any code that referenced `fd_table[i]` must be updated · grep first.

Add `#include <lucas/vfs.h>` near the top of state.h so `vfs_mount_t` is in scope.
Add `#include <stdbool.h>` near the top too.

- [ ] **Step 2: Initialize in `src/lucas/lucas_l1.c`**

Add `#include <lucas/vfs.h>` near the top.

After `lucas_client_setup` succeeds and BEFORE `lucas_client_resume`, add:

```c
    /* Install default VFS mounts (T2-T4 backends). */
    vfs_install_defaults(&st);

    /* Pre-install stdin/stdout/stderr in fd_table. */
    for (int i = 0; i < 3; ++i) {
        st.fds[i].is_std = true;
        st.fds[i].mount  = NULL;
        st.fds[i].handle = NULL;
        st.fds[i].cursor = 0;
        st.fds[i].flags  = 0;
    }
```

- [ ] **Step 3: Update existing references**

Run `grep -rn 'fd_table' /home/lkz/sotOs/src/lucas/` and fix:
- Any code that read `st->fd_table[fd]` to check stdio: replace with `st->fds[fd].is_std`.
- handlers_fs.c's existing `lucas_sys_write` and `lucas_sys_read` shouldn't care · they check `fd == 1 || fd == 2` directly. Leave them.

- [ ] **Step 4: Build + smoke** — build clean. QEMU smoke unchanged (no syscalls use VFS yet); confirm the new log line `[lucas] vfs: installed mounts /proc, /` appears between segment mapping and the fault loop entering.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): wire VFS mount table + real fd table into companion state

state.h: mount_table[8] and fds[16] now hold typed entries
(vfs_mount_t pointers and lucas_fd_t records). The previous int
fd_table[] was an unused placeholder · removed.

lucas_l1.c: calls vfs_install_defaults() after client_setup(), then
pre-installs fds 0/1/2 as 'is_std' sentinels for the stdio handlers.

Behavior unchanged at runtime · L1 happy path still completes.
Stage set for T6+ to implement the real fs syscalls against this
table."
```

---

### Task 6: `lucas_sys_open` + `lucas_sys_close`

**Files:**
- Modify: `src/lucas/handlers_fs.c` (append both handlers)
- Modify: `src/lucas/handlers_stubs.c` is GONE since T20 · we use direct definitions
- Modify: `src/lucas/dispatch.c` (add forward decls + cases)
- Modify: `include/lucas/syscalls.h` (ensure LX_SYS_open and LX_SYS_close are defined · they already are from T2)

- [ ] **Step 1: Append `lucas_sys_open` to handlers_fs.c**

Add `#include <lucas/vfs.h>` near the top.

```c
static int alloc_fd(lucas_state_t *st) {
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].mount == NULL && !st->fds[i].is_std) return i;
    }
    return -1;
}

/* Convert Linux's "/etc/passwd" style absolute path into a backend
 * lookup.  Resolve the path via VFS, call backend->open, allocate a
 * fd slot, populate. */
int64_t lucas_sys_open(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t flags, uint64_t mode,
                       uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    /* Copy the path string out of the client vspace.  L2 uses the
     * same dup_and_map pattern as handlers_fs's lucas_sys_write. */
    char path[LUCAS_PATH_MAX];
    int err = lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path));
    if (err < 0) return -(int64_t)LX_EFAULT;

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->open) return -(int64_t)2;  /* -ENOENT */

    void *handle = NULL;
    int rc = m->ops->open(m->backend_state, suffix, (int)flags,
                           (uint32_t)mode, &handle);
    if (rc < 0) return (int64_t)rc;

    int fd = alloc_fd(st);
    if (fd < 0) {
        m->ops->close(m->backend_state, handle);
        return -(int64_t)24;  /* -EMFILE */
    }
    st->fds[fd].mount  = m;
    st->fds[fd].handle = handle;
    st->fds[fd].cursor = 0;
    st->fds[fd].flags  = (int)flags;
    st->fds[fd].is_std = false;
    return (int64_t)fd;
}

int64_t lucas_sys_close(lucas_state_t *st, uint64_t fd,
                         uint64_t _a1, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (e->is_std) {
        /* close on stdio · honor it by marking as released.  Real
         * Linux would drain buffers; we have nothing buffered. */
        e->is_std = false;
        return 0;
    }
    if (!e->mount) return -(int64_t)LX_EBADF;
    int rc = e->mount->ops->close(e->mount->backend_state, e->handle);
    e->mount  = NULL;
    e->handle = NULL;
    e->cursor = 0;
    return (int64_t)rc;
}
```

- [ ] **Step 2: Add helper `lucas_copy_cstr_from_client`**

A new helper that copies a null-terminated string from client vspace to a local buffer. Pattern matches the per-page dup_and_map approach in handlers_fs.c's `lucas_sys_write`. Add to handlers_fs.c at file scope above the syscall functions:

```c
/* Returns the length on success, or -1 on EFAULT. Stops at null
 * terminator or when buf_size-1 is reached. */
int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 char *buf, size_t buf_size) {
    /* Walk page by page, dup_and_map, look for null, copy. */
    size_t out = 0;
    while (out < buf_size - 1) {
        uintptr_t addr = client_vaddr + out;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t   off_in_page = (size_t)(addr - page_base);
        size_t   in_page_remaining = 4096 - off_in_page;
        if (in_page_remaining > buf_size - 1 - out) {
            in_page_remaining = buf_size - 1 - out;
        }

        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) {
            printf("[lucas] copy_cstr: no frame at 0x%lx\n",
                   (unsigned long)page_base);
            return -1;
        }
        void *local = sel4utils_dup_and_map(seL4_PageBits, frame,
                                             st->vka, st->parent_vspace);
        if (!local) return -1;
        const char *src = (const char *)local + off_in_page;
        for (size_t i = 0; i < in_page_remaining; ++i) {
            char c = src[i];
            buf[out++] = c;
            if (c == '\0') {
                sel4utils_unmap_dup(local, seL4_PageBits, st->vka, st->parent_vspace);
                return (int)(out - 1);
            }
        }
        sel4utils_unmap_dup(local, seL4_PageBits, st->vka, st->parent_vspace);
    }
    buf[buf_size - 1] = '\0';
    return (int)(buf_size - 1);
}
```

Make sure the includes at the top of handlers_fs.c cover `sel4utils/vspace.h` and `vspace/vspace.h` (they already do for lucas_sys_write).

- [ ] **Step 3: Wire into dispatch**

In `src/lucas/dispatch.c`:
- Add forward decls: `int64_t lucas_sys_open(...);` `int64_t lucas_sys_close(...);`
- Add cases: `case LX_SYS_open: return lucas_sys_open;` and `case LX_SYS_close: return lucas_sys_close;`

- [ ] **Step 4: Build + smoke** — clean. QEMU happy path unchanged.

- [ ] **Step 5: Commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_open + lucas_sys_close via VFS

handlers_fs.c: open path is copied from client vspace via new helper
lucas_copy_cstr_from_client (same dup_and_map pattern as lucas_sys_write).
Path is resolved through vfs_resolve, backend->open is called, an fd
slot is allocated in st->fds[], and the fd index returned.

close walks the fd table, calls the backend's close, and clears the
slot. Stdio fds (0/1/2) close as a no-op (semantically valid).

Wired into dispatch.c. Happy path with the hello fixture is unchanged
(it never calls open or close)."
```

---

### Task 7: `lucas_sys_lseek` (small)

**Files:** modify handlers_fs.c, dispatch.c.

- [ ] **Step 1: Append handler**

```c
int64_t lucas_sys_lseek(lucas_state_t *st, uint64_t fd, uint64_t offset,
                        uint64_t whence, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->mount && !e->is_std) return -(int64_t)LX_EBADF;
    if (e->is_std) return -(int64_t)29;  /* -ESPIPE */
    int64_t new_cursor;
    switch (whence) {
        case 0:  new_cursor = (int64_t)offset; break;             /* SEEK_SET */
        case 1:  new_cursor = e->cursor + (int64_t)offset; break;  /* SEEK_CUR */
        case 2:  return -(int64_t)22;                              /* SEEK_END · L2 needs fstat */
        default: return -(int64_t)22;                              /* -EINVAL */
    }
    if (new_cursor < 0) return -(int64_t)22;
    e->cursor = new_cursor;
    return new_cursor;
}
```

- [ ] **Step 2: Add forward decl + case in dispatch.c**

- [ ] **Step 3: Build + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_lseek with SEEK_SET / SEEK_CUR

SEEK_END deferred · would need a synthetic fstat to learn the size.
ESPIPE on stdio per Linux semantics."
```

---

### Task 8: `lucas_sys_stat` + `lucas_sys_fstat` + `lucas_sys_newfstatat`

**Files:** modify handlers_fs.c, dispatch.c, syscalls.h.

- [ ] **Step 1: Ensure `LX_SYS_newfstatat` is in `include/lucas/syscalls.h`**

If not present, add:
```c
#define LX_SYS_newfstatat   262
```

- [ ] **Step 2: Append handlers to handlers_fs.c**

```c
int64_t lucas_sys_stat(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t out_statbuf, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;  /* -ENOENT */

    struct lx_stat sb;
    int rc = m->ops->stat(m->backend_state, suffix, &sb);
    if (rc < 0) return (int64_t)rc;

    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_fstat(lucas_state_t *st, uint64_t fd, uint64_t out_statbuf,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (e->is_std) {
        sb.st_mode = LX_S_IFCHR | 0666;
        sb.st_rdev = 0x500 + fd;
        sb.st_blksize = 4096;
    } else if (e->mount && e->mount->ops->fstat) {
        int rc = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
        if (rc < 0) return (int64_t)rc;
    } else {
        return -(int64_t)LX_EBADF;
    }
    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

/* newfstatat(dirfd, path, statbuf, flags) · L2 ignores dirfd and flags. */
int64_t lucas_sys_newfstatat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                              uint64_t statbuf, uint64_t flags,
                              uint64_t _a4, uint64_t _a5) {
    (void)dirfd; (void)flags; (void)_a4; (void)_a5;
    return lucas_sys_stat(st, path_vaddr, statbuf, 0, 0, 0, 0);
}
```

- [ ] **Step 3: Add helper `lucas_copy_to_client`** (similar to copy_cstr_from_client but writes a fixed buffer to client vspace):

```c
/* Returns 0 on success, -1 on EFAULT. */
int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                         const void *src_buf, size_t size) {
    const uint8_t *src = src_buf;
    size_t copied = 0;
    while (copied < size) {
        uintptr_t addr = client_vaddr + copied;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t off = (size_t)(addr - page_base);
        size_t in_page = 4096 - off;
        if (in_page > size - copied) in_page = size - copied;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) return -1;
        void *local = sel4utils_dup_and_map(seL4_PageBits, frame,
                                             st->vka, st->parent_vspace);
        if (!local) return -1;
        memcpy((uint8_t *)local + off, src + copied, in_page);
        sel4utils_unmap_dup(local, seL4_PageBits, st->vka, st->parent_vspace);
        copied += in_page;
    }
    return 0;
}
```

- [ ] **Step 4: Wire into dispatch.c (3 new cases)**

- [ ] **Step 5: Build + smoke + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_stat + fstat + newfstatat via VFS

Resolve the path (or use the open fd's mount), call backend stat/fstat,
copy the lx_stat struct to client vspace via new helper
lucas_copy_to_client. Stdio fds return character-device stat.

newfstatat is a thin alias ignoring dirfd/flags · sufficient for
busybox ls which uses it instead of stat() on many libc versions."
```

---

### Task 9: `lucas_sys_getdents64`

**Files:** modify handlers_fs.c, dispatch.c.

- [ ] **Step 1: Append handler**

```c
int64_t lucas_sys_getdents64(lucas_state_t *st, uint64_t fd, uint64_t dirp_vaddr,
                              uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->mount || !e->mount->ops->getdents) return -(int64_t)LX_EBADF;

    /* Allocate a local bounded buffer · we can't memcpy directly to the
     * client because the buffer might span pages. */
    static uint8_t local[2048];  /* must be <= count */
    size_t local_count = count < sizeof(local) ? count : sizeof(local);

    int64_t got = e->mount->ops->getdents(e->mount->backend_state,
                                           e->handle, local,
                                           local_count, &e->cursor);
    if (got < 0) return got;
    if (got == 0) return 0;

    if (lucas_copy_to_client(st, dirp_vaddr, local, (size_t)got))
        return -(int64_t)LX_EFAULT;
    return got;
}
```

- [ ] **Step 2: Wire dispatch + build + smoke + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_getdents64

Calls the open fd's backend getdents, fills a bounded local buffer,
copies into the client's vspace. Cursor lives in lucas_fd_t and is
passed by pointer to the backend (which advances it).

2 KiB per call cap means a directory with many entries needs multiple
syscalls · matches Linux semantics."
```

---

### Task 10: `lucas_sys_access` + `lucas_sys_readlink`

**Files:** modify handlers_fs.c, dispatch.c, syscalls.h.

- [ ] **Step 1: Ensure LX_SYS_access (21) and LX_SYS_readlink (89) are declared in syscalls.h** · already added in T2.

- [ ] **Step 2: Append both handlers**

```c
int64_t lucas_sys_access(lucas_state_t *st, uint64_t path_vaddr,
                         uint64_t mode, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)mode; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;
    struct lx_stat sb;
    int rc = m->ops->stat(m->backend_state, suffix, &sb);
    if (rc < 0) return (int64_t)rc;
    return 0;
}

int64_t lucas_sys_readlink(lucas_state_t *st, uint64_t path_vaddr,
                           uint64_t buf_vaddr, uint64_t size,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->readlink) return -(int64_t)22;
    char local[256];
    int got = m->ops->readlink(m->backend_state, suffix, local,
                                (size < sizeof(local) ? size : sizeof(local)));
    if (got < 0) return (int64_t)got;
    if (lucas_copy_to_client(st, buf_vaddr, local, (size_t)got))
        return -(int64_t)LX_EFAULT;
    return got;
}
```

- [ ] **Step 3: Wire dispatch + build + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_access + lucas_sys_readlink

access does a stat() check and returns 0 / -ENOENT.
readlink resolves /proc/self/exe → /bin/busybox for L2.  Other
readlinks return -EINVAL (no symlinks in static_vfs)."
```

---

### Task 11: `lucas_sys_ioctl` (TCGETS stub + TIOCGWINSZ)

**Files:** modify `handlers_proc.c` (or new handlers_term.c · easier to keep in proc), dispatch.c, syscalls.h.

- [ ] **Step 1: Add ioctl request constants to `include/lucas/linux_abi.h`**

```c
/* ioctl numbers (subset · termios + size) */
#define LX_TCGETS        0x5401
#define LX_TIOCGWINSZ    0x5413
#define LX_TIOCSPGRP     0x5410
#define LX_FIONREAD      0x541B

struct lx_termios {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t  c_line;
    uint8_t  c_cc[19];
};
struct lx_winsize {
    uint16_t ws_row, ws_col, ws_xpixel, ws_ypixel;
};
```

- [ ] **Step 2: Append `lucas_sys_ioctl` to handlers_proc.c**

```c
#include <string.h>

int64_t lucas_sys_ioctl(lucas_state_t *st, uint64_t fd, uint64_t request,
                         uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)fd; (void)_a3; (void)_a4; (void)_a5;
    switch (request) {
        case LX_TCGETS: {
            /* Pretend stdin/stdout is a sane TTY · busybox isatty
             * uses this to decide tty vs pipe formatting. */
            struct lx_termios t;
            memset(&t, 0, sizeof(t));
            t.c_iflag = 0x4500;   /* approximate Linux defaults */
            t.c_oflag = 0x5;
            t.c_cflag = 0xbf;
            t.c_lflag = 0x8a3b;
            if (lucas_copy_to_client(st, arg, &t, sizeof(t)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCGWINSZ: {
            struct lx_winsize ws = { .ws_row = 24, .ws_col = 80,
                                      .ws_xpixel = 0, .ws_ypixel = 0 };
            if (lucas_copy_to_client(st, arg, &ws, sizeof(ws)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_FIONREAD: {
            uint32_t avail = 0;
            if (lucas_copy_to_client(st, arg, &avail, sizeof(avail)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        default:
            return -(int64_t)25;  /* -ENOTTY */
    }
}
```

- [ ] **Step 3: Wire dispatch + build + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): lucas_sys_ioctl · TCGETS / TIOCGWINSZ / FIONREAD stubs

Synthesizes a credible TTY for isatty() checks (busybox ls's color
output decision); reports 24x80 terminal; returns 0 unread bytes.
Other ioctl requests return -ENOTTY."
```

---

### Task 12: Musl-startup stubs · signal + tid

**Files:** modify `handlers_proc.c`, dispatch.c, syscalls.h.

Add stubs for: `rt_sigaction` (already declared as ENOSYS in dispatch · we now register a real handler returning 0), `rt_sigprocmask`, `set_tid_address`, `sigaltstack`.

- [ ] **Step 1: Add syscall numbers to syscalls.h** (if not present)

```c
#define LX_SYS_set_tid_address  218
#define LX_SYS_sigaltstack      131
```

- [ ] **Step 2: Append to handlers_proc.c**

```c
int64_t lucas_sys_rt_sigaction(lucas_state_t *st, uint64_t sig, uint64_t act,
                                uint64_t oact, uint64_t sigsetsize,
                                uint64_t _a4, uint64_t _a5) {
    (void)st; (void)sig; (void)act; (void)oact; (void)sigsetsize;
    (void)_a4; (void)_a5;
    return 0;
}
int64_t lucas_sys_rt_sigprocmask(lucas_state_t *st, uint64_t how, uint64_t set,
                                  uint64_t oset, uint64_t sigsetsize,
                                  uint64_t _a4, uint64_t _a5) {
    (void)st; (void)how; (void)set; (void)oset; (void)sigsetsize;
    (void)_a4; (void)_a5;
    return 0;
}
int64_t lucas_sys_sigaltstack(lucas_state_t *st, uint64_t ss, uint64_t oss,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)ss; (void)oss; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}
int64_t lucas_sys_set_tid_address(lucas_state_t *st, uint64_t tidptr,
                                   uint64_t _a1, uint64_t _a2, uint64_t _a3,
                                   uint64_t _a4, uint64_t _a5) {
    (void)tidptr; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->fake_pid == 0) st->fake_pid = 1;
    return (int64_t)st->fake_pid;
}
```

- [ ] **Step 3: Wire dispatch + build + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): musl-startup stubs · rt_sig* + sigaltstack + set_tid_address

All return success without state change · adequate for L2's static
binaries that don't actually rely on signal delivery.  Per spec
Section 7.5, presenting these as 'receptive' rather than ENOSYS is
needed to keep the binary running."
```

---

### Task 13: Resource limit stubs · prlimit64 + getrlimit + sysinfo

**Files:** modify `handlers_proc.c`, dispatch.c, syscalls.h.

- [ ] **Step 1: Add to syscalls.h**

```c
#define LX_SYS_getrlimit   97
#define LX_SYS_sysinfo     99
#define LX_SYS_prlimit64   302
```

- [ ] **Step 2: Append handlers**

```c
struct lx_rlimit { uint64_t rlim_cur, rlim_max; };
struct lx_sysinfo {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram, freeram, sharedram, bufferram;
    uint64_t totalswap, freeswap;
    uint16_t procs;
    char     pad0[6];
    uint64_t totalhigh, freehigh;
    uint32_t mem_unit;
    char     pad1[4];
};

int64_t lucas_sys_prlimit64(lucas_state_t *st, uint64_t pid, uint64_t resource,
                             uint64_t new_lim, uint64_t old_lim,
                             uint64_t _a4, uint64_t _a5) {
    (void)pid; (void)new_lim; (void)_a4; (void)_a5;
    if (!old_lim) return 0;
    struct lx_rlimit r = { 1024, 1024 };
    switch (resource) {
        case 0: r.rlim_cur = 0; r.rlim_max = ~0UL; break;       /* RLIMIT_CPU */
        case 1: r.rlim_cur = ~0UL; r.rlim_max = ~0UL; break;     /* RLIMIT_FSIZE */
        case 2: r.rlim_cur = ~0UL; r.rlim_max = ~0UL; break;     /* RLIMIT_DATA */
        case 3: r.rlim_cur = 8 * 1024 * 1024; r.rlim_max = ~0UL; break; /* RLIMIT_STACK */
        case 4: r.rlim_cur = 0; r.rlim_max = ~0UL; break;         /* RLIMIT_CORE */
        case 7: r.rlim_cur = 1024; r.rlim_max = 4096; break;      /* RLIMIT_NOFILE */
        case 9: r.rlim_cur = ~0UL; r.rlim_max = ~0UL; break;      /* RLIMIT_AS */
        default: r.rlim_cur = ~0UL; r.rlim_max = ~0UL; break;
    }
    return lucas_copy_to_client(st, old_lim, &r, sizeof(r))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_getrlimit(lucas_state_t *st, uint64_t resource, uint64_t rlim,
                             uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    return lucas_sys_prlimit64(st, 0, resource, 0, rlim, _a4, _a5);
}

int64_t lucas_sys_sysinfo(lucas_state_t *st, uint64_t info_vaddr,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_sysinfo si = { 0 };
    si.uptime    = 3600;             /* 1 hr · arbitrary plausible */
    si.loads[0]  = 0;
    si.loads[1]  = 0;
    si.loads[2]  = 0;
    si.totalram  = 2ULL * 1024 * 1024 * 1024;  /* 2 GiB */
    si.freeram   = 1ULL * 1024 * 1024 * 1024;  /* 1 GiB */
    si.procs     = 16;
    si.mem_unit  = 1;
    return lucas_copy_to_client(st, info_vaddr, &si, sizeof(si))
            ? -(int64_t)LX_EFAULT : 0;
}
```

- [ ] **Step 3: Wire dispatch + build + commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): resource limit + sysinfo stubs (plausible values)

Per spec Section 7.5, zero or anomalous resource values are sandbox
detection markers; return Linux-typical numbers: 8 MiB stack, 1024
nofile, 2 GiB total RAM, 1 GiB free, 3600s uptime.  All static for
L2; sentinel-driven variation is L6+."
```

---

### Task 14: Alpine static busybox fixture

**Files:**
- Create: `src/test/lucas_busybox/CMakeLists.txt`
- Create: `src/test/lucas_busybox/README.md`
- Create: `src/test/lucas_busybox/busybox-static.bin` (committed binary)
- Modify: `src/test/CMakeLists.txt`

- [ ] **Step 1: Download Alpine prebuilt busybox**

On the host:

```bash
mkdir -p /home/lkz/sotOs/src/test/lucas_busybox
cd /home/lkz/sotOs/src/test/lucas_busybox
curl -L https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox \
    -o busybox-static.bin
chmod +x busybox-static.bin
strip busybox-static.bin
ls -la busybox-static.bin
file busybox-static.bin
```

Expected: ~800 KB, "ELF 64-bit LSB executable, x86-64, ... statically linked, stripped".

Test on the host:
```bash
./busybox-static.bin ls /etc | head -5
```
Should list `/etc` contents.

- [ ] **Step 2: Create README.md**

```markdown
# lucas_busybox · L2 test fixture

`busybox-static.bin` is Alpine's prebuilt static x86_64 busybox
binary used as L2's test fixture. The companion's LUCAS layer
should be able to load and run it for `busybox ls /etc` and emit
fake content from the static VFS backend.

## Rebuild

On any Linux host:

```bash
curl -L https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox \
    -o busybox-static.bin
chmod +x busybox-static.bin
strip busybox-static.bin
```

## Why commit the binary

L2 needs a real Linux userland fixture to exercise the syscall
matrix.  Building busybox from source would require a separate
toolchain in the build; committing the ~800 KB binary keeps the
build self-contained.  When L5 introduces multiple identity profiles,
we may add musl-vs-glibc fixtures here.

## Note · force-add to commit

`.bin` is gitignored; commit with `git add -f`.
```

- [ ] **Step 3: Create CMakeLists.txt**

```cmake
set(LUCAS_BUSYBOX_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/busybox-static.bin"
    CACHE FILEPATH "Path to the pre-built Alpine static busybox"
    FORCE)

if(NOT EXISTS "${LUCAS_BUSYBOX_BIN}")
    message(WARNING "lucas_busybox: ${LUCAS_BUSYBOX_BIN} not found · run rebuild per README.md")
endif()
```

- [ ] **Step 4: Hook into `src/test/CMakeLists.txt`**

Append:
```cmake
add_subdirectory(lucas_busybox)
```

- [ ] **Step 5: Build + commit (force-add the binary)**

```bash
git -C /home/lkz/sotOs add -f src/test/lucas_busybox/busybox-static.bin
git -C /home/lkz/sotOs add -A
git -C /home/lkz/sotOs commit -m "test(lucas_busybox): Alpine static busybox fixture

src/test/lucas_busybox/busybox-static.bin: Alpine 1.35.0-musl static
busybox, ~800 KB stripped.  Verified runs on host (lists /etc).

LUCAS_BUSYBOX_BIN cache var exposes its path to src/root/CMakeLists.txt
(Task 15 embeds it in the CPIO and switches root to spawn it instead
of the L1 hello)."
```

---

### Task 15: Embed busybox in CPIO + bump QEMU memory + spawn from root

**Files:**
- Modify: `src/root/CMakeLists.txt` (add LUCAS_BUSYBOX_BIN to CHILD_BINS)
- Modify: `src/root/main.c` (cpio_get_file picks busybox instead of hello)
- Modify: `justfile` (QEMU `-m 1024`)

- [ ] **Step 1: Add busybox to CHILD_BINS** in `src/root/CMakeLists.txt`:

```cmake
set(CHILD_BINS
    "$<TARGET_FILE:sotOs-sto>"
    ...existing...
    "${LUCAS_HELLO_BIN}"
    "${LUCAS_BUSYBOX_BIN}"
)
MakeCPIO(children_archive.o "${CHILD_BINS}"
    DEPENDS sotOs-sto ...
            "${LUCAS_HELLO_BIN}"
            "${LUCAS_BUSYBOX_BIN}")
```

- [ ] **Step 2: Switch root/main.c to load busybox** (rather than the hello fixture)

In `src/root/main.c`, replace the `"hello-linux.bin"` lookup with `"busybox-static.bin"`. Pass argv `{"busybox", "ls", "/etc"}` via lucas_run_l1 if its signature allows. (L1's lucas_run_l1 doesn't take argv — for L2 we extend the signature OR hardcode argv in lucas_l1.c. The simpler choice: extend the API to take argv.)

If extending the API: change `lucas_run_l1(...)` to take `const char *const argv[]`. Internally `lucas_stack_setup(&st, argv, envp)` already accepts argv. Root passes:

```c
const char *busybox_argv[] = { "busybox", "ls", "/etc", NULL };
int rc = lucas_run_l1(&env.simple, &env.vka, &env.vspace,
                      elf_bytes, elf_size, busybox_argv);
```

Update `lucas_l1.h` and `lucas_l1.c` accordingly. Internally `lucas_stack_setup(&st, argv, envp)` is called with the passed-in `argv` rather than the hardcoded `{"hello-linux", NULL}`.

- [ ] **Step 3: Bump QEMU memory in `justfile`**

In the `run` recipe (the `qemu-system-x86_64` command), change `-m 512` to `-m 1024`.

- [ ] **Step 4: Build + smoke**

This is the FIRST run that exercises busybox.  Expect MANY ENOSYS lines for syscalls we haven't implemented yet — DON'T panic.  Capture the list of unknown syscalls busybox calls (look for `[lucas] fault label=2 rip=... rax=N` where N is unfamiliar).

Run with a slightly longer timeout (busybox is much bigger than hello):

```bash
timeout 30 qemu-system-x86_64 \
    -m 1024 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 \
    -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 \
    2>&1 | tee /tmp/l2-first-run.log | tail -60
```

Inspect /tmp/l2-first-run.log for `rax=` lines; map each unfamiliar number to a Linux syscall (use `include/lucas/syscalls.h` or Linux manpages).

- [ ] **Step 5: Commit (regardless of whether the run succeeds end-to-end)**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "build: embed busybox in CPIO + QEMU memory bump + busybox spawn

src/root/CMakeLists.txt: add LUCAS_BUSYBOX_BIN to CHILD_BINS.
src/root/main.c: switch from hello-linux.bin to busybox-static.bin
with argv={'busybox','ls','/etc'}.
lucas_run_l1: signature extended to take argv (forwarded to
stack_setup).
justfile: 'just run' now uses QEMU -m 1024 to fit busybox + several
children in memory.

First run may exit with unhandled syscalls; T16-T17 iterate on
adding the necessary handlers based on observed faults."
```

---

### Task 16: First busybox smoke + enumerate missing syscalls

**Files:** none modified (analysis-only).

- [ ] **Step 1: Run QEMU with the full log**

```bash
timeout 30 qemu-system-x86_64 -m 1024 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 \
    -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 \
    2>&1 | tee /tmp/l2-busybox.log
```

- [ ] **Step 2: Extract unique RAX values that appeared as faults**

```bash
grep -oE 'rax=[0-9]+' /tmp/l2-busybox.log | sort -u
```

Match each number to a Linux syscall name (Linux x86_64 syscall table). The expected appearances from a `busybox ls /etc` run are:

- 0  read
- 1  write
- 2  open
- 3  close
- 4  stat / newfstatat (262)
- 5  fstat
- 9  mmap
- 12 brk
- 13 rt_sigaction
- 14 rt_sigprocmask
- 16 ioctl
- 21 access
- 39 getpid
- 60 exit
- 63 uname
- 158 arch_prctl
- 217 getdents64
- 218 set_tid_address
- 231 exit_group
- 257 openat
- 262 newfstatat
- 302 prlimit64

ALL of the above except `openat` should already have handlers from T6-T13.

The likely surprise: `openat` (Linux's newer open that takes dirfd + path · most modern static binaries use it instead of plain `open`). Linux syscall number is 257.

- [ ] **Step 3: Report findings in the next task**

No commit · this is analysis only.

---

### Task 17: Add remaining handlers identified by T16

This task is **adaptive**: implement whatever handlers T16 found missing. The MOST LIKELY ones:

- `lucas_sys_openat` (257) · convert to `lucas_sys_open` ignoring dirfd if path is absolute.
- `lucas_sys_close_range` (436), `lucas_sys_pselect6` · less common · stub as ENOSYS.
- Possibly `lucas_sys_rseq` (334) for newer musl · stub returning 0.

For each unhandled syscall T16 surfaced, append an implementation to the appropriate `handlers_*.c` file and add a forward decl + case in dispatch.c. Use stubs returning success unless the syscall has meaningful semantics for L2.

- [ ] **Step 1: Implement openat** (almost certainly needed)

In handlers_fs.c:

```c
int64_t lucas_sys_openat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                          uint64_t flags, uint64_t mode,
                          uint64_t _a4, uint64_t _a5) {
    (void)dirfd; (void)_a4; (void)_a5;
    /* L2: treat the path as absolute · ignore dirfd. */
    return lucas_sys_open(st, path_vaddr, flags, mode, 0, 0, 0);
}
```

Add to syscalls.h:
```c
#define LX_SYS_openat   257
```

Wire dispatch case.

- [ ] **Step 2: Implement other handlers as T16 demands**

For each one, follow the same pattern: implement → forward decl in dispatch.c → case in switch → build → smoke.

Iterate (re-run T16's QEMU) until busybox successfully completes `ls /etc` and exits.

- [ ] **Step 3: Commit per logical batch**

E.g.:
```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit -m "feat(lucas): add lucas_sys_openat + remaining L2 syscalls

T16 enumerated the unhandled syscalls busybox calls during 'ls /etc'.
This commit adds:
  - lucas_sys_openat (257) · delegates to open ignoring dirfd
  - <list other added handlers>
After this, busybox completes 'ls /etc' and the fake_fs entries are
printed to the serial console."
```

---

### Task 18: Final L2 smoke + milestone marker

**Files:**
- Modify: `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` (mark L2 ✓)

- [ ] **Step 1: Final QEMU run with the full L2 demo**

```bash
timeout 30 qemu-system-x86_64 -m 1024 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel /home/lkz/sotOs/build/images/kernel-x86_64-pc99 \
    -initrd /home/lkz/sotOs/build/images/sotOs-root-image-x86_64-pc99 \
    2>&1 | tee /tmp/l2-final.log
```

- [ ] **Step 2: Verify the expected output**

```bash
grep -E '^(alpine-release|os-release|passwd|group|hostname|resolv\.conf|shells)$' /tmp/l2-final.log
```

Expected: each of the static_vfs entries under /etc appears in the serial output (one per line, busybox `ls` style).

Also verify:
```bash
grep -E 'lucas_sys_exit_group|fault loop exited|LUCAS returned' /tmp/l2-final.log
```

Should show clean exit through exit_group, fault loop exited, LUCAS returned 0.

- [ ] **Step 3: Update spec**

In `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`, mark L2 ✓ in Section 12:

Change:
```
| **L2** | VFS abstraction + static_vfs + proc_vfs minimal + 7 fs syscalls | busybox `ls /etc` lists fake files |
```
To:
```
| **L2** ✓ | VFS abstraction + static_vfs + proc_vfs minimal + 7 fs syscalls | busybox `ls /etc` lists fake files (achieved 2026-05-21) |
```

- [ ] **Step 4: Final commit**

```bash
git -C /home/lkz/sotOs add -A && git -C /home/lkz/sotOs commit --allow-empty -m "milestone(lucas): L2 busybox ls /etc · COMPLETE

Static Alpine busybox runs on sotOs, calls openat / fstat /
getdents64 / write / exit_group, and prints the contents of /etc
from the static_vfs backend.

Serial output (key fragment):
  [root] found busybox-static.bin in CPIO (...)
  [lucas] L1 starting · environment borrowed from root
  ...
  [lucas] vfs: installed mounts /proc, /
  ...
  alpine-release
  group
  hostname
  os-release
  passwd
  resolv.conf
  shells
  [lucas] lucas_sys_exit_group(0) · client terminating
  [lucas] fault loop exited · client_exit_code=0
  [root] LUCAS returned 0

Identity is Alpine-coherent: /etc/os-release reports Alpine 3.18,
busybox is Alpine's prebuilt musl-static binary, uname (set in L1)
already returns Linux 6.1.0.

Next milestone (L3): orchestrator process + fork/exec + signals."
```

---

## Self-review checklist

- [ ] VFS abstraction (vfs_ops_t, vfs_mount_t, vfs_resolve, vfs_install_defaults) exists and is used.
- [ ] static_vfs and proc_vfs backends both registered and functional.
- [ ] 7+ fs syscalls: open, close, lseek, stat, fstat, getdents64, access, readlink (8) + ioctl (1).
- [ ] Musl-startup syscalls handled (rt_sigaction/procmask, sigaltstack, set_tid_address) returning success.
- [ ] Resource syscalls (prlimit64, getrlimit, sysinfo) return Linux-typical non-zero values per spec Section 7.5.
- [ ] busybox-static.bin committed and embedded in CPIO.
- [ ] QEMU `-m 1024` in justfile.
- [ ] `busybox ls /etc` lists static_vfs entries.

## Risk register

1. **Alpine busybox might use openat exclusively** (not plain open). Confirmed in T17 if missing.
2. **musl static busybox may use newer syscalls** (rseq, getrandom, statx). T16 enumerates; T17 stubs.
3. **Memory budget**: 1024 MiB QEMU is safety margin. If still tight, strip ELF segments further or disable sto_cap_revoke spawn in root.
4. **/proc/self/maps probe**: musl doesn't, but Alpine busybox might. Currently returns ENOSYS via T4's stub. If busybox aborts, T17 needs a synthetic minimal map.
5. **`vspace_get_cap` failures**: when reading client buffer for paths that fall in pages not yet mapped (rare for already-loaded segments + stack + brk). If hit, the helper returns -EFAULT cleanly.
