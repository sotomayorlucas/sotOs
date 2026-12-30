/*
 * sotOs · LUCAS · Linux-ABI tier handlers (deception).
 *
 * Closes the syscall gaps that make the honeypot detectable (ENOSYS under
 * strace) or that crash real attacker tooling.  Three tiers:
 *   Tier 1 · file mutations (mkdir/rename/chmod/...) with realistic returns.
 *   Tier 2 · modern-binary compatibility (prctl/statx/clone3/...).
 *   Tier 3 · capture juicy attacker behavior (init_module/mount/setxattr/...).
 *
 * Deception principle: a real Linux almost never returns ENOSYS for a common
 * syscall.  Each handler returns what a real (root-on-a-box) kernel would —
 * success (0), or a believable EPERM/EEXIST — so `strace`/`mkdir`/`chmod`
 * behave normally while side effects stay contained in the canary layer.
 */
#include "handlers.h"
#include "state.h"
#include "lucas/testimony_tap.h"
#include <lucas/linux_abi.h>
#include <lucas/vfs.h>
#include <lucas/syscalls.h>
#include <lucas/anomaly.h>
#include <sotguard/event.h>   /* SG_EV_PRIVOP_ATTEMPT · kernel-surface capture events */
#include <orch/proto.h>          /* ANOMALY_EV_PRIVOP_ATTEMPT */
#include <lucas/symlink_table.h>
#include <lucas/file_view.h>
#include <lucas/sotfs_session_route.h>   /* chmod de un archivo de ruta */
#include <sotos/path_matcher.h>   /* rename sobre un camino de persistencia */
#include <sotfs/wal_ipc.h>        /* SOTFS_HINT_FUNCTOR_PERSISTENCE */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Helpers implemented in handlers_fs.c (non-static) + the sotfs rw backend. */
extern int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                       char *buf, size_t buf_size);
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                const void *buf, size_t n);
extern int lucas_sotfs_mkdir(const char *path, uint32_t mode);
extern int lucas_sotfs_rmdir(const char *path);
extern int lucas_sotfs_rename(const char *oldpath, const char *newpath);
extern int64_t lucas_sys_access(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t);
/* G2: thread the calling sotbox into the sotfs backend (session tagging).
 * Defined in handlers_fs.c; must be set before any backend mutation op and
 * cleared (NULL) immediately after so the caller is never leaked. */
extern void lucas_set_current_caller(lucas_state_t *st);

#ifndef LX_AT_FDCWD
#define LX_AT_FDCWD ((int64_t)-100)
#endif

/* Copy a client path; -EFAULT on failure.  Empty buffer on NULL ptr. */
static int abi_path(lucas_state_t *st, uint64_t vaddr, char *buf, size_t n)
{
    if (vaddr == 0) { buf[0] = '\0'; return 0; }
    char raw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)vaddr, raw, sizeof(raw)) < 0)
        return -(int)LX_EFAULT;
    if (raw[0] == '\0') return -(int)LX_ENOENT;     /* "" no nombra nada */
    /* WINE-M1 · resolve relative + "."/".." against the process cwd (set by
     * chdir), exactly like open/stat/unlink do via lucas_resolve_path.  The abi
     * dir ops (mkdir/rmdir/rename) previously took the raw client string, so a
     * relative path reached the sotfs backend unresolved: wine chdir's into its
     * prefix and builds the skeleton (dosdevices, drive_c, …) with RELATIVE
     * mkdir, and "dosdevices" failed split_path → -EINVAL.  Resolving here also
     * makes the attacker shell's post-`cd` relative ops behave correctly. */
    lucas_resolve_path(st, raw, buf, n);
    return 0;
}

/* Copy + resolve a client path against `dirfd` (AT_FDCWD/absolute/real-dir-fd).
 * Defined below (after the u7_resolve_at extern) · forward-declared so the *at
 * dir handlers (mkdirat/renameat/…) can resolve a relative name against a real
 * directory fd — what GNU tar's `-C dir` extraction (mkdirat(dirfd,…)) needs. */
static int abi_path_at(lucas_state_t *st, int64_t dirfd, uint64_t vaddr,
                       char *buf, size_t n);

/* mkdir(2)/mkdirat(2) share one core on a resolved absolute path (below). */
int64_t lucas_mkdir_resolved(lucas_state_t *st, const char *rawname,
                             const char *path, uint64_t mode);

/* link(2)/linkat(2) share one core on resolved absolute paths (defined below). */
int64_t lucas_link_paths_ex(lucas_state_t *st, const char *oldp_in,
                            const char *newp_in, int follow_old_final);
int lucas_follow_symlinks(lucas_state_t *st, char *path, size_t cap, int follow_final);
int lucas_path_is_symlink(lucas_state_t *st, const char *path);

/* ===== Tier 1 · directory create/remove (backed by the sotfs rw layer) ==== */

/* The checks mkdir(2) makes before it creates anything, plus the umask.
 * Shared by mkdir and mkdirat on an already-resolved absolute path. */
int64_t lucas_mkdir_resolved(lucas_state_t *st, const char *rawname,
                             const char *path, uint64_t mode)
{
    extern unsigned int lucas_umask_get(void);
    extern int lucas_dir_permission(lucas_state_t *, const char *, unsigned);
    extern void lucas_parent_dir(const char *, char *, size_t);

    if (rawname && rawname[0] == '\0') return -(int64_t)LX_ENOENT;

    /* LOS COMPONENTES INTERMEDIOS SE SIGUEN · el ultimo no.
     *
     * mkdir CREA el nombre final, asi que ese no se sigue; todo lo que esta
     * antes es camino y se resuelve como en cualquier otra llamada.  Aca no se
     * resolvia nada, asi que un camino que pasa POR un enlace contestaba
     * ENOENT — el directorio no estaba donde el texto decia, y el texto era lo
     * unico que se miraba.
     * (gVisor: SymlinkTest.AbsoluteSymlinkDouble hace un enlace a "/" y
     *  despues mkdir sobre <enlace><enlace>, que resuelto es el enlace mismo:
     *  EEXIST, no ENOENT.) */
    char rpath[LUCAS_PATH_MAX];
    snprintf(rpath, sizeof(rpath), "%s", path);
    { extern int lucas_follow_symlinks(lucas_state_t *, char *, size_t, int);
      int frc = lucas_follow_symlinks(st, rpath, sizeof(rpath), 0);
      if (frc < 0) return (int64_t)frc;
      path = rpath; }

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m) return -(int64_t)2;            /* -ENOENT */

    /* Three steps, in Linux's order — and they are NOT one check.
     *
     * filename_create() first WALKS to the parent, which needs search (X)
     * permission, and reports EEXIST if the name is already taken.  Only then
     * does may_create() test write (W) permission.  So search gates whether the
     * caller may learn that the name exists at all, and write gates whether it
     * may add one.
     *
     * MkdirTest.DirAlreadyExists spells the consequence out in a table, and it
     * is exactly the X bit that decides:
     *
     *   0000 EACCES   0100 EEXIST   0200 EACCES   0300 EEXIST
     *   0400 EACCES   0500 EEXIST   0600 EACCES   0700 EEXIST
     *
     * Write permission never changes the answer for a name that exists.  I had
     * collapsed W and X into a single check before the existence test, which
     * gets all four of the searchable-but-unwritable rows wrong. */
    char parent[LUCAS_PATH_MAX];
    lucas_parent_dir(path, parent, sizeof(parent));

    /* 1 · search · without it the caller may not even look. */
    { int pr = lucas_dir_permission(st, parent, 1 /*X_OK*/);
      if (pr < 0) return (int64_t)pr; }

    /* 2 · existence · a file by that name counts.  UN ENLACE TAMBIEN ES UN
     * NOMBRE: los symlinks viven en su propia tabla y no en el backend, asi
     * que preguntarle solo al backend deja fuera justo los nombres que el
     * guest acaba de crear con symlink(2).  mkdir sobre un enlace existente es
     * EEXIST aunque el enlace apunte a un lugar que no existe. */
    { extern const char *lucas_symlink_get(uint32_t, const char *);
      if (lucas_symlink_get(lucas_file_view(st), path) != NULL)
          return -(int64_t)LX_EEXIST; }
    /* ── LO OCULTO NO EXISTE, TAMPOCO PARA `mkdir` ───────────────────────
     *
     * lucas_persona_hides hace que una ruta de OTRA persona del catalogo no
     * exista para esta sesion: open, stat, statx, access, readlink y unlink ya
     * contestan ENOENT.  `mkdir` no preguntaba, y preguntaba al backend, que si
     * la tiene.  El resultado era una contradiccion que se comprueba con dos
     * comandos seguidos, medida en la persona openSUSE:
     *
     *     crontabs: No such file or directory     (chdir · oculto)
     *     crontabs: mkdir: File exists            (mkdir · el backend la ve)
     *
     * Eso no delata la distro: delata que hay una CAPA que esconde cosas, que
     * es mucho mas caro.  Y es un sondeo comodo — `mkdir /etc/apk` sobre una
     * caja Fedora demostraba que el arbol de Alpine estaba debajo.
     *
     * Lo correcto es lo que haria la distro de verdad: si el nombre no existe
     * para vos, crearlo FUNCIONA.  Se saltea la prueba de existencia y la
     * creacion cae en la capa superior de la sesion, donde despues si se ve. */
    {
        extern bool lucas_persona_hides(const lucas_state_t *, const char *);
        if (lucas_persona_hides(st, path)) goto do_create;
    }
    if (m->ops->stat) {
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (m->ops->stat(m->backend_state, suffix, &sb) >= 0)
            return -(int64_t)LX_EEXIST;
    }

do_create:
    /* 3 · write · only now, and only for a name that does not exist yet. */
    { int pr = lucas_dir_permission(st, parent, 2 /*W_OK*/);
      if (pr < 0) return (int64_t)pr; }

    /* The umask is subtracted from the requested mode.  Ignoring it created
     * every directory with exactly the bits the caller asked for, which is the
     * one thing a process that just set a umask is relying on not to happen. */
    uint32_t eff = (uint32_t)mode & 07777u & ~lucas_umask_get();

    printf("[abi] mkdir %s mode=0%o (umask 0%o → 0%o)\n",
           path, (unsigned)mode, lucas_umask_get(), (unsigned)eff);
    if (!m->ops->mkdir) return -(int64_t)LX_EROFS;
    lucas_set_current_caller(st);
    int rc = m->ops->mkdir(m->backend_state, suffix, eff);
    lucas_set_current_caller(NULL);
    if (rc == 0) lucas_inotify_created_dir(st, path);
    return (int64_t)rc;
}

int64_t lucas_sys_mkdir(lucas_state_t *st, uint64_t path_v, uint64_t mode,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_v, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    return lucas_mkdir_resolved(st, raw, path, mode);
}

/* mkdirat(dirfd, path, mode) · dir-fd-aware: resolve `path` against the dirfd
 * (AT_FDCWD/absolute/real-dir-fd), then mkdir the resolved path.  GNU tar's
 * `-C dir` extraction creates the nested tree via mkdirat(dir_fd, "src/a/…"). */
int64_t lucas_sys_mkdirat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                          uint64_t mode, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_v, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;   /* mkdirat(fd, "") */
    int e = abi_path_at(st, (int64_t)dirfd, path_v, path, sizeof(path));
    if (e) return (int64_t)e;
    return lucas_mkdir_resolved(st, raw, path, mode);
}

int64_t lucas_sys_rmdir(lucas_state_t *st, uint64_t path_v, uint64_t _a1,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_unlink_family_check(lucas_state_t *, const char *,
                                             const char *, int);
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_v, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    /* Same refusals as the unlink family, with rmdir's errnos: "." is EINVAL,
     * ".." is ENOTEMPTY, and the root is EBUSY. */
    { int64_t vrc = lucas_unlink_family_check(st, raw, path, /*removedir=*/1);
      if (vrc < 0) return vrc; }
    printf("[abi] rmdir %s\n", path);
    /* Route through the VFS, mirroring mkdir: resolve mount + suffix, call the
     * mount's rmdir op (dir removal · NOTEMPTY-aware).  NULL op == read-only
     * mount → -EROFS.  /tmp's sotfs op preserves the prior hardcoded behavior
     * (incl. the Tier-2 isolated-write guard inside lucas_sotfs_rmdir). */
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m) return -(int64_t)2;            /* -ENOENT */
    if (!m->ops->rmdir) return -(int64_t)LX_EROFS;
    lucas_set_current_caller(st);
    int rc = m->ops->rmdir(m->backend_state, suffix);
    lucas_set_current_caller(NULL);
    if (rc == 0) lucas_inotify_deleted(st, path, 1);
    return (int64_t)rc;
}

/* ===== Tier 1 · metadata/rename · accept (root would succeed); contained === */

/* dir-fd path resolution (handlers_fs.c) · resolve a relative name against a real
 * directory fd's stored path · what os.scandir/os.walk/shutil.rmtree need. */
extern int64_t u7_resolve_at(lucas_state_t *st, int64_t dirfd,
                             const char *pathname, char *out, size_t outsz);

/* Read a client string that is NOT a path.
 *
 * abi_path() resolves what it reads against the process cwd, which is right
 * for a filename and wrong for anything else.  Several capture handlers used
 * it for arguments that are plain strings — mount's filesystem TYPE, a
 * hostname, a module name — so the operator log read
 *   [abi-capture] mount type=/ext4 …  ·  sethostname '/attacker-owned'
 * with a leading slash the guest never sent.  Nobody had noticed because
 * until the privop_probe fixture existed, nothing in the tree called these
 * handlers at all. */
static int abi_str(lucas_state_t *st, uint64_t vaddr, char *buf, size_t n)
{
    if (vaddr == 0) { buf[0] = '\0'; return 0; }
    if (lucas_copy_cstr_from_client(st, (uintptr_t)vaddr, buf, n) < 0) {
        buf[0] = '\0';
        return -(int)LX_EFAULT;
    }
    return 0;
}

/* Copy + resolve a client path against `dirfd` (AT_FDCWD/absolute/real-dir-fd). */
static int abi_path_at(lucas_state_t *st, int64_t dirfd, uint64_t vaddr,
                       char *buf, size_t n)
{
    if (vaddr == 0) { buf[0] = '\0'; return 0; }
    char raw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)vaddr, raw, sizeof(raw)) < 0)
        return -(int)LX_EFAULT;
    int64_t r = u7_resolve_at(st, dirfd, raw, buf, n);
    return (r < 0) ? (int)r : 0;
}

/* Rename two already-resolved absolute paths · the shared core of rename/
 * renameat/renameat2 (deception-contained for F_2, real VFS rename otherwise). */
/* Is `anc` a path prefix of `p` at a component boundary? */
static int path_is_ancestor(const char *anc, const char *p)
{
    size_t al = strlen(anc);
    if (al == 0) return 0;
    if (strcmp(anc, "/") == 0) return strcmp(p, "/") != 0;
    if (strncmp(anc, p, al) != 0) return 0;
    return p[al] == '/';
}

/* The refusals rename(2) makes before it moves anything.
 *
 * `oldraw`/`newraw` are the strings as WRITTEN: "." and ".." have to be caught
 * by name, because after normalisation ".." is simply the parent and the call
 * would rename the wrong directory.  Linux answers EBUSY for either side ending
 * in a dot component — it cannot rename a directory through a name that refers
 * to it or to its parent.
 *
 * Returns 0 to proceed, 1 when the call is a no-op that simply succeeds
 * (renaming a name to itself), or a negative errno. */
static int64_t rename_check(lucas_state_t *st, const char *oldraw, const char *newraw,
                            const char *oldp, const char *newp, unsigned flags)
{
    extern int lucas_dir_permission(lucas_state_t *, const char *, unsigned);
    extern void lucas_parent_dir(const char *, char *, size_t);

    if (oldraw[0] == '\0' || newraw[0] == '\0') return -(int64_t)LX_ENOENT;

    for (int side = 0; side < 2; ++side) {
        const char *r = side ? newraw : oldraw;
        const char *leaf = r;
        size_t rl = strlen(r);
        /* Ignore one trailing slash when locating the leaf: "a/b/." and
         * "a/b/./" name the same thing. */
        while (rl > 1 && r[rl - 1] == '/') rl--;
        for (size_t i = 0; i < rl; ++i) if (r[i] == '/') leaf = r + i + 1;
        size_t ll = (size_t)(r + rl - leaf);
        if ((ll == 1 && leaf[0] == '.') || (ll == 2 && leaf[0] == '.' && leaf[1] == '.'))
            /* RENAME_NOREPLACE se contesta ANTES: "." siempre existe, asi que
             * la queja es que el nombre esta tomado, no que este ocupado.
             * (gVisor: Renameat2Test.NoReplaceDot acepta ENOSYS/EINVAL/EEXIST
             *  y no EBUSY.) */
            return (flags & 0x1u) ? -(int64_t)LX_EEXIST : -(int64_t)16;
    }
    /* The root cannot be renamed, nor renamed over. */
    if (strcmp(oldp, "/") == 0 || strcmp(newp, "/") == 0) return -(int64_t)16;

    /* Renaming a name to itself succeeds and changes nothing.  Letting it reach
     * the graph would ask it to move an edge onto the edge it already is. */
    if (strcmp(oldp, newp) == 0) return 1;

    /* A directory cannot be moved inside itself, and cannot be replaced by one
     * of its own ancestors. */
    if (path_is_ancestor(oldp, newp)) return -(int64_t)LX_EINVAL;
    /* Mover un directorio ENCIMA de un ancestro suyo es ENOTEMPTY (el ancestro
     * no esta vacio: contiene justamente al que se quiere mover).  Pero con
     * RENAME_EXCHANGE no hay nada que vaciar —se intercambian los dos nombres—
     * y lo que falla es que el arbol quedaria colgando de si mismo: EINVAL.
     * El mismo par de rutas, dos errores distintos segun la operacion.
     * (gVisor: Renameat2Test.ExchangeWithAncestorDirectory prueba las cuatro
     *  combinaciones y espera EINVAL en todas.) */
    if (path_is_ancestor(newp, oldp))
        return (flags & 0x2u) ? -(int64_t)LX_EINVAL : -(int64_t)LX_ENOTEMPTY;

    /* Los permisos de los padres se miran ANTES de preguntar si los nombres
     * existen.  Al reves, un padre sin permiso de busqueda hace fallar el stat
     * y el error sale como ENOENT — o sea que el errno le cuenta al llamador
     * si el archivo esta ahi, que es justo lo que el modo del directorio le
     * niega.  (gVisor: RenameTest.FileDoesNotExistWhenNewParentNotExecutable
     *  espera EACCES.) */
    { char p[LUCAS_PATH_MAX];
      lucas_parent_dir(oldp, p, sizeof(p));
      int pr = lucas_dir_permission(st, p, 2 | 1);
      if (pr < 0) return (int64_t)pr;
      lucas_parent_dir(newp, p, sizeof(p));
      pr = lucas_dir_permission(st, p, 2 | 1);
      if (pr < 0) return (int64_t)pr; }

    const char *osfx = NULL, *nsfx = NULL;
    const vfs_mount_t *om = vfs_resolve(st, oldp, &osfx);
    const vfs_mount_t *nm = vfs_resolve(st, newp, &nsfx);
    struct lx_stat osb, nsb;
    memset(&osb, 0, sizeof(osb));
    memset(&nsb, 0, sizeof(nsb));
    int have_old = om && om->ops->stat &&
                   om->ops->stat(om->backend_state, osfx, &osb) >= 0;
    int have_new = nm && nm->ops->stat &&
                   nm->ops->stat(nm->backend_state, nsfx, &nsb) >= 0;
    /* A per-session symlink-table entry has no inode to stat, but it is a real
     * name that rename may move — apk writes its soname link to a `.apk.<hash>`
     * temp and renames it into place, and lucas_rename_resolved has a path for
     * exactly that.  Refusing here on "the source does not exist" would break
     * the install arc that path was written for. */
    if (!have_old && !lucas_path_is_symlink(st, oldp)) return -(int64_t)LX_ENOENT;
    if (!have_old) return 0;   /* table-only symlink · the core handles it */

    /* RENAME_NOREPLACE (0x1) · refuse rather than overwrite. */
    if ((flags & 0x1u) && have_new) return -(int64_t)LX_EEXIST;
    /* RENAME_EXCHANGE (0x2) · both sides must exist. */
    if ((flags & 0x2u) && !have_new) return -(int64_t)LX_ENOENT;

    if (have_new && !(flags & 0x2u)) {
        int old_dir = (osb.st_mode & LX_S_IFMT) == LX_S_IFDIR;
        int new_dir = (nsb.st_mode & LX_S_IFMT) == LX_S_IFDIR;
        /* A directory may only replace an EMPTY directory; a non-directory may
         * not replace a directory at all. */
        if (old_dir && !new_dir)  return -(int64_t)LX_ENOTDIR;
        if (!old_dir && new_dir)  return -(int64_t)LX_EISDIR;
        /* nlink is NOT the emptiness test: a directory holding nothing but
         * regular files still has nlink 2, because only subdirectories
         * contribute a "..".  Ask the graph. */
        if (old_dir && new_dir) {
            extern int lucas_sotfs_dir_has_children(const char *);
            if (lucas_sotfs_dir_has_children(newp) > 0) return -(int64_t)LX_ENOTEMPTY;
        }
    }

    return 0;
}

/* Copia un archivo a otro, en el mismo montaje o en otro (la sesion ve los dos;
 * el rename entre montajes copia y borra el origen).  Conserva el modo del origen.
 * Devuelve los bytes copiados o <0. */
static int64_t session_copy_file(lucas_state_t *st, const char *src, const char *dst)
{
    const char *ssuf, *dsuf;
    const vfs_mount_t *sm = vfs_resolve(st, src, &ssuf);
    const vfs_mount_t *dm = vfs_resolve(st, dst, &dsuf);
    if (!sm || !dm || !sm->ops->open || !sm->ops->read || !sm->ops->close ||
        !dm->ops->open || !dm->ops->write || !dm->ops->close)
        return -(int64_t)LX_EXDEV;
    void *hs = NULL, *hd = NULL;
    int64_t total = 0;
    lucas_set_current_caller(st);
    if (sm->ops->open(sm->backend_state, ssuf, 0, 0, &hs) != 0 || !hs) {
        lucas_set_current_caller(NULL);
        return -(int64_t)LX_ENOENT;
    }
    uint32_t dmode = 0755;
    if (sm->ops->fstat) {
        struct lx_stat ssb; memset(&ssb, 0, sizeof(ssb));
        if (sm->ops->fstat(sm->backend_state, hs, &ssb) == 0 && (ssb.st_mode & 07777))
            dmode = ssb.st_mode & 07777;
    }
    /* Si el destino existe se abre para escribir sin O_CREAT/O_TRUNC: un archivo de
     * la base que la sesion reescribe (overlay COW) no acepta esas banderas, y el
     * largo final lo fija el truncate de abajo. */
    int dflags = 0x40 | 0x1 | 0x200;
    if (dm->ops->stat) {
        struct lx_stat dsb; memset(&dsb, 0, sizeof(dsb));
        if (dm->ops->stat(dm->backend_state, dsuf, &dsb) == 0) dflags = 0x1;
    }
    int dorc = dm->ops->open(dm->backend_state, dsuf, dflags, dmode, &hd);
    if (dorc != 0 && dflags == 0x1)   /* reintento con las banderas de creacion */
        dorc = dm->ops->open(dm->backend_state, dsuf, 0x40 | 0x1 | 0x200, dmode, &hd);
    if (dorc != 0 || !hd) {
        printf("[abi] copia %s -> %s · open destino rc=%d\n", src, dst, dorc);
        sm->ops->close(sm->backend_state, hs);
        lucas_set_current_caller(NULL);
        return -(int64_t)LX_EIO;
    }
    static uint8_t cbuf[4096];
    for (int64_t off = 0;;) {
        int64_t r = sm->ops->read(sm->backend_state, hs, cbuf, sizeof(cbuf), off);
        if (r <= 0) break;
        int64_t w = dm->ops->write(dm->backend_state, hd, cbuf, (size_t)r, off);
        if (w < 0) { total = w; break; }
        off += r; total += r;
    }
    /* el destino queda del largo copiado: en una sesion O_TRUNC no achica un
     * archivo de la base (overlay COW), y una copia mas corta dejaba la cola vieja */
    if (total >= 0 && dm->ops->truncate)
        (void)dm->ops->truncate(dm->backend_state, hd, total);
    dm->ops->close(dm->backend_state, hd);
    sm->ops->close(sm->backend_state, hs);
    lucas_set_current_caller(NULL);
    return total;
}

/* apk renombra el enlace de SONAME (libpcre2-8.so.0 -> libpcre2-8.so.0.12.0)
 * ANTES que el archivo al que apunta, asi que en ese momento el destino no existe
 * y el enlace queda en la tabla.  Cuando el archivo real llega a su nombre final,
 * cada enlace de soname de la sesion que lo nombra se vuelve una copia real:
 * ld-musl abre el soname directo, y una entrada de tabla le hacia cargar otra
 * libreria (la del sysroot) — «Error relocating git: pcre2_jit_compile_8». */
static void session_materialize_sonames(lucas_state_t *st, const char *realp)
{
    if (!st || st->cow_session == 0) return;
    const char *rb = strrchr(realp, '/');
    size_t dirlen = rb ? (size_t)(rb - realp) + 1 : 0;
    const char *leaf = rb ? rb + 1 : realp;
    for (int pass = 0; pass < 4; ++pass) {
        int moved = 0;
        const char *lp, *tg;
        int cur = 0;
        while (lucas_symlink_next(st->cow_session, &cur, &lp, &tg)) {
            const char *lb = strrchr(lp, '/');
            const char *lleaf = lb ? lb + 1 : lp;
            if (!strstr(lleaf, ".so")) continue;
            if ((size_t)(lb ? lb - lp + 1 : 0) != dirlen || strncmp(lp, realp, dirlen) != 0) continue;
            if (strcmp(tg, leaf) != 0 && strcmp(tg, realp) != 0) continue;
            char link[LUCAS_PATH_MAX];
            snprintf(link, sizeof link, "%s", lp);
            (void)lucas_symlink_del(st->cow_session, link);
            int64_t n = session_copy_file(st, realp, link);
            printf("[abi] soname %s -> %s · materializado como copia (%lld B)\n",
                   link, realp, (long long)n);
            if (n < 0) (void)lucas_symlink_add(st->cow_session, link, leaf);
            moved = 1;
            break;   /* la tabla cambio: recorrer de nuevo */
        }
        if (!moved) break;
    }
}

static int64_t rename_resolved(lucas_state_t *st, const char *oldp, const char *newp);
static int64_t lucas_rename_resolved(lucas_state_t *st, const char *oldp, const char *newp)
{
    const int64_t rc = rename_resolved(st, oldp, newp);
    if (rc == 0) { lucas_testify_changed(oldp); lucas_testify_changed(newp); }
    return rc;
}

static int64_t rename_resolved(lucas_state_t *st, const char *oldp, const char *newp)
{
    /* Tier 2 SIN sesion · EACCES, como create, unlink y mkdir: para ella los directorios dejaron
     * de ser escribibles, y eso una maquina de verdad lo puede contestar.  Contestaba exito sin
     * renombrar nada, y el `ls` siguiente la desmentia (ADR 0013, ley 1). */
    if (st->functor && st->functor->is_isolated && st->cow_session == 0) {
        printf("[abi] rename %s -> %s (denied · F_2 sessionless)\n", oldp, newp);
        return -(int64_t)LX_EACCES;
    }
    /* apk-network-install · if the source is a per-session symlink-table entry (a
     * contained symlink the session created — e.g. apk writes its soname link at a
     * `.apk.<hash>` temp then renames it to libncursesw.so.6), MOVE the table entry
     * to the new name.  The VFS rename below only knows real inodes and would
     * -ENOENT on a table-only symlink, breaking apk's install (RC!=0).  The stale
     * source key is harmless (reaped at session end). */
    const uint32_t view = lucas_file_view(st);
    if (view != 0) {
        const char *sl = lucas_symlink_get(view, oldp);
        if (sl) {
            char sltgt[LUCAS_PATH_MAX];
            size_t n = strlen(sl);
            if (n >= sizeof(sltgt)) n = sizeof(sltgt) - 1;
            memcpy(sltgt, sl, n); sltgt[n] = '\0';
            /* By the time apk renames the soname temp to its final name, the
             * symlink TARGET (e.g. libncursesw.so.6.4) is already materialized in
             * the upper.  Make the final name a REAL COPY of the target so ld-musl
             * opens it DIRECTLY (a NEEDED soname link like libncursesw.so.6 must be
             * openable by the loader — a table-only entry is not, and adding a
             * general open-follow would weaken the symlink-escape containment).
             * Resolve the (relative) target against the link's directory, then
             * copy same-mount (mirrors lucas_sys_link).  Falls back to the table
             * move if the target is still unreadable (a genuine forward-ref). */
            char rtgt[LUCAS_PATH_MAX];
            if (sltgt[0] == '/') {
                size_t m = strlen(sltgt);
                if (m >= sizeof(rtgt)) m = sizeof(rtgt) - 1;
                memcpy(rtgt, sltgt, m); rtgt[m] = '\0';
            } else {
                size_t dn = strlen(newp);
                if (dn >= sizeof(rtgt)) dn = sizeof(rtgt) - 1;
                memcpy(rtgt, newp, dn); rtgt[dn] = '\0';
                char *slash = strrchr(rtgt, '/');
                if (slash) slash[1] = '\0'; else rtgt[0] = '\0';
                size_t rl = strlen(rtgt), tl = strlen(sltgt);
                if (rl + tl < sizeof(rtgt)) memcpy(rtgt + rl, sltgt, tl + 1);
            }
            const char *ssuf, *dsuf;
            const vfs_mount_t *sm = vfs_resolve(st, rtgt, &ssuf);
            const vfs_mount_t *dm = vfs_resolve(st, newp, &dsuf);
            /* La copia es para los enlaces de SONAME (libfoo.so.N), que ld-musl
             * tiene que poder abrir.  Cualquier otro enlace queda en la tabla:
             * los ~150 de git-core apuntan al binario de git (2,9 MB) y copiarlo
             * cada vez agotaba la cuota de la sesion. */
            const char *nb = strrchr(newp, '/'); nb = nb ? nb + 1 : newp;
            bool soname = strstr(nb, ".so") != NULL;
            if (soname && sm && dm && sm == dm && sm->ops->open && sm->ops->read &&
                sm->ops->write && sm->ops->close) {
                void *hs = NULL, *hd = NULL;
                lucas_set_current_caller(st);
                int ro = sm->ops->open(sm->backend_state, ssuf, 0, 0, &hs);
                if (ro == 0 && hs) {
                    int wo = sm->ops->open(sm->backend_state, dsuf,
                                           0x40 | 0x1 | 0x200, 0644, &hd);
                    if (wo == 0 && hd) {
                        static uint8_t rbuf[4096];
                        int64_t off = 0, total = 0;
                        for (;;) {
                            int64_t r = sm->ops->read(sm->backend_state, hs, rbuf,
                                                      sizeof(rbuf), off);
                            if (r <= 0) break;
                            int64_t w = sm->ops->write(sm->backend_state, hd, rbuf,
                                                       (size_t)r, off);
                            if (w < 0) { total = w; break; }
                            off += r; total += r;
                        }
                        sm->ops->close(sm->backend_state, hd);
                        sm->ops->close(sm->backend_state, hs);
                        lucas_set_current_caller(NULL);
                        if (total >= 0) {
                            /* total >= 0 · BOTH opens succeeded → the target was
                             * present (even a 0-byte file is a valid copy).  Return
                             * the real file ONLY — do NOT also add a table entry
                             * (that left an empty file + a shadowing symlink at the
                             * same name · inconsistent).  total < 0 (write error)
                             * falls through to the table move. */
                            printf("[abi] rename %s -> %s (session symlink → real COPY %lld B · loader-openable · contained)\n",
                                   oldp, newp, (long long)total);
                            /* el origen deja de existir (rename), tambien en la tabla */
                            (void)lucas_symlink_del(view, oldp);
                            return 0;
                        }
                    } else { sm->ops->close(sm->backend_state, hs); lucas_set_current_caller(NULL); }
                } else { lucas_set_current_caller(NULL); }
            }
            /* Forward-ref (target not yet materialized) → keep the table move. */
            (void)lucas_symlink_del(view, newp);   /* rename reemplaza */
            int arc = lucas_symlink_add(view, newp, sltgt);
            /* y el origen deja de existir: la clave vieja ocupaba un lugar de la
             * tabla por cada enlace instalado y la llenaba a la mitad de git. */
            if (arc == 0) (void)lucas_symlink_del(view, oldp);
            printf("[abi] rename %s -> %s (session symlink-table move · contained)\n",
                   oldp, newp);
            return arc;
        }
    }
    /* apk-fs · a Tier-2 SSH SESSION (cow_session!=0) does a REAL rename — but it
     * lands in the per-session upper (the source is a session-owned inode the
     * session itself created; rename only re-edges it, base untouched), so the
     * rename stays CONTAINED + operator-invisible while being read-back coherent.
     * This is what makes apk's atomic install (write `.apk.<hash>` / `installed.new`
     * then rename to the final name) actually MATERIALIZE the final paths — without
     * it apk extracts temps that never become real files (apk info empty, no
     * /etc/terminfo).  Falls through to the real-rename path below (which brackets
     * the caller so the backend's session gate sees st->cow_session).
     * Trusted compat (F_0/F_1) takes the same path — git/dpkg finalize via
     * write-tmp-then-rename too. */
    /* Route through the VFS: resolve BOTH paths.  Cross-mount rename is copy-up
     * territory (out of scope for the foundation) → -EXDEV.  A NULL rename op ==
     * read-only mount → -EROFS.  Same-mount sotfs rename preserves the prior
     * hardcoded behavior exactly. */
    const char *osuffix, *nsuffix;
    const vfs_mount_t *om = vfs_resolve(st, oldp, &osuffix);
    const vfs_mount_t *nm = vfs_resolve(st, newp, &nsuffix);
    if (!om || !nm) return -(int64_t)2;        /* -ENOENT */
    if (om != nm) {                            /* cross-mount rename */
        /* Dos rutas del MISMO directorio pueden caer en montajes distintos (un
         * archivo señuelo de /root vive en sotfs; el temporal de `sed -i`, en la
         * ruta de la sesion).  Para el invitado es un rename comun, y un EXDEV ahi
         * no existe en un Linux de verdad.  En una sesion se copia el contenido y
         * se borra el origen, que es lo que haria mv; el resto sigue en EXDEV. */
        if (st->cow_session != 0 && om->ops->unlink) {
            struct lx_stat osb; memset(&osb, 0, sizeof(osb));
            lucas_set_current_caller(st);
            int src_rc = om->ops->stat ? om->ops->stat(om->backend_state, osuffix, &osb) : -38;
            lucas_set_current_caller(NULL);
            int is_reg = src_rc == 0 && (osb.st_mode & 0170000u) == 0100000u;
            if (!is_reg)
                printf("[abi] rename entre montajes · origen no regular (stat rc=%d mode=0%o)\n",
                       src_rc, (unsigned)osb.st_mode);
            if (is_reg) {
                /* Un rename que deja el archivo en un camino de persistencia es la
                 * instalacion (sed -i, o un `mv` del temporal): el aviso es el del
                 * openat, y la marca deja que sotfs cree el directorio padre que la
                 * base tiene y el montaje de escritura todavia no (/root). */
                const bool persist = sotos_path_is_persistence_sensitive(newp);
                if (persist) {
                    st->pending_sotfs_hint |= SOTFS_HINT_FUNCTOR_PERSISTENCE;
                    if (st->tier == 2) lucas_persistence_install_emit(st, newp, "rename");
                } else if (st->tier == 2 && !st->pkg_install && sotos_path_is_foothold(newp)) {
                    lucas_persistence_install_emit(st, newp, "rename");
                }
                int64_t n = session_copy_file(st, oldp, newp);
                if (persist) st->pending_sotfs_hint = 0;
                if (n < 0) printf("[abi] rename entre montajes · copia fallo rc=%lld\n", (long long)n);
                if (n >= 0) {
                    lucas_set_current_caller(st);
                    (void)om->ops->unlink(om->backend_state, osuffix);
                    lucas_set_current_caller(NULL);
                    printf("[abi] rename %s -> %s · entre montajes (%s / %s) · copia %lld B\n",
                           oldp, newp, om->prefix ? om->prefix : "?",
                           nm->prefix ? nm->prefix : "?", (long long)n);
                    return 0;
                }
            }
        }
        printf("[abi] rename %s -> %s · EXDEV (montajes %s / %s)\n", oldp, newp,
               om->prefix ? om->prefix : "?", nm->prefix ? nm->prefix : "?");
        return -(int64_t)LX_EXDEV;
    }
    if (!om->ops->rename) return -(int64_t)LX_EROFS;
    /* inotify · IN_ISDIR va en los tres eventos de un rename de directorio: se mira ANTES, cuando el nombre viejo existe */
    int isdir = 0;
    { extern int lucas_path_stat_mode(lucas_state_t *, const char *, uint32_t *); uint32_t md = 0;
      isdir = lucas_path_stat_mode(st, oldp, &md) == 0 && (md & 0170000u) == 0040000u; }
    lucas_set_current_caller(st);
    int rc = om->ops->rename(om->backend_state, osuffix, nsuffix);
    lucas_set_current_caller(NULL);
    printf("[abi] rename %s -> %s · real rc=%d\n", oldp, newp, rc);
    if (rc == 0) lucas_inotify_renamed(st, oldp, newp, isdir);
    if (rc == 0) session_materialize_sonames(st, newp);
    return (int64_t)rc;
}

int64_t lucas_sys_rename(lucas_state_t *st, uint64_t old_v, uint64_t new_v,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char oldraw[LUCAS_PATH_MAX], newraw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)old_v, oldraw, sizeof(oldraw)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)new_v, newraw, sizeof(newraw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (!oldraw[0] || !newraw[0]) return -(int64_t)LX_ENOENT;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    if (abi_path(st, old_v, oldp, sizeof(oldp)) || abi_path(st, new_v, newp, sizeof(newp)))
        return -(int64_t)LX_EFAULT;
    { int64_t c = rename_check(st, oldraw, newraw, oldp, newp, 0);
      if (c < 0) return c;
      if (c == 1) return 0; }
    return lucas_rename_resolved(st, oldp, newp);
}

/* renameat(olddirfd, old, newdirfd, new) · dir-fd-aware: resolve each name
 * against ITS dirfd (AT_FDCWD/absolute/real-dir-fd).  shutil.rmtree / bdist_wheel
 * move the wheel + rename egg-info→dist-info via renameat(dir_fd,…). */
int64_t lucas_sys_renameat(lucas_state_t *st, uint64_t od, uint64_t old_v,
                           uint64_t nd, uint64_t new_v, uint64_t _a4, uint64_t _a5)
{
    (void)_a4; (void)_a5;
    char oldraw[LUCAS_PATH_MAX], newraw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)old_v, oldraw, sizeof(oldraw)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)new_v, newraw, sizeof(newraw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (!oldraw[0] || !newraw[0]) return -(int64_t)LX_ENOENT;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    int e1 = abi_path_at(st, (int64_t)od, old_v, oldp, sizeof(oldp));
    if (e1) return (int64_t)e1;
    int e2 = abi_path_at(st, (int64_t)nd, new_v, newp, sizeof(newp));
    if (e2) return (int64_t)e2;
    { int64_t c = rename_check(st, oldraw, newraw, oldp, newp, 0);
      if (c < 0) return c;
      if (c == 1) return 0; }
    return lucas_rename_resolved(st, oldp, newp);
}

/* renameat2(olddirfd, oldpath, newdirfd, newpath, flags).
 *
 * The flags were dropped on the floor, so RENAME_NOREPLACE overwrote and
 * RENAME_EXCHANGE moved one way and lost the other side.  RENAME_WHITEOUT needs
 * an overlay this filesystem does not have, and says so with EINVAL rather than
 * pretending. */
int64_t lucas_sys_renameat2(lucas_state_t *st, uint64_t od, uint64_t old_v,
                            uint64_t nd, uint64_t new_v, uint64_t flags, uint64_t _a5)
{
    (void)_a5;
    const unsigned RENAME_NOREPLACE = 0x1, RENAME_EXCHANGE = 0x2;
    unsigned f = (unsigned)flags;
    if (f & ~(RENAME_NOREPLACE | RENAME_EXCHANGE)) return -(int64_t)LX_EINVAL;
    /* Mutually exclusive: replacing nothing and swapping cannot both be meant. */
    if ((f & RENAME_NOREPLACE) && (f & RENAME_EXCHANGE)) return -(int64_t)LX_EINVAL;

    char oldraw[LUCAS_PATH_MAX], newraw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)old_v, oldraw, sizeof(oldraw)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)new_v, newraw, sizeof(newraw)) < 0)
        return -(int64_t)LX_EFAULT;
    if (!oldraw[0] || !newraw[0]) return -(int64_t)LX_ENOENT;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    int e1 = abi_path_at(st, (int64_t)od, old_v, oldp, sizeof(oldp));
    if (e1) return (int64_t)e1;
    int e2 = abi_path_at(st, (int64_t)nd, new_v, newp, sizeof(newp));
    if (e2) return (int64_t)e2;
    { int64_t c = rename_check(st, oldraw, newraw, oldp, newp, f);
      if (c < 0) return c;
      if (c == 1) return 0; }

    if (f & RENAME_EXCHANGE) {
        /* Swap through a temporary name in the new side's directory.  Not
         * atomic — sotfs has no two-edge rewrite — so it is the honest
         * approximation, and the failure mode (a crash mid-swap leaving the
         * temp name) is visible rather than silent. */
        char tmp[LUCAS_PATH_MAX];
        /* S-001 · The temporary name has to fit.  Cut short it is some other name, and at 255 bytes of path it is the new
         * path itself: nothing is then set aside, and the three renames below cannot amount to a swap.  A path that leaves
         * no room for the suffix is refused instead.  (Read, not run: no test here reaches renameat2.) */
        int tk = snprintf(tmp, sizeof(tmp), "%s.sotos-xchg", newp);
        if (tk < 0 || (size_t)tk >= sizeof(tmp)) return -(int64_t)LX_ENAMETOOLONG;
        int64_t r = lucas_rename_resolved(st, newp, tmp);
        if (r < 0) return r;
        r = lucas_rename_resolved(st, oldp, newp);
        if (r < 0) { (void)lucas_rename_resolved(st, tmp, newp); return r; }
        r = lucas_rename_resolved(st, tmp, oldp);
        return r;
    }
    return lucas_rename_resolved(st, oldp, newp);
}

/* chmod que persiste: el grafo de sotfs por camino y, si el archivo no esta ahi,
 * la ruta de la sesion (lo que la sesion crea bajo / fuera de la base, como el
 * temporal de `sed -i` en /root).  Sin la ruta el fchmod se perdia, y el rename
 * de sed dejaba ~/.profile en 0600 (el modo de mkstemp) en vez del original. */
int lucas_chmod_persist(lucas_state_t *st, const char *path, uint32_t mode)
{
    extern int lucas_sotfs_chmod(const lucas_state_t *, const char *p, uint32_t m);
    lucas_set_current_caller(st);
    int rc = lucas_sotfs_chmod(st, path, mode);
    if (rc == -2 && st && st->cow_session != 0)
        rc = lucas_sotfs_route_chmod(st->cow_session, path, mode);
    return rc;
}

int64_t lucas_sys_chmod(lucas_state_t *st, uint64_t path_v, uint64_t mode,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    /* chmod +x on a dropped payload is a strong attacker tell · log loudly. */
    printf("[abi] chmod %s mode=0%o%s\n", path, (unsigned)mode,
           (mode & 0111) ? " [+x EXECUTABLE]" : "");
    /* PERSIST it.  This was accept-only — logged, returned 0, stored nothing —
     * so open() had no mode to enforce and a file chmod'ed to 0466 still
     * opened O_RDWR (gVisor ChmodTest.ChmodFileSucceeds).  A missing path is
     * not an error here: chmod on the read-only persona layers is still a
     * deception no-op, exactly as before.  No room to keep it IS an error:
     * saying yes and forgetting is what the next stat contradicts. */
    { const int rc = lucas_chmod_persist(st, path, (uint32_t)mode);
      return rc == -(int)LX_ENOSPC ? (int64_t)rc : 0; }
}

int64_t lucas_sys_fchmodat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                           uint64_t mode, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    /* dir-fd-aware · GNU tar -xf sets perms on extracted files via
     * fchmodat(dir_fd, name, mode).  Resolve against the dirfd · chmod is
     * accept-only on the sotfs, so success is all tar needs. */
    /* An EMPTY pathname is ENOENT, and that check comes BEFORE the dirfd is
     * validated — `fchmodat(-1, "", ...)` is ENOENT on Linux, not EBADF,
     * because without AT_EMPTY_PATH there is no name to resolve at all and the
     * dirfd is never consulted.  sotOs validated the descriptor first and
     * answered EBADF.  (gVisor: ChmodTest.FchmodatNotDir.) */
    {
        char probe[2] = { 0, 0 };
        if (path_v == 0) return -(int64_t)LX_EFAULT;
        if (lucas_copy_from_client(st, (uintptr_t)path_v, probe, 1) != 0)
            return -(int64_t)LX_EFAULT;
        if (probe[0] == '\0') return -(int64_t)LX_ENOENT;
    }
    char path[LUCAS_PATH_MAX];
    int e = abi_path_at(st, (int64_t)dirfd, path_v, path, sizeof(path));
    if (e) return (int64_t)e;
    printf("[abi] fchmodat %s mode=0%o\n", path, (unsigned)mode);
    { const int rc = lucas_chmod_persist(st, path, (uint32_t)mode);
      return rc == -(int)LX_ENOSPC ? (int64_t)rc : 0; }
}

int64_t lucas_sys_chown(lucas_state_t *st, uint64_t path_v, uint64_t uid,
                        uint64_t gid, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] chown %s uid=%u gid=%u (accepted)\n", path,
           (unsigned)uid, (unsigned)gid);
    lucas_inotify_attrib(st, path);   /* IN_ATTRIB · el aviso sale aunque el dueño no se guarde */
    return 0;
}

int64_t lucas_sys_lchown(lucas_state_t *st, uint64_t path_v, uint64_t uid,
                         uint64_t gid, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    return lucas_sys_chown(st, path_v, uid, gid, _a3, _a4, _a5);
}

int64_t lucas_sys_fchownat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                           uint64_t uid, uint64_t gid, uint64_t _flags, uint64_t _a5)
{
    (void)_flags; (void)_a5;
    /* dir-fd-aware · GNU tar -xf sets owner via fchownat(dir_fd, name, …).
     * Resolve against the dirfd · chown is accept-only on the sotfs. */
    char path[LUCAS_PATH_MAX];
    int e = abi_path_at(st, (int64_t)dirfd, path_v, path, sizeof(path));
    if (e) return (int64_t)e;
    printf("[abi] fchownat %s uid=%u gid=%u (accepted)\n", path,
           (unsigned)uid, (unsigned)gid);
    lucas_inotify_attrib(st, path);
    return 0;
}

/* symlink(target, linkpath) · the core, on a linkpath already resolved against
 * whatever dirfd the caller used. */
static int64_t symlink_core(lucas_state_t *st, const char *tgt, char *lnk)
{
    /* Only writable space (/tmp) accepts a symlink — a link under a read-only
     * honey zone (/etc, /bin, …) is contained exactly like a write there. The
     * link is recorded in the per-session symlink table (NOT followed by open),
     * so readlink/lstat surface it like real Linux without an escape surface. */
    if (strncmp(lnk, "/tmp/", 5) != 0 && strcmp(lnk, "/tmp") != 0) {
        /* apk-network-install · a Tier-2 SSH session (cow_session != 0) installing
         * real packages creates symlinks OUTSIDE /tmp — the soname links
         * (/usr/lib/libncursesw.so.6 → libncursesw.so.6.4) and applet aliases
         * (/usr/bin/rnano → nano).  Record them in the per-session symlink table
         * (contained, reaped, surfaced by readlink/lstat, NOT open-followed → no
         * escape) rather than the deception EACCES.  apk creates the symlink at a
         * `.apk.<hash>` temp then renames it to the final name; lucas_sys_rename
         * moves the table entry so the temp-then-rename install completes (RC=0).
         * Lazy by design — works for forward-reference links (the soname symlink
         * extracted before its target).  A sessionless isolated caller keeps the
         * deception EACCES (no per-session table to contain it). */
        if (st->cow_session != 0) {
            int frc = lucas_symlink_add(st->cow_session, lnk, tgt);
            printf("[abi] symlink %s -> %s (recorded · session=%u · contained)\n",
                   lnk, tgt, (unsigned)st->cow_session);
            if (frc == 0) lucas_inotify_created(st, lnk);
            return frc;
        }
        printf("[abi] symlink %s -> %s (contained · read-only zone · EACCES)\n", lnk, tgt);
        return -(int64_t)LX_EACCES;
    }
    /* Tier 2 sin sesion · la misma negativa que create, rename y link. */
    if (st->functor && st->functor->is_isolated && st->cow_session == 0) {
        printf("[abi] symlink %s -> %s (denied · F_2 sessionless)\n", lnk, tgt);
        return -(int64_t)LX_EACCES;
    }
#ifndef MUT_SYMLINK_TRUTH
    const uint32_t view = lucas_file_view(st);
#else
    const uint32_t view = st->cow_session;
#endif
    int rc = lucas_symlink_add(view, lnk, tgt);
    printf("[abi] symlink %s -> %s (recorded · view=%08x · contained)\n", lnk, tgt, view);
    if (rc == 0) lucas_inotify_created(st, lnk);   /* IN_CREATE en el directorio */
    return rc;
}

/* The checks Linux makes before it creates a link, in its order:
 *   · an empty target is ENOENT;
 *   · ANYTHING already at linkpath is EEXIST — file, directory or another link,
 *     and no, O_EXCL-style replacement is not a thing symlink(2) offers;
 *   · a missing parent directory is ENOENT.
 * The target itself is never resolved: a dangling link is perfectly legal, and
 * the target is stored verbatim so readlink returns it literally (resolving it
 * here would mangle a relative target like "../foo"). */
static int64_t symlink_check_and_create(lucas_state_t *st, const char *tgt,
                                        const char *rawlink, char *lnk,
                                        size_t lnkcap)
{
    if (tgt[0] == '\0') return -(int64_t)LX_ENOENT;
    if (rawlink[0] == '\0') return -(int64_t)LX_ENOENT;

    if (lucas_symlink_get(lucas_file_view(st), lnk) != NULL) return -(int64_t)LX_EEXIST;
    {
        /* El PERMISO DEL PADRE se mira antes que la existencia del nombre.
         * Al reves, un directorio sin permiso contesta EEXIST y con eso le
         * dice al llamador que el nombre esta ocupado — informacion que el
         * modo del directorio le esta negando.  Mismo orden que rename.
         * (gVisor: SymlinkTest.SymlinkAtDegradedPermissions espera EACCES
         *  sobre un directorio en modo 0 donde el nombre SI existe.) */
        char parent[LUCAS_PATH_MAX];
        {
            snprintf(parent, sizeof(parent), "%s", lnk);
            char *sl = strrchr(parent, '/');
            if (sl && sl != parent) {
                *sl = '\0';
                extern int lucas_dir_permission(lucas_state_t *, const char *, unsigned);
                int pr0 = lucas_dir_permission(st, parent, 2 | 1);
                if (pr0 < 0) return (int64_t)pr0;
            }
        }
        const char *suffix = NULL;
        const vfs_mount_t *m = vfs_resolve(st, lnk, &suffix);
        if (m && m->ops->stat) {
            struct lx_stat sb;
            memset(&sb, 0, sizeof(sb));
            if (m->ops->stat(m->backend_state, suffix, &sb) >= 0)
                return -(int64_t)LX_EEXIST;
        }
        /* The parent has to exist and be a directory. */
        snprintf(parent, sizeof(parent), "%s", lnk);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            const char *psuffix = NULL;
            const vfs_mount_t *pm = vfs_resolve(st, parent, &psuffix);
            if (!pm || !pm->ops->stat) return -(int64_t)LX_ENOENT;
            struct lx_stat psb;
            memset(&psb, 0, sizeof(psb));
            if (pm->ops->stat(pm->backend_state, psuffix, &psb) < 0)
                return -(int64_t)LX_ENOENT;
            if ((psb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int64_t)LX_ENOTDIR;
            /* Creating a name needs write+search on the directory that will
             * hold it — the check Linux makes, and the one a test drops
             * CAP_DAC_OVERRIDE to observe. */
            extern int lucas_dir_permission(lucas_state_t *, const char *, unsigned);
            int pr = lucas_dir_permission(st, parent, 2 /*W_OK*/ | 1 /*X_OK*/);
            if (pr < 0) return (int64_t)pr;
        }
    }
    (void)lnkcap;
    return symlink_core(st, tgt, lnk);
}

int64_t lucas_sys_symlink(lucas_state_t *st, uint64_t target_v, uint64_t link_v,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char tgt[LUCAS_PATH_MAX], rawlink[LUCAS_PATH_MAX], lnk[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)target_v, tgt, sizeof(tgt)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)link_v, rawlink, sizeof(rawlink)) < 0)
        return -(int64_t)LX_EFAULT;
    lucas_resolve_path(st, rawlink, lnk, sizeof(lnk));
    return symlink_check_and_create(st, tgt, rawlink, lnk, sizeof(lnk));
}

/* symlinkat(target, newdirfd, linkpath) · the dirfd used to be ignored, so a
 * relative linkpath always landed in the cwd. */
int64_t lucas_sys_symlinkat(lucas_state_t *st, uint64_t target_v, uint64_t newdirfd,
                            uint64_t link_v, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    char tgt[LUCAS_PATH_MAX], rawlink[LUCAS_PATH_MAX], lnk[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)target_v, tgt, sizeof(tgt)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)link_v, rawlink, sizeof(rawlink)) < 0)
        return -(int64_t)LX_EFAULT;
    if (rawlink[0] == '\0') return -(int64_t)LX_ENOENT;
    int64_t r = u7_resolve_at(st, (int64_t)(int32_t)newdirfd, rawlink, lnk, sizeof(lnk));
    if (r < 0) return r;
    return symlink_check_and_create(st, tgt, rawlink, lnk, sizeof(lnk));
}

int64_t lucas_sys_link(lucas_state_t *st, uint64_t old_v, uint64_t new_v,
                       uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char oldraw[LUCAS_PATH_MAX], newraw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)old_v, oldraw, sizeof(oldraw)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)new_v, newraw, sizeof(newraw)) < 0)
        return -(int64_t)LX_EFAULT;
    /* An empty name is ENOENT, and so is a trailing slash on either side: the
     * slash asserts "this is a directory", and a hard link never is.  Both have
     * to be caught on the RAW string — path normalisation drops the slash, and
     * then "newname/" would look like a perfectly good request. */
    if (oldraw[0] == '\0' || newraw[0] == '\0') return -(int64_t)LX_ENOENT;
    { size_t nl = strlen(newraw);
      if (nl > 1 && newraw[nl - 1] == '/') return -(int64_t)LX_ENOENT; }
    { size_t ol = strlen(oldraw);
      if (ol > 1 && oldraw[ol - 1] == '/') return -(int64_t)LX_ENOENT; }
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    lucas_resolve_path(st, oldraw, oldp, sizeof(oldp));
    lucas_resolve_path(st, newraw, newp, sizeof(newp));
    return lucas_link_paths_ex(st, oldp, newp, /*follow_old_final=*/0);
}

/* The shared core of link(2) and linkat(2), on already-resolved absolute paths.
 * Split out so linkat can resolve its two dirfds first. */
int64_t lucas_link_paths_ex(lucas_state_t *st, const char *oldp_in,
                            const char *newp_in, int follow_old_final)
{
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    snprintf(oldp, sizeof(oldp), "%s", oldp_in);
    snprintf(newp, sizeof(newp), "%s", newp_in);
    /* link(2) does NOT follow a symlink at the end of oldpath — it links the
     * link itself — and linkat only does when AT_SYMLINK_FOLLOW says so.  The
     * new name is never followed: it is the name being created.  Intermediate
     * components are followed on both sides, as always. */
    { int frc = lucas_follow_symlinks(st, oldp, sizeof(oldp), follow_old_final);
      if (frc < 0) return (int64_t)frc;
      frc = lucas_follow_symlinks(st, newp, sizeof(newp), /*follow_final=*/0);
      if (frc < 0) return (int64_t)frc; }
    /* Hard-linking a SYMLINK gives a second name for the link itself, not for
     * its target — which is the whole point of link(2) not following.  The
     * symlink table has no inodes to add an edge to, so the second name is a
     * second entry carrying the same target: two names, one target, and
     * removing either leaves the other working, which is the behaviour that
     * matters.  (Returning EPERM here, which is what I wrote first, fails
     * LinkTest.LinkDoesNotFollowSymlinks outright — Linux succeeds.) */
    if (lucas_path_is_symlink(st, newp)) return -(int64_t)LX_EEXIST;
    if (!follow_old_final) {
        const char *tgt = lucas_symlink_get(lucas_file_view(st), oldp);
        if (tgt) {
            int64_t arc = symlink_core(st, tgt, newp);
            printf("[abi] link %s -> %s (symlink · second name for the same target)\n",
                   newp, oldp);
            return arc;
        }
    }

    /* Linux resolves oldpath first, so "the source is not there" is ENOENT and
     * never EXDEV — the copy fallback below would otherwise answer "different
     * device" about a file that does not exist, and invite the caller to copy
     * it.  Same for a missing parent directory on the new side. */
    {
        const char *osfx = NULL;
        const vfs_mount_t *om0 = vfs_resolve(st, oldp, &osfx);
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (!om0 || !om0->ops->stat ||
            om0->ops->stat(om0->backend_state, osfx, &sb) < 0)
            return -(int64_t)LX_ENOENT;
        if ((sb.st_mode & LX_S_IFMT) == LX_S_IFDIR) return -(int64_t)LX_EPERM;

        char parent[LUCAS_PATH_MAX];
        snprintf(parent, sizeof(parent), "%s", newp);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            const char *psfx = NULL;
            const vfs_mount_t *pm = vfs_resolve(st, parent, &psfx);
            struct lx_stat psb;
            memset(&psb, 0, sizeof(psb));
            if (!pm || !pm->ops->stat ||
                pm->ops->stat(pm->backend_state, psfx, &psb) < 0)
                return -(int64_t)LX_ENOENT;
            if ((psb.st_mode & LX_S_IFMT) != LX_S_IFDIR) return -(int64_t)LX_ENOTDIR;
        }
    }
    /* Tier 2 sin sesion · la misma negativa que rename. */
    if (st->functor && st->functor->is_isolated && st->cow_session == 0) {
        printf("[abi] link %s -> %s (denied · F_2 sessionless)\n", newp, oldp);
        return -(int64_t)LX_EACCES;
    }
    /* apk-fs · a Tier-2 SSH session (cow_session!=0) emulates the hardlink via a
     * real COPY into the per-session upper (contained, base untouched).  apk
     * hardlinks duplicate package files (e.g. terminfo vt220→vt200) then renames
     * the link to the final name; without a real link the rename finds no source
     * (-ENOENT · "failed to rename ... to vt220").  Falls through to the same-mount
     * copy-emulation below (already caller-bracketed). */
    /* Trusted compat (F_0/F_1): the sotfs graph has no hardlink op.  git +
     * fontconfig fall back to copy when link() returns -EXDEV, but dpkg does
     * NOT for its atomic status update (link status → status-old backup, then
     * rename status-new → status) — it treats EXDEV as fatal ("error creating
     * new backup file '/var/lib/dpkg/status-old': Invalid cross-device link").
     * When BOTH paths live in the SAME writable mount, emulate the hardlink with
     * a real COPY of old→new (a backup copy is what the caller wants).  Cross-
     * mount or a non-openable source keeps the prior -EXDEV. */
    const char *osuffix, *nsuffix;
    const vfs_mount_t *om = vfs_resolve(st, oldp, &osuffix);
    const vfs_mount_t *nm = vfs_resolve(st, newp, &nsuffix);

    /* The graph has a hardlink op now (sotfs_rewrite_link): a second naming edge
     * onto the same inode, which is what link(2) means.  When both paths are
     * served by the sotfs graph its answer is the whole answer, errors included
     * — falling back to the copy emulation on ENOENT would turn "no such
     * directory" into EXDEV and invite the caller to copy a file that is not
     * there.  Any other mount has no graph to add an edge to, so the copy
     * emulation below still stands for those. */
    {
        extern const vfs_ops_t *lucas_sotfs_ops(void);
        const vfs_ops_t *graph_ops = lucas_sotfs_ops();
        if (om && nm && om == nm && om->ops == graph_ops) {
            extern int lucas_sotfs_link(const char *oldpath, const char *newpath);
            lucas_set_current_caller(st);
            int lrc = lucas_sotfs_link(oldp, newp);
            lucas_set_current_caller(NULL);
            if (lrc == 0) printf("[abi] link %s -> %s (graph hardlink)\n", newp, oldp);
            if (lrc == 0) lucas_inotify_created(st, newp);   /* IN_CREATE */
            return (int64_t)lrc;
        }
    }

    if (om && nm && om == nm && om->ops->open && om->ops->read &&
        om->ops->write && om->ops->close) {
        void *hsrc = NULL, *hdst = NULL;
        lucas_set_current_caller(st);
        int ro = om->ops->open(om->backend_state, osuffix, 0 /*O_RDONLY*/, 0, &hsrc);
        if (ro != 0 || !hsrc) {
            lucas_set_current_caller(NULL);
            printf("[abi] link %s -> %s · src open rc=%d → -EXDEV\n", newp, oldp, ro);
            return -(int64_t)LX_EXDEV;
        }
        int wo = om->ops->open(om->backend_state, nsuffix,
                               0x40 | 0x1 | 0x200 /*O_CREAT|O_WRONLY|O_TRUNC*/, 0644, &hdst);
        if (wo != 0 || !hdst) {
            om->ops->close(om->backend_state, hsrc);
            lucas_set_current_caller(NULL);
            printf("[abi] link %s -> %s · dst open rc=%d → -EXDEV\n", newp, oldp, wo);
            return -(int64_t)LX_EXDEV;
        }
        static uint8_t lbuf[4096];
        int64_t off = 0, total = 0;
        for (;;) {
            int64_t r = om->ops->read(om->backend_state, hsrc, lbuf, sizeof(lbuf), off);
            if (r <= 0) break;
            int64_t w = om->ops->write(om->backend_state, hdst, lbuf, (size_t)r, off);
            if (w < 0) { total = w; break; }
            off += r; total += r;
        }
        om->ops->close(om->backend_state, hsrc);
        om->ops->close(om->backend_state, hdst);
        lucas_set_current_caller(NULL);
        printf("[abi] link %s -> %s · same-mount COPY %lld bytes (hardlink emulated)\n",
               newp, oldp, (long long)total);
        if (total >= 0) lucas_inotify_created(st, newp);
        if (total >= 0) lucas_testify_changed(newp);
        return total < 0 ? total : 0;
    }
    printf("[abi] link %s -> %s · -EXDEV → caller copies\n", newp, oldp);
    return -(int64_t)LX_EXDEV;
}

/* linkat(olddirfd, oldpath, newdirfd, newpath, flags).
 *
 * The dirfds used to be dropped on the floor, so every relative form resolved
 * against the cwd and an O_PATH directory fd was as good as ignored.  Flags are
 * checked too: an unknown bit is EINVAL, which is how a caller probes whether
 * AT_EMPTY_PATH is available at all. */
int64_t lucas_sys_linkat(lucas_state_t *st, uint64_t olddirfd, uint64_t old_v,
                         uint64_t newdirfd, uint64_t new_v, uint64_t flags,
                         uint64_t _a5)
{
    (void)_a5;
    const unsigned known = 0x400u /* AT_SYMLINK_FOLLOW */
                         | 0x1000u /* AT_EMPTY_PATH */;
    if ((unsigned)flags & ~known) return -(int64_t)LX_EINVAL;

    char oldraw[LUCAS_PATH_MAX], newraw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)old_v, oldraw, sizeof(oldraw)) < 0 ||
        lucas_copy_cstr_from_client(st, (uintptr_t)new_v, newraw, sizeof(newraw)) < 0)
        return -(int64_t)LX_EFAULT;
    /* AT_EMPTY_PATH links the fd itself; without it an empty oldpath is ENOENT
     * (LinkTest.OldnameIsEmpty). */
    if (oldraw[0] == '\0' && !((unsigned)flags & 0x1000u)) return -(int64_t)LX_ENOENT;
    if (newraw[0] == '\0') return -(int64_t)LX_ENOENT;

    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    int64_t r = u7_resolve_at(st, (int64_t)(int32_t)olddirfd, oldraw, oldp, sizeof(oldp));
    if (r < 0) return r;
    r = u7_resolve_at(st, (int64_t)(int32_t)newdirfd, newraw, newp, sizeof(newp));
    if (r < 0) return r;
    return lucas_link_paths_ex(st, oldp, newp,
                               /*follow_old_final=*/((unsigned)flags & 0x400u) != 0);
}

int64_t lucas_sys_truncate(lucas_state_t *st, uint64_t path_v, uint64_t length,
                           uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    /* Was accept-only: it logged and returned 0 for ANYTHING, so truncating a
     * path that does not exist, a directory, or a file the caller may not write
     * all reported success.  One stub, three wrong answers — and the first of
     * them ("/foo/bar" succeeds) is the kind a program uses to decide a file is
     * there.  Resolve first and give Linux's errno for each refusal.
     * (gVisor: TruncateTest.Truncate{NonExist,Dir,NonWriteable}.) */
    /* RLIMIT_FSIZE · ver el mismo chequeo en ftruncate.  Va DESPUES de resolver
     * el camino en Linux, pero antes de tocar nada; aca el orden observable es
     * el mismo porque el test trunca un archivo que existe. */
    if (lucas_fsize_would_exceed(st, (uint64_t)length)) {
        extern void lucas_signals_queue_pending(lucas_state_t *, int);
        printf("[truncate] pid=%d length=%lu > RLIMIT_FSIZE %lu · EFBIG + SIGXFSZ\n",
               st->synthetic_pid, (unsigned long)length,
               (unsigned long)st->rlim_fsize_cur);
        lucas_signals_queue_pending(st, 25 /*SIGXFSZ*/);
        return -(int64_t)LX_EFBIG;
    }
    {
        const char *suffix = NULL;
        const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
        if (!m || !m->ops->stat) return -(int64_t)LX_ENOENT;
        struct lx_stat sb;
        memset(&sb, 0, sizeof(sb));
        if (m->ops->stat(m->backend_state, suffix, &sb) < 0)
            return -(int64_t)LX_ENOENT;
        if ((sb.st_mode & LX_S_IFMT) == LX_S_IFDIR)
            return -(int64_t)LX_EISDIR;
        /* Write permission, with CAP_DAC_OVERRIDE bypassing exactly as it does
         * on open() — so a uid-0 guest that has not dropped it is unaffected. */
        if (st->caps_init &&
            !(st->cap_effective & (1ULL << 1 /* CAP_DAC_OVERRIDE */)) &&
            !(sb.st_mode & 0200)) {
            printf("[abi] truncate %s mode=0%o · not writable → EACCES\n",
                   path, (unsigned)(sb.st_mode & 07777));
            return -(int64_t)LX_EACCES;
        }
    }
    /* And then actually do it.  The backend has a real truncate now, so the
     * previous "accepted, contained" — which reported success and changed
     * nothing — would leave a caller reading back the content it had just
     * discarded.  Containment is unchanged: op_truncate routes a Tier-2 session
     * into its own overlay and never touches the base graph. */
    {
        const char *suffix = NULL;
        const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
        if (m && m->ops->open && m->ops->truncate && m->ops->close) {
            void *h = NULL;
            lucas_set_current_caller(st);
            int ro = m->ops->open(m->backend_state, suffix, 1 /*O_WRONLY*/, 0, &h);
            int trc = 0;
            if (ro == 0 && h) {
                trc = m->ops->truncate(m->backend_state, h, (int64_t)length);
                m->ops->close(m->backend_state, h);
            }
            lucas_set_current_caller(NULL);
            printf("[abi] truncate %s len=%lu rc=%d\n",
                   path, (unsigned long)length, trc);
            if (trc == 0) lucas_inotify_modified(st, path);
            if (ro == 0 && trc == 0) lucas_testify_truncate(st, path, length);
            return (trc < 0) ? (int64_t)trc : 0;
        }
    }
    printf("[abi] truncate %s len=%lu (no backend truncate · accepted)\n",
           path, (unsigned long)length);
    return 0;
}

/* utime/utimes/futimesat · timestamps · accept silently (same as utimensat). */
int64_t lucas_sys_utimes(lucas_state_t *st, uint64_t path_v, uint64_t _times,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_times; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] utimes %s (accepted)\n", path);
    lucas_inotify_attrib(st, path);   /* IN_ATTRIB */
    return 0;
}

int64_t lucas_sys_utime(lucas_state_t *st, uint64_t path_v, uint64_t times,
                        uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    return lucas_sys_utimes(st, path_v, times, a2, a3, a4, a5);
}

int64_t lucas_sys_futimesat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                            uint64_t times, uint64_t a3, uint64_t a4, uint64_t a5)
{
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_utimes(st, path_v, times, a3, a4, a5, 0);
}

/* faccessat(dirfd, path, mode) · the real three-argument syscall.  It used to
 * reject every dirfd but AT_FDCWD with EBADF and drop the mode on the floor;
 * the check itself lives in handlers_fs.c next to access(2). */
int64_t lucas_sys_faccessat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                            uint64_t mode, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_sys_faccessat_core(lucas_state_t *, uint64_t, uint64_t, uint64_t);
    return lucas_sys_faccessat_core(st, dirfd, path_v, mode);
}

/* ==========================================================================
 * Tier 2 · modern-binary compatibility (no clean libc fallback → must work).
 * statx/waitid/recvmmsg/timerfd/signalfd/inotify deliberately stay ENOSYS:
 * libc falls back (fstatat/wait4/recvmsg) and an inert timerfd/inotify fd
 * would risk hanging a poll loop — a clean error is safer + still plausible.
 * ========================================================================== */

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                  void *buf, size_t n);
extern int64_t lucas_sys_clone(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                               uint64_t, uint64_t, uint64_t);

/* prctl · most ops are advisory; succeed.  A few GETs return a plausible value
 * so a program that branches on them behaves like it's on a normal box. */
#define LX_PR_SET_DUMPABLE       4
#define LX_PR_GET_DUMPABLE       3
#define LX_PR_SET_NAME           15
#define LX_PR_GET_NAME           16
#define LX_PR_CAPBSET_READ       23
#define LX_PR_GET_NO_NEW_PRIVS   39
int64_t lucas_sys_prctl(lucas_state_t *st, uint64_t option, uint64_t a2,
                        uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    (void)st; (void)a3; (void)a4; (void)a5; (void)a6;
    switch ((int)option) {
        case LX_PR_GET_DUMPABLE:     return 1;   /* normal process is dumpable */
        case LX_PR_GET_NO_NEW_PRIVS: return 0;
        case LX_PR_CAPBSET_READ:     return 1;   /* root · cap present */
        case LX_PR_SET_NAME:
            printf("[abi] prctl(PR_SET_NAME) (accepted)\n");
            return 0;
        default:
            (void)a2;
            return 0;                 /* SET_DUMPABLE / NO_NEW_PRIVS / ... succeed */
    }
}

/* clone3(struct clone_args *, size) · translate to the clone() path so modern
 * glibc/musl thread + process creation works.  clone_args layout (uapi):
 *   0:flags 8:pidfd 16:child_tid 24:parent_tid 32:exit_signal 40:stack
 *   48:stack_size 56:tls ...  Note clone3 passes the stack BASE+size; clone
 *   wants the stack TOP, so newsp = stack + stack_size. */
int64_t lucas_sys_clone3(lucas_state_t *st, uint64_t args_v, uint64_t size,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    uint64_t a[8] = {0};
    size_t n = (size < sizeof(a)) ? (size_t)size : sizeof(a);
    if (lucas_copy_from_client(st, (uintptr_t)args_v, a, n) != 0)
        return -(int64_t)LX_EFAULT;
    uint64_t flags  = a[0];
    uint64_t ctid   = a[2];
    uint64_t ptid   = a[3];
    uint64_t stack  = a[5];
    uint64_t ssize  = a[6];
    uint64_t tls    = a[7];
    uint64_t newsp  = stack ? (stack + ssize) : 0;
    printf("[abi] clone3 flags=0x%lx → clone\n", (unsigned long)flags);
    return lucas_sys_clone(st, flags, newsp, ptid, ctid, tls, 0);
}

/* Privilege ops · root would succeed · accept (contained: no real uid change). */
int64_t lucas_sys_setresuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    printf("[abi] setresuid r=%d e=%d s=%d (accepted)\n", (int)r, (int)e, (int)s);
    lucas_capture_cred(st, LX_SYS_setresuid);
    return 0;
}
int64_t lucas_sys_setresgid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;
    printf("[abi] setresgid r=%d e=%d s=%d (accepted)\n", (int)r, (int)e, (int)s);
    lucas_capture_cred(st, LX_SYS_setresgid);
    return 0;
}
int64_t lucas_sys_setreuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi] setreuid r=%d e=%d (accepted)\n", (int)r, (int)e);
    lucas_capture_cred(st, LX_SYS_setreuid);
    return 0;
}
int64_t lucas_sys_setregid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi] setregid r=%d e=%d (accepted)\n", (int)r, (int)e);
    lucas_capture_cred(st, LX_SYS_setregid);
    return 0;
}
int64_t lucas_sys_setfsuid(lucas_state_t *st, uint64_t u, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi] setfsuid uid=%d (accepted)\n", (int)u);
    lucas_capture_cred(st, LX_SYS_setfsuid);
    return 0;   /* prev fsuid (root) */
}
int64_t lucas_sys_setfsgid(lucas_state_t *st, uint64_t g, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi] setfsgid gid=%d (accepted)\n", (int)g);
    lucas_capture_cred(st, LX_SYS_setfsgid);
    return 0;
}
int64_t lucas_sys_setgroups(lucas_state_t *st, uint64_t n, uint64_t list, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)list; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi] setgroups n=%d (accepted)\n", (int)n);
    lucas_capture_cred(st, LX_SYS_setgroups);
    return 0;
}

/* getresuid/getresgid · write {root,root,root} into the three out pointers. */
int64_t lucas_sys_getresuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    uint32_t zero = 0;
    if (r) lucas_copy_to_client(st, (uintptr_t)r, &zero, sizeof(zero));
    if (e) lucas_copy_to_client(st, (uintptr_t)e, &zero, sizeof(zero));
    if (s) lucas_copy_to_client(st, (uintptr_t)s, &zero, sizeof(zero));
    return 0;
}
int64_t lucas_sys_getresgid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ return lucas_sys_getresuid(st, r, e, s, a3, a4, a5); }

/* membarrier(cmd,flags) · QUERY(0) returns 0 (no commands → caller uses its
 * fallback barrier); other cmds succeed. */
int64_t lucas_sys_membarrier(lucas_state_t *st, uint64_t cmd, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)cmd;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* flock(fd,op) · advisory lock · succeed. */
int64_t lucas_sys_flock(lucas_state_t *st, uint64_t fd, uint64_t op, uint64_t a2,
                        uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)fd;(void)op;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* ==========================================================================
 * Tier 3 · capture juicy attacker behavior.  These are the syscalls an
 * intruder uses to install a rootkit, escape, or tamper with the host.  We
 * LOG them loudly ([abi-capture] · deception intelligence) and return what a
 * real (contained / unprivileged-for-this-op) Linux returns — usually EPERM —
 * so the attacker sees a believable failure while we record the attempt.
 * ========================================================================== */

/* Kernel-module loading · the classic rootkit vector. */
/* ────────────────────────────────────────────────────────────────────
 * Kernel-surface capture · tell someone.
 *
 * The [abi-capture] handlers below have logged and denied module loads,
 * mounts, chroots, ptrace, bpf, keyctl and host reboots since long before
 * this function existed.  What none of them did was RAISE anything: a grep
 * for ANOMALY_EV / sotguard_emit across this file returned zero.  The line
 * went to the operator console and stopped there, so the correlation engine,
 * the per-pid suspicion score and the tier machinery never learned that the
 * guest had reached for the kernel.
 *
 * Note this is emitted from the handler, not from the pledge gate.  Gating
 * these by pledge instead would be a downgrade: the dispatch gate intercepts
 * BEFORE the handler and returns synthetic success (0), which would discard
 * the detail in the log line above and answer "your rootkit loaded" instead
 * of the believable -EPERM these return.  The capture handlers are the better
 * mechanism; they were only missing the signal.
 *
 * ANOMALY_EV_PRIVOP_ATTEMPT carries ANOMALY_T2_THRESHOLD weight, the same as
 * the other single-event escalators, because no legitimate workload in a
 * honeypot loads a module, mounts a filesystem or reboots the host.  That is
 * the CONTRIBUTION, not the resulting tier: the score is cumulative per
 * synthetic_pid, so what a given event promotes to depends on that pid's
 * history.  Verified on a headless boot — the probe's first init_module took
 * pid 1 from Tier 0 to Tier 1, and all seven calls reached the monitor as
 * kind=19(privop-attempt) with the syscall number in arg.
 * ──────────────────────────────────────────────────────────────────── */
void lucas_capture_privop(lucas_state_t *st, unsigned int sysno)
{
    if (!st) return;
    int target = anomaly_forward_sync(st, ANOMALY_EV_PRIVOP_ATTEMPT, (uint64_t)sysno);
    if (target > 0) anomaly_apply_reply_tier(st, target);
    /* Additive · the IPC above stays the load-bearing path; this feeds the
     * correlation ring.  Lossy by design, best effort. */
    {
        static uint64_t sg_privop_seq;
        sotguard_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid       = (uint32_t)st->synthetic_pid;
        ev.type      = SG_EV_PRIVOP_ATTEMPT;
        ev.timestamp = ++sg_privop_seq;
        ev.detail.fault.syscall_nr = sysno;
        (void)sotguard_emit(&ev);
    }
}

/* Credential-change capture · same shape as abi_capture_privop above, a
 * different event kind and a much lower weight.
 *
 * The nine handlers below accept every credential change and return 0, which is
 * what busybox expects and what keeps the deception intact.  What they did not
 * do was record it: eight of the nine did not even print, none raised anything,
 * and every one of them threw away the uid or gid that was requested.  So the
 * most common step of a privilege-escalation attempt left no trace at all.
 *
 * Non-static because setuid and setgid live in handlers_proc.c. */
void lucas_capture_cred(lucas_state_t *st, unsigned int sysno)
{
    if (!st) return;
    int target = anomaly_forward_sync(st, ANOMALY_EV_CRED_CHANGE, (uint64_t)sysno);
    if (target > 0) anomaly_apply_reply_tier(st, target);
    {
        static uint64_t sg_cred_seq;
        sotguard_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid       = (uint32_t)st->synthetic_pid;
        ev.type      = SG_EV_CRED_CHANGE;
        ev.timestamp = ++sg_cred_seq;
        ev.detail.fault.syscall_nr = sysno;
        (void)sotguard_emit(&ev);
    }
}

int64_t lucas_sys_init_module(lucas_state_t *st, uint64_t _img, uint64_t len,
                              uint64_t _param, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)_img; (void)_param; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] init_module len=%lu · ROOTKIT-LOAD attempt · -EPERM\n",
           (unsigned long)len);
    lucas_capture_privop(st, LX_SYS_init_module);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_finit_module(lucas_state_t *st, uint64_t fd, uint64_t _param,
                               uint64_t flags, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)_param; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] finit_module fd=%d flags=0x%lx · ROOTKIT-LOAD attempt · -EPERM\n",
           (int)fd, (unsigned long)flags);
    lucas_capture_privop(st, LX_SYS_finit_module);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_delete_module(lucas_state_t *st, uint64_t name_v, uint64_t flags,
                                uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)flags; (void)a2; (void)a3; (void)a4; (void)a5;
    char name[64];
    abi_str(st, name_v, name, sizeof(name));   /* a module name, not a path */
    printf("[abi-capture] delete_module '%s' · -EPERM\n", name);
    lucas_capture_privop(st, LX_SYS_delete_module);
    return -(int64_t)LX_EPERM;
}

/* Filesystem escape / remount. */
int64_t lucas_sys_mount(lucas_state_t *st, uint64_t _src, uint64_t tgt_v,
                        uint64_t fstype_v, uint64_t flags, uint64_t _data, uint64_t a5)
{
    (void)_src; (void)_data; (void)a5;
    char tgt[LUCAS_PATH_MAX], fstype[32];
    abi_path(st, tgt_v, tgt, sizeof(tgt));
    abi_str(st, fstype_v, fstype, sizeof(fstype));   /* a fs TYPE, not a path */
    printf("[abi-capture] mount type=%s target=%s flags=0x%lx · -EPERM\n",
           fstype, tgt, (unsigned long)flags);
    lucas_capture_privop(st, LX_SYS_mount);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_umount2(lucas_state_t *st, uint64_t tgt_v, uint64_t flags,
                          uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)flags; (void)a2; (void)a3; (void)a4; (void)a5;
    char tgt[LUCAS_PATH_MAX];
    abi_path(st, tgt_v, tgt, sizeof(tgt));
    printf("[abi-capture] umount2 %s · -EPERM\n", tgt);
    lucas_capture_privop(st, LX_SYS_umount2);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_chroot(lucas_state_t *st, uint64_t path_v, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    char path[LUCAS_PATH_MAX];
    abi_path(st, path_v, path, sizeof(path));
    printf("[abi-capture] chroot %s · -EPERM\n", path);
    lucas_capture_privop(st, LX_SYS_chroot);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_pivot_root(lucas_state_t *st, uint64_t newr, uint64_t oldr,
                             uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)newr; (void)oldr; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] pivot_root · CONTAINER-ESCAPE attempt · -EPERM\n");
    lucas_capture_privop(st, LX_SYS_pivot_root);
    return -(int64_t)LX_EPERM;
}

/* Extended attributes · capabilities / immutable-flag tampering.  Accept SETs
 * (so `setcap`/`chattr`-style tools "work"), report no data on GETs. */
int64_t lucas_sys_setxattr(lucas_state_t *st, uint64_t path_v, uint64_t name_v,
                           uint64_t _val, uint64_t size, uint64_t flags, uint64_t a5)
{
    (void)_val; (void)flags; (void)a5;
    char path[LUCAS_PATH_MAX], name[64];
    abi_path(st, path_v, path, sizeof(path));
    abi_str(st, name_v, name, sizeof(name));   /* an xattr NAME, not a path */
    printf("[abi-capture] setxattr %s name=%s size=%lu (accepted)\n",
           path, name, (unsigned long)size);
    return 0;
}
int64_t lucas_sys_lsetxattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t v,
                            uint64_t s, uint64_t f, uint64_t a5)
{ return lucas_sys_setxattr(st, p, n, v, s, f, a5); }
int64_t lucas_sys_fsetxattr(lucas_state_t *st, uint64_t fd, uint64_t name_v, uint64_t _v,
                            uint64_t size, uint64_t f, uint64_t a5)
{
    (void)_v; (void)f; (void)a5;
    char name[64]; abi_str(st, name_v, name, sizeof(name));   /* an xattr NAME, not a path */
    printf("[abi-capture] fsetxattr fd=%d name=%s size=%lu (accepted)\n",
           (int)fd, name, (unsigned long)size);
    return 0;
}
/* The xattr trio answered for any path at all, including ones that do not
 * exist -- getxattr said "no such attribute" where Linux says "no such file".
 * sotFS still stores no xattrs; only the errno for an absent path changes. */
extern int64_t lucas_path_exists(lucas_state_t *st, uint64_t path_vaddr);

int64_t lucas_sys_getxattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t v,
                           uint64_t s, uint64_t a4, uint64_t a5)
{ (void)n;(void)v;(void)s;(void)a4;(void)a5;
  int64_t ex = lucas_path_exists(st, p); if (ex < 0) return ex;
  return -(int64_t)LX_ENODATA; }
int64_t lucas_sys_listxattr(lucas_state_t *st, uint64_t p, uint64_t l, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)l;(void)s;(void)a3;(void)a4;(void)a5;
  int64_t ex = lucas_path_exists(st, p); if (ex < 0) return ex;
  return 0; /* no xattrs */ }
int64_t lucas_sys_removexattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)n;(void)a2;(void)a3;(void)a4;(void)a5;
  int64_t ex = lucas_path_exists(st, p); if (ex < 0) return ex;
  return 0; }

/* Advanced recon / privileged subsystems · capture + EPERM. */
int64_t lucas_sys_bpf(lucas_state_t *st, uint64_t cmd, uint64_t a1, uint64_t a2,
                      uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] bpf cmd=%d · -EPERM\n", (int)cmd);
    lucas_capture_privop(st, LX_SYS_bpf);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_perf_event_open(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] perf_event_open · -EPERM\n");
    lucas_capture_privop(st, LX_SYS_perf_event_open);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_keyctl(lucas_state_t *st, uint64_t op, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] keyctl op=%d · -EOPNOTSUPP\n", (int)op);
    lucas_capture_privop(st, LX_SYS_keyctl);
    return -(int64_t)LX_EOPNOTSUPP;
}
int64_t lucas_sys_add_key(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] add_key · -EOPNOTSUPP\n");
  lucas_capture_privop(st, LX_SYS_add_key);
  return -(int64_t)LX_EOPNOTSUPP; }

/* Host identity / time tampering · capture + EPERM. */
int64_t lucas_sys_sethostname(lucas_state_t *st, uint64_t name_v, uint64_t len,
                              uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)len; (void)a2; (void)a3; (void)a4; (void)a5;
    char name[64]; abi_str(st, name_v, name, sizeof(name));   /* a hostname, not a path */
    printf("[abi-capture] sethostname '%s' · -EPERM\n", name);
    lucas_capture_privop(st, LX_SYS_sethostname);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_setdomainname(lucas_state_t *st, uint64_t n, uint64_t l, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)n;(void)l;(void)a2;(void)a3;(void)a4;(void)a5;
  lucas_capture_privop(st, LX_SYS_setdomainname);
  printf("[abi-capture] setdomainname · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_reboot(lucas_state_t *st, uint64_t m1, uint64_t m2, uint64_t cmd,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)m1; (void)m2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] reboot cmd=0x%x · HOST-REBOOT attempt · -EPERM\n", (unsigned)cmd);
    lucas_capture_privop(st, LX_SYS_reboot);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_settimeofday(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                               uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  lucas_capture_privop(st, LX_SYS_settimeofday);
  printf("[abi-capture] settimeofday · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_clock_settime(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  lucas_capture_privop(st, LX_SYS_clock_settime);
  printf("[abi-capture] clock_settime · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_adjtimex(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  lucas_capture_privop(st, LX_SYS_adjtimex);
  printf("[abi-capture] adjtimex · -EPERM\n"); return -(int64_t)LX_EPERM; }
