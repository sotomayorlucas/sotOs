/* lucAs · inotify(7) · avisos de cambios en el arbol de archivos, con el modelo de Linux
 *
 * No existia: inotify_init1 era ENOSYS.  La consecuencia visible mas comun es GNU `tail -f`, que lo intenta primero y
 * al fallar IMPRIME «inotify cannot be used, reverting to polling» — una linea que ningun Linux de verdad escribe.
 * Despues vienen inotifywait, los watchers de un editor, un `watchdog` de Python, y un agente que vigila un directorio
 * para saber si alguien mas toca sus archivos.
 *
 * Modelo: cada instancia (un fd) tiene hasta LUCAS_INOTIFY_WATCHES vigias, cada uno una ruta ABSOLUTA normalizada (la
 * misma forma que fd_path) y una mascara.  Un evento sobre la ruta P se entrega a un vigia de P sin nombre, y a un
 * vigia del directorio padre de P con el nombre de P — igual que Linux, que notifica al archivo y al directorio.  La
 * cola es la que lee el invitado: struct inotify_event {wd, mask, cookie, len} + nombre alineado a 16, y al desbordar
 * entra un IN_Q_OVERFLOW (wd = -1) como en Linux.
 *
 * Las instancias son GLOBALES (g_inot), como los timerfd de timers.c: el cursor compartido del fd guarda (indice + 1),
 * asi que fork, dup y pidfd_getfd comparten LA MISMA instancia -- el hijo que lee se lleva los eventos que el padre no
 * leyo, como en Linux -- y la instancia se libera cuando ningun fd de ninguna caja la nombra (close, o el desmontaje
 * de la caja que se fue sin cerrar).  Antes vivian en la tabla por caja: tras un fork cada lado tenia una copia con
 * su propia cola, y pidfd_getfd sobre un inotify era EPERM.
 *
 * Que eventos salen y de donde (los ganchos estan en handlers_fs.c / handlers_abi.c / handlers_python.c /
 * backends_sotfs.c, sobre el mismo punto en que la operacion ya tuvo exito en el VFS):
 *   IN_OPEN, IN_CREATE          open/openat (IN_CREATE solo si el nombre no existia)
 *   IN_MODIFY                   write (y truncate/ftruncate)
 *   IN_CLOSE_WRITE/NOWRITE      close, segun el modo con que se abrio
 *   IN_CREATE|IN_ISDIR          mkdir     · IN_DELETE|IN_ISDIR  rmdir
 *   IN_DELETE, IN_DELETE_SELF   unlink    · IN_MOVED_FROM/TO (+cookie), IN_MOVE_SELF  rename
 *   IN_ATTRIB                   chmod/fchmod/fchmodat · chown/fchown/lchown/fchownat · utime/utimes/utimensat
 *   IN_ACCESS                   read/readv/pread (solo se pregunta si hay alguna instancia viva: lucas_inotify_any)
 *   IN_CREATE                   symlink/symlinkat · link/linkat (el nombre nuevo)
 *   IN_ACCESS + IN_MODIFY       sendfile (el origen y el destino)
 *   IN_ISDIR                    en los tres eventos de un rename de directorio
 * Lo que NO sale, dicho: copy_file_range y splice (escriben por otro camino), y IN_ATTRIB por un cambio de tamaño
 * que no sea truncate.
 *
 * A QUIEN LE LLEGA · la ruta es una sola, pero cada caja mira con su vista (lucas/file_view.h).  Lo que una vista hace
 * en la suya no pasa en ninguna otra, asi que solo se entera quien la comparte; lo que pasa en la verdad lo ve todo el
 * mundo.  Se entregaba a todas las instancias: el que vigilaba /tmp leia el nombre de un archivo que otra sesion habia
 * creado y que su propio `ls` no mostraba.  Un vigia se identifica por RUTA, no por inodo: dos nombres del mismo archivo son dos vigias. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "state.h"
#include <lucas/file_view.h>
#include <lucas/testimony_tap.h>
#include <orch/sotbox.h>   /* SOTBOX_MAX_SLOTS real: sin esto la copia de respaldo de 8 ganaba y los recorridos de cajas no veian las demas */
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>

#define LX_EAGAIN_   11
#define LX_EMFILE_   24
#define LX_ENOSPC_   28

#define IN_ACCESS        0x00000001
#define IN_MODIFY        0x00000002
#define IN_ATTRIB        0x00000004
#define IN_CLOSE_WRITE   0x00000008
#define IN_CLOSE_NOWRITE 0x00000010
#define IN_OPEN          0x00000020
#define IN_MOVED_FROM    0x00000040
#define IN_MOVED_TO      0x00000080
#define IN_CREATE        0x00000100
#define IN_DELETE        0x00000200
#define IN_DELETE_SELF   0x00000400
#define IN_MOVE_SELF     0x00000800
#define IN_Q_OVERFLOW    0x00004000
#define IN_IGNORED       0x00008000
#define IN_ONLYDIR       0x01000000
#define IN_DONT_FOLLOW   0x02000000
#define IN_EXCL_UNLINK   0x04000000
#define IN_MASK_CREATE   0x10000000
#define IN_MASK_ADD      0x20000000
#define IN_ISDIR         0x40000000
#define IN_ONESHOT       0x80000000
#define IN_ALL_EVENTS    0x00000fff
#define IN_NONBLOCK      0x00000800
#define IN_CLOEXEC       0x00080000

int lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t src, char *dst, size_t cap);
void lucas_resolve_path(lucas_state_t *st, const char *in, char *out, size_t outsz);
int  lucas_resolve_path_follow(lucas_state_t *st, const char *in, char *out, size_t outsz);
int  lucas_path_stat_mode(lucas_state_t *st, const char *path, uint32_t *mode_out);   /* handlers_fs.c */
int64_t lucas_fdevent_park(lucas_state_t *st, int kind, int fd, uint64_t buf_vaddr, uint64_t count);
int     lucas_fdevent_resume(lucas_state_t *st, int kind, int64_t rc);
extern lucas_state_t *sotbox_get_slot(int i);
struct lucas_pipe;
extern void iomux_check_epoll_waiters(struct lucas_pipe *p);
extern void iomux_check_poll_waiters(struct lucas_pipe *p);
extern void iomux_check_select_waiters(struct lucas_pipe *p);

static lucas_inotify_t g_inot[LUCAS_INOTIFY_MAX];   /* las instancias · indice+1 en el cursor del fd */

static int64_t idx1_peek(const lucas_state_t *st, const lucas_fd_t *e)
{
    if (e->kind != LUCAS_FD_INOTIFY) return 0;
    int64_t i1 = *lucas_fd_cursor_peek(st, e);
    return (i1 > 0 && i1 <= LUCAS_INOTIFY_MAX) ? i1 : 0;
}

static lucas_inotify_t *inst_of(lucas_state_t *st, uint64_t fd)
{
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS) return NULL;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_INOTIFY) return NULL;
    int64_t i1 = *lucas_fd_cursor(st, e);
    if (i1 <= 0 || i1 > LUCAS_INOTIFY_MAX) return NULL;
    return g_inot[i1 - 1].in_use ? &g_inot[i1 - 1] : NULL;
}

static const lucas_inotify_t *inst_of_ro(const lucas_state_t *st, int fd)
{
    if (fd < 0 || fd >= LUCAS_MAX_FDS) return NULL;
    int64_t i1 = idx1_peek(st, &st->fds[fd]);
    return (i1 && g_inot[i1 - 1].in_use) ? &g_inot[i1 - 1] : NULL;
}

/* ¿Algun fd de alguna caja (salvo `except_st`/`except_fd`) nombra la instancia i1? */
static int named_elsewhere(int64_t i1, const lucas_state_t *except_st, int except_fd)
{
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        const lucas_state_t *o = sotbox_get_slot(s);
        if (!o) continue;
        for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
            if (o == except_st && i == except_fd) continue;
            if (idx1_peek(o, &o->fds[i]) == i1) return 1;
        }
    }
    return 0;
}

/* === init / add_watch / rm_watch ======================================== */

int64_t lucas_sys_inotify_init1(lucas_state_t *st, uint64_t flags, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (flags & ~(uint64_t)(IN_NONBLOCK | IN_CLOEXEC)) return -(int64_t)LX_EINVAL;
    int ii = -1;
    for (int i = 0; i < LUCAS_INOTIFY_MAX; ++i) if (!g_inot[i].in_use) { ii = i; break; }
    if (ii < 0) return -(int64_t)LX_EMFILE_;      /* Linux: EMFILE al pasar max_user_instances */
    int fd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    if (fd < 0) return -(int64_t)LX_EMFILE_;
    memset(&g_inot[ii], 0, sizeof(g_inot[ii]));
    g_inot[ii].in_use  = 1;
    g_inot[ii].next_wd = 1;
    g_inot[ii].group   = st->trusted ? 0 : lucas_testimony_group(st);
    lucas_fd_t *e = &st->fds[fd];
    memset(e, 0, sizeof(*e));
    e->kind  = LUCAS_FD_INOTIFY;
    e->flags = (int)(flags & IN_CLOEXEC);
    if (flags & IN_NONBLOCK) e->flags |= 04000;
    *lucas_fd_cursor(st, e) = (int64_t)ii + 1;   /* en la DESCRIPCION: fork, dup y pidfd_getfd la comparten */
    printf("[inotify] pid=%d init1 → fd=%d (instancia global %d)\n", st->synthetic_pid, fd, ii);
    return (int64_t)fd;
}

int64_t lucas_sys_inotify_init(lucas_state_t *st, uint64_t _0, uint64_t _1, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_0;
    return lucas_sys_inotify_init1(st, 0, _1, _2, _3, _4, _5);
}

/* inotify_add_watch(fd, path, mask) · la ruta tiene que existir; el mismo nombre
 * devuelve el mismo wd (y reemplaza la mascara, o la suma con IN_MASK_ADD). */
int64_t lucas_sys_inotify_add_watch(lucas_state_t *st, uint64_t fd, uint64_t path_v, uint64_t mask,
                                    uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS || (st->fds[fd].kind == LUCAS_FD_INVALID && !st->fds[fd].is_std))
        return -(int64_t)LX_EBADF;
    lucas_inotify_t *in = inst_of(st, fd);
    if (!in) return -(int64_t)LX_EINVAL;
    uint32_t m = (uint32_t)mask;
    if (!(m & IN_ALL_EVENTS)) return -(int64_t)LX_EINVAL;
    if ((m & IN_MASK_ADD) && (m & IN_MASK_CREATE)) return -(int64_t)LX_EINVAL;
    char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_v, raw, sizeof raw) < 0) return -(int64_t)LX_EFAULT;
    if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
    if (m & IN_DONT_FOLLOW) lucas_resolve_path(st, raw, path, sizeof path);
    else if (lucas_resolve_path_follow(st, raw, path, sizeof path) < 0) return -(int64_t)LX_ENOENT;
    uint32_t mode = 0;
    if (lucas_path_stat_mode(st, path, &mode) != 0) return -(int64_t)LX_ENOENT;
    const int isdir = (mode & 0170000) == 0040000;
    if ((m & IN_ONLYDIR) && !isdir) return -(int64_t)LX_ENOTDIR;
    for (int i = 0; i < LUCAS_INOTIFY_WATCHES; ++i) {
        if (in->w[i].wd == 0 || strcmp(in->w[i].path, path) != 0) continue;
        if (m & IN_MASK_CREATE) return -(int64_t)LX_EEXIST;
        if (m & IN_MASK_ADD) in->w[i].mask |= m; else in->w[i].mask = m;
        return (int64_t)in->w[i].wd;
    }
    for (int i = 0; i < LUCAS_INOTIFY_WATCHES; ++i) {
        if (in->w[i].wd != 0) continue;
        in->w[i].wd   = in->next_wd++;
        in->w[i].mask = m;
        strncpy(in->w[i].path, path, sizeof in->w[i].path - 1);
        in->w[i].path[sizeof in->w[i].path - 1] = 0;
        printf("[inotify] pid=%d add_watch %s mask=0x%x → wd=%d\n", st->synthetic_pid, path, m, in->w[i].wd);
        return (int64_t)in->w[i].wd;
    }
    return -(int64_t)LX_ENOSPC_;    /* Linux: ENOSPC al pasar max_user_watches */
}

static void queue_push(lucas_inotify_t *in, int32_t wd, uint32_t mask, uint32_t cookie, const char *name);

int64_t lucas_sys_inotify_rm_watch(lucas_state_t *st, uint64_t fd, uint64_t wd, uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS || (st->fds[fd].kind == LUCAS_FD_INVALID && !st->fds[fd].is_std))
        return -(int64_t)LX_EBADF;
    lucas_inotify_t *in = inst_of(st, fd);
    if (!in) return -(int64_t)LX_EINVAL;
    for (int i = 0; i < LUCAS_INOTIFY_WATCHES; ++i) {
        if (in->w[i].wd == 0 || in->w[i].wd != (int32_t)wd) continue;
        queue_push(in, in->w[i].wd, IN_IGNORED, 0, NULL);   /* Linux avisa que el vigia se fue */
        memset(&in->w[i], 0, sizeof in->w[i]);
        return 0;
    }
    return -(int64_t)LX_EINVAL;
}

/* === la cola ============================================================= */

static size_t rec_len(const char *name)
{
    if (!name || !*name) return 16;
    size_t n = strlen(name) + 1;
    return 16 + ((n + 15) & ~(size_t)15);
}

static void queue_push(lucas_inotify_t *in, int32_t wd, uint32_t mask, uint32_t cookie, const char *name)
{
    size_t len = rec_len(name);
    if ((size_t)in->q_len + len > LUCAS_INOTIFY_QUEUE) {
        /* Desborde: un IN_Q_OVERFLOW al final, una sola vez, como Linux */
        if (in->q_len >= 16) {
            uint32_t lm;
            memcpy(&lm, in->q + in->q_len - 12, 4);
            if (lm == IN_Q_OVERFLOW) return;
        }
        if ((size_t)in->q_len + 16 > LUCAS_INOTIFY_QUEUE) return;
        wd = -1; mask = IN_Q_OVERFLOW; cookie = 0; name = NULL; len = 16;
    }
    uint8_t *p = in->q + in->q_len;
    memset(p, 0, len);
    uint32_t nl = (uint32_t)(len - 16);
    memcpy(p + 0, &wd, 4); memcpy(p + 4, &mask, 4); memcpy(p + 8, &cookie, 4); memcpy(p + 12, &nl, 4);
    if (nl) strncpy((char *)p + 16, name, nl - 1);
    in->q_len = (uint16_t)(in->q_len + len);
}

/* Los bytes que esperan en la cola · ioctl(FIONREAD), con el que inotifyd dimensiona su read. */
uint32_t lucas_inotify_pending(const lucas_state_t *st, int fd)
{
    const lucas_inotify_t *in = inst_of_ro(st, fd);
    return in ? in->q_len : 0;
}

int lucas_inotify_readable(const lucas_state_t *st, int fd)
{
    const lucas_inotify_t *in = inst_of_ro(st, fd);
    return in && in->q_len > 0;
}

/* Copia al invitado tantos eventos enteros como quepan.  Devuelve bytes, 0 si la cola esta vacia. */
static int64_t drain_to(lucas_state_t *st, lucas_inotify_t *in, uint64_t buf_vaddr, uint64_t count)
{
    if (in->q_len == 0) return 0;
    size_t n = 0;
    while (n < in->q_len) {
        uint32_t nl; memcpy(&nl, in->q + n + 12, 4);
        size_t len = 16 + nl;
        if (n + len > count) break;
        n += len;
    }
    if (n == 0) return -(int64_t)LX_EINVAL;    /* el buffer no alcanza ni para el primero */
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, in->q, n) != 0) return -(int64_t)LX_EFAULT;
    memmove(in->q, in->q + n, in->q_len - n);
    in->q_len = (uint16_t)(in->q_len - n);
    return (int64_t)n;
}

int64_t lucas_inotify_read(lucas_state_t *st, lucas_fd_t *e, int fd, uint64_t buf_vaddr, uint64_t count)
{
    lucas_inotify_t *in = inst_of(st, (uint64_t)fd);
    if (!in) return -(int64_t)LX_EBADF;
    int64_t n = drain_to(st, in, buf_vaddr, count);
    if (n != 0) return n;
    if (e->flags & 04000) return -(int64_t)LX_EAGAIN_;
    return lucas_fdevent_park(st, LUCAS_PARK_INOTIFY, fd, buf_vaddr, count);
}

/* close(2) · la instancia se libera cuando ningun fd de ninguna caja la nombra (dup, fork, pidfd_getfd) */
void lucas_inotify_close(lucas_state_t *st, lucas_fd_t *e, int fd)
{
    int64_t i1 = idx1_peek(st, e);
    if (!i1 || named_elsewhere(i1, st, fd)) return;
    printf("[inotify] pid=%d close fd=%d · instancia global %d liberada\n", st->synthetic_pid, fd, (int)(i1 - 1));
    memset(&g_inot[i1 - 1], 0, sizeof(g_inot[0]));
}

/* desmontaje de la caja (close no corrio para sus fds) · ANTES de soltar las descripciones */
void lucas_inotify_box_teardown(lucas_state_t *st)
{
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        int64_t i1 = idx1_peek(st, &st->fds[i]);
        if (i1 && !named_elsewhere(i1, st, -1)) memset(&g_inot[i1 - 1], 0, sizeof(g_inot[0]));
    }
}

/* === el gancho que llaman los handlers ================================= */

static void parent_and_leaf(const char *path, char *parent, size_t pcap, const char **leaf)
{
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(parent, pcap, "/"); *leaf = path; return; }
    size_t n = (size_t)(slash - path);
    if (n == 0) n = 1;                      /* "/x" → padre "/" */
    if (n >= pcap) n = pcap - 1;
    memcpy(parent, path, n); parent[n] = 0;
    *leaf = slash + 1;
}

/* Un read() parkeado sobre la instancia `in`, en la caja que sea: el que parkeo primero. */
static lucas_state_t *parked_reader_of(const lucas_inotify_t *in)
{
    lucas_state_t *best = NULL;
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        lucas_state_t *o = sotbox_get_slot(s);
        if (!o || o->exited || o->fdevent_wait_fd < 0 || o->fdevent_wait_fd >= LUCAS_MAX_FDS) continue;
        if (inst_of_ro(o, o->fdevent_wait_fd) != in || lucas_park_find(o, LUCAS_PARK_INOTIFY) < 0) continue;
        if (!best || o->fdevent_wait_seq < best->fdevent_wait_seq) best = o;
    }
    return best;
}

/* Un hecho sobre la ruta absoluta `path` con los bits `mask` (IN_ISDIR incluido
 * si corresponde).  Se entrega al vigia de la ruta misma (sin nombre) y al del
 * directorio padre (con el nombre), en las instancias que ven lo que hizo `st`.  `cookie` enlaza los
 * dos lados de un rename. */
void lucas_inotify_event(const lucas_state_t *st, const char *path, uint32_t mask, uint32_t cookie)
{
#ifndef MUT_INOTIFY_ALL
    const uint32_t by = lucas_file_view_writes(st);
#else
    const uint32_t by = 0; (void)st;
#endif
    if (!path || path[0] != '/') return;
    char parent[LUCAS_PATH_MAX]; const char *leaf = NULL;
    parent_and_leaf(path, parent, sizeof parent, &leaf);
    const uint32_t ev = mask & (IN_ALL_EVENTS | IN_ISDIR);
    for (int k = 0; k < LUCAS_INOTIFY_MAX; ++k) {
        lucas_inotify_t *in = &g_inot[k];
        if (!in->in_use) continue;
        if (by && in->group != by) continue;
        int pushed = 0;
        for (int i = 0; i < LUCAS_INOTIFY_WATCHES; ++i) {
            if (in->w[i].wd == 0) continue;
            const int self = strcmp(in->w[i].path, path) == 0;
            const int dir  = !self && strcmp(in->w[i].path, parent) == 0;
            if (!self && !dir) continue;
            uint32_t want = in->w[i].mask;
            uint32_t bits = ev & IN_ALL_EVENTS;
            /* Al archivo mismo le llegan los *_SELF; al directorio, los de nombre. */
            if (self) bits &= ~(IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO);
            else      bits &= ~(IN_DELETE_SELF | IN_MOVE_SELF);
            bits &= want;
            if (!bits) continue;
            queue_push(in, in->w[i].wd, bits | (ev & IN_ISDIR), cookie, dir ? leaf : NULL);
            pushed = 1;
            if ((self && (bits & (IN_DELETE_SELF | IN_MOVE_SELF))) || (want & IN_ONESHOT)) {
                queue_push(in, in->w[i].wd, IN_IGNORED, 0, NULL);
                memset(&in->w[i], 0, sizeof in->w[i]);
            }
        }
        if (!pushed) continue;
        /* ¿Hay un read() parkeado sobre esta instancia (en la caja que sea)?  Se le entrega ya. */
        int served = 0;
        lucas_state_t *r = parked_reader_of(in);
        if (r) {
            int64_t rc = drain_to(r, in, r->fdevent_wait_buf_vaddr, r->fdevent_wait_count);
            if (rc != 0) served = lucas_fdevent_resume(r, LUCAS_PARK_INOTIFY, rc);
        }
        if (!served) { iomux_check_poll_waiters(NULL); iomux_check_epoll_waiters(NULL); iomux_check_select_waiters(NULL); }
    }
}

/* ¿Hay alguna instancia viva?  La pregunta barata del camino caliente de read. */
int lucas_inotify_any(void)
{
    for (int k = 0; k < LUCAS_INOTIFY_MAX; ++k) if (g_inot[k].in_use) return 1;
    return 0;
}

/* Ayudantes con nombre para los ganchos · evitan repetir los bits en cuatro archivos. */
void lucas_inotify_modified(const lucas_state_t *st, const char *path)            { lucas_inotify_event(st, path, IN_MODIFY, 0); }
void lucas_inotify_attrib(const lucas_state_t *st, const char *path)              { lucas_inotify_event(st, path, IN_ATTRIB, 0); }
void lucas_inotify_accessed(const lucas_state_t *st, const char *path)            { lucas_inotify_event(st, path, IN_ACCESS, 0); }
void lucas_inotify_created(const lucas_state_t *st, const char *path)             { lucas_inotify_event(st, path, IN_CREATE, 0); }
void lucas_inotify_opened(const lucas_state_t *st, const char *path, int created, int isdir)
{
    if (created) lucas_inotify_event(st, path, IN_CREATE | (isdir ? IN_ISDIR : 0), 0);
    lucas_inotify_event(st, path, IN_OPEN | (isdir ? IN_ISDIR : 0), 0);
}
void lucas_inotify_closed(const lucas_state_t *st, const char *path, int was_writable)
{
    lucas_inotify_event(st, path, was_writable ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE, 0);
}
void lucas_inotify_created_dir(const lucas_state_t *st, const char *path)        { lucas_inotify_event(st, path, IN_CREATE | IN_ISDIR, 0); }
void lucas_inotify_deleted(const lucas_state_t *st, const char *path, int isdir)
{
    lucas_inotify_event(st, path, IN_DELETE_SELF | (isdir ? IN_ISDIR : 0), 0);
    lucas_inotify_event(st, path, IN_DELETE | (isdir ? IN_ISDIR : 0), 0);
}
void lucas_inotify_renamed(const lucas_state_t *st, const char *oldp, const char *newp, int isdir)
{
    static uint32_t cookie = 0;
    ++cookie;
    const uint32_t d = isdir ? IN_ISDIR : 0;
    lucas_inotify_event(st, oldp, IN_MOVED_FROM | d, cookie);
    lucas_inotify_event(st, newp, IN_MOVED_TO | d, cookie);
    lucas_inotify_event(st, oldp, IN_MOVE_SELF | d, 0);
}
