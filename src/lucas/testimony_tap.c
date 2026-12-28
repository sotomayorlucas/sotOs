/* sotOs · el contrato esta en include/lucas/testimony_tap.h */
#include "lucas/testimony_tap.h"
#include "lucas/cow_overlay.h"
#include "lucas/file_view.h"
#include "state.h"
#include <lucas/functor.h>
#include <orch/sotbox.h>
#include <stdio.h>
#include <string.h>

uint32_t lucas_testimony_group(const lucas_state_t *st)
{
    if (!st) return 0;
    if (st->cow_session) return st->cow_session;
    return st->testimony_root ? (LUCAS_COW_GROUP | st->testimony_root) : 0;
}

static int group_alive(uint32_t who)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *st = sotbox_get_slot(i);
        if (st && !st->exited && lucas_testimony_group(st) == who) return 1;
    }
    return 0;
}

static int under(const char *path, const char *dir)
{
    const size_t n = strlen(dir);
    return strncmp(path, dir, n) == 0 && (path[n] == '/' || path[n] == '\0');
}

/* El grupo si hay que seguir esta ruta, 0 si no. */
static uint32_t watched(const lucas_state_t *st, const char *path)
{
    static uint8_t armed;
    if (!armed) { testimony_set_alive(group_alive); armed = 1; }
    if (!path || path[0] != '/') return 0;
    if (under(path, "/proc") || under(path, "/sys") || under(path, "/dev") || under(path, "/run"))
        return 0;
    if (strlen(path) >= LUCAS_PATH_MAX - 1) return 0;   /* fd_path pudo cortarla */
    return lucas_testimony_group(st);
}

static void report(const lucas_state_t *st, const char *path, const char *via, testimony_answer_t a)
{
    if (a != TESTIMONY_CONTRADICTS) return;
    static uint32_t n;
    if (++n > 16 && (n & 63u) != 0) return;             /* la UART es lo mas caro que hay */
    printf("[testimony] CONTRADICE #%u · grupo=%08x pid=%d tier=%d via=%s %s\n",
           n, lucas_testimony_group(st), st->synthetic_pid, st->tier, via, path);
}

/* ¿Lo que esta caja escribe llega a la verdad? */
static int reaches_truth(const lucas_state_t *st)
{
    return lucas_file_view(st) == 0 || (st->functor && st->functor->is_egress);
}

void lucas_testify_read(const lucas_state_t *st, const char *path, int64_t off,
                        const void *buf, size_t got, size_t want)
{
    const uint32_t who = watched(st, path);
    if (!who || off < 0) return;
    testimony_answer_t a = testimony_saw_bytes(who, path, (uint64_t)off, buf, (uint32_t)got);
    if (a != TESTIMONY_CONTRADICTS && got > 0 && got < want)
        a = testimony_saw_end(who, path, (uint64_t)off + got);
    report(st, path, "read", a);
}

void lucas_testify_write(const lucas_state_t *st, const char *path, int64_t off,
                         const void *buf, size_t n)
{
    const uint32_t who = watched(st, path);
    if (!who || off < 0) return;
    testimony_did_write(who, path, (uint64_t)off, buf, (uint32_t)n);
    if (reaches_truth(st)) testimony_truth_moved(path, who);
}

void lucas_testify_truncate(const lucas_state_t *st, const char *path, uint64_t len)
{
    const uint32_t who = watched(st, path);
    if (!who) return;
    testimony_did_truncate(who, path, len);
    if (reaches_truth(st)) testimony_truth_moved(path, who);
}

void lucas_testify_stat(const lucas_state_t *st, const char *path, uint32_t mode, uint64_t size)
{
    if ((mode & LX_S_IFMT) != LX_S_IFREG) return;
    const uint32_t who = watched(st, path);
    if (who) report(st, path, "stat", testimony_saw_size(who, path, size));
}

void lucas_testify_map(const lucas_state_t *st, const char *path, int writable_shared)
{
    const uint32_t who = watched(st, path);
    if (!who) return;
    if (writable_shared) testimony_untrack(who, path);
    else                 testimony_saw_all(who, path);
}

void lucas_testify_changed(const char *path)
{
    testimony_truth_moved(path, 0);
}
