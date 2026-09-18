/* sotOs · tabla de registros fasync · ver include/lucas/fasync_table.h.
 * Sin dependencias de sotOs a proposito: se compila igual dentro de orch y en
 * el test de host (src/test/fasync_unit/). */

#include <lucas/fasync_table.h>
#include <string.h>

int fasync_table_find(const fasync_table_t *t, const void *file, int read_end)
{
    if (!t || !file) return -1;
    for (int i = 0; i < FASYNC_TABLE_MAX; ++i)
        if (t->e[i].file == file && t->e[i].read_end == (unsigned char)!!read_end)
            return i;
    return -1;
}

int fasync_table_set(fasync_table_t *t, const void *file, int read_end,
                     int fd, int owner_pid, int signum, int slot,
                     int *created)
{
    if (created) *created = 0;
    if (!t || !file) return -1;

    int idx = fasync_table_find(t, file, read_end);
    const int nueva = (idx < 0);
    if (nueva) {
        for (int i = 0; i < FASYNC_TABLE_MAX; ++i)
            if (t->e[i].file == NULL) { idx = i; break; }
        if (idx < 0) return -1;         /* llena */
        t->e[idx].file     = file;
        t->e[idx].read_end = (unsigned char)!!read_end;
        /* fa_fd · UNA sola vez, al crear. */
        t->e[idx].fd       = fd;
    }
    /* Dueño y señal son del archivo · cualquiera de sus fds los cambia. */
    t->e[idx].owner_pid = owner_pid;
    t->e[idx].signum    = signum;
    t->e[idx].slot      = slot;
    if (created) *created = nueva;
    return idx;
}

int fasync_table_refresh(fasync_table_t *t, const void *file, int read_end,
                         int owner_pid, int signum)
{
    int idx = fasync_table_find(t, file, read_end);
    if (idx < 0) return 0;
    t->e[idx].owner_pid = owner_pid;
    t->e[idx].signum    = signum;
    return 1;
}

int fasync_table_unset(fasync_table_t *t, const void *file, int read_end)
{
    int idx = fasync_table_find(t, file, read_end);
    if (idx < 0) return 0;
    /* OBSD-ε · junk on free · la entrada entera, no solo `file`. */
    memset(&t->e[idx], 0, sizeof(t->e[idx]));
    return 1;
}

void fasync_table_forget_file(fasync_table_t *t, const void *file)
{
    if (!t || !file) return;
    for (int i = 0; i < FASYNC_TABLE_MAX; ++i)
        if (t->e[i].file == file) memset(&t->e[i], 0, sizeof(t->e[i]));
}
