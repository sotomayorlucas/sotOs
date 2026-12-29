/* sotOs · el contrato esta en include/lucas/file_view.h */
#include "lucas/file_view.h"
#include "lucas/cow_overlay.h"
#include "lucas/sotfs_session.h"
#include "lucas/symlink_table.h"
#include "lucas/testimony.h"
#include "lucas/testimony_tap.h"
#include "state.h"
#include <lucas/functor.h>
#include <orch/sotbox.h>
#include <stdio.h>

uint32_t lucas_file_view(const lucas_state_t *st)
{
    if (!st) return 0;
    return st->cow_session ? st->cow_session : st->cow_group;
}

uint32_t lucas_file_view_writes(const lucas_state_t *st)
{
    return st && st->functor && st->functor->is_egress ? 0 : lucas_file_view(st);
}

int lucas_beyond_view(const lucas_state_t *st, const lucas_state_t *other)
{
#ifndef MUT_BEYOND_NOTHING
    const uint32_t view = lucas_file_view_writes(st);
    return view && other && other != st && lucas_file_view(other) != view;
#else
    (void)st; (void)other;
    return 0;
#endif
}

void lucas_file_view_split(lucas_state_t *st)
{
    if (!st || lucas_file_view(st)) return;
    const uint32_t who = lucas_testimony_group(st);
    if (!who) return;
    int n = 1;
    st->cow_group = who;
#ifndef MUT_VIEW_ALONE      /* sin la ley 3: solo el que cae, y su padre lo desmiente */
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *o = sotbox_get_slot(i);
        /* la de confianza es del operador, y el operador ve la verdad */
        if (!o || o == st || o->trusted || o->cow_session || lucas_testimony_group(o) != who) continue;
        o->cow_group = who;
        ++n;
    }
#endif
    printf("[view] grupo=%08x · pid=%d cae · %d caja(s) dejan de escribir en la verdad\n",
           who, st->synthetic_pid, n);
}

void lucas_file_view_left(uint32_t group)
{
    if (!group) return;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *o = sotbox_get_slot(i);
        if (o && o->cow_group == group) return;
    }
    lucas_cow_reap(group);
    lucas_sotfs_session_reap(group);
    lucas_symlink_reap(group);
    testimony_forget(group);
}
