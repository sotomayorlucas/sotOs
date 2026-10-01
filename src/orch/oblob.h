/* orch/oblob.h · a blob orch owns in frames of its own (a keymap, a baked screenshot): allocated from libsot's share, mapped read-write
 * at a fixed address of orch's own space, filled once; guests get read-only views of the same frames (gm_map_shared). */
#ifndef ORCH_OBLOB_H
#define ORCH_OBLOB_H

#include <sot/mem.h>
#include <stddef.h>
#include <stdint.h>

extern sot_mem_t *orch_native(void);

typedef struct {
    size_t     n;           /* frames */
    uint64_t  *frames;      /* their slots in orch's CNode (caller-provided storage) */
    uintptr_t  va;          /* where orch sees them */
} oblob_t;

/* Frames for `bytes`, mapped read-write at `va` in orch's space. 0, or -1 with nothing left allocated. */
static inline int oblob_init(oblob_t *b, uint64_t *storage, size_t cap, uintptr_t va, size_t bytes)
{
    sot_mem_t *nm = orch_native();
    size_t n = (bytes + 4095) / 4096, i;

    if (!nm || n == 0 || n > cap)
        return -1;
    if (sot_vareserve_at(&nm->va, va, (uint64_t)n * 4096) != 0)
        return -1;
    for (i = 0; i < n; i++) {
        if (sot_frame_new(nm, &storage[i]) != 0)
            goto undo;
        if (SOT_OBJ_FN(SOT_OBJ_MAP, storage[i], va + i * 4096, SOT_R | SOT_W, SOT_CNODE_SELF) < 0) {
            sot_frame_drop(nm, storage[i]);
            goto undo;
        }
    }
    b->n = n;
    b->frames = storage;
    b->va = va;
    return 0;
undo:
    while (i-- > 0) {
        (void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va + i * 4096, SOT_CNODE_SELF, 0, 0);
        sot_frame_drop(nm, storage[i]);
    }
    (void)sot_vareserve_free(&nm->va, va);
    return -1;
}

/* Give a blob back: unmap its pages from orch, delete its frames, release its address range. */
static inline void oblob_free(oblob_t *b)
{
    sot_mem_t *nm = orch_native();

    if (!nm || !b->frames)
        return;
    for (size_t i = 0; i < b->n; i++) {
        (void)SOT_OBJ_FN(SOT_OBJ_UNMAP, b->va + i * 4096, SOT_CNODE_SELF, 0, 0);
        sot_frame_drop(nm, b->frames[i]);
    }
    (void)sot_vareserve_free(&nm->va, b->va);
    b->frames = 0;
    b->n = 0;
}

#endif
