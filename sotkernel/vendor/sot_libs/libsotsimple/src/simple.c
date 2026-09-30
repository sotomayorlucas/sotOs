/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <simple/simple_helpers.h>

bool simple_is_untyped_cap(simple_t *simple, sot_cap_t pos)
{
    int i;

    for (i = 0; i < simple_get_untyped_count(simple); i++) {
        sot_cap_t ut_pos = simple_get_nth_untyped(simple, i, NULL, NULL, NULL);
        if (ut_pos == pos) {
            return true;
        }
    }

    return false;
}

int simple_vka_cspace_alloc(void *data, sot_cap_t *slot)
{
    assert(data && slot);

    simple_t *simple = data;
    sot_CNode cnode = simple_get_cnode(simple);
    int i = 0;

    /* Keep trying to find the next free slot by seeing if we can copy something there */
    sot_err_t error = sot_CNode_Copy(cnode, simple_get_cap_count(simple) + i, sot_WordBits, cnode, cnode, sot_WordBits, sot_AllRights);
    while (error == sot_DeleteFirst) {
        i++;
        error = sot_CNode_Copy(cnode, simple_get_cap_count(simple) + i, sot_WordBits, cnode, cnode, sot_WordBits, sot_AllRights);
    }

    if (error != sot_NoError) {
        error = sot_CNode_Delete(cnode, simple_get_cap_count(simple) + i, sot_WordBits);
        return error;
    }

    error = sot_CNode_Delete(cnode, simple_get_cap_count(simple) + i, sot_WordBits);
    if (error != sot_NoError) {
        return error;
    }

    *slot = simple_get_cap_count(simple) + i;
    return sot_NoError;
}

void simple_vka_cspace_make_path(void *data, sot_cap_t slot, cspacepath_t *path)
{
    assert(data && path);

    simple_t *simple = data;

    path->capPtr = slot;
    path->capDepth = sot_WordBits;
    path->root = simple_get_cnode(simple);
    path->dest = simple_get_cnode(simple);
    path->offset = slot;
    path->destDepth = sot_WordBits;
}

void simple_make_vka(simple_t *simple, vka_t *vka)
{
    vka->data = simple;
    vka->cspace_alloc = &simple_vka_cspace_alloc;
    vka->cspace_make_path = &simple_vka_cspace_make_path;
    vka->utspace_alloc = NULL;
    vka->utspace_alloc_maybe_device = NULL;
    vka->cspace_free = NULL;
    vka->utspace_free = NULL;
}

sot_cap_t simple_last_valid_cap(simple_t *simple)
{
    sot_cap_t largest = 0;
    int i;
    for (i = 0; i < simple_get_cap_count(simple); i++) {
        sot_cap_t cap = simple_get_nth_cap(simple, i);
        if (cap > largest) {
            largest = cap;
        }
    }
    return largest;
}
