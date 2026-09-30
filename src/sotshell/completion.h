/*
 * Operator command and absolute-path completion.
 *
 * Matches the current word (from start of buf to cursor_pos) against:
 *   1. The shared command catalog.
 *   2. If the word starts with '/', the orch-side VFS via ORCH_OP_SOTFS_LS
 *      (longest path prefix · list parent directory · filter).
 *
 * On a unique match the buffer is rewritten in place and the new length is
 * returned via *inout_len; *inout_cursor advances accordingly.
 * On multiple matches the completion list is printed (caller will redraw).
 * On no match nothing is changed.
 */

#ifndef SOTOS_SOTSHELL_COMPLETION_H
#define SOTOS_SOTSHELL_COMPLETION_H

#include <stddef.h>
#include <sotapi/sotapi.h>

/* Result codes for diagnostics · readline uses the return value only to
 * decide whether the line needs a redraw. */
typedef enum {
	COMPLETION_NONE = 0, /* no match  · buffer unchanged */
	COMPLETION_UNIQUE = 1, /* unique completion · buffer rewritten */
	COMPLETION_MULTIPLE = 2, /* multiple matches · list printed to stdout */
} completion_result_t;

/* All pointers and the endpoint are borrowed for this call. The caller owns a
 * buffer of buf_size bytes. *inout_len is the exact NUL-terminated text length;
 * *inout_cursor must be <= *inout_len < buf_size. Invalid state returns NONE
 * without I/O or mutation. Only UNIQUE changes the buffer, length and cursor.
 *
 * orch_ep may be 0 · in that case VFS-path completion is skipped (only
 * built-in commands considered). */
completion_result_t completion_complete(char *buf,
    size_t buf_size,
    size_t *inout_len,
    size_t *inout_cursor,
    sot_cap_t orch_ep);

#endif /* SOTOS_SOTSHELL_COMPLETION_H */
