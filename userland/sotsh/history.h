/* Migrado sin cambios del sotOs anterior, tag archive/pre-clementina: src/sotshell/history.h (MIT, BASE4 Security). */
/*
 * Operator command history, held in process-local RAM. Storage is bounded by
 * the constants below. The caller owns every navigation output buffer.
 */

#ifndef SOTOS_SOTSHELL_HISTORY_H
#define SOTOS_SOTSHELL_HISTORY_H

#include <stddef.h>

#define SOTSHELL_HISTORY_SIZE 32
#define SOTSHELL_HISTORY_LINE_MAX 128

/* Add a line to history.  Empty lines are ignored.  Duplicate of the most
 * recent entry is also ignored. */
void history_add(const char *line);

/* Move the history cursor backward (older) and copy that entry into out_buf.
 * Returns the length on success, -1 if no older entry exists.
 * The cursor is sticky · history_reset() must be called when a new edit
 * begins (i.e. when the user types or hits Enter). */
int history_prev(char *out_buf, size_t out_buf_size);

/* Move toward newer entries. Returns the copied length; moving past the
 * newest entry returns 0 and writes an empty draft. Invalid buffers return -1. */
int history_next(char *out_buf, size_t out_buf_size);

/* Reset navigation without clearing stored entries, before a fresh edit. */
void history_reset(void);

#endif /* SOTOS_SOTSHELL_HISTORY_H */
