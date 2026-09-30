/* Native byte-oriented editor. One console serializes all editor operations. */
#ifndef SOTNANO_H
#define SOTNANO_H

#include <stdint.h>
#include <stddef.h>
#include <sotapi/sotapi.h>

#define SOTNANO_BUF_MAX 8192
#define SOTNANO_UNDO_DEPTH 8

/* Text occupies [0, gap_start) and [gap_end, SOTNANO_BUF_MAX).
 * The gap is also the cursor: 0 <= gap_start <= gap_end <= capacity.
 * Text is counted bytes, not a NUL-terminated string or Unicode cells. */
typedef struct {
	char buf[SOTNANO_BUF_MAX];
	uint32_t gap_start;
	uint32_t gap_end;
} sotnano_gap_t;

/* All pointers are borrowed and non-NULL. Except init, calls require the gap
 * invariant above. Init resets length/cursor without clearing old storage. */
void sotnano_gap_init(sotnano_gap_t *gap);
uint32_t sotnano_gap_len(const sotnano_gap_t *gap);
/* Logical positions beyond EOF clamp to EOF. */
void sotnano_gap_move_to(sotnano_gap_t *gap, uint32_t position);
/* Insert/delete at the cursor: 0 on success, -1 at capacity/text boundaries. */
int sotnano_gap_insert(sotnano_gap_t *gap, char byte);
int sotnano_gap_delete_back(sotnano_gap_t *gap);
int sotnano_gap_delete_fwd(sotnano_gap_t *gap);
/* index must be strictly below the logical length. */
char sotnano_gap_char_at(const sotnano_gap_t *gap, uint32_t index);
/* Copy at most max bytes to caller storage; no NUL is appended. */
uint32_t sotnano_gap_serialize(
    const sotnano_gap_t *gap, char *out, uint32_t max);
/* Zero-based logical row/byte column. Only newline starts a row. */
void sotnano_gap_cursor_rowcol(const sotnano_gap_t *gap, int *row, int *column);

typedef struct {
	sotnano_gap_t gap;
	int rows, cols;
	int scroll_top;
	int dirty;
	int paste_mode;
	char path[128];
	sot_cap_t orch_ep;
} sotnano_editor_t;

/* getch returns 0 when idle, otherwise a byte. The size query defaults to
 * 24x80 and accepts 4..200 rows, 20..400 columns. It times out after 20000
 * consecutive idle polls, with no wall-clock bound under continuous input. */
void sotnano_probe_size(int (*getch)(void), int *rows, int *cols);
/* Valid size and a NUL-terminated path are required. Adjusts scroll_top to
 * keep the cursor visible, clips long lines, and emits ANSI bytes to stdout. */
void sotnano_render(sotnano_editor_t *editor);

/* Vertical delta is a bounded row/page step; horizontal movement uses only
 * the sign of delta. A short target line loses the previous preferred column.
 * Movement itself neither marks dirty nor closes an undo batch. */
void sotnano_move_vert(sotnano_editor_t *editor, int delta);
void sotnano_move_horiz(sotnano_editor_t *editor, int delta);
void sotnano_move_home(sotnano_editor_t *editor);
void sotnano_move_end(sotnano_editor_t *editor);

/* Copy the logical line without its newline into a process-local clipboard,
 * then delete the line and its newline when present.
 * Uncut always attempts to append a newline, even after an empty cut, and can
 * paste partially at capacity. These direct calls do not take undo snapshots. */
void sotnano_cut_line(sotnano_editor_t *editor);
void sotnano_uncut_line(sotnano_editor_t *editor);
/* Prompt through the borrowed callback; search after the cursor, then wrap
 * within the prefix ending one byte after it. Empty/cancel/miss keep position. */
void sotnano_search_fwd(sotnano_editor_t *editor, int (*getch)(void));

/* IPC-free edit keys: printable ASCII, Backspace, Enter, cut, uncut and undo.
 * Returns 1; other keys have no effect. Session code handles terminal/IPC keys.
 * Undo uses up to eight full snapshots; the first edit attempt starts a batch.
 * Enter starts a new batch except inside bracketed paste. Undo marks dirty
 * even when restoring text equal to the last save; no redo is maintained. */
int sotnano_handle_key(sotnano_editor_t *editor, int byte);
void sotnano_undo_end_batch(void);
/* Session entry discards old undo text. Clipboard/search storage persists. */
void sotnano_undo_reset(void);

/* Synchronous session with borrowed endpoint/path. File access and save/exit
 * handling live in sotnano_session.c; it creates no endpoint capabilities. */
int sotnano_run(sot_cap_t orch_ep, const char *path);

#endif
