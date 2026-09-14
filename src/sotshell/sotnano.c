/* Editing, cursor movement, clipboard and undo for one active editor. */
#include "sotnano_internal.h"
#include <string.h>

void
sotnano_move_vert(sotnano_editor_t *e, int delta)
{
	int row, col;
	sotnano_gap_cursor_rowcol(&e->gap, &row, &col);
	int target = row + delta;
	if (target < 0)
		target = 0;
	int total = sotnano_total_rows(&e->gap);
	if (target >= total)
		target = total - 1;
	uint32_t start = sotnano_row_start(&e->gap, target);
	/* advance col chars within the target line (stop at newline) */
	uint32_t len = sotnano_gap_len(&e->gap);
	uint32_t pos = start;
	int c = 0;
	while (
	    pos < len && c < col && sotnano_gap_char_at(&e->gap, pos) != '\n') {
		pos++;
		c++;
	}
	sotnano_gap_move_to(&e->gap, pos);
}

void
sotnano_move_horiz(sotnano_editor_t *e, int delta)
{
	uint32_t pos = e->gap.gap_start;
	if (delta < 0 && pos > 0)
		sotnano_gap_move_to(&e->gap, pos - 1);
	else if (delta > 0 && pos < sotnano_gap_len(&e->gap))
		sotnano_gap_move_to(&e->gap, pos + 1);
}

void
sotnano_move_home(sotnano_editor_t *e)
{
	int row, col;
	sotnano_gap_cursor_rowcol(&e->gap, &row, &col);
	sotnano_gap_move_to(&e->gap, sotnano_row_start(&e->gap, row));
}
void
sotnano_move_end(sotnano_editor_t *e)
{
	int row, col;
	sotnano_gap_cursor_rowcol(&e->gap, &row, &col);
	uint32_t pos =
	    sotnano_row_end(&e->gap, sotnano_row_start(&e->gap, row));
	sotnano_gap_move_to(&e->gap, pos);
}

static char cut_buffer[SOTNANO_BUF_MAX];
static uint32_t cut_length;

void
sotnano_cut_line(sotnano_editor_t *e)
{
	int row, col;
	sotnano_gap_cursor_rowcol(&e->gap, &row, &col);
	uint32_t start = sotnano_row_start(&e->gap, row);
	uint32_t len = sotnano_gap_len(&e->gap);
	uint32_t end = sotnano_row_end(&e->gap, start);
	/* copy [start,end) to cut buffer */
	cut_length = 0;
	for (uint32_t i = start; i < end && cut_length < SOTNANO_BUF_MAX; ++i)
		cut_buffer[cut_length++] = sotnano_gap_char_at(&e->gap, i);
	/* delete [start, end] including trailing newline if present */
	uint32_t del_end = (end < len) ? end + 1 : end;
	sotnano_gap_move_to(&e->gap, del_end);
	for (uint32_t i = start; i < del_end; ++i)
		sotnano_gap_delete_back(&e->gap);
	e->dirty = 1;
}

void
sotnano_uncut_line(sotnano_editor_t *e)
{
	for (uint32_t i = 0; i < cut_length; ++i)
		sotnano_gap_insert(&e->gap, cut_buffer[i]);
	sotnano_gap_insert(&e->gap, '\n');
	e->dirty = 1;
}

static char search_query[128];

/* Search within a bounded span; keep the historical wrap boundary. */
static int
find_in_span(sotnano_gap_t *gap,
    const char *query,
    uint32_t query_length,
    uint32_t start,
    uint32_t end)
{
	for (uint32_t i = start; i + query_length <= end; i++) {
		uint32_t k = 0;
		while (k < query_length &&
		    sotnano_gap_char_at(gap, i + k) == query[k])
			k++;
		if (k == query_length) {
			sotnano_gap_move_to(gap, i);
			return 1;
		}
	}
	return 0;
}

void
sotnano_search_fwd(sotnano_editor_t *e, int (*getch)(void))
{
	if (!sotnano_prompt(
		e, "Search: ", search_query, sizeof(search_query), getch))
		return;
	uint32_t query_length = (uint32_t)strlen(search_query);
	if (query_length == 0)
		return;
	uint32_t length = sotnano_gap_len(&e->gap);
	uint32_t from = e->gap.gap_start + 1;
	if (!find_in_span(&e->gap, search_query, query_length, from, length))
		find_in_span(&e->gap,
		    search_query,
		    query_length,
		    0,
		    from < length ? from : length);
}

/* A bounded stack of full text snapshots, dropping the oldest when full.
 * Clipboard and search storage are independent and persist across sessions. */
typedef struct {
	char text[SOTNANO_BUF_MAX];
	uint32_t len;
	uint32_t cursor;
} undo_snapshot_t;
static undo_snapshot_t undo_stack[SOTNANO_UNDO_DEPTH];
static int undo_count; /* occupied stack entries */
static int
    undo_pending; /* 1 if an edit batch has started since last snapshot */

static void
take_snapshot(sotnano_editor_t *e)
{
	if (undo_count == SOTNANO_UNDO_DEPTH) { /* discard oldest snapshot */
		memmove(&undo_stack[0],
		    &undo_stack[1],
		    (SOTNANO_UNDO_DEPTH - 1) * sizeof(undo_stack[0]));
		undo_count--;
	}
	undo_snapshot_t *s = &undo_stack[undo_count++];
	s->len = sotnano_gap_serialize(&e->gap, s->text, SOTNANO_BUF_MAX);
	s->cursor = e->gap.gap_start;
}

static void
restore_snapshot(sotnano_editor_t *e)
{
	if (undo_count == 0)
		return;
	undo_snapshot_t *s = &undo_stack[--undo_count];
	sotnano_gap_init(&e->gap);
	for (uint32_t i = 0; i < s->len; ++i)
		sotnano_gap_insert(&e->gap, s->text[i]);
	sotnano_gap_move_to(&e->gap, s->cursor);
	e->dirty = 1;
}

void
sotnano_undo_end_batch(void)
{
	undo_pending = 0; /* next edit starts a fresh snapshot */
}

/* Session entry resets undo so a later file cannot inherit earlier text.
 * Clipboard and search state deliberately retain their existing lifetime. */
void
sotnano_undo_reset(void)
{
	undo_count = 0;
	undo_pending = 0;
}

/* Snapshot before the first edit of a batch.  No-op while a batch is
 * already pending so a burst of chars shares one snapshot. */
static void
begin_undo_batch(sotnano_editor_t *e)
{
	if (undo_pending == 0) {
		take_snapshot(e);
		undo_pending = 1;
	}
}

int
sotnano_handle_key(sotnano_editor_t *e, int c)
{
	if (c == 0x1A) { /* Ctrl+Z · undo last batch */
		restore_snapshot(e);
		sotnano_undo_end_batch(); /* a fresh edit starts a new snapshot */
		return 1;
	} else if (c == 0x0B) { /* Ctrl+K · cut line */
		begin_undo_batch(e);
		sotnano_cut_line(e);
	} else if (c == 0x15) { /* Ctrl+U · uncut line */
		begin_undo_batch(e);
		sotnano_uncut_line(e);
	} else if (c == 0x7F || c == 0x08) { /* Backspace */
		begin_undo_batch(e);
		sotnano_gap_delete_back(&e->gap);
		e->dirty = 1;
	} else if (c == 0x0D || c == 0x0A) { /* Enter */
		/* Interactive newline is a natural undo boundary · close the
         * current batch then snapshot fresh so the line just typed and the
         * next line are undoable independently (Ctrl+Z after "abc<CR>d" →
         * "abc").  Inside a bracketed paste the whole block is ONE batch,
         * so a pasted newline must NOT split it · just join the open batch. */
		if (!e->paste_mode)
			sotnano_undo_end_batch();
		begin_undo_batch(e);
		sotnano_gap_insert(&e->gap, '\n');
		e->dirty = 1;
	} else if (c >= 0x20 && c < 0x7F) { /* printable */
		begin_undo_batch(e);
		if (sotnano_gap_insert(&e->gap, (char)c) == 0)
			e->dirty = 1;
	}
	return 1;
}
