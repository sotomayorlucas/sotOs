/* Production editor core with a deterministic terminal callback. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sotnano.h"

static unsigned char input[4096];
static size_t input_size, consumed;
static unsigned polls, yields;

void
seL4_Yield(void)
{
	yields++;
}

static int
get_byte(void)
{
	polls++;
	return consumed < input_size ? input[consumed++] : 0;
}

static void
state(const sotnano_editor_t *e)
{
	assert(e->gap.gap_start <= e->gap.gap_end &&
	    e->gap.gap_end <= SOTNANO_BUF_MAX);
	char text[SOTNANO_BUF_MAX];
	uint32_t len = sotnano_gap_serialize(&e->gap, text, sizeof(text));
	int row, col;
	sotnano_gap_cursor_rowcol(&e->gap, &row, &col);
	printf(
	    "@STATE len=%u cursor=%u row=%d col=%d dirty=%d paste=%d top=%d text=",
	    len,
	    e->gap.gap_start,
	    row,
	    col,
	    e->dirty,
	    e->paste_mode,
	    e->scroll_top);
	for (uint32_t i = 0; i < len; i++)
		printf("%02x", (unsigned char)text[i]);
	puts("");
}

static uint32_t random_state = 916;
static uint32_t
next_random(void)
{
	random_state = random_state * 1664525u + 1013904223u;
	return random_state;
}

static void
model(void)
{
	sotnano_gap_t gap;
	char flat[SOTNANO_BUF_MAX], actual[SOTNANO_BUF_MAX];
	uint32_t length = 0, cursor = 0;
	sotnano_gap_init(&gap);
	/* Fill, reject overflow, and move an empty gap across the full document. */
	for (uint32_t i = 0; i < SOTNANO_BUF_MAX; i++) {
		char c = i % 17 == 0 ? '\n' : (char)('a' + i % 26);
		assert(sotnano_gap_insert(&gap, c) == 0);
		flat[length++] = c;
	}
	assert(sotnano_gap_insert(&gap, '!') == -1);
	cursor = length;
	for (unsigned step = 0; step < 12000; step++) {
		unsigned action = (next_random() >> 16) % 4;
		if (action == 0) {
			uint32_t target = next_random() % (length + 17);
			sotnano_gap_move_to(&gap, target);
			cursor = target < length ? target : length;
		} else if (action == 1) {
			char c = next_random() % 7 == 0
			    ? '\n'
			    : (char)('A' + next_random() % 26);
			int rc = sotnano_gap_insert(&gap, c);
			assert(rc == (length == SOTNANO_BUF_MAX ? -1 : 0));
			if (rc == 0) {
				memmove(flat + cursor + 1,
				    flat + cursor,
				    length - cursor);
				flat[cursor++] = c;
				length++;
			}
		} else if (action == 2) {
			int rc = sotnano_gap_delete_back(&gap);
			assert(rc == (cursor ? 0 : -1));
			if (rc == 0) {
				memmove(flat + cursor - 1,
				    flat + cursor,
				    length - cursor);
				cursor--;
				length--;
			}
		} else {
			int rc = sotnano_gap_delete_fwd(&gap);
			assert(rc == (cursor < length ? 0 : -1));
			if (rc == 0) {
				memmove(flat + cursor,
				    flat + cursor + 1,
				    length - cursor - 1);
				length--;
			}
		}
		assert(
		    sotnano_gap_len(&gap) == length && gap.gap_start == cursor);
		assert(gap.gap_start <= gap.gap_end &&
		    gap.gap_end <= SOTNANO_BUF_MAX);
		assert(sotnano_gap_serialize(&gap, actual, sizeof(actual)) ==
		    length);
		assert(!memcmp(flat, actual, length));
		uint32_t limit = next_random() % (SOTNANO_BUF_MAX + 1);
		uint32_t copied = limit < length ? limit : length;
		assert(sotnano_gap_serialize(&gap, actual, limit) == copied);
		assert(!memcmp(flat, actual, copied));
		int row = 0, col = 0, actual_row, actual_col;
		for (uint32_t i = 0; i < cursor; i++) {
			if (flat[i] == '\n') {
				row++;
				col = 0;
			} else
				col++;
		}
		sotnano_gap_cursor_rowcol(&gap, &actual_row, &actual_col);
		assert(row == actual_row && col == actual_col);
	}
	puts("gap model: PASS (12000 operations)");
}

int
main(int argc, char **argv)
{
	assert(argc == 6);
	const char *mode = argv[1], *initial = argv[2], *operations = argv[4],
		   *hex = argv[5];
	input_size = strlen(hex) / 2;
	assert(strlen(hex) % 2 == 0 && input_size <= sizeof(input));
	for (size_t i = 0; i < input_size; i++) {
		unsigned value;
		assert(sscanf(hex + i * 2, "%2x", &value) == 1);
		input[i] = value;
	}
	if (!strcmp(mode, "model")) {
		model();
		return 0;
	}
	if (!strcmp(mode, "probe")) {
		int rows, cols;
		sotnano_probe_size(get_byte, &rows, &cols);
		printf(
		    "\n@PROBE rows=%d cols=%d consumed=%zu polls=%u yields=%u\n",
		    rows,
		    cols,
		    consumed,
		    polls,
		    yields);
		return 0;
	}
	sotnano_editor_t editor = {0};
	editor.rows = 5;
	editor.cols = 20;
	strcpy(editor.path, "/tmp/core-test");
	sotnano_gap_init(&editor.gap);
	sotnano_undo_reset();
	for (const char *p = initial; *p; p++)
		assert(sotnano_gap_insert(&editor.gap, *p) == 0);
	sotnano_gap_move_to(&editor.gap, (uint32_t)strtoul(argv[3], NULL, 10));
	state(&editor);
	while (*operations) {
		char op = *operations++;
		char *end;
		long value = strtol(operations, &end, 10);
		assert(*end == ';');
		operations = end + 1;
		printf("@OP %c %ld\n", op, value);
		switch (op) {
		case 'I':
			printf("@RC %d\n",
			    sotnano_gap_insert(&editor.gap, (char)value));
			break;
		case 'B':
			printf(
			    "@RC %d\n", sotnano_gap_delete_back(&editor.gap));
			break;
		case 'D':
			printf("@RC %d\n", sotnano_gap_delete_fwd(&editor.gap));
			break;
		case 'M':
			sotnano_gap_move_to(&editor.gap, (uint32_t)value);
			break;
		case 'H':
			sotnano_move_horiz(&editor, (int)value);
			break;
		case 'V':
			sotnano_move_vert(&editor, (int)value);
			break;
		case 'A':
			sotnano_move_home(&editor);
			break;
		case 'E':
			sotnano_move_end(&editor);
			break;
		case 'K':
			sotnano_cut_line(&editor);
			break;
		case 'U':
			sotnano_uncut_line(&editor);
			break;
		case 'k':
			assert(sotnano_handle_key(&editor, (int)value) == 1);
			break;
		case 'T':
			sotnano_undo_end_batch();
			break;
		case 'Z':
			sotnano_undo_reset();
			break;
		case 'P':
			editor.paste_mode = (int)value;
			break;
		case 'r':
			editor.rows = (int)value;
			break;
		case 'c':
			editor.cols = (int)value;
			break;
		case 't':
			editor.scroll_top = (int)value;
			break;
		case 'R':
			sotnano_render(&editor);
			break;
		case 'S':
			sotnano_search_fwd(&editor, get_byte);
			break;
		default:
			assert(!"Unknown test operation");
		}
		state(&editor);
	}
	printf("@INPUT consumed=%zu polls=%u yields=%u\n",
	    consumed,
	    polls,
	    yields);
	return 0;
}
