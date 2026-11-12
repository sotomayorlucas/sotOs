/* ANSI rendering, status prompts and terminal size queries. */
#include <sot/ipc.h>
#include "sotnano_internal.h"
#include <string.h>
#include <stdio.h>

void
sotnano_render(sotnano_editor_t *e)
{
	int text_rows = e->rows - 2; /* title + status reserve 2 */
	int cur_row, cur_col;
	sotnano_gap_cursor_rowcol(&e->gap, &cur_row, &cur_col);

	/* keep cursor visible */
	if (cur_row < e->scroll_top)
		e->scroll_top = cur_row;
	if (cur_row >= e->scroll_top + text_rows)
		e->scroll_top = cur_row - text_rows + 1;

	printf("\033[H"); /* home (no full clear · per-row \e[K) */
	int total_rows = sotnano_total_rows(&e->gap);
	/* Title bar (reverse video). */
	printf("\033[7m\033[K sotnano · %s · %d lines%s\033[0m\r\n",
	    e->path,
	    total_rows,
	    e->dirty ? " · [modified]" : "");

	uint32_t len = sotnano_gap_len(&e->gap);
	uint32_t offset = sotnano_row_start(&e->gap, e->scroll_top);
	for (int sr = 0; sr < text_rows; ++sr) {
		int lr = e->scroll_top + sr;
		printf("\033[K");
		if (lr < total_rows) {
			uint32_t end = sotnano_row_end(&e->gap, offset);
			int col = 0;
			for (uint32_t i = offset; i < end; ++i) {
				char ch = sotnano_gap_char_at(&e->gap, i);
				if (col >= e->cols - 1) {
					printf(">");
					break;
				}
				putchar(ch);
				col++;
			}
			offset = end < len ? end + 1 : end;
		} else {
			printf("~");
		}
		printf("\r\n");
	}
	/* Status bar. */
	printf(
	    "\033[7m\033[K ^O Save  ^X Exit  ^K Cut  ^U Uncut  ^W Search  ^Z Undo\033[0m");

	/* Place hardware cursor. */
	int screen_row =
	    (cur_row - e->scroll_top) + 2; /* +1 title, +1 to 1-based */
	int screen_col = (cur_col < e->cols - 1 ? cur_col : e->cols - 1) + 1;
	printf("\033[%d;%dH", screen_row, screen_col);
	fflush(stdout);
}

int
sotnano_prompt(const sotnano_editor_t *e,
    const char *label,
    char *out,
    uint32_t max,
    int (*getch)(void))
{
	uint32_t n = 0;
	for (;;) {
		printf("\033[%d;1H\033[7m\033[K %s%.*s\033[0m",
		    e->rows,
		    label,
		    (int)n,
		    out);
		fflush(stdout);
		int c = 0;
		while ((c = getch()) == 0)
			sot_yield();
		if (c == 0x0D || c == 0x0A) {
			out[n] = '\0';
			return 1;
		}
		if (c == 0x1B)
			return 0; /* Esc · cancel */
		if ((c == 0x7F || c == 0x08) && n > 0) {
			n--;
			continue;
		}
		if (c >= 0x20 && c < 0x7F && n < max - 1)
			out[n++] = (char)c;
	}
}

void
sotnano_probe_size(int (*getch)(void), int *rows, int *cols)
{
	*rows = 24;
	*cols = 80; /* fallback */
	printf("\033[999;999H\033[6n");
	fflush(stdout);
	/* Expect ESC [ rows ; cols R. Timeout is 20000 consecutive idle reads;
     * non-idle input resets the counter. Preserve this polling contract. */
	int state = 0, r = 0, c = 0, idle = 0;
	while (idle < 20000) {
		int ch = getch();
		if (ch == 0) {
			idle++;
			continue;
		}
		idle = 0;
		switch (state) {
		case 0:
			if (ch == 0x1B)
				state = 1;
			break; /* ESC */
		case 1:
			state = (ch == '[') ? 2 : 0;
			break;
		case 2:
			if (ch >= '0' && ch <= '9') {
				r = sotnano_decimal_digit(r, ch - '0');
			} else if (ch == ';')
				state = 3;
			else
				state = 0;
			break;
		case 3:
			if (ch >= '0' && ch <= '9') {
				c = sotnano_decimal_digit(c, ch - '0');
			} else if (ch == 'R') {
				if (r >= 4 && r <= 200 && c >= 20 && c <= 400) {
					*rows = r;
					*cols = c;
				}
				return;
			} else
				state = 0;
			break;
		}
	}
	/* timeout → keep fallback */
}
