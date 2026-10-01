/* Polling line editor for the operator console. State belongs to one call;
 * the input callback and completion endpoint are borrowed at startup. */
#include <sot/ipc.h>
#include "readline.h"
#include "history.h"
#include "completion.h"
#include <stdio.h>
#include <string.h>
#include <sotapi/sotapi.h>

/* Redraw keeps the historical prompt, distinct from main's cwd prompt. */
#define SOTSHELL_PROMPT "sotos> "

static sotshell_getchar_fn input_getchar;
static sot_cap_t completion_ep;

struct line_state {
	char *buf;
	size_t capacity;
	size_t length;
	size_t cursor;
};

enum escape_state { INPUT_NORMAL, INPUT_ESCAPE, INPUT_CSI };

void
sotshell_readline_init(sotshell_getchar_fn getchar_fn, sot_cap_t orch_ep)
{
	input_getchar = getchar_fn;
	completion_ep = orch_ep;
}

static void
print_uint(unsigned n)
{
	char tmp[16];
	int i = 0;
	if (n == 0) {
		putchar('0');
		return;
	}
	while (n > 0 && i < 16) {
		tmp[i++] = (char)('0' + n % 10);
		n /= 10;
	}
	while (i > 0)
		putchar(tmp[--i]);
}

static void
redraw_line(const struct line_state *line)
{
	printf("\r" SOTSHELL_PROMPT);
	printf("\033[K");
	if (line->length > 0)
		fwrite(line->buf, 1, line->length, stdout);
	if (line->cursor < line->length) {
		printf("\033[");
		print_uint((unsigned)(line->length - line->cursor));
		printf("D");
	}
	fflush(stdout);
}

/* Moving down past the newest entry restores an empty draft. Moving up
 * accepts only a nonempty entry. Both directions keep the original truncation. */
static void
recall_history(struct line_state *line, int previous)
{
	char text[SOTSHELL_HISTORY_LINE_MAX];
	int n = previous ? history_prev(text, sizeof(text))
			 : history_next(text, sizeof(text));
	if (n < 0 || (previous && n == 0))
		return;
	size_t length = (size_t)n;
	if (length >= line->capacity)
		length = line->capacity - 1;
	memcpy(line->buf, text, length);
	line->buf[length] = '\0';
	line->length = length;
	line->cursor = length;
	redraw_line(line);
}

/* Numeric CSI parameters are ignored by the caller; each final byte moves
 * once. Unrecognized final bytes have no effect. */
static void
handle_csi(struct line_state *line, int c)
{
	switch (c) {
	case 'A':
		recall_history(line, 1);
		break;
	case 'B':
		recall_history(line, 0);
		break;
	case 'C':
		if (line->cursor < line->length) {
			line->cursor++;
			printf("\033[C");
			fflush(stdout);
		}
		break;
	case 'D':
		if (line->cursor > 0) {
			line->cursor--;
			printf("\033[D");
			fflush(stdout);
		}
		break;
	case 'H':
		line->cursor = 0;
		redraw_line(line);
		break;
	case 'F':
		line->cursor = line->length;
		redraw_line(line);
		break;
	}
}

static void
erase_before_cursor(struct line_state *line)
{
	if (line->cursor == 0)
		return;
	memmove(line->buf + line->cursor - 1,
	    line->buf + line->cursor,
	    line->length - line->cursor);
	line->cursor--;
	line->length--;
	line->buf[line->length] = '\0';
	redraw_line(line);
	/* Preserve history navigation after deletion; insertion resets it. */
}

static void
insert_byte(struct line_state *line, int c)
{
	if (line->length + 1 >= line->capacity)
		return;
	int at_end = line->cursor == line->length;
	if (!at_end) {
		memmove(line->buf + line->cursor + 1,
		    line->buf + line->cursor,
		    line->length - line->cursor);
	}
	line->buf[line->cursor] = (char)c;
	line->cursor++;
	line->length++;
	line->buf[line->length] = '\0';
	if (at_end) {
		putchar(c);
		fflush(stdout);
	} else {
		redraw_line(line);
	}
	history_reset();
}

int
sotshell_readline(char *buf, size_t buf_size)
{
	if (!input_getchar || !buf || buf_size < 2)
		return -1;
	struct line_state line = {.buf = buf, .capacity = buf_size};
	enum escape_state state = INPUT_NORMAL;
	buf[0] = '\0';
	history_reset();

	/* Preserve the existing full-buffer return, even before Enter. Pending
     * bytes stay in the input backend and may be read by the next call. */
	while (line.length < line.capacity - 1) {
		int c = input_getchar();
		if (c == 0) {
			sot_yield();
			continue;
		}
		if (state == INPUT_ESCAPE) {
			state = c == '[' ? INPUT_CSI : INPUT_NORMAL;
			continue;
		}
		if (state == INPUT_CSI) {
			if ((c >= '0' && c <= '9') || c == ';')
				continue;
			handle_csi(&line, c);
			state = INPUT_NORMAL;
			continue;
		}
		if (c == 0x1b) {
			state = INPUT_ESCAPE;
		} else if (c == '\r' || c == '\n') {
			putchar('\n');
			fflush(stdout);
			break;
		} else if (c == '\b' || c == 0x7f) {
			erase_before_cursor(&line);
		} else if (c == '\t') {
			completion_result_t result =
			    completion_complete(line.buf,
				line.capacity,
				&line.length,
				&line.cursor,
				completion_ep);
			if (result != COMPLETION_NONE)
				redraw_line(&line);
		} else if (c >= 0x20 && c < 0x7f) {
			insert_byte(&line, c);
		}
		/* Other control bytes are ignored. */
	}
	buf[line.length] = '\0';
	history_add(buf);
	return (int)line.length;
}
