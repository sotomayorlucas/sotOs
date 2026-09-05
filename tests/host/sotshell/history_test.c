/* Exercise the production ring through its public API, including wraparound. */
#include "history.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
	char line[SOTSHELL_HISTORY_LINE_MAX];
	char expected[32];

	history_add(NULL);
	history_add("");
	assert(history_prev(line, sizeof(line)) == -1);
	assert(history_next(line, sizeof(line)) == 0 && line[0] == '\0');

	history_add("first");
	history_add("second");
	history_add("second");
	assert(history_prev(line, sizeof(line)) == 6 &&
	    strcmp(line, "second") == 0);
	assert(history_prev(line, sizeof(line)) == 5 &&
	    strcmp(line, "first") == 0);
	assert(history_prev(line, sizeof(line)) == -1);
	assert(strcmp(line, "first") == 0);
	assert(history_next(line, sizeof(line)) == 6 &&
	    strcmp(line, "second") == 0);
	assert(history_next(line, sizeof(line)) == 0 && line[0] == '\0');
	history_reset();
	assert(history_prev(NULL, sizeof(line)) == -1);
	assert(history_prev(line, 0) == -1);
	assert(history_prev(line, sizeof(line)) == 6);

	/* Old entries are evicted only when the fixed-capacity ring wraps. */
	for (int i = 0; i < SOTSHELL_HISTORY_SIZE + 5; ++i) {
		snprintf(expected, sizeof(expected), "entry-%d", i);
		history_add(expected);
	}
	for (int i = SOTSHELL_HISTORY_SIZE + 4; i >= 5; --i) {
		snprintf(expected, sizeof(expected), "entry-%d", i);
		assert(
		    history_prev(line, sizeof(line)) == (int)strlen(expected));
		assert(strcmp(line, expected) == 0);
	}
	assert(history_prev(line, sizeof(line)) == -1);
	history_reset();
	char small[3] = {'?', '?', '!'};
	assert(history_prev(small, 2) == 1);
	assert(small[0] == 'e' && small[1] == '\0' && small[2] == '!');
	assert(history_next(small, 1) == 0 && small[0] == '\0');
	assert(history_next(NULL, 1) == -1);
	assert(history_next(line, 0) == -1);

	char long_line[SOTSHELL_HISTORY_LINE_MAX + 20];
	memset(long_line, 'x', sizeof(long_line) - 1);
	long_line[sizeof(long_line) - 1] = '\0';
	history_add(long_line);
	assert(
	    history_prev(line, sizeof(line)) == SOTSHELL_HISTORY_LINE_MAX - 1);
	assert(line[sizeof(line) - 1] == '\0');
	for (size_t i = 0; i < sizeof(line) - 1; ++i)
		assert(line[i] == 'x');
	puts(
	    "sotShell history: navigation, duplicates, wraparound and bounds PASS");
	return 0;
}
