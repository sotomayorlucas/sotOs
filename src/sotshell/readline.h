/*
 * Operator line editor with a borrowed console callback.
 *
 * Polls the console callback (installed by console.c) and provides
 *   - arrow-key cursor movement (Left/Right/Home/End)
 *   - history navigation (Up/Down) via history.h
 *   - tab completion via completion.h
 *   - backspace + insert at arbitrary cursor positions
 *
 * Uses console.c for polling and never accesses UART capabilities directly.
 * History and completion keep their own module contracts.
 */

#ifndef SOTOS_SOTSHELL_READLINE_H
#define SOTOS_SOTSHELL_READLINE_H

#include <stddef.h>
#include <sotapi/sotapi.h>

/* Type of the serial-poll callback.  Returns 0 if no byte is available,
 * otherwise the byte (0x01-0xFF).  Matches sotshell_console_getchar(). */
typedef int (*sotshell_getchar_fn)(void);

/* Install the borrowed input callback and completion endpoint at startup.
 * The console serializes initialization and reads. No capabilities are created. */
void sotshell_readline_init(sotshell_getchar_fn getchar_fn, sot_cap_t orch_ep);

/* Read into caller-owned buf. Returns the length excluding NUL on Enter or
 * when capacity is reached; remaining input bytes stay pending in the backend.
 * Returns -1 without touching buf when it is NULL, capacity < 2, or no callback
 * is installed. Redraw uses the historical "sotos> " prompt, not the cwd prompt.
 * Unknown control bytes are ignored; CSI numeric parameters do not repeat keys. */
int sotshell_readline(char *buf, size_t buf_size);

#endif /* SOTOS_SOTSHELL_READLINE_H */
