/* Native console transport. Capability slots are borrowed from startup. */
#ifndef SOTOS_SOTSHELL_CONSOLE_H
#define SOTOS_SOTSHELL_CONSOLE_H

#include <stdbool.h>
#include <stddef.h>
#include <sel4/sel4.h>

/* Call once before input. Checks UART authority and installs readline/stdio. */
void sotshell_console_init(
    seL4_CPtr orch_ep, seL4_CPtr data_cap, seL4_CPtr lsr_cap);

/* UART has priority; keyboard is polled only in keyboard mode. Zero means idle. */
int sotshell_console_getchar(void);
int sotshell_console_read_line(char *buf, size_t size);

/* Switching modes clears the F12 latch. Reading the latch does not consume it. */
void sotshell_console_set_keyboard(bool enabled);
bool sotshell_console_keyboard_active(void);
bool sotshell_console_f12_pending(void);

/* Startup diagnostic only. Actual UART input requires both register caps. */
bool sotshell_console_has_uart_data(void);

#endif
