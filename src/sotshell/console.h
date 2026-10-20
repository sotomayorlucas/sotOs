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

/* Devuelve UN byte al canal: el siguiente `getchar` lo entrega antes de mirar el
 * hardware.  Es para quien lee un byte solo para DETECTAR que hay alguien
 * tecleando y no es el dueño de ese byte — el loop de idle de main.c.  Sin esto
 * el primer caracter se pierde: quien escribe `sotdeception` hace que el login
 * reciba `otdeception`, y a los tres intentos la consola se cierra.
 * Guarda uno solo; devolver dos sin leer en medio descarta el primero. */
void sotshell_console_ungetchar(int c);

/* Switching modes clears the F12 latch. Reading the latch does not consume it. */
void sotshell_console_set_keyboard(bool enabled);
bool sotshell_console_keyboard_active(void);
bool sotshell_console_f12_pending(void);

/* Startup diagnostic only. Actual UART input requires both register caps. */
bool sotshell_console_has_uart_data(void);

#endif
