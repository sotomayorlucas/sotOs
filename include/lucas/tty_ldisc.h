#ifndef LUCAS_TTY_LDISC_H
#define LUCAS_TTY_LDISC_H
/* La parte de la disciplina de linea que decide, sin estado ni seL4, para que
 * se pruebe en el host (src/test/tty_ldisc_unit).
 *
 * Un tty real procesa la entrada CUANDO LLEGA, no cuando alguien la lee: con
 * ISIG, ^C se convierte en SIGINT para el grupo en primer plano aunque ese
 * proceso nunca lea (un `sleep`, un `ping` sin -c).  Sin esto el byte 0x03
 * quedaba en la cola esperando a un lector que no existia. */
#include <stdint.h>
#include "lucas/linux_abi.h"   /* struct lx_termios */

#define LUCAS_TTY_ISIG   0x0001u
#define LUCAS_TTY_ICANON 0x0002u
#define LUCAS_TTY_ECHO   0x0008u

/* indices de c_cc (asm-generic/termbits.h) */
#define LUCAS_VINTR 0
#define LUCAS_VQUIT 1
#define LUCAS_VEOF  4
#define LUCAS_VSUSP 10

/* Los c_cc de un tty recien abierto en Linux (stty -a: intr = ^C; quit = ^\;
 * erase = ^?; kill = ^U; eof = ^D; start = ^Q; stop = ^S; susp = ^Z;
 * rprnt = ^R; werase = ^W; lnext = ^V; discard = ^O; min = 1; time = 0). */
static inline void lucas_tty_cc_default(uint8_t cc[19]) {
    static const uint8_t def[19] = {
        0x03, 0x1c, 0x7f, 0x15, 0x04, 0x00, 0x01, 0x00, 0x11, 0x13,
        0x1a, 0x00, 0x12, 0x0f, 0x17, 0x16, 0x00, 0x00, 0x00 };
    for (int i = 0; i < 19; ++i) cc[i] = def[i];
}

/* La señal que genera `ch` en un tty con estos termios, o 0.  Un c_cc en 0 es
 * _POSIX_VDISABLE: ese caracter no genera nada. */
static inline int lucas_tty_input_signal(const struct lx_termios *t, uint8_t ch) {
    if (!(t->c_lflag & LUCAS_TTY_ISIG) || ch == 0) return 0;
    if (ch == t->c_cc[LUCAS_VINTR]) return 2;    /* SIGINT  */
    if (ch == t->c_cc[LUCAS_VQUIT]) return 3;    /* SIGQUIT */
    if (ch == t->c_cc[LUCAS_VSUSP]) return 20;   /* SIGTSTP */
    return 0;
}

/* ¿`ch` es fin de archivo para un lector en modo canonico? */
static inline int lucas_tty_input_eof(const struct lx_termios *t, uint8_t ch) {
    return (t->c_lflag & LUCAS_TTY_ICANON) && ch != 0 && ch == t->c_cc[LUCAS_VEOF];
}

/* Lo que el tty escribe de eco al generar la señal (ECHOCTL: "^C"). */
static inline const char *lucas_tty_signal_echo(int sig) {
    return sig == 2 ? "^C" : sig == 3 ? "^\\" : sig == 20 ? "^Z" : "";
}
#endif
