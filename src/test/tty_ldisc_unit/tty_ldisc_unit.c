/* Host test · la disciplina de linea minima (include/lucas/tty_ldisc.h).
 *   just test-tty-ldisc-unit */
#include <assert.h>
#include <stdio.h>
#include "lucas/tty_termios.h"

int main(void) {
    struct lx_termios t;
    lucas_tty_termios_default(&t);

    /* Un tty recien abierto es cocido: ^C, ^\ y ^Z generan señal; ^D es EOF. */
    assert(lucas_tty_input_signal(&t, 0x03) == 2);
    assert(lucas_tty_input_signal(&t, 0x1c) == 3);
    assert(lucas_tty_input_signal(&t, 0x1a) == 20);
    assert(lucas_tty_input_signal(&t, 'a') == 0);
    assert(lucas_tty_input_eof(&t, 0x04));
    assert(!lucas_tty_input_eof(&t, 'a'));

    /* El prompt de ash: ~(ICANON|ECHO|ECHONL|ISIG).  ^C y ^D llegan como bytes
     * al editor de linea, que los maneja el. */
    struct lx_termios raw = t;
    raw.c_lflag &= ~(LUCAS_TTY_ISIG | LUCAS_TTY_ICANON | LUCAS_TTY_ECHO);
    assert(lucas_tty_input_signal(&raw, 0x03) == 0);
    assert(!lucas_tty_input_eof(&raw, 0x04));

    /* Un c_cc en 0 (_POSIX_VDISABLE) no genera nada, ni siquiera con el byte 0. */
    struct lx_termios off = t;
    off.c_cc[LUCAS_VINTR] = 0;
    assert(lucas_tty_input_signal(&off, 0x03) == 0);
    assert(lucas_tty_input_signal(&off, 0x00) == 0);

    /* `stty intr ^X` mueve VINTR. */
    struct lx_termios moved = t;
    moved.c_cc[LUCAS_VINTR] = 0x18;
    assert(lucas_tty_input_signal(&moved, 0x18) == 2);
    assert(lucas_tty_input_signal(&moved, 0x03) == 0);

    assert(lucas_tty_signal_echo(2)[0] == '^' && lucas_tty_signal_echo(2)[1] == 'C');
    printf("tty_ldisc_unit: ALL PASS\n");
    return 0;
}
