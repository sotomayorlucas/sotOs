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

    /* ICRNL: Enter (CR) llega como NL en cocido; en crudo, tal cual. */
    assert(lucas_tty_input_map(&t, '\r') == '\n');
    assert(lucas_tty_input_map(&t, 'a') == 'a');
    struct lx_termios nocr = t;
    nocr.c_iflag &= ~LUCAS_TTY_ICRNL;
    assert(lucas_tty_input_map(&nocr, '\r') == '\r');

    /* Canonico: la linea se junta con eco y se entrega con Enter. */
    {
        static char echo[3 * LUCAS_TTY_LINE_MAX];
        int n = 0;
        lucas_tty_line_t L; lucas_tty_line_reset(&L);
        assert(lucas_tty_canon_feed(&L, &t, 'h', echo, &n) == 0 && n == 1 && echo[0] == 'h');
        assert(lucas_tty_line_take(&L, 1) == -1);             /* todavia no hay linea */
        lucas_tty_canon_feed(&L, &t, 'x', echo, &n);
        assert(lucas_tty_canon_feed(&L, &t, 0x7f, echo, &n) == 0 && n == 3 && echo[0] == '\b');  /* borra la x */
        lucas_tty_canon_feed(&L, &t, 'i', echo, &n);
        assert(lucas_tty_canon_feed(&L, &t, '\n', echo, &n) == 1 && n == 2 && echo[0] == '\r');
        assert(lucas_tty_line_take(&L, 1) == 'h' && lucas_tty_line_take(&L, 1) == 'i' &&
               lucas_tty_line_take(&L, 1) == '\n' && lucas_tty_line_take(&L, 1) == -1);
        /* ^U borra la linea entera; ^D con la linea vacia es EOF; ^D a mitad la entrega sin NL. */
        lucas_tty_canon_feed(&L, &t, 'a', echo, &n); lucas_tty_canon_feed(&L, &t, 'b', echo, &n);
        assert(lucas_tty_canon_feed(&L, &t, 0x15, echo, &n) == 0 && L.len == 0 && n == 6);
        assert(lucas_tty_canon_feed(&L, &t, 0x04, echo, &n) == 2);
        lucas_tty_canon_feed(&L, &t, 'z', echo, &n);
        assert(lucas_tty_canon_feed(&L, &t, 0x04, echo, &n) == 1);
        assert(lucas_tty_line_take(&L, 1) == 'z' && lucas_tty_line_take(&L, 1) == -1);
        /* ^W borra la ultima palabra. */
        const char *w = "ls -la";
        for (const char *c = w; *c; ++c) lucas_tty_canon_feed(&L, &t, (uint8_t)*c, echo, &n);
        lucas_tty_canon_feed(&L, &t, 0x17, echo, &n);
        assert(L.len == 3 && L.buf[2] == ' ');
        /* Sin ECHO (una contraseña): no hay eco. */
        struct lx_termios noecho = t; noecho.c_lflag &= ~LUCAS_TTY_ECHO;
        lucas_tty_line_reset(&L);
        assert(lucas_tty_canon_feed(&L, &noecho, 's', echo, &n) == 0 && n == 0);
    }

    assert(lucas_tty_signal_echo(2)[0] == '^' && lucas_tty_signal_echo(2)[1] == 'C');
    printf("tty_ldisc_unit: ALL PASS\n");
    return 0;
}
