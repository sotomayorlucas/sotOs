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

/* ICRNL: Enter llega como CR (el teclado y los clientes SSH mandan '\r') y el
 * tty lo entrega como NL.  Sin esto `cat` escribia "hola\r" (el cursor volvia al
 * principio de la linea) y `read x` no terminaba nunca la linea.  Un programa en
 * modo crudo (vi, cfmakeraw) apaga ICRNL y recibe el CR tal cual. */
#define LUCAS_TTY_ICRNL 0x0100u
static inline uint8_t lucas_tty_input_map(const struct lx_termios *t, uint8_t ch) {
    return (ch == '\r' && (t->c_iflag & LUCAS_TTY_ICRNL)) ? (uint8_t)'\n' : ch;
}

/* ── MODO CANONICO ─────────────────────────────────────────────────────────
 * Con ICANON el tty junta una LINEA y recien con Enter (o ^D) se la entrega al
 * lector; mientras tanto hace el eco y la edicion (borrar, ^U, ^W).  Sin esto
 * `read x` y `cat > archivo` no mostraban lo que se tecleaba, y entregar byte a
 * byte con eco hubiera duplicado cada letra en `cat`. */
#define LUCAS_TTY_ECHOE   0x0010u
#define LUCAS_TTY_ECHOCTL 0x0200u
#define LUCAS_VERASE  2
#define LUCAS_VKILL   3
#define LUCAS_VWERASE 14
#define LUCAS_TTY_LINE_MAX 1024

typedef struct {
    uint8_t  buf[LUCAS_TTY_LINE_MAX];
    uint16_t len;     /* bytes en la linea */
    uint16_t rpos;    /* lo ya entregado de una linea lista */
    uint8_t  ready;   /* la linea termino (NL, ^D o llena): se entrega */
} lucas_tty_line_t;

static inline void lucas_tty_line_reset(lucas_tty_line_t *L) { L->len = L->rpos = 0; L->ready = 0; }

/* El proximo byte de una linea lista, o -1.  Tambien entrega lo que quedo
 * tecleado si el lector paso a modo crudo (`ready_only` = 0). */
static inline int lucas_tty_line_take(lucas_tty_line_t *L, int ready_only) {
    if ((ready_only && !L->ready) || L->rpos >= L->len) return -1;
    int c = L->buf[L->rpos++];
    if (L->rpos >= L->len) lucas_tty_line_reset(L);
    return c;
}

/* Un byte ya mapeado (ICRNL) y que no es de señal, en modo canonico.  Escribe el
 * eco en `echo` (hasta 3*LUCAS_TTY_LINE_MAX bytes para ^U) y devuelve:
 *   0 seguir juntando · 1 la linea quedo lista · 2 ^D con la linea vacia (EOF). */
static inline int lucas_tty_canon_feed(lucas_tty_line_t *L, const struct lx_termios *t,
                                       uint8_t ch, char *echo, int *n) {
    const int ec = (t->c_lflag & LUCAS_TTY_ECHO) != 0;
    *n = 0;
    if (ch == t->c_cc[LUCAS_VEOF] && ch) {
        if (L->len == 0) return 2;
        L->ready = 1;
        return 1;
    }
    if ((ch == t->c_cc[LUCAS_VERASE] && ch) || ch == 0x08) {
        if (L->len > 0) { L->len--; if (ec) { echo[(*n)++] = '\b'; echo[(*n)++] = ' '; echo[(*n)++] = '\b'; } }
        return 0;
    }
    if ((ch == t->c_cc[LUCAS_VKILL] && ch) || (ch == t->c_cc[LUCAS_VWERASE] && ch)) {
        int word = (ch == t->c_cc[LUCAS_VWERASE]);
        while (L->len > 0 && word && L->buf[L->len - 1] == ' ') {
            L->len--; if (ec) { echo[(*n)++] = '\b'; echo[(*n)++] = ' '; echo[(*n)++] = '\b'; }
        }
        while (L->len > 0 && !(word && L->buf[L->len - 1] == ' ')) {
            L->len--; if (ec) { echo[(*n)++] = '\b'; echo[(*n)++] = ' '; echo[(*n)++] = '\b'; }
        }
        return 0;
    }
    if (L->len < LUCAS_TTY_LINE_MAX) L->buf[L->len++] = ch;
    if (ec) {
        if (ch == '\n') { echo[(*n)++] = '\r'; echo[(*n)++] = '\n'; }
        else if (ch < 0x20 && ch != '\t' && (t->c_lflag & LUCAS_TTY_ECHOCTL)) {
            echo[(*n)++] = '^'; echo[(*n)++] = (char)(ch + 0x40);
        } else echo[(*n)++] = (char)ch;
    }
    if (ch == '\n' || L->len >= LUCAS_TTY_LINE_MAX) { L->ready = 1; return 1; }
    return 0;
}

/* Lo que el tty escribe de eco al generar la señal (ECHOCTL: "^C"). */
static inline const char *lucas_tty_signal_echo(int sig) {
    return sig == 2 ? "^C" : sig == 3 ? "^\\" : sig == 20 ? "^Z" : "";
}
#endif
