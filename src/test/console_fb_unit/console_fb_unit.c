/* Host test for the pure console_fb renderer (scale-tolerant).
 *   cc -DCONSOLE_FB_HOST_TEST -I include src/test/console_fb_unit/console_fb_unit.c \
 *      src/orch/console_fb.c -o /tmp/cfb && /tmp/cfb
 * seL4/gpu calls are #ifdef-guarded out; the test installs a synthetic fb. The font
 * is scaled (CONSOLE_SCALE in console_fb.c), so checks scan whole cells rather
 * than fixed 1:1 pixels. A cell is at most 8*4=32 px; W/H are sized to hold 2 cells. */
#include <orch/console_fb.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
void console_fb_test_install(uint8_t *fb, int w, int h, int stride);
static int fails = 0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)

/* count foreground (non-black) pixels in the rect [x0,x0+w) x [y0,y0+h). */
static int fg_in(const uint8_t *fb, int stride, int W, int H, int x0, int y0, int w, int h) {
    int n = 0;
    for (int y = y0; y < y0 + h && y < H; ++y)
        for (int x = x0; x < x0 + w && x < W; ++x) {
            const uint8_t *p = fb + (size_t)y*stride + (size_t)x*4;
            if (p[0] || p[1] || p[2]) ++n;
        }
    return n;
}

int main(void) {
    int W = 96, H = 48, stride = W*4;   /* >= 2 cells wide (max cell 32px), 1+ rows tall */
    uint8_t *fb = calloc((size_t)stride*H, 1);
    console_fb_test_install(fb, W, H, stride);
    console_fb_init();
    /* fresh screen: cell 0 is all black. */
    CHECK(fg_in(fb, stride, W, H, 0, 0, 32, 32) == 0);
    console_fb_putc('A');
    /* 'A' lights some foreground pixels in cell 0 (whatever the scale). */
    CHECK(fg_in(fb, stride, W, H, 0, 0, 32, 32) > 0);
    console_fb_putc('B');
    /* cursor advanced → cell 1 (x>=32px at the largest scale, but a small scale
     * puts it lower; scan from one min-cell-width on) has foreground too. */
    CHECK(fg_in(fb, stride, W, H, 24, 0, 40, 32) > 0);

    /* --- REGRESSION · backspace redraw (busybox emits ESC[J = erase cursor→end).
     * The bug: console_fb treated EVERY 'J' as clear-whole-screen + home, so a
     * backspace redraw wiped the screen.  ESC[J (param 0) must erase only from the
     * cursor onward — content BEFORE the cursor stays. */
    console_fb_init();                                   /* fresh black screen */
    console_fb_putc('A');                                /* 'A' at cell(0,0); cursor → col 1 */
    CHECK(fg_in(fb, stride, W, H, 0, 0, 16, 32) > 0);    /* 'A' present */
    for (const char *p = "\x1b[J"; *p; ++p) console_fb_putc(*p);   /* ESC[J · erase cursor→end */
    CHECK(fg_in(fb, stride, W, H, 0, 0, 16, 32) > 0);    /* 'A' (before cursor) MUST survive ← the fix */

    /* ESC[2J still clears the WHOLE screen (the startup-clear path must keep working). */
    console_fb_putc('X');
    for (const char *p = "\x1b[2J"; *p; ++p) console_fb_putc(*p);  /* ESC[2J · erase all */
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);     /* everything cleared */

    /* U+00B7 (C2 B7) draws ONE cell with a dot; before, both bytes were dropped
     * and "a · b" showed as "a  b".  Other UTF-8 sequences still draw nothing. */
    console_fb_init();
    for (const char *p = "\xc2\xb7"; *p; ++p) console_fb_putc(*p);
    CHECK(fg_in(fb, stride, W, H, 0, 0, 16, 16) > 0);    /* dot in cell 0 */
    console_fb_putc('A');
    CHECK(fg_in(fb, stride, W, H, 24, 0, 40, 32) > 0);   /* 'A' landed in cell 1 */
    console_fb_init();
    for (const char *p = "\xc3\xb1\xe2\x80\x94"; *p; ++p) console_fb_putc(*p);  /* n-tilde, em dash */
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);     /* nothing drawn */
    console_fb_putc('A');
    CHECK(fg_in(fb, stride, W, H, 0, 0, 16, 32) > 0);    /* 'A' in cell 0: cursor did not move */
    CHECK(fg_in(fb, stride, W, H, 24, 0, 40, 32) == 0);

    /* ESC[?1049l (vi/top al salir) no deja "1049l" en pantalla. */
    console_fb_init();
    for (const char *p = "\x1b[?1049l\x1b[?25h"; *p; ++p) console_fb_putc(*p);
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);

    /* Pantalla alternativa: lo que habia vuelve al salir, lo de adentro no queda. */
    console_fb_init();
    console_fb_putc('A');                                 /* 'A' en la celda 0 */
    for (const char *p = "\x1b[?1049h"; *p; ++p) console_fb_putc(*p);
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);      /* entrar limpia */
    console_fb_putc('~'); console_fb_putc('~');
    for (const char *p = "\x1b[?1049l"; *p; ++p) console_fb_putc(*p);
    CHECK(fg_in(fb, stride, W, H, 0, 0, 16, 32) > 0);     /* 'A' de vuelta */
    CHECK(fg_in(fb, stride, W, H, 24, 0, 40, 32) == 0);   /* el segundo '~' no quedo */
    console_fb_putc('B');                                 /* el cursor volvio a donde estaba */
    CHECK(fg_in(fb, stride, W, H, 24, 0, 40, 32) > 0);

    /* Recorte: una linea mas ancha que la pantalla no salta de renglon. */
    console_fb_init();
    console_fb_set_clip(1);
    for (int i = 0; i < 40; ++i) console_fb_putc('x');
    CHECK(fg_in(fb, stride, W, H, 0, 32, W, H - 32) == 0);  /* nada en el renglon de abajo */
    console_fb_putc('\n');
    console_fb_set_clip(0);
    console_fb_putc('y');                                   /* el \n si avanza */
    CHECK(fg_in(fb, stride, W, H, 0, 16, 16, 16) > 0 || fg_in(fb, stride, W, H, 0, 24, 24, 24) > 0);

    /* ESC 7 / ESC 8 (guardar/restaurar cursor, la barra de apk): no imprimen
     * nada, y despues de ESC 8 lo que se escribe pisa la celda guardada. */
    console_fb_init();
    console_fb_putc(0x1b); console_fb_putc('7');
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);        /* ni un '7' */
    console_fb_putc('A');
    console_fb_putc(0x1b); console_fb_putc('8');
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) > 0);         /* la 'A' sigue */
    console_fb_putc(' ');                                   /* pisa la 'A' en la celda 0 */
    CHECK(fg_in(fb, stride, W, H, 0, 0, W, H) == 0);        /* ni un '8', y la 'A' borrada */

    /* Salto diferido: llenar el renglon hasta la ultima columna NO baja todavia
     * (un \r despues vuelve al mismo renglon, como en un terminal real). */
    {
        /* alto de celda medido: primer pixel de '#' en el renglon 0 y en el 1 */
        int y0 = -1, y1 = -1;
        console_fb_init(); console_fb_putc('#');
        for (int y = 0; y < H && y0 < 0; ++y) if (fg_in(fb, stride, W, H, 0, y, W, 1)) y0 = y;
        console_fb_init(); console_fb_putc('\n'); console_fb_putc('#');
        for (int y = 0; y < H && y1 < 0; ++y) if (fg_in(fb, stride, W, H, 0, y, W, 1)) y1 = y;
        int cell = y1 - y0;
        CHECK(y0 >= 0 && cell > 0);
        /* columnas: se escribe hasta que un caracter mas cae en el renglon 1 */
        console_fb_init();
        int cols = 0;
        while (cols < 64) {
            console_fb_putc('#');
            if (fg_in(fb, stride, W, H, 0, cell, W, H - cell)) break;
            ++cols;
        }
        /* con salto diferido el renglon 1 se ensucia recien con el caracter cols+1 */
        console_fb_init();
        for (int i = 0; i < cols; ++i) console_fb_putc('#');
        CHECK(fg_in(fb, stride, W, H, 0, cell, W, H - cell) == 0);
        console_fb_putc('\r'); console_fb_putc('#');
        CHECK(fg_in(fb, stride, W, H, 0, cell, W, H - cell) == 0);   /* \r volvio al MISMO renglon */
        /* y el contador de arriba: sin diferir, cols da una menos que las columnas,
         * porque el ultimo caracter de la fila ya saltaba; aca se verifica que
         * el renglon entero (hasta el borde) entra en una fila. */
        CHECK(cols * cell >= W - cell);
    }

    if (!fails) printf("console_fb_unit: ALL PASS\n");
    return fails ? 1 : 0;
}
