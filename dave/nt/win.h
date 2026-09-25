/*
 * daVE · VENTANAS · Hito 6 · la GUI minima.
 *
 * POR QUE HAY UNA SEGUNDA TABLA DE SYSCALLS Y NO UNA user32 INVENTADA
 *
 * En NT las ventanas no son una biblioteca: son un subsistema del nucleo
 * (win32k) con su PROPIA tabla de syscalls.  `NtUserCreateWindowEx` es una
 * syscall de verdad, y su numero esta en win32u.dll — el «ntdll de las
 * ventanas».  daVE lo extrae de ahi con el mismo criterio que todo lo demas:
 * no se inventa ningun numero.
 *
 * Eso importa por la misma razon que en ntdll: un binario que hace `syscall`
 * crudo contra win32k —y los hay, por el mismo motivo que contra ntdll,
 * saltear los hooks de usuario— llega con el numero de SU build.
 *
 * QUE ES «MINIMA»
 *
 * Una ventana con su clase, su rectangulo y un BITMAP DE VERDAD detras; una
 * cola de mensajes por hilo; y el ciclo que todo programa de Windows tiene en
 * su `main`: crear, mostrar, bombear mensajes, pintar, salir.
 *
 * LO QUE NO ES, y queda dicho:
 *
 *   · no hay composicion ni entrada real · los mensajes los genera daVE, y
 *     por eso una ventana siempre recibe WM_CREATE, WM_PAINT y WM_QUIT en ese
 *     orden.  Es un entorno, igual que los documentos sembrados en el
 *     almacen: una muestra que espera a que alguien mueva el mouse se
 *     colgaria, y eso seria medir el sandbox y no la muestra;
 *   · no hay `user32.dll` sintetizada todavia · el camino que funciona es el
 *     `syscall` crudo.  Construirla es el mismo trabajo que el ntdll
 *     compilado, que ya esta hecho y probado.
 *
 * PARA QUE SIRVE EN EL GOAL
 *
 * Una muestra con GUI que no puede crear su ventana se va por la rama de
 * error y no ejecuta su carga — el mismo problema que el anti-VM, con otra
 * cara.  Y al reves: `FindWindow` sobre nombres de clase de herramientas de
 * analisis (OLLYDBG, WinDbgFrameClass) es una tecnica de evasion corriente, y
 * para poder mentir sobre ella hay que tener ventanas.
 */
#ifndef DAVE_NT_WIN_H
#define DAVE_NT_WIN_H

#include <stdint.h>
#include "io.h"

#define DAVE_WND_MAX        8
#define DAVE_MSG_MAX       16
#define DAVE_WND_NAME_MAX  48
/* El bitmap · 128x64 en 32 bits.  Chico a proposito: entra en el estado
 * estatico de la caja y alcanza para ver QUE se pinto, que es lo que esta
 * capa tiene que poder mostrar. */
#define DAVE_WND_W  128
#define DAVE_WND_H   64

/* Mensajes · um/winuser.h. */
#define DAVE_WM_CREATE   0x0001u
#define DAVE_WM_DESTROY  0x0002u
#define DAVE_WM_PAINT    0x000Fu
#define DAVE_WM_CLOSE    0x0010u
#define DAVE_WM_QUIT     0x0012u

typedef struct {
    uint64_t hwnd;
    uint32_t message;
    uint64_t wparam, lparam;
} dave_msg_t;

typedef struct {
    int      in_use;
    uint64_t hwnd;            /* el HWND que ve el binario · nunca 0 */
    char     cls[DAVE_WND_NAME_MAX];
    char     title[DAVE_WND_NAME_MAX];
    int32_t  x, y, w, h;
    uint64_t wndproc;         /* de la clase · daVE NO lo llama, ver abajo */
    int      visible;
    int      painting;        /* entre BeginPaint y EndPaint */
    /* Cuantos pixeles se escribieron · es lo observable de «pinto».  El
     * bitmap vive en la memoria del CLIENTE (se le devuelve la direccion),
     * asi que daVE cuenta lo que le pidieron, no lo que quedo. */
    uint32_t n_painted;
} dave_wnd_t;

typedef struct dave_win {
    dave_wnd_t w[DAVE_WND_MAX];
    uint64_t   next_hwnd;
    /* Clases registradas · solo el NOMBRE y su wndproc.  Una clase no
     * registrada hace fallar CreateWindowEx, que es lo que hace NT y lo que
     * un programa mal escrito descubre ahi. */
    struct { int in_use; char name[DAVE_WND_NAME_MAX]; uint64_t proc; }
             cls[DAVE_WND_MAX];
    /* La cola · una sola, porque daVE despacha un hilo por vez.  Cuando haya
     * varios hilos con ventanas, ESTA linea es la que cambia. */
    dave_msg_t q[DAVE_MSG_MAX];
    uint32_t   head, tail;
    uint32_t   n_created, n_painted_total;
    uint32_t   n_findwindow;   /* buscar ventanas AJENAS · ver el .h */
} dave_win_t;

void dave_win_init(dave_win_t *s);

/* Encola · descarta si no hay sitio y lo DICE, porque una cola que pierde
 * mensajes en silencio produce un programa que se cuelga esperando uno. */
int dave_win_post(dave_win_t *s, uint64_t hwnd, uint32_t msg,
                  uint64_t wp, uint64_t lp);
int dave_win_next(dave_win_t *s, dave_msg_t *out);
/* Mira sin sacar · PeekMessage lo necesita.  Devuelve 0 si esta vacia. */
int dave_win_peek(dave_win_t *s, dave_msg_t *out);

dave_wnd_t *dave_win_by_handle(dave_win_t *s, uint64_t hwnd);

int dave_win_register(void);

#endif /* DAVE_NT_WIN_H */
