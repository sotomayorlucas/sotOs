/*
 * uart.h -- un 16550 por sondeo, bidireccional, sobre UN solo cap de IOPort (0x2E8..0x2EF).
 *
 * Es el UART del canal de control (COM4).  El del resto del arbol (src/orch/serial_aux.c) solo transmite y esta atado a
 * `orch_io_cap_for_port`; este necesita recibir, y lo usa un proceso que NO tiene esa funcion ni los otros puertos.
 *
 * Cada acceso es una instruccion in/out que el kernel valida contra el rango del cap, y cada una es un VM-exit: por eso la
 * transmision escribe de a rafagas de FIFO (16 bytes por lectura de LSR) y la recepcion lee de a una rafaga por lectura de
 * LSR.  Sin interrupciones: es sondeo puro, como el resto de los drivers de serie del arbol.
 */
#ifndef MGMTD_UART_H
#define MGMTD_UART_H

#include <stddef.h>
#include <stdint.h>
#include <sot/io.h>

#ifndef UART_BASE		/* procd incluye este mismo driver para el suyo (src/procd/witness.c) */
#define UART_BASE	0x2E8u
#endif
#define UART_RBR_THR	0	/* dato (DLL con DLAB) */
#define UART_IER	1	/* DLM con DLAB */
#define UART_FCR	2
#define UART_LCR	3
#define UART_MCR	4
#define UART_LSR	5
#define UART_SCR	7

#define LSR_DR		0x01u	/* hay un byte para leer */
#define LSR_OE		0x02u	/* overrun: se perdio un byte */
#define LSR_PE		0x04u
#define LSR_FE		0x08u
#define LSR_BI		0x10u
#define LSR_THRE	0x20u	/* el FIFO de transmision esta vacio */
#define LSR_TEMT	0x40u	/* y el registro de desplazamiento tambien: ya no queda nada adentro de la UART */

#define UART_FIFO_DEPTH	16
/* Cuantas veces se mira THRE antes de rendirse con una rafaga.  Cada mirada es un VM-exit: un tope grande ya colgo el
 * sistema una vez (serial_aux.c).  Si el host no drena la UART, se descarta y se cuenta; mgmtd no se queda esperando. */
#define UART_THRE_SPINS	4096

typedef struct {
	uint64_t cap;
	uint32_t overruns;	/* LSR.OE: el host mando mas rapido de lo que se leyo */
	uint32_t line_errors;	/* PE/FE/BI */
	uint32_t tx_drops;	/* bytes que no se pudieron transmitir (la UART no drenaba) */
} uart_t;

static inline int uart_rd(const uart_t *u, unsigned reg, uint8_t *out)
{
	sot_io_in_t v = sot_io_in8(u->cap, (uint16_t)(UART_BASE + reg));
	if (v.error) return -1;
	*out = (uint8_t)v.result;
	return 0;
}

static inline int uart_wr(const uart_t *u, unsigned reg, uint8_t v)
{
	return sot_io_out8(u->cap, (uint16_t)(UART_BASE + reg), v);
}

/* ¿Hay una UART? Eco del registro scratch con dos patrones. */
static inline int uart_present(const uart_t *u)
{
	static const uint8_t pat[2] = { 0xAE, 0x55 };
	for (unsigned i = 0; i < 2; ++i) {
		uint8_t b = 0;
		if (uart_wr(u, UART_SCR, pat[i]) != 0 || uart_rd(u, UART_SCR, &b) != 0 || b != pat[i]) return 0;
	}
	return 1;
}

/* 115200 8N1, FIFO activado y vaciado, sin interrupciones, DTR|RTS|OUT2. */
static inline int uart_init(uart_t *u, uint64_t cap)
{
	u->cap = cap;
	u->overruns = u->line_errors = u->tx_drops = 0;
	if (uart_wr(u, UART_IER, 0x00) || uart_wr(u, UART_LCR, 0x80) || uart_wr(u, UART_RBR_THR, 0x01) ||
	    uart_wr(u, UART_IER, 0x00) || uart_wr(u, UART_LCR, 0x03) || uart_wr(u, UART_FCR, 0xC7) ||
	    uart_wr(u, UART_MCR, 0x0B))
		return -1;
	return 0;
}

/* Un byte recibido, o -1 si no hay (o si el cap no cubre el puerto).  Cuenta los errores de linea. */
static inline int uart_getc(uart_t *u)
{
	uint8_t lsr = 0, b = 0;
	if (uart_rd(u, UART_LSR, &lsr) != 0) return -1;
	if (lsr & LSR_OE) u->overruns++;
	if (lsr & (LSR_PE | LSR_FE | LSR_BI)) u->line_errors++;
	if (!(lsr & LSR_DR)) return -1;
	if (uart_rd(u, UART_RBR_THR, &b) != 0) return -1;
	return b;
}

/* Transmite n bytes en rafagas de un FIFO.  Devuelve cuantos salieron; el resto se descarta y se cuenta (falla cerrada: una UART que
 * no drena no puede dejar a mgmtd colgado ni, por extension, al resto del arbol). */
static inline size_t uart_write(uart_t *u, const uint8_t *p, size_t n)
{
	size_t sent = 0;
	while (sent < n) {
		unsigned spins = 0;
		uint8_t lsr = 0;
		for (;;) {
			if (uart_rd(u, UART_LSR, &lsr) != 0) { u->tx_drops += (uint32_t)(n - sent); return sent; }
			if (lsr & LSR_THRE) break;
			if (++spins >= UART_THRE_SPINS) { u->tx_drops += (uint32_t)(n - sent); return sent; }
		}
		size_t burst = n - sent < UART_FIFO_DEPTH ? n - sent : UART_FIFO_DEPTH;
		for (size_t i = 0; i < burst; ++i)
			if (uart_wr(u, UART_RBR_THR, p[sent + i]) != 0) { u->tx_drops += (uint32_t)(n - sent - i); return sent + i; }
		sent += burst;
	}
	return sent;
}

#endif /* MGMTD_UART_H */
