/* SPDX-License-Identifier: MIT
 * serial_term · terminal del operador por el puerto serie (PL011), para los
 * perfiles sin escritorio.
 *
 * En system/clementina.system el operador escribe en sotos-term, una ventana
 * del compositor. El perfil de la nanoVM (system/clementina_nanovm.system) no
 * tiene GPU ni teclado: este PD ocupa el lugar de sotos-term y lleva los
 * mismos bytes entre sotsh_orch y el UART de la placa. Como sotos-term, no
 * tiene ninguna autoridad sobre el sistema: sus únicos caminos son el UART y
 * el par de anillos con sotsh_orch.
 *
 * LÍMITES, a la vista:
 *  - Es el mismo UART por el que el kernel de depuración de seL4 y
 *    sddf_dprintf imprimen. En la terminal se mezclan la consola del operador
 *    y los mensajes de depuración; en un build `release` solo queda la consola.
 *  - Transmite por sondeo (espera activa mientras el FIFO está lleno). Alcanza
 *    para QEMU; un driver de verdad usaría la interrupción de TX.
 *  - No interpreta nada: ni eco, ni edición de línea, ni secuencias de escape.
 *    Eso lo hace sotsh.
 *  - Si el shell no consume, las teclas que no entran en el anillo se
 *    descartan. Se cuentan, pero este PD no tiene canal de control por donde
 *    informarlo (sotos-term tampoco): el contador solo se ve con un depurador.
 */
#include <microkit.h>
#include <stdbool.h>
#include <stdint.h>
#include <sot/ring.h>
#include "layout.h"

#define CH_UART_IRQ 0
#define CH_SHELL 1

/* Registros del PL011 (ARM DDI 0183). */
#define UART_DR    0x00
#define UART_FR    0x18
#define UART_CR    0x30
#define UART_IMSC  0x38
#define UART_ICR   0x44
#define FR_RXFE    (1u << 4)      /* FIFO de recepción vacío */
#define FR_TXFF    (1u << 5)      /* FIFO de transmisión lleno */
#define CR_ENABLE  ((1u << 0) | (1u << 8) | (1u << 9))   /* UARTEN, TXE, RXE */
#define INT_RX     ((1u << 4) | (1u << 6))               /* recepción y timeout de recepción */

/* setvar_vaddr en el SDF */
uintptr_t uart_vaddr, pty_vaddr;

static sot_duplex_t pty;        /* tx: teclas -> shell; rx: salida del shell */
static uint64_t n_rx_dropped;   /* teclas descartadas porque el shell no consumía */

static volatile uint32_t *reg(uint32_t offset)
{
    return (volatile uint32_t *)(uart_vaddr + offset);
}

static void uart_put(char c)
{
    while (*reg(UART_FR) & FR_TXFF) {
    }
    *reg(UART_DR) = (uint32_t)(unsigned char)c;
}

/* Lo que el shell escribió sale por el UART. */
static void pump_shell_output(void)
{
    char buf[256];
    uint32_t n;
    bool any = false;
    while ((n = sot_ring_read(&pty.rx, buf, sizeof buf)) > 0) {
        for (uint32_t i = 0; i < n; i++) {
            uart_put(buf[i]);
        }
        any = true;
    }
    if (any) {
        microkit_notify(CH_SHELL);      /* hay lugar de nuevo en el anillo */
    }
}

/* Lo que llegó por el UART va al shell, sin interpretar. La interrupción se
 * limpia ANTES de vaciar el FIFO: un byte que llegue mientras se vacía vuelve
 * a levantarla, y no se pierde el aviso. */
static void pump_uart_input(void)
{
    bool any = false;
    *reg(UART_ICR) = INT_RX;
    while (!(*reg(UART_FR) & FR_RXFE)) {
        char c = (char)(*reg(UART_DR) & 0xff);
        if (sot_ring_write(&pty.tx, &c, 1)) {
            any = true;
        } else {
            n_rx_dropped++;
        }
    }
    if (any) {
        microkit_notify(CH_SHELL);
    }
}

void init(void)
{
    sot_duplex_open(&pty, (void *)pty_vaddr, L_PTY_RING, 1);
    *reg(UART_CR) |= CR_ENABLE;
    *reg(UART_IMSC) = INT_RX;
    pump_shell_output();
}

void notified(microkit_channel ch)
{
    if (ch == CH_UART_IRQ) {
        pump_uart_input();
        microkit_irq_ack(ch);
    } else if (ch == CH_SHELL) {
        pump_shell_output();
    }
}
