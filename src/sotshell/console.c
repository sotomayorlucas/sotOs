/* UART, keyboard and framebuffer transport for the native operator console. */
#include <stdio.h>
#include <string.h>
#include <arch_stdio.h>
#include <orch/proto.h>

#include "console.h"
#include "readline.h"

/* Each UART capability covers ONE port, not the interval between them.
 * An interval would also authorize IER/LCR writes, including changing DLAB
 * and turning the DATA port into the baud divisor. */
static seL4_CPtr uart_data_cap = 0; /* argv[2] · 0x3F8 only · RX data     */
static seL4_CPtr uart_lsr_cap = 0; /* argv[5] · 0x3FD only · line status */

/* Negative probes only: seL4 validates the port range before doing I/O.
 * DATA-cap -> LSR distinguishes two single-port grants from a six-port
 * interval. Do not probe authorized DATA: that would consume pending input.
 * Reference: external/kernel/src/arch/x86/object/ioport.c. */
static void
io_authority_selftest(void)
{
	if (uart_data_cap == 0 || uart_lsr_cap == 0) {
		printf(
		    "[sotshell] io-authority selftest · SKIPPED · no UART caps\n");
		return;
	}
	const struct {
		seL4_CPtr cap;
		uint16_t port;
		const char *label;
	} probes[] = {
	    {uart_data_cap, 0x3F9, "data-cap:0x3F9(IER)"},
	    {uart_data_cap, 0x3FB, "data-cap:0x3FB(LCR)"},
	    {uart_data_cap, 0x3FD, "data-cap:0x3FD(LSR)"},
	    {uart_lsr_cap, 0x3F8, "lsr-cap:0x3F8(DATA)"},
	    {uart_data_cap, 0x2F8, "data-cap:0x2F8(COM2)"},
	    {uart_data_cap, 0xCF8, "data-cap:0xCF8(PCI)"},
	};
	unsigned denied = 0, allowed = 0;
	for (unsigned i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
		seL4_X86_IOPort_In8_t r =
		    seL4_X86_IOPort_In8(probes[i].cap, probes[i].port);
		if (r.error) {
			denied++;
		} else {
			allowed++;
			printf(
			    "[sotshell] io-authority LEAK · %s was ALLOWED\n",
			    probes[i].label);
		}
	}
	printf(
	    "[sotshell] io-authority selftest · denied=%u allowed=%u of %u probes\n",
	    denied,
	    allowed,
	    (unsigned)(sizeof(probes) / sizeof(probes[0])));
}

/* Keyboard polling and framebuffer output are enabled together. Serial-only
 * demos never poll GETKEY. F12 stays latched until the caller switches modes. */
static seL4_CPtr orch_endpoint = 0;
static volatile int keyboard_enabled = 0;
static volatile int f12_pending = 0;
/* Un byte devuelto al canal, 0 = ninguno · `getchar` ya usa 0 para «no hay nada»,
 * asi que 0 no es un byte valido aqui y no hace falta un centinela aparte. */
static int pushback = 0;

/* F12 toggle · framebuffer tee · while the operator console is active, sotShell's
 * stdout is forwarded to orch (ORCH_OP_FB_PUTS) so it renders in the GTK window
 * (its native printf only reaches the serial debug console otherwise). */
static write_buf_fn serial_writer = NULL;

static void
framebuffer_write(const char *p, size_t n)
{
	if (orch_endpoint == 0)
		return;
	while (n > 0) {
		size_t chunk = n > 64 ? 64 : n;
		/* Preserve any IPC-buffer args a command staged before printing. */
		seL4_Word save[16];
		for (int i = 0; i < 16; ++i)
			save[i] = seL4_GetMR(i);
		char buf[64];
		memset(buf, 0, sizeof(buf));
		memcpy(buf, p, chunk);
		seL4_SetMR(0, (seL4_Word)chunk);
		for (int i = 0; i < 8; ++i) {
			seL4_Word w;
			memcpy(&w, buf + i * 8, 8);
			seL4_SetMR(1 + i, w);
		}
		seL4_Call(orch_endpoint,
		    seL4_MessageInfo_new(ORCH_OP_FB_PUTS, 0, 0, 9));
		for (int i = 0; i < 16; ++i)
			seL4_SetMR(i, save[i]);
		p += chunk;
		n -= chunk;
	}
}

static size_t
console_write(void *data, size_t count)
{
	size_t r = serial_writer ? serial_writer(data, count) : count;
	if (keyboard_enabled && orch_endpoint != 0)
		framebuffer_write((const char *)data, count);
	return r;
}

/*
 * Poll UART, then the keyboard if enabled, for one byte.
 * Returns 0 if no character is available (non-blocking).
 * Uses IO_Port cap delegated from orch: read LSR (0x3FD) bit 0, then
 * data register (0x3F8).
 */
int
sotshell_console_getchar(void)
{
	/* Un byte devuelto va antes que el hardware · ver sotshell_console_ungetchar. */
	if (pushback != 0) {
		int c = pushback;
		pushback = 0;
		return c;
	}
	/* UART path · always tried first so the headless serial console is unchanged. */
	if (uart_data_cap != 0 && uart_lsr_cap != 0) {
		/* Line Status Register: bit 0 = data ready.  Each register is now read
		 * through the cap that covers ONLY that register -- an In8 on the wrong
		 * cap fails with a kernel error rather than reaching the port. */
		seL4_X86_IOPort_In8_t lsr =
		    seL4_X86_IOPort_In8(uart_lsr_cap, 0x3FD);
		if (!lsr.error && (lsr.result & 0x01)) {
			seL4_X86_IOPort_In8_t data =
			    seL4_X86_IOPort_In8(uart_data_cap, 0x3F8);
			if (!data.error)
				return (int)data.result;
		}
	}
	/* F12 toggle · keyboard path · only while the operator console is active.
	 * Poll orch for a virtio-keyboard byte (or an F12 press → switch shells). */
	if (keyboard_enabled && orch_endpoint != 0) {
		seL4_MessageInfo_t r = seL4_Call(orch_endpoint,
		    seL4_MessageInfo_new(ORCH_OP_GETKEY, 0, 0, 0));
		seL4_Word lbl = seL4_MessageInfo_get_label(r);
		if (lbl == 2) {
			f12_pending = 1;
			return 0;
		} /* F12 → caller returns to canary shell */
		if (lbl == 1)
			return (int)seL4_GetMR(0);
	}
	return 0;
}

/* Devuelve un byte al canal · lo entrega el proximo `getchar`, antes del hardware.
 * Quien detecta actividad leyendo un byte no es el dueño de ese byte: devolverlo
 * es lo que hace que la deteccion no se coma el primer caracter de lo que sigue. */
void
sotshell_console_ungetchar(int c)
{
	if (c > 0)
		pushback = c;
}

/*
 * read_line — block until \n, accumulate chars, handle backspace + echo.
 * Returns number of chars in buf (not counting NUL), or -1 on error.
 */
int
sotshell_console_read_line(char *buf, size_t buf_size)
{
	/* Readline handles editing/history. Retain the polling fallback when
	 * no backend is installed; an empty line is valid input. */
	int rc = sotshell_readline(buf, buf_size);
	if (rc > 0)
		return rc;
	if (rc == 0) { /* empty line · pass through as empty input */
		buf[0] = '\0';
		return 0;
	}
	/* rc < 0 · backend unavailable · simple polling fallback retained. */
	size_t pos = 0;
	while (pos < buf_size - 1) {
		int c = sotshell_console_getchar();
		if (c == 0) {
			/* No input yet · yield so other threads can run. */
			seL4_Yield();
			continue;
		}
		if (c == '\r' || c == '\n') {
			printf("\n");
			buf[pos] = '\0';
			return (int)pos;
		}
		if (c == '\b' || c == 0x7F) {
			if (pos > 0) {
				pos--;
				printf("\b \b");
			}
			continue;
		}
		if (c >= 0x20 && c < 0x7F) {
			buf[pos++] = (char)c;
			printf("%c", c); /* echo */
		}
	}
	buf[pos] = '\0';
	return (int)pos;
}

void
sotshell_console_init(seL4_CPtr orch_ep, seL4_CPtr data_cap, seL4_CPtr lsr_cap)
{
	uart_data_cap = data_cap;
	uart_lsr_cap = lsr_cap;
	io_authority_selftest();
	sotshell_readline_init(sotshell_console_getchar, orch_ep);
	orch_endpoint = orch_ep;
	serial_writer = sel4muslcsys_register_stdio_write_fn(console_write);
}

void
sotshell_console_set_keyboard(bool enabled)
{
	keyboard_enabled = enabled;
	f12_pending = 0;
}

bool
sotshell_console_keyboard_active(void)
{
	return keyboard_enabled != 0;
}

bool
sotshell_console_f12_pending(void)
{
	return f12_pending != 0;
}

bool
sotshell_console_has_uart_data(void)
{
	return uart_data_cap != 0;
}
