/* Exercise the compiled transport against UART and IPC boundaries. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <arch_stdio.h>
#include <orch/proto.h>
#include "console.h"
#include "readline.h"

enum { DATA_CAP = 11, LSR_CAP = 12, ORCH_EP = 13 };
static seL4_Word mrs[128];
static unsigned probes, data_reads, lsr_reads, keyboard_reads, fb_calls;
static int lsr_error, data_error, uart_byte, key_label, key_byte;
static int readline_result;
static bool initializing, no_writer;
static write_buf_fn tee;
static char frame[256];
static size_t frame_size, serial_size;
static int (*input_callback)(void);

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 128);
	return mrs[i];
}
void
seL4_SetMR(int i, seL4_Word v)
{
	assert(i >= 0 && i < 128);
	mrs[i] = v;
}
void
seL4_Yield(void)
{
	assert(!"unexpected wait for test input");
}

seL4_X86_IOPort_In8_t
seL4_X86_IOPort_In8(seL4_CPtr cap, uint16_t port)
{
	if (initializing) {
		static const uint16_t ports[] = {
		    0x3f9, 0x3fb, 0x3fd, 0x3f8, 0x2f8, 0xcf8};
		assert(probes < 6);
		assert(port == ports[probes]);
		assert(cap == (probes == 3 ? LSR_CAP : DATA_CAP));
		probes++;
		return (seL4_X86_IOPort_In8_t){1, 0};
	}
	if (cap == LSR_CAP && port == 0x3fd) {
		lsr_reads++;
		return (seL4_X86_IOPort_In8_t){lsr_error, uart_byte != 0};
	}
	assert(cap == DATA_CAP && port == 0x3f8);
	data_reads++;
	int byte = uart_byte;
	uart_byte = 0;
	return (seL4_X86_IOPort_In8_t){data_error, byte};
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep == ORCH_EP);
	if (info.label == ORCH_OP_GETKEY) {
		assert(info.length == 0);
		keyboard_reads++;
		mrs[0] = key_byte;
		return seL4_MessageInfo_new(key_label, 0, 0, key_label == 1);
	}
	assert(info.label == ORCH_OP_FB_PUTS && info.length == 9);
	assert(mrs[0] > 0 && mrs[0] <= 64);
	assert(frame_size + mrs[0] <= sizeof(frame));
	unsigned char payload[64];
	memcpy(payload, &mrs[1], sizeof(payload));
	for (size_t i = mrs[0]; i < sizeof(payload); i++)
		assert(payload[i] == 0);
	memcpy(frame + frame_size, payload, mrs[0]);
	frame_size += mrs[0];
	fb_calls++;
	/* Model a reply overwriting all registers the transport promises to save. */
	for (unsigned i = 0; i < 16; i++)
		mrs[i] = 0xbad000 + i;
	return seL4_MessageInfo_new(0, 0, 0, 0);
}

static size_t
serial_write(void *data, size_t count)
{
	assert(data != NULL);
	serial_size += count;
	return count ? count - 1
		     : 0; /* Preserve the original writer's short return. */
}

write_buf_fn
sel4muslcsys_register_stdio_write_fn(write_buf_fn writer)
{
	assert(tee == NULL); /* Initialization is once per process. */
	tee = writer;
	return no_writer ? NULL : serial_write;
}

void
sotshell_readline_init(sotshell_getchar_fn callback, seL4_CPtr ep)
{
	assert(ep == ORCH_EP || ep == 0);
	input_callback = callback;
}

int
sotshell_readline(char *buf, size_t size)
{
	assert(size >= 4);
	memcpy(buf, "abc", 4);
	return readline_result;
}

int
main(int argc, char **argv)
{
	assert(argc == 2);
	bool data = strcmp(argv[1], "no-data") != 0;
	bool lsr = strcmp(argv[1], "no-lsr") != 0;
	bool endpoint = strcmp(argv[1], "no-endpoint") != 0;
	no_writer = strcmp(argv[1], "no-writer") == 0;
	initializing = true;
	sotshell_console_init(
	    endpoint ? ORCH_EP : 0, data ? DATA_CAP : 0, lsr ? LSR_CAP : 0);
	initializing = false;
	assert(probes == (data && lsr ? 6u : 0u));
	assert(input_callback == sotshell_console_getchar);
	assert(sotshell_console_has_uart_data() == data);
	assert(!sotshell_console_keyboard_active());
	key_label = 1;
	key_byte = 'k';
	uart_byte = 'u';
	assert(input_callback() == (data && lsr ? 'u' : 0));
	assert(keyboard_reads == 0);
	assert(data_reads == (data && lsr ? 1u : 0u));
	assert(lsr_reads == (data && lsr ? 1u : 0u));

	char output[130];
	memset(output, 'x', sizeof(output));
	assert(tee(output, 3) == (no_writer ? 3u : 2u));
	assert(frame_size == 0);
	sotshell_console_set_keyboard(true);
	uart_byte = 'a';
	assert(input_callback() == (data && lsr ? 'a' : endpoint ? 'k' : 0));
	lsr_error = 1;
	assert(input_callback() == (endpoint ? 'k' : 0));
	lsr_error = 0;
	data_error = 1;
	uart_byte = 'b';
	assert(input_callback() == (endpoint ? 'k' : 0));
	data_error = 0;
	uart_byte = 0;
	key_label = 2;
	assert(input_callback() == 0);
	assert(sotshell_console_f12_pending() == endpoint);
	assert(sotshell_console_f12_pending() ==
	    endpoint); /* Non-consuming latch. */
	key_label = 0;
	assert(input_callback() == 0);
	assert(sotshell_console_f12_pending() == endpoint);

	seL4_Word saved[16];
	for (unsigned i = 0; i < 16; i++)
		saved[i] = mrs[i] = 0xcafe000 + i;
	assert(tee(output, sizeof(output)) == (no_writer ? 130u : 129u));
	assert(memcmp(saved, mrs, sizeof(saved)) == 0);
	assert(frame_size == (endpoint ? 130u : 0u));
	assert(fb_calls == (endpoint ? 3u : 0u));
	if (endpoint)
		assert(memcmp(frame, output, sizeof(output)) == 0);
	assert(tee(output, 0) == 0);
	sotshell_console_set_keyboard(false);
	assert(!sotshell_console_f12_pending() &&
	    !sotshell_console_keyboard_active());
	assert(tee(output, 1) == (no_writer ? 1u : 0u));
	assert(fb_calls == (endpoint ? 3u : 0u));
	assert(serial_size == (no_writer ? 0u : 134u));
	char line[8];
	readline_result = 3;
	assert(sotshell_console_read_line(line, sizeof(line)) == 3 &&
	    !strcmp(line, "abc"));
	readline_result = 0;
	assert(sotshell_console_read_line(line, sizeof(line)) == 0 &&
	    line[0] == 0);
	if (data && lsr) {
		readline_result = -1;
		uart_byte = '\n';
		assert(sotshell_console_read_line(line, sizeof(line)) == 0 &&
		    line[0] == 0);
	}
	/* UN BYTE DEVUELTO · quien lee un byte solo para detectar actividad no es su
	 * dueño, y devolverlo tiene que hacer que el siguiente lector lo reciba ANTES
	 * de mirar el hardware.  Era el defecto: el loop de idle se comia la primera
	 * letra de la contraseña del operador. */
	{
		unsigned reads_before = data_reads;

		uart_byte = 0;
		sotshell_console_ungetchar('s');
		assert(sotshell_console_getchar() == 's');
		assert(data_reads == reads_before);   /* salio del canal, no del puerto */
		/* y se consume: no se entrega dos veces */
		assert(sotshell_console_getchar() == 0);
		/* un 0 no es un byte: devolverlo no deja nada pendiente */
		sotshell_console_ungetchar(0);
		assert(sotshell_console_getchar() == 0);
		/* el byte devuelto va PRIMERO, aunque el hardware ya tenga otro listo */
		if (data && lsr) {
			sotshell_console_ungetchar('o');
			uart_byte = 'X';
			assert(sotshell_console_getchar() == 'o');
			assert(sotshell_console_getchar() == 'X');
		}
		uart_byte = 0;
	}

	puts("console transport: PASS");
	return 0;
}
