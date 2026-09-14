/* Exercise the real router and command modules; only external I/O is replaced. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "commands_services.h"
#include "console.h"
#include "dispatch.h"
#include "execute.h"
#include "parser.h"
#include "sotnano.h"

static seL4_Word mrs[256];
static unsigned calls, yields;
static int error;

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 256);
	return mrs[i];
}
void
seL4_SetMR(int i, seL4_Word v)
{
	assert(i >= 0 && i < 256);
	mrs[i] = v;
}
void
seL4_Yield(void)
{
	yields++;
}
bool
sotshell_console_keyboard_active(void)
{
	return false;
}
bool
sotshell_console_f12_pending(void)
{
	return false;
}
int
sotshell_console_getchar(void)
{
	return 'q';
}

int
sotnano_run(seL4_CPtr ep, const char *path)
{
	printf("@EDITOR ep=%lu path=%s\n", (unsigned long)ep, path);
	return error;
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep >= 54 && ep <= 56 && info.length <= 120 && ++calls <= 500);
	printf("@IPC %lu %lu %lu",
	    (unsigned long)ep,
	    (unsigned long)info.label,
	    (unsigned long)info.length);
	for (size_t i = 0; i < info.length; ++i)
		printf(" %016lx", (unsigned long)mrs[i]);
	putchar('\n');
	memset(mrs, 0, sizeof(mrs));
	return seL4_MessageInfo_new(error, 0, 0, 0);
}

int
main(int argc, char **argv)
{
	assert(argc == 4);
	error = atoi(argv[1]);
	sotshell_services_init(55, 56);
	sotshell_parser_init(54);
	int status = strcmp(argv[2], "raw") == 0
	    ? sotshell_dispatch(54, argv[3])
	    : sotshell_execute(54, argv[3], sotshell_dispatch);
	printf("@RESULT status=%d calls=%u yields=%u\n", status, calls, yields);
	return 0;
}
