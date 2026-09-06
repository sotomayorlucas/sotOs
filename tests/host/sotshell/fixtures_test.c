/* Record the complete IPC/output trace of the real fixture command module. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include "commands_fixtures.h"

static seL4_Word mrs[128], reply_label;
static unsigned calls, yields;

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 128);
	return mrs[i];
}

void
seL4_SetMR(int i, seL4_Word value)
{
	assert(i >= 0 && i < 128);
	mrs[i] = value;
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep == 53 && info.length <= 128);
	printf("@IPC %lu %lu",
	    (unsigned long)info.label,
	    (unsigned long)info.length);
	for (size_t i = 0; i < info.length; i++)
		printf(" %016lx", (unsigned long)mrs[i]);
	putchar('\n');
	calls++;
	/* Poison the message registers between calls to check every request. */
	for (size_t i = 0; i < 128; i++)
		mrs[i] = 0xa5000 + i;
	return seL4_MessageInfo_new(reply_label, 0, 0, 0);
}

void
seL4_Yield(void)
{
	yields++;
}

int
main(int argc, char *argv[])
{
	assert(argc == 3);
	reply_label = strtoul(argv[2], NULL, 0);
	int status = 1234;
	bool found = sotshell_fixtures_dispatch(53, argv[1], &status);
	printf("@RESULT found=%d status=%d calls=%u yields=%u\n",
	    found,
	    status,
	    calls,
	    yields);
	return 0;
}
