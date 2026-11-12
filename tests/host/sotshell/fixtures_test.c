/* Record the complete IPC/output trace of the real fixture command module. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sotapi/sotapi.h>
#include "commands_fixtures.h"

static sot_word_t mrs[128], reply_label;
static unsigned calls, yields;

sot_word_t
sot_GetMR(int i)
{
	assert(i >= 0 && i < 128);
	return mrs[i];
}

void
sot_SetMR(int i, sot_word_t value)
{
	assert(i >= 0 && i < 128);
	mrs[i] = value;
}

sot_MessageInfo_t
sot_Call(sot_cap_t ep, sot_MessageInfo_t info)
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
	return sot_MessageInfo_new(reply_label, 0, 0, 0);
}

void
sot_Yield(void)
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
