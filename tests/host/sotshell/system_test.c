/* Complete system commands with deterministic orchestrator replies. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include "commands_system.h"

static sot_word_t mrs[256];
static unsigned calls;
static int error;

sot_word_t
sot_GetMR(int i)
{
	assert(i >= 0 && i < 256);
	return mrs[i];
}
void
sot_SetMR(int i, sot_word_t v)
{
	assert(i >= 0 && i < 256);
	mrs[i] = v;
}

sot_MessageInfo_t
sot_Call(sot_cap_t ep, sot_MessageInfo_t info)
{
	assert(ep == 54 && ++calls == 1 && info.length <= 120);
	printf("@IPC %lu %lu",
	    (unsigned long)info.label,
	    (unsigned long)info.length);
	for (size_t i = 0; i < info.length; ++i)
		printf(" %016lx", (unsigned long)mrs[i]);
	putchar('\n');
	memset(mrs, 0, sizeof(mrs));
	if (info.label == ORCH_OP_SOTFS_CAT) {
		orch_sotfs_cat_reply_t reply = {0};
		reply.rc = error ? -2 : 0;
		reply.data_len = 5;
		memcpy(reply.data, "alpha", 5);
		memcpy(mrs, &reply, sizeof(reply));
		return sot_MessageInfo_new(
		    error, 0, 0, sizeof(reply) / sizeof(sot_word_t));
	}
	mrs[0] = error;
	return sot_MessageInfo_new(error, 0, 0, 1);
}

int
main(int argc, char **argv)
{
	assert(argc == 4);
	error = atoi(argv[1]);
	int status = 123;
	bool found = sotshell_system_dispatch(54, argv[2], argv[3], &status);
	printf("@RESULT found=%d status=%d calls=%u\n", found, status, calls);
	return 0;
}
