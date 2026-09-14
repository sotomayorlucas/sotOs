/* Complete system commands with deterministic orchestrator replies. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include "commands_system.h"

static seL4_Word mrs[256];
static unsigned calls;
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

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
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
		return seL4_MessageInfo_new(
		    error, 0, 0, sizeof(reply) / sizeof(seL4_Word));
	}
	mrs[0] = error;
	return seL4_MessageInfo_new(error, 0, 0, 1);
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
