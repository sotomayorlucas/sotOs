/* Compile the production command group; mock only the service IPC boundary. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sotinit/proto.h>
#include <sotcron/proto.h>
#include "commands_services.h"

enum { INIT_EP = 31, CRON_EP = 32 };
static seL4_Word mrs[128];
static seL4_CPtr expected_ep;
static seL4_Word expected_op;
static const char *expected_name;
static int32_t reply_result;
static unsigned calls;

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
	assert(ep == expected_ep);
	assert(info.label == 0 && info.length == 10);
	assert(mrs[0] == expected_op && mrs[1] == 0);
	char name[64] = {0};
	size_t length = strlen(expected_name);
	assert(length < sizeof(name));
	memcpy(name, expected_name, length);
	assert(!memcmp(&mrs[2], name, sizeof(name)));
	calls++;
	mrs[0] = (uint32_t)reply_result;
	mrs[1] = 7;
	mrs[2] = UINT64_C(0x100000009);
	/* These clients read result words, not the reply label. */
	return seL4_MessageInfo_new(99, 0, 0, 3);
}

static void
request(const char *name,
    const char *args,
    seL4_CPtr ep,
    seL4_Word op,
    const char *unit,
    int result)
{
	expected_ep = ep;
	expected_op = op;
	expected_name = unit;
	reply_result = result;
	unsigned before = calls;
	int status = -999;
	assert(sotshell_services_dispatch(name, args, &status));
	assert(status == result && calls == before + 1);
}

static void
reject(const char *name, const char *args)
{
	unsigned before = calls;
	int status = -999;
	assert(sotshell_services_dispatch(name, args, &status));
	assert(status == -1 && calls == before);
}

int
main(void)
{
	sotshell_services_init(INIT_EP, CRON_EP);
	for (unsigned i = 0; i < 128; i++)
		mrs[i] = 0xcafe000 + i;
	int status = 1234;
	assert(!sotshell_services_dispatch("systemctl-extra", "list", &status));
	assert(!sotshell_services_dispatch("", "", &status));
	assert(!sotshell_services_dispatch("CRON", "list", &status));
	assert(status == 1234 && calls == 0);
	for (unsigned i = 0; i < 128; i++)
		assert(mrs[i] == 0xcafe000 + i);

	request("systemctl", "list", INIT_EP, SOTINIT_OP_LIST, "", 5);
	request("systemctl",
	    "status demo.service",
	    INIT_EP,
	    SOTINIT_OP_STATUS,
	    "demo.service",
	    0);
	request("systemctl",
	    "  start    demo.service",
	    INIT_EP,
	    SOTINIT_OP_START,
	    "demo.service",
	    0);
	request("systemctl",
	    "stop demo.service",
	    INIT_EP,
	    SOTINIT_OP_STOP,
	    "demo.service",
	    -3);
	request("cron", "list", CRON_EP, SOTCRON_OP_LIST, "", 4);
	request("cron",
	    "now demo.timer",
	    CRON_EP,
	    SOTCRON_OP_FIRE_NOW,
	    "demo.timer",
	    -3);
	request("systemctl", "status", INIT_EP, SOTINIT_OP_STATUS, "", -3);
	request("cron", "now   ", CRON_EP, SOTCRON_OP_FIRE_NOW, "", -3);
	request("cron",
	    "now name with spaces  ",
	    CRON_EP,
	    SOTCRON_OP_FIRE_NOW,
	    "name with spaces  ",
	    -3);
	char long_args[100], truncated[64];
	memset(long_args, 'x', sizeof(long_args));
	memcpy(long_args, "now ", 4);
	long_args[sizeof(long_args) - 1] = 0;
	memset(truncated, 'x', sizeof(truncated) - 1);
	truncated[sizeof(truncated) - 1] = 0;
	request("cron", long_args, CRON_EP, SOTCRON_OP_FIRE_NOW, truncated, -3);

	reject("systemctl", "");
	reject("cron", "   ");
	reject("systemctl", "restart demo.service");
	reject("cron", "now\tdemo.timer");
	reject("systemctl", "abcdefghijklmnoPLUS demo.service");
	puts("-- unavailable endpoints --");
	sotshell_services_init(0, 0);
	reject("systemctl", "list");
	reject("cron", "list");
	/* Preserve the differing order: systemctl validates action first, cron
     * checks availability first. The Python caller checks these diagnostics. */
	reject("systemctl", "invalid");
	reject("cron", "invalid");
	sotshell_services_init(INIT_EP, 0);
	request("systemctl", "list", INIT_EP, SOTINIT_OP_LIST, "", 5);
	reject("cron", "list");
	sotshell_services_init(0, CRON_EP);
	request("cron", "list", CRON_EP, SOTCRON_OP_LIST, "", 4);
	reject("systemctl", "list");
	puts("service commands: PASS");
	return 0;
}
