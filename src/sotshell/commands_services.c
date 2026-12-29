#include <sot/ipc.h>
/* systemctl/cron dispatch, argument decoding and direct service IPC.
 * Endpoint slots are borrowed from startup; this module changes no authority. */
#include <stdio.h>
#include <string.h>
#include <sotinit/proto.h>
#include <sotcron/proto.h>
#include <sotcron/timer.h>

#include "commands_services.h"
#include "command_catalog.h"

static sot_cap_t sotinit_endpoint;
static sot_cap_t sotcron_endpoint;

static int
cmd_systemctl(int argc, char **argv)
{
	sot_msg_t _m = {0};
	if (argc < 2) {
		printf(
		    "[sotshell] usage: systemctl <list|status|start|stop> [name]\n");
		return -1;
	}
	sot_word_t op;
	if (strcmp(argv[1], "list") == 0)
		op = SOTINIT_OP_LIST;
	else if (strcmp(argv[1], "status") == 0)
		op = SOTINIT_OP_STATUS;
	else if (strcmp(argv[1], "start") == 0)
		op = SOTINIT_OP_START;
	else if (strcmp(argv[1], "stop") == 0)
		op = SOTINIT_OP_STOP;
	else {
		printf("[sotshell] systemctl · unknown action '%s'\n", argv[1]);
		return -1;
	}
	if (sotinit_endpoint == 0) {
		printf(
		    "[sotshell] systemctl · sotinit EP not available · root did not pre-spawn\n");
		return -1;
	}

	sot_msg_init(&_m, 0);

	/* Pack request: op + arg32 + 64-byte name (8 words). */
	sot_msg_set(&_m, 0, (uint64_t)(op));
	sot_msg_set(&_m,
	    1,
	    (uint64_t)(0)); /* arg32 unused for the verbs sotShell drives today */
	char name[64] = {0};
	if (argc > 2) {
		strncpy(name, argv[2], sizeof(name) - 1);
	}
	for (int i = 0; i < 8; i++) {
		sot_word_t w = 0;
		memcpy(&w,
		    name + i * 8,
		    sizeof(sot_word_t) < 8 ? sizeof(sot_word_t) : 8);
		sot_msg_set(&_m, 2 + i, (uint64_t)(w));
	}

	_m.label = 0;
	_m.len = 10;
	sot_msg_call(sotinit_endpoint, &_m);
	int32_t result = (int32_t)sot_msg_get(&_m, 0);
	uint32_t state = (uint32_t)sot_msg_get(&_m, 1);
	uint32_t slot = (uint32_t)sot_msg_get(&_m, 2);
	printf("[sotshell] systemctl %s · result=%d state=%u slot=%u\n",
	    argv[1],
	    result,
	    state,
	    slot);
	return result;
}

static int
cmd_cron(int argc, char **argv)
{
	sot_msg_t _m = {0};
	if (argc < 2) {
		printf("[sotshell] usage: cron <list|now> [name]\n");
		return -1;
	}
	if (sotcron_endpoint == 0) {
		printf(
		    "[sotshell] cron · sotcron EP not available · root did not pre-spawn\n");
		return -1;
	}
	sot_word_t op;
	if (strcmp(argv[1], "list") == 0)
		op = SOTCRON_OP_LIST;
	else if (strcmp(argv[1], "now") == 0)
		op = SOTCRON_OP_FIRE_NOW;
	else {
		printf(
		    "[sotshell] cron · unknown action '%s' · usage: cron <list|now> [name]\n",
		    argv[1]);
		return -1;
	}

	sot_msg_init(&_m, 0);

	/* Pack request: op + pad + 64-byte name (8 words).  For LIST we still
	 * send the full 10-word frame so sotcron's drain has uniform MR layout
	 * (the name slot is just ignored when op=LIST). */
	sot_msg_set(&_m, 0, (uint64_t)(op));
	sot_msg_set(&_m, 1, (uint64_t)(0));
	char name[SOTCRON_NAME_MAX] = {0};
	if (argc > 2) {
		strncpy(name, argv[2], sizeof(name) - 1);
	}
	for (int i = 0; i < 8; i++) {
		sot_word_t w = 0;
		memcpy(&w,
		    name + i * 8,
		    sizeof(sot_word_t) < 8 ? sizeof(sot_word_t) : 8);
		sot_msg_set(&_m, 2 + i, (uint64_t)(w));
	}

	_m.label = 0;
	_m.len = 10;
	sot_msg_call(sotcron_endpoint, &_m);
	int32_t result = (int32_t)sot_msg_get(&_m, 0);
	uint32_t count = (uint32_t)sot_msg_get(&_m, 1);
	uint64_t nextfire = sot_msg_get(&_m, 2);
	printf(
	    "[sotshell] cron %s · result=%d · timer_count=%u · next_fire=%lu\n",
	    argv[1],
	    result,
	    count,
	    (unsigned long)nextfire);
	return result;
}

void
sotshell_services_init(sot_cap_t init_ep, sot_cap_t cron_ep)
{
	sotinit_endpoint = init_ep;
	sotcron_endpoint = cron_ep;
}

bool
sotshell_services_dispatch(const char *name, const char *args, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	static const struct {
		enum sotshell_command_id id;
		int (*run)(int argc, char **argv);
	} commands[] = {
	    {SHELL_CMD_SYSTEMCTL, cmd_systemctl},
	    {SHELL_CMD_CRON, cmd_cron},
	};
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		if (id != commands[i].id)
			continue;
		/* Split the action on spaces; retain the complete name tail, including
		 * trailing spaces. Preserve the existing 15/63-byte truncation. */
		const char *rest = args;
		while (*rest == ' ')
			rest++;
		char action_buf[16] = {0};
		char name_buf[64] = {0};
		int local_argc = 1;
		char *local_argv[3] = {(char *)name, NULL, NULL};
		if (*rest) {
			const char *sp = strchr(rest, ' ');
			size_t alen = sp ? (size_t)(sp - rest) : strlen(rest);
			if (alen >= sizeof(action_buf))
				alen = sizeof(action_buf) - 1;
			memcpy(action_buf, rest, alen);
			local_argv[1] = action_buf;
			local_argc = 2;
			if (sp) {
				const char *nm = sp + 1;
				while (*nm == ' ')
					nm++;
				if (*nm) {
					size_t nlen = strlen(nm);
					if (nlen >= sizeof(name_buf))
						nlen = sizeof(name_buf) - 1;
					memcpy(name_buf, nm, nlen);
					local_argv[2] = name_buf;
					local_argc = 3;
				}
			}
		}
		*status = commands[i].run(local_argc, local_argv);
		return true;
	}
	return false;
}
