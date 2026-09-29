/* Command routing and console-local actions. Domain modules own their IPC. */
#include <stdio.h>
#include <string.h>
#include "command_catalog.h"
#include "commands_files.h"
#include "commands_fixtures.h"
#include "commands_network.h"
#include "commands_observe.h"
#include "commands_process.h"
#include "commands_services.h"
#include "commands_system.h"
#include "dispatch.h"
#include "sotnano.h"

static int
command_help(const char *args)
{
	while (*args == ' ')
		args++;
	if (*args) {
		char name[32];
		size_t n = 0;
		while (args[n] && args[n] != ' ' && n < sizeof(name) - 1) {
			name[n] = args[n];
			n++;
		}
		name[n] = '\0';
		const struct sotshell_command *command =
		    sotshell_catalog_get(sotshell_catalog_find(name));
		if (!command || strcmp(name, command->name) != 0) {
			printf("help: unknown command '%s'\n", name);
			return 1;
		}
		printf("usage: %s%s%s\n%s\n",
		    command->name,
		    *command->arguments ? " " : "",
		    command->arguments,
		    command->description);
		return 0;
	}

	for (enum sotshell_command_group group = 0; group < SHELL_GROUP_COUNT;
	     group++) {
		printf("%s:\n  ", sotshell_catalog_group_name(group));
		size_t column = 2;
		for (enum sotshell_command_id id = SHELL_CMD_NONE + 1;
		     id < SHELL_CMD_COUNT;
		     id++) {
			const struct sotshell_command *command =
			    sotshell_catalog_get(id);
			if (command->group != group)
				continue;
			size_t length = strlen(command->name);
			if (column + length + (column > 2 ? 2 : 0) > 78) {
				printf("\n  ");
				column = 2;
			}
			if (column > 2) {
				printf("  ");
				column += 2;
			}
			printf("%s", command->name);
			column += length;
		}
		printf("\n");
	}
	printf(
	    "Use 'help <command>' for usage. Tab completes names and absolute paths.\n");
	printf(
	    "Other commands run through BusyBox at the operator's current directory.\n");
	return 0;
}

static int
console_command(
    seL4_CPtr orch_ep, enum sotshell_command_id id, const char *args)
{
	switch (id) {
	case SHELL_CMD_CLEAR:
		printf("\033[2J\033[H");
		fflush(stdout);
		return 0;
	case SHELL_CMD_HELP:
		return command_help(args);
	case SHELL_CMD_NANO:
	case SHELL_CMD_EDIT:
		while (*args == ' ')
			args++;
		if (!*args) {
			printf("usage: nano <path>\n");
			return -1;
		}
		return sotnano_run(orch_ep, args);
	default:
		return 1;
	}
}

int
sotshell_dispatch(seL4_CPtr orch_ep, const char *line)
{
	/* Preserve the original 31-byte command token and single-space delimiter. */
	char name[32];
	size_t n = 0;
	while (line[n] && line[n] != ' ' && n < sizeof(name) - 1) {
		name[n] = line[n];
		n++;
	}
	name[n] = '\0';
	const char *args = line[n] == ' ' ? line + n + 1 : "";
	enum sotshell_command_id id = sotshell_catalog_find(name);
	const struct sotshell_command *command = sotshell_catalog_get(id);
	int status;
	bool found = false;
	if (command) {
		switch (command->group) {
		case SHELL_GROUP_CONSOLE:
			return console_command(orch_ep, id, args);
		case SHELL_GROUP_PROCESS:
			found = sotshell_process_dispatch(
			    orch_ep, name, line, &status);
			break;
		case SHELL_GROUP_FILES:
			found = sotshell_files_dispatch(
			    orch_ep, name, args, &status);
			break;
		case SHELL_GROUP_NETWORK:
			found = sotshell_network_dispatch(
			    orch_ep, name, args, &status);
			break;
		case SHELL_GROUP_OBSERVE:
			found = sotshell_observe_dispatch(
			    orch_ep, name, args, &status);
			break;
		case SHELL_GROUP_SERVICES:
			found = sotshell_services_dispatch(name, args, &status);
			break;
		case SHELL_GROUP_SYSTEM:
			found = sotshell_system_dispatch(
			    orch_ep, name, args, &status);
			break;
		case SHELL_GROUP_FIXTURES:
			found =
			    sotshell_fixtures_dispatch(orch_ep, name, &status);
			break;
		case SHELL_GROUP_COUNT:
			break;
		}
	}
	/* Legacy prefix matches may still fail their argument/separator checks. */
	return found ? status : sotshell_process_exec(orch_ep, line);
}
