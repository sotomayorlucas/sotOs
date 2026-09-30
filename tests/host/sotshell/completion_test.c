/* Completion buffer boundaries and real directory-reply layouts. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include "command_catalog.h"
#include "completion.h"

static sot_word_t mrs[256];
static orch_sotfs_ls_reply_t listing;
static const char *parent;
static unsigned calls;
static size_t reply_words;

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
	assert(ep == 54 && info.label == ORCH_OP_SOTFS_LS);
	assert(
	    info.length == sizeof(orch_sotfs_path_req_t) / sizeof(sot_word_t));
	orch_sotfs_path_req_t request = {0};
	strcpy(request.path, parent);
	assert(memcmp(&request, mrs, sizeof(request)) == 0);
	calls++;
	memset(mrs, 0, sizeof(mrs));
	memcpy(mrs, &listing, sizeof(listing));
	return sot_MessageInfo_new(0, 0, 0, reply_words);
}

static void
reset_reply(const char *directory)
{
	memset(&listing, 0, sizeof(listing));
	parent = directory;
	calls = 0;
	reply_words = sizeof(listing) / sizeof(sot_word_t);
}

static void
check(const char *input,
    size_t cursor,
    size_t capacity,
    sot_cap_t ep,
    completion_result_t result,
    const char *expected,
    size_t next_cursor)
{
	char buf[256];
	memset(buf, 0x5a, sizeof(buf));
	size_t len = strlen(input);
	memcpy(buf, input, len + 1);
	assert(capacity < sizeof(buf));
	unsigned char guard = (unsigned char)buf[capacity];
	assert(completion_complete(buf, capacity, &len, &cursor, ep) == result);
	assert(strcmp(buf, expected) == 0 && len == strlen(expected));
	assert(cursor == next_cursor && (unsigned char)buf[capacity] == guard);
}

int
main(void)
{
	assert(!sotshell_catalog_get(SHELL_CMD_NONE));
	assert(!sotshell_catalog_get(SHELL_CMD_COUNT));
	assert(!sotshell_catalog_get((enum sotshell_command_id) - 1));
	assert(sotshell_catalog_find(NULL) == SHELL_CMD_NONE);
	assert(!sotshell_catalog_group_name(SHELL_GROUP_COUNT));
	for (enum sotshell_command_id id = SHELL_CMD_NONE + 1;
	     id < SHELL_CMD_COUNT;
	     id++) {
		const struct sotshell_command *c = sotshell_catalog_get(id);
		assert(c && c->name && *c->name && c->arguments &&
		    c->description && *c->description);
		assert(sotshell_catalog_find(c->name) == id);
		assert(sotshell_catalog_group_name(c->group));
	}
	check("syst", 4, 64, 0, COMPLETION_UNIQUE, "systemctl ", 10);
	check("systREST", 4, 64, 0, COMPLETION_UNIQUE, "systemctl REST", 10);
	check("systemct", 8, 10, 0, COMPLETION_NONE, "systemct", 8);
	check("systemct", 8, 11, 0, COMPLETION_UNIQUE, "systemctl ", 10);
	check("cat syst", 8, 64, 0, COMPLETION_UNIQUE, "cat systemctl ", 14);
	check("no-such-command",
	    15,
	    64,
	    54,
	    COMPLETION_NONE,
	    "no-such-command",
	    15);
	check("SYST", 4, 64, 0, COMPLETION_NONE, "SYST", 4);
	check("python-", 7, 64, 0, COMPLETION_NONE, "python-", 7);
	puts("-- multiple --");
	check("synth", 5, 64, 54, COMPLETION_MULTIPLE, "synth", 5);
	assert(calls == 0);
	puts("-- all --");
	check("", 0, 64, 0, COMPLETION_MULTIPLE, "", 0);
	puts("-- end all --");

	reset_reply("/tmp");
	listing.entry_count = 2;
	strcpy(listing.entries[0].name, "alpha");
	listing.entries[0].kind = 1;
	strcpy(listing.entries[1].name, "directory");
	listing.entries[1].kind = 2;
	check("cat /tmp/al",
	    11,
	    64,
	    54,
	    COMPLETION_UNIQUE,
	    "cat /tmp/alpha ",
	    15);
	check("/tmp/di", 7, 64, 54, COMPLETION_UNIQUE, "/tmp/directory/", 15);
	check(
	    "/tmp/alTAIL", 7, 64, 54, COMPLETION_UNIQUE, "/tmp/alpha TAIL", 11);
	check("/tmp/z", 6, 64, 54, COMPLETION_NONE, "/tmp/z", 6);
	check("/tmp/al", 7, 10, 54, COMPLETION_NONE, "/tmp/al", 7);
	check("/tmp/al", 7, 64, 0, COMPLETION_NONE, "/tmp/al", 7);
	assert(calls == 5);
	puts("-- directories --");
	check("/tmp/", 5, 64, 54, COMPLETION_MULTIPLE, "/tmp/", 5);
	reply_words = 0;
	check("/tmp/al", 7, 64, 54, COMPLETION_NONE, "/tmp/al", 7);
	reply_words = sizeof(listing) / sizeof(sot_word_t) + 1;
	check("/tmp/al", 7, 64, 54, COMPLETION_UNIQUE, "/tmp/alpha ", 11);

	reset_reply("/");
	listing.entry_count = 1;
	strcpy(listing.entries[0].name, "alpha");
	listing.entries[0].kind = 1;
	check("/a", 2, 64, 54, COMPLETION_UNIQUE, "/alpha ", 7);
	memset(listing.entries[0].name, 'x', sizeof(listing.entries[0].name));
	char full[40] = "/";
	memset(full + 1, 'x', 32);
	full[33] = ' ';
	full[34] = '\0';
	check("/x", 2, 64, 54, COMPLETION_UNIQUE, full, 34);
	full[33] = 'x';
	check(full, 34, 64, 54, COMPLETION_NONE, full, 34);
	listing.entry_count = ORCH_SOTFS_LS_MAX_ENTRIES + 1;
	for (size_t i = 1; i < ORCH_SOTFS_LS_MAX_ENTRIES; i++) {
		memset(listing.entries[i].name,
		    'x',
		    sizeof(listing.entries[i].name));
		listing.entries[i].kind = 2;
	}
	puts("-- bounded names --");
	check("/x", 2, 64, 54, COMPLETION_MULTIPLE, "/x", 2);
	puts("-- end bounded names --");

	unsigned before = calls;
	char command[5] = "help";
	size_t command_len = 4, command_cursor = 5;
	assert(
	    completion_complete(
		command, sizeof(command), &command_len, &command_cursor, 54) ==
	    COMPLETION_NONE);
	assert(command_len == 4 && command_cursor == 5 &&
	    strcmp(command, "help") == 0);
	char bad[4] = "abc";
	size_t len = 3, cursor = 4;
	assert(completion_complete(bad, sizeof(bad), &len, &cursor, 54) ==
	    COMPLETION_NONE);
	assert(len == 3 && cursor == 4 && strcmp(bad, "abc") == 0);
	cursor = 3;
	assert(
	    completion_complete(bad, 3, &len, &cursor, 54) == COMPLETION_NONE);
	bad[3] = 'x';
	assert(
	    completion_complete(bad, 4, &len, &cursor, 54) == COMPLETION_NONE);
	bad[1] = '\0';
	bad[3] = '\0';
	assert(
	    completion_complete(bad, 4, &len, &cursor, 54) == COMPLETION_NONE);
	assert(
	    completion_complete(NULL, 4, &len, &cursor, 54) == COMPLETION_NONE);
	assert(
	    completion_complete(bad, 4, NULL, &cursor, 54) == COMPLETION_NONE);
	assert(completion_complete(bad, 4, &len, NULL, 54) == COMPLETION_NONE);
	assert(
	    completion_complete(bad, 0, &len, &cursor, 54) == COMPLETION_NONE);
	assert(calls == before);
	puts("completion: PASS");
	return 0;
}
