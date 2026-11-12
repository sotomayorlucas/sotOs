/* Exercise the complete file-command module; replace only orchestrator IPC. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include "commands_files.h"

enum { ORCH_EP = 41, MR_COUNT = 256, MAX_EXCHANGES = 4 };
struct exchange {
	sot_word_t op, label;
	size_t request_size, reply_words;
	unsigned char request[MR_COUNT * sizeof(sot_word_t)];
	unsigned char reply[MR_COUNT * sizeof(sot_word_t)];
};
static struct exchange exchanges[MAX_EXCHANGES];
static size_t queued, consumed;
static sot_word_t mrs[MR_COUNT];

sot_word_t
sot_GetMR(int i)
{
	assert(i >= 0 && i < MR_COUNT);
	return mrs[i];
}

void
sot_SetMR(int i, sot_word_t value)
{
	assert(i >= 0 && i < MR_COUNT);
	mrs[i] = value;
}

sot_MessageInfo_t
sot_Call(sot_cap_t ep, sot_MessageInfo_t info)
{
	assert(ep == ORCH_EP && consumed < queued);
	const struct exchange *e = &exchanges[consumed++];
	assert(info.label == e->op);
	assert(info.length * sizeof(sot_word_t) == e->request_size);
	assert(memcmp(mrs, e->request, e->request_size) == 0);
	/* Unreported words remain poisoned, to detect reads past reply length. */
	memset(mrs, 0xa5, sizeof(mrs));
	memcpy(mrs, e->reply, e->reply_words * sizeof(sot_word_t));
	return sot_MessageInfo_new(e->label, 0, 0, e->reply_words);
}

static void
expect(sot_word_t op,
    const void *request,
    size_t request_size,
    const void *reply,
    size_t reply_size,
    size_t reply_words,
    sot_word_t label)
{
	assert(queued < MAX_EXCHANGES && request_size <= sizeof(mrs));
	assert(reply_size <= sizeof(mrs) && reply_words <= MR_COUNT);
	struct exchange *e = &exchanges[queued++];
	memset(e, 0, sizeof(*e));
	e->op = op;
	e->label = label;
	e->request_size = request_size;
	e->reply_words = reply_words;
	memcpy(e->request, request, request_size);
	if (reply_size)
		memcpy(e->reply, reply, reply_size);
}

static void
expect_path(sot_word_t op,
    const char *path,
    const void *reply,
    size_t reply_size,
    size_t reply_words,
    sot_word_t label)
{
	orch_sotfs_path_req_t req = {0};
	assert(strlen(path) < sizeof(req.path));
	strcpy(req.path, path);
	expect(op, &req, sizeof(req), reply, reply_size, reply_words, label);
}

static void
dispatch(const char *name, const char *args, int expected_status)
{
	int status = -999;
	assert(sotshell_files_dispatch(ORCH_EP, name, args, &status));
	assert(status == expected_status && consumed == queued);
	consumed = queued = 0;
}

static void
cat_reply(const char *path, const char *data, int32_t rc)
{
	orch_sotfs_cat_reply_t reply = {0};
	reply.rc = rc;
	reply.data_len = strlen(data);
	assert(reply.data_len <= sizeof(reply.data));
	memcpy(reply.data, data, reply.data_len);
	expect_path(ORCH_OP_SOTFS_CAT,
	    path,
	    &reply,
	    sizeof(reply),
	    sizeof(reply) / sizeof(sot_word_t),
	    99);
}

static void
test_paths(void)
{
	assert(strcmp(sotshell_files_cwd(), "/") == 0);
	puts("-- unknown --");
	int status = 1234;
	assert(!sotshell_files_dispatch(ORCH_EP, "", "", &status));
	assert(!sotshell_files_dispatch(ORCH_EP, "cat-extra", "x", &status));
	assert(!sotshell_files_dispatch(ORCH_EP, "LS", "", &status));
	assert(status == 1234 && queued == consumed);
	puts("-- paths --");
	dispatch("cd", " \t/tmp//a/./b/../ \t", 0);
	assert(strcmp(sotshell_files_cwd(), "/tmp/a") == 0);
	dispatch("pwd", "ignored", 0);
	expect_path(ORCH_OP_SOTFS_LS, "/tmp/a", NULL, 0, 0, 7);
	dispatch("ls", "", 0);
	expect_path(ORCH_OP_SOTFS_LS, "/tmp/c", NULL, 0, 0, 0);
	dispatch("dir", "../c/", 0);
	expect_path(ORCH_OP_SOTFS_MKDIR, "/tmp/a/d", NULL, 0, 0, 0);
	dispatch("mkdir", "./d", 0);
	expect_path(ORCH_OP_SOTFS_RM, "/tmp/a", NULL, 0, 0, 9);
	dispatch("rm", "", 9);
	cat_reply("/tmp/a", "", -2);
	dispatch("cat", "  ", 1);
	dispatch("cd", "../../../../", 0);
	assert(strcmp(sotshell_files_cwd(), "/") == 0);
	dispatch("cd", "/absent/directory", 0);
	assert(strcmp(sotshell_files_cwd(), "/absent/directory") == 0);
	dispatch("cd", "", 0);
	assert(strcmp(sotshell_files_cwd(), "/") == 0);
	char long_path[300];
	memset(long_path, 'p', sizeof(long_path) - 1);
	long_path[sizeof(long_path) - 1] = '\0';
	dispatch("cd", long_path, 0);
	assert(strlen(sotshell_files_cwd()) == ORCH_SOTFS_PATH_MAX - 1);
	assert(sotshell_files_cwd()[0] == '/');
	dispatch("cd", "", 0);
	dispatch("cat", "", -1);
	dispatch("install", "path-only", 1);
	dispatch("grep", "pattern-only", 1);
	dispatch("bininstall", "  ", -1);

	orch_sotfs_ls_reply_t ls = {0};
	ls.entry_count = ORCH_SOTFS_LS_MAX_ENTRIES + 1;
	for (size_t i = 0; i < ORCH_SOTFS_LS_MAX_ENTRIES; ++i) {
		snprintf(ls.entries[i].name,
		    sizeof(ls.entries[i].name),
		    "entry%02zu",
		    i);
		ls.entries[i].kind = i == 0 ? 2 : 1;
		ls.entries[i].size = i;
	}
	puts("-- bounded listing --");
	expect_path(ORCH_OP_SOTFS_LS,
	    "/",
	    &ls,
	    sizeof(ls),
	    sizeof(ls) / sizeof(sot_word_t) + 2,
	    99);
	dispatch("ls", "/", 0);
	puts("-- end listing --");
}

static void
read_reply(uint32_t offset, uint32_t length, int32_t rc, char fill)
{
	orch_sotfs_read_at_req_t req = {0};
	strcpy(req.path, "/large");
	req.offset = offset;
	req.max = ORCH_SOTFS_READ_AT_CHUNK;
	orch_sotfs_read_at_reply_t reply = {0};
	reply.len = length;
	reply.rc = rc;
	memset(reply.data, fill, sizeof(reply.data));
	expect(ORCH_OP_SOTFS_READ_AT,
	    &req,
	    sizeof(req),
	    &reply,
	    sizeof(reply),
	    sizeof(reply) / sizeof(sot_word_t) + 1,
	    99);
}

static void
test_reads(void)
{
	puts("-- short reply --");
	expect_path(ORCH_OP_SOTFS_CAT, "/short", NULL, 0, 0, 99);
	dispatch("cat", "/short", 0);
	puts("-- short file --");
	char short_file[ORCH_SOTFS_CAT_MAX_BYTES];
	memset(short_file, 'S', sizeof(short_file) - 1);
	short_file[sizeof(short_file) - 1] = '\0';
	cat_reply("/short", short_file, 0);
	dispatch("cat", "/short", 0);
	puts("-- chunked --");
	orch_sotfs_cat_reply_t head = {0};
	head.data_len = UINT32_MAX;
	memset(head.data, 'H', sizeof(head.data));
	expect_path(ORCH_OP_SOTFS_CAT,
	    "/large",
	    &head,
	    sizeof(head),
	    sizeof(head) / sizeof(sot_word_t) + 1,
	    99);
	read_reply(512, UINT32_MAX, 0, 'M');
	read_reply(512 + ORCH_SOTFS_READ_AT_CHUNK, 3, 0, 'Z');
	dispatch("cat", "/large", 0);
	puts("-- partial error --");
	head.data_len = 512;
	expect_path(ORCH_OP_SOTFS_CAT,
	    "/large",
	    &head,
	    sizeof(head),
	    sizeof(head) / sizeof(sot_word_t),
	    0);
	read_reply(512, 123, -5, 'X');
	dispatch("cat", "/large", 0);
	puts("-- full head eof --");
	expect_path(ORCH_OP_SOTFS_CAT,
	    "/large",
	    &head,
	    sizeof(head),
	    sizeof(head) / sizeof(sot_word_t),
	    0);
	read_reply(512, 0, 0, 'X');
	dispatch("cat", "/large", 0);
	puts("-- tail --");
	cat_reply("/lines", "one\ntwo\nthree\nfour\nfive\nsix\nseven\n", 0);
	dispatch("tail", "/lines", 0);
	puts("-- bounded tail --");
	expect_path(ORCH_OP_SOTFS_CAT,
	    "/large",
	    &head,
	    sizeof(head),
	    sizeof(head) / sizeof(sot_word_t),
	    0);
	dispatch("tail", "/large", 0);
	puts("-- grep --");
	dispatch("cd", "/different", 0);
	cat_reply("relative", "yes first\nno\nyes last", 0);
	dispatch("grep", "yes relative", 0);
	cat_reply("relative", "nothing", 0);
	dispatch("grep", "absent relative", 0);
	cat_reply("relative", "one\ntwo", 0);
	dispatch("grep", " relative", 0);
	cat_reply("  relative", "x", -5);
	dispatch("grep", "yes   relative", 1);
	cat_reply("/different/missing", "", -2);
	dispatch("tail", "missing", 1);
	dispatch("cd", "", 0);
	puts("-- end reads --");
}

static void
install_reply(const char *args, const char *path, const char *content, int rc)
{
	orch_sotfs_install_req_t req = {0};
	strcpy(req.path, path);
	strcpy(req.content, content);
	req.content_len = strlen(content);
	expect(ORCH_OP_SOTFS_INSTALL, &req, sizeof(req), NULL, 0, 0, rc);
	dispatch("install", args, rc);
}

static void
binary_reply(const char *args, const char *src, const char *dest, int rc)
{
	orch_rwbin_install_req_t req = {0};
	strcpy(req.src, src);
	strcpy(req.dest, dest);
	expect(ORCH_OP_RWBIN_INSTALL, &req, sizeof(req), NULL, 0, 0, rc);
	dispatch("bininstall", args, rc);
}

static void
test_writes(void)
{
	dispatch("cd", "/different", 0);
	install_reply("relative two  spaces", "relative", "two  spaces", 0);
	install_reply(" leading", "", "leading", 17);
	install_reply("relative ", "relative", "", -5);
	char args[462], path[128], content[256];
	memset(args, 'p', 160);
	args[160] = ' ';
	memset(args + 161, 'c', 300);
	args[461] = '\0';
	memset(path, 'p', 127);
	path[127] = '\0';
	memset(content, 'c', 255);
	content[255] = '\0';
	install_reply(args, path, content, 0);
	binary_reply("  tool.bin", "tool.bin", "tool.bin", 0);
	binary_reply(" /tmp/tool custom extra", "/tmp/tool", "custom", 17);
	char long_src[101], src[64], dest[38];
	memset(long_src, 'b', 100);
	long_src[100] = '\0';
	memset(src, 'b', 63);
	src[63] = '\0';
	memset(dest, 'b', 37);
	dest[37] = '\0';
	/* The existing parser treats a long source's remainder as its destination. */
	binary_reply(long_src, src, dest, 0);
	dispatch("cd", "", 0);
}

int
main(void)
{
	test_paths();
	test_reads();
	test_writes();
	puts("file commands: PASS");
	return 0;
}
