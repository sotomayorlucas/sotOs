/* Production parser/glob/executor with a fake VFS IPC peer and dispatch sink. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include "execute.h"
#include "parser.h"

enum { ORCH_EP = 51 };
static sot_word_t mrs[512];
static const char *expected_line, *source_path, *destination_path;
static const unsigned char *source_data, *expected_data;
static size_t source_size, expected_size;
static int read_error, write_result, dispatch_result;
static unsigned reads, writes, lists, dispatched;

sot_word_t
sot_GetMR(int i)
{
	assert(i >= 0 && i < 512);
	return mrs[i];
}

void
sot_SetMR(int i, sot_word_t value)
{
	assert(i >= 0 && i < 512);
	mrs[i] = value;
}

sot_MessageInfo_t
sot_Call(sot_cap_t ep, sot_MessageInfo_t info)
{
	assert(ep == ORCH_EP);
	if (info.label == ORCH_OP_SOTFS_LS) {
		orch_sotfs_path_req_t req;
		memcpy(&req, mrs, sizeof(req));
		assert(info.length == sizeof(req) / sizeof(sot_word_t));
		assert(!strcmp(req.path, "/tmp"));
		orch_sotfs_ls_reply_t reply = {0};
		reply.entry_count = 3;
		strcpy(reply.entries[0].name, "a.txt");
		strcpy(reply.entries[1].name, "b.txt");
		strcpy(reply.entries[2].name, "other.bin");
		memcpy(mrs, &reply, sizeof(reply));
		lists++;
		return sot_MessageInfo_new(
		    0, 0, 0, sizeof(reply) / sizeof(sot_word_t));
	}
	if (info.label == ORCH_OP_SOTFS_CAT) {
		orch_sotfs_path_req_t req;
		memcpy(&req, mrs, sizeof(req));
		assert(info.length == sizeof(req) / sizeof(sot_word_t));
		assert(!strcmp(req.path, source_path));
		orch_sotfs_cat_reply_t reply = {0};
		reply.rc = read_error;
		reply.data_len = source_size;
		assert(source_size <= sizeof(reply.data));
		if (source_size)
			memcpy(reply.data, source_data, source_size);
		memcpy(mrs, &reply, sizeof(reply));
		reads++;
		return sot_MessageInfo_new(
		    0, 0, 0, sizeof(reply) / sizeof(sot_word_t));
	}
	assert(info.label == ORCH_OP_SOTFS_INSTALL);
	orch_sotfs_install_req_t req;
	memcpy(&req, mrs, sizeof(req));
	assert(info.length == sizeof(req) / sizeof(sot_word_t));
	assert(!strcmp(req.path, destination_path));
	assert(req.content_len == expected_size);
	assert(!memcmp(req.content, expected_data, expected_size));
	for (size_t i = expected_size; i < sizeof(req.content); i++)
		assert(req.content[i] == 0);
	writes++;
	return sot_MessageInfo_new(write_result, 0, 0, 0);
}

static int
dispatch(sot_cap_t ep, const char *line)
{
	assert(ep == ORCH_EP && expected_line != NULL);
	assert(!strcmp(line, expected_line));
	dispatched++;
	return dispatch_result;
}

static void
line_case(const char *input, const char *expanded, int result)
{
	expected_line = expanded;
	dispatch_result = result;
	unsigned before = dispatched, old_reads = reads, old_writes = writes;
	assert(sotshell_execute(ORCH_EP, input, dispatch) == result);
	assert(dispatched == before + 1 && reads == old_reads &&
	    writes == old_writes);
}

static void
redirect_case(const char *input,
    const char *data,
    size_t length,
    const char *output,
    size_t output_length,
    int error,
    int result)
{
	source_path = "/src";
	destination_path = "/dst";
	source_data = (const unsigned char *)data;
	expected_data = (const unsigned char *)output;
	source_size = length;
	expected_size = output_length;
	read_error = error;
	write_result = result;
	unsigned before = dispatched, old_reads = reads, old_writes = writes;
	assert(sotshell_execute(ORCH_EP, input, dispatch) ==
	    (error < 0 ? 1 : result));
	assert(dispatched == before && reads == old_reads + 1);
	assert(writes == old_writes + (error < 0 ? 0u : 1u));
}

int
main(void)
{
	sotshell_parser_init(ORCH_EP);
	line_case("sotinfo", "sotinfo", 0);
	line_case("quit", "quit", -255);
	line_case("  untouched\tline ", "  untouched\tline ", -3);
	line_case("", "", 0);
	line_case("alpha 'two words'", "alpha two words", 7);
	line_case("alpha one | beta two", "alpha one", 17);
	line_case("alpha one < /ignored", "alpha one", 17);
	line_case("alpha 'two words' > /ignored", "alpha two words", 17);
	line_case(
	    "cat /src >", "cat /src >", -1); /* Parse error: raw fallback. */
	line_case("cat /tmp/*.txt", "cat /tmp/a.txt /tmp/b.txt", 3);
	assert(lists == 1);
	line_case("cat /tmp/*.none", "cat /tmp/*.none", 1);
	assert(lists == 2);
	sotshell_parser_init(0);
	line_case("cat /tmp/*.txt", "cat /tmp/*.txt", 1);
	assert(lists == 2);
	sotshell_parser_init(ORCH_EP);

	redirect_case("cat /src > /dst",
	    "first\nsecond\n",
	    13,
	    "first\nsecond\n",
	    13,
	    0,
	    0);
	redirect_case("grep keep /src > /dst",
	    "drop\nkeep one\nkeep two",
	    22,
	    "keep one\nkeep two\n",
	    18,
	    0,
	    0);
	redirect_case("grep absent /src > /dst", "drop\n", 5, "", 0, 0, 0);
	redirect_case("cat /src > /dst", "", 0, "", 0, -2, 0);
	redirect_case("cat /src > /dst", "x", 1, "x", 1, 0, 28);
	/* Preserve current limitations: tail copies the CAT payload; >> still
     * performs INSTALL, and the payload is bounded rather than streamed. */
	redirect_case(
	    "tail /src >> /dst", "all\nlines\n", 10, "all\nlines\n", 10, 0, 0);
	char large[ORCH_SOTFS_CAT_MAX_BYTES];
	memset(large, 'x', sizeof(large));
	redirect_case("cat /src > /dst",
	    large,
	    sizeof(large),
	    large,
	    ORCH_SOTFS_INSTALL_CONTENT_MAX - 1,
	    0,
	    0);
	redirect_case("grep x /src > /dst", large, sizeof(large), "", 0, 0, 0);
	/* Embedded operators become syntax when a redirected argv is rebuilt.
     * The second reconstruction must fail, then release the re-entry guard. */
	unsigned before = dispatched;
	assert(sotshell_execute(
		   ORCH_EP, "alpha 'a | b' > /ignored", dispatch) == 1);
	assert(dispatched == before);
	line_case("alpha recover | beta", "alpha recover", -7);
	puts("line execution: PASS");
	return 0;
}
