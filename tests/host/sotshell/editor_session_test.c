/* Drive production editing and session code; replace only input and file IPC. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include "console.h"
#include "sotnano.h"

static seL4_Word mrs[128];
static char file_data[SOTNANO_BUF_MAX];
static size_t file_size, read_offset, write_offset;
static unsigned reads, writes, truncates;
static bool missing, fail_save;
static const char *keys;

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 128);
	return mrs[i];
}
void
seL4_SetMR(int i, seL4_Word v)
{
	assert(i >= 0 && i < 128);
	mrs[i] = v;
}
void
seL4_Yield(void)
{
	assert(!"test session unexpectedly ran out of input");
}
int
sotshell_console_getchar(void)
{
	assert(*keys);
	return (unsigned char)*keys++;
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep == 41);
	if (info.label == ORCH_OP_SOTFS_READ_AT) {
		orch_sotfs_read_at_req_t req;
		memcpy(&req, mrs, sizeof(req));
		assert(info.length == sizeof(req) / sizeof(seL4_Word));
		assert(!strcmp(req.path, "/tmp/session-test"));
		assert(req.offset == read_offset &&
		    req.max == ORCH_SOTFS_READ_AT_CHUNK);
		reads++;
		orch_sotfs_read_at_reply_t reply = {0};
		if (missing)
			reply.rc = -2;
		else {
			size_t n = file_size - read_offset;
			if (n > req.max)
				n = req.max;
			reply.len = n;
			memcpy(reply.data, file_data + read_offset, n);
			read_offset += n;
		}
		memcpy(mrs, &reply, sizeof(reply));
		return seL4_MessageInfo_new(
		    0, 0, 0, sizeof(reply) / sizeof(seL4_Word));
	}
	assert(info.label == ORCH_OP_SOTFS_WRITE_AT);
	orch_sotfs_write_at_req_t req;
	memcpy(&req, mrs, sizeof(req));
	assert(info.length == sizeof(req) / sizeof(seL4_Word));
	assert(!strcmp(req.path, "/tmp/session-test"));
	assert(req.len <= ORCH_SOTFS_WRITE_AT_CHUNK);
	writes++;
	if (fail_save) {
		fail_save = false;
		assert(req.offset == 0 && req.truncate == 1);
		return seL4_MessageInfo_new(28, 0, 0, 0);
	}
	if (req.truncate) {
		assert(req.offset == 0);
		file_size = write_offset = 0;
		truncates++;
	}
	assert(req.offset == write_offset);
	assert(req.offset + req.len <= sizeof(file_data));
	memcpy(file_data + req.offset, req.data, req.len);
	file_size = write_offset = req.offset + req.len;
	return seL4_MessageInfo_new(0, 0, 0, 0);
}

static void
session(const char *input)
{
	keys = input;
	read_offset = write_offset = 0;
	reads = writes = truncates = 0;
	assert(sotnano_run(41, "/tmp/session-test") == 0);
	assert(*keys == 0);
}

int
main(void)
{
	/* Multiple read/write chunks; a bracketed paste is inserted at the start. */
	memset(file_data, 'a', 600);
	file_size = 600;
	char input[400];
	strcpy(input, "\033[24;80R\033[200~");
	size_t prefix = strlen(input);
	memset(input + prefix, 'b', 300);
	strcpy(input + prefix + 300, "\033[201~\017\030");
	session(input);
	assert(file_size == 900 && reads > 1 && writes > 1 && truncates == 1);
	for (unsigned i = 0; i < file_size; i++)
		assert(file_data[i] == (i < 300 ? 'b' : 'a'));

	/* Failed save during exit keeps the buffer, cancel keeps the session,
     * then a successful retry persists the same edit. */
	memcpy(file_data, "old", 3);
	file_size = 3;
	fail_save = true;
	session("\033[24;80Rz\030y\030\033\030y");
	assert(file_size == 4 && !memcmp(file_data, "zold", 4));
	assert(writes == 2 && truncates == 1);

	/* Empty files still issue one truncating write. */
	memcpy(file_data, "abc", 3);
	file_size = 3;
	session("\033[24;80R\013\017\030");
	assert(file_size == 0 && writes == 1 && truncates == 1);

	/* ENOENT starts an editable empty buffer. */
	missing = true;
	session("\033[24;80Rnew\017\030");
	assert(file_size == 3 && !memcmp(file_data, "new", 3));
	assert(reads == 1 && writes == 1);
	missing = false;

	/* A paste has its own undo batch; undo cannot leak from the last session. */
	file_size = 0;
	session("\033[24;80R\033[200~paste\033[201~\032\017\030");
	assert(file_size == 0 && writes == 1);
	/* Oversized CSI numbers remain unrecognized, without integer overflow. */
	file_size = 0;
	session("\033[24;80R\033[999999999999999999999999999999~x\017\030");
	assert(file_size == 1 && file_data[0] == 'x' && writes == 1);

	/* Search, end-of-line movement and undo before a save use the same core. */
	memcpy(file_data, "one\ntwo\nthree", 13);
	file_size = 13;
	session("\033[24;80R\027two\n\033[F!\032?\017\030");
	assert(file_size == 14 && !memcmp(file_data, "one\ntwo?\nthree", 14));
	puts("editor session: PASS");
	return 0;
}
