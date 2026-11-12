/* Deterministic IPC/backend boundary for the production operator dispatcher. */
#include <sot/ipc.h>
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lucas/operator_fs.h>
#include <orch/proto.h>
#include <sottrace/trace.h>
#include "operator_fs.h"

static sot_word_t registers[120];
static unsigned int gets, sets, replies, calls, traces;
static size_t request_words;
static int static_result, sotfs_result, sysroot_result;

static void
hex(const void *data, size_t size)
{
	const unsigned char *bytes = data;
	for (size_t i = 0; i < size; i++)
		printf("%02x", bytes[i]);
}

sot_word_t
sot_GetMR(int index)
{
	assert(index >= 0 && (size_t)index < request_words);
	assert((unsigned int)index == gets++ && replies == 0);
	return registers[index];
}

void
sot_SetMR(int index, sot_word_t value)
{
	assert(index >= 0 && index < 120 && replies == 0);
	assert((unsigned int)index == sets++);
	registers[index] = value;
}

void
sot_Reply(sot_MessageInfo_t info)
{
	assert(replies++ == 0 && info.length == sets && info.length <= 120);
	printf("@REPLY label=%" PRIu64 " words=%" PRIu64 " bytes=",
	    info.label,
	    info.length);
	hex(registers, info.length * sizeof(sot_word_t));
	putchar('\n');
}

void
trace_emit_fs(
    int slot, uint32_t pid, uint16_t op, uint64_t bytes, const char *path)
{
	assert(replies == 1);
	traces++;
	printf("@TRACE slot=%d pid=%u op=%u bytes=%" PRIu64 " path=%s\n",
	    slot,
	    pid,
	    op,
	    bytes,
	    path);
}

static int
list(const char *backend,
    const char *path,
    sotfs_dirent_t *out,
    int max,
    int result)
{
	assert(replies == 0);
	calls++;
	printf(
	    "@LIST %s path=%s max=%d result=%d\n", backend, path, max, result);
	for (int i = 0; i < result && i < max; i++) {
		memset(&out[i], 0x5a, sizeof(out[i]));
		if (i == 0)
			snprintf(out[i].name, sizeof(out[i].name), "tmp");
		else
			snprintf(
			    out[i].name, sizeof(out[i].name), "item-%d", i);
		out[i].size = (uint32_t)(i * 101);
		out[i].kind = (uint8_t)(1 + i % 2);
	}
	return result;
}

int
lucas_sotfs_list_dir(const char *path, sotfs_dirent_t *out, int max)
{
	return list("sotfs", path, out, max, sotfs_result);
}

int
lucas_static_list_dir(const char *path, void *out, int max)
{
	return list("static", path, out, max, static_result);
}

int
lucas_sysroot_list_dir(const char *path, void *out, int max)
{
	return list("sysroot", path, out, max, sysroot_result);
}

static int
read_bytes(const char *backend,
    const char *path,
    void *out,
    size_t max,
    uint64_t offset,
    int result)
{
	assert(replies == 0);
	calls++;
	if (result >= 0 && (size_t)result > max)
		result = (int)max;
	printf("@READ %s path=%s max=%zu off=%" PRIu64 " result=%d\n",
	    backend,
	    path,
	    max,
	    offset,
	    result);
	for (int i = 0; i < result; i++)
		((uint8_t *)out)[i] = (uint8_t)(offset + (unsigned int)i * 17u);
	return result;
}

int
lucas_sotfs_read_file(const char *path, void *out, size_t max)
{
	return read_bytes("sotfs", path, out, max, 0, sotfs_result);
}

int
lucas_static_read_file(const char *path, void *out, size_t max)
{
	return read_bytes("static", path, out, max, 0, static_result);
}

int
lucas_sysroot_read_abs(const char *path, void *out, size_t max)
{
	return read_bytes("sysroot", path, out, max, 0, sysroot_result);
}

int
lucas_sotfs_read_at(const char *path, uint32_t off, uint8_t *out, uint32_t max)
{
	return read_bytes("sotfs-at", path, out, max, off, sotfs_result);
}

int
lucas_sysroot_read_abs_at(const char *path, void *out, size_t max, int64_t off)
{
	return read_bytes(
	    "sysroot-at", path, out, max, (uint64_t)off, sysroot_result);
}

int
lucas_sotfs_install(const char *path, const void *data, size_t len)
{
	assert(replies == 0 && len <= ORCH_SOTFS_INSTALL_CONTENT_MAX);
	calls++;
	printf("@INSTALL path=%s len=%zu result=%d bytes=",
	    path,
	    len,
	    sotfs_result);
	hex(data, len);
	putchar('\n');
	return sotfs_result;
}

int
lucas_sotfs_write_at(const char *path,
    uint32_t off,
    const uint8_t *data,
    uint32_t len,
    int truncate)
{
	assert(replies == 0);
	calls++;
	printf("@WRITE path=%s off=%u len=%u trunc=%d result=%d bytes=",
	    path,
	    off,
	    len,
	    truncate,
	    sotfs_result);
	/* Oversized lengths characterize forwarding only, not backend safety. */
	hex(data,
	    len < ORCH_SOTFS_WRITE_AT_CHUNK ? len : ORCH_SOTFS_WRITE_AT_CHUNK);
	putchar('\n');
	return sotfs_result;
}

int
lucas_sotfs_mkdir(const char *path, uint32_t mode)
{
	assert(replies == 0);
	calls++;
	printf("@MKDIR path=%s mode=%o result=%d\n", path, mode, sotfs_result);
	return sotfs_result;
}

int
lucas_sotfs_unlink(const char *path)
{
	assert(replies == 0);
	calls++;
	printf("@RM path=%s result=%d\n", path, sotfs_result);
	return sotfs_result;
}

int
main(int argc, char **argv)
{
	assert(argc == 11);
	sot_word_t op = strtoul(argv[1], NULL, 0);
	request_words = strtoul(argv[3], NULL, 0);
	assert(request_words <= 120);
	static_result = atoi(argv[4]);
	sotfs_result = atoi(argv[5]);
	sysroot_result = atoi(argv[6]);
	uint32_t offset = (uint32_t)strtoul(argv[7], NULL, 0);
	uint32_t length = (uint32_t)strtoul(argv[8], NULL, 0);
	uint8_t truncate = (uint8_t)strtoul(argv[9], NULL, 0);
	unsigned int poison = (unsigned int)strtoul(argv[10], NULL, 0);
	union {
		orch_sotfs_path_req_t path;
		orch_sotfs_install_req_t install;
		orch_sotfs_read_at_req_t read;
		orch_sotfs_write_at_req_t write;
	} req = {0};
	if (strcmp(argv[2], "@long") == 0)
		memset(req.path.path, 'P', sizeof(req.path.path));
	else {
		assert(strlen(argv[2]) < sizeof(req.path.path));
		strcpy(req.path.path, argv[2]);
	}
	if (op == ORCH_OP_SOTFS_INSTALL) {
		req.install.content_len = length;
		for (size_t i = 0; i < sizeof(req.install.content); i++)
			req.install.content[i] = (uint8_t)(i * 23u);
	} else if (op == ORCH_OP_SOTFS_READ_AT) {
		req.read.offset = offset;
		req.read.max = length;
	} else if (op == ORCH_OP_SOTFS_WRITE_AT) {
		req.write.offset = offset;
		req.write.len = length;
		req.write.truncate = truncate;
		for (size_t i = 0; i < sizeof(req.write.data); i++)
			req.write.data[i] = (uint8_t)(i * 23u);
	}
	memset(registers, (int)poison, sizeof(registers));
	memcpy(registers, &req, sizeof(req));
	sot_word_t before[120];
	memcpy(before, registers, sizeof(before));
	sot_msg_t in;
	sot_msg_init(&in, 0);
	for (size_t i = 0; i < 120; i++)
		in.w[i] = registers[i];
	in.len = request_words;
	int handled = orch_operator_fs_dispatch(op, request_words, &in);
	if (!handled) {
		assert(gets == 0 && sets == 0 && replies == 0 && calls == 0 &&
		    traces == 0);
		assert(memcmp(before, registers, sizeof(before)) == 0);
	} else
		assert(replies == 1);
	printf(
	    "@DONE handled=%d gets=%u sets=%u replies=%u calls=%u traces=%u\n",
	    handled,
	    gets,
	    sets,
	    replies,
	    calls,
	    traces);
	return 0;
}
