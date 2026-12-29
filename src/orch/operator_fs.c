#include <sot/ipc.h>
/* Filesystem routing and IPC replies for the native operator console. */
#include "operator_fs.h"
#include <lucas/operator_fs.h>
#include <orch/proto.h>
#include <sottrace/trace.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(orch_sotfs_path_req_t) % sizeof(sot_word_t) == 0,
    "path requests must occupy whole message words");
_Static_assert(sizeof(orch_sotfs_install_req_t) % sizeof(sot_word_t) == 0,
    "install requests must occupy whole message words");
_Static_assert(sizeof(orch_sotfs_read_at_req_t) % sizeof(sot_word_t) == 0,
    "read requests must occupy whole message words");
_Static_assert(sizeof(orch_sotfs_ls_reply_t) % sizeof(sot_word_t) == 0,
    "directory replies must occupy whole message words");
_Static_assert(sizeof(orch_sotfs_cat_reply_t) % sizeof(sot_word_t) == 0,
    "file replies must occupy whole message words");
_Static_assert(sizeof(orch_sotfs_read_at_reply_t) % sizeof(sot_word_t) == 0,
    "read replies must occupy whole message words");

static int
is_sysroot(const char *path)
{
	return strcmp(path, "/usr") == 0 || strncmp(path, "/usr/", 5) == 0 ||
	    strcmp(path, "/lib") == 0 || strncmp(path, "/lib/", 5) == 0;
}

static int
is_sotfs(const char *path)
{
	return strcmp(path, "/tmp") == 0 || strncmp(path, "/tmp/", 5) == 0;
}

static int
list_directory(const char *path, sotfs_dirent_t *out, int max)
{
	if (!path || !*path)
		path = "/";
	if (is_sotfs(path))
		return lucas_sotfs_list_dir(path, out, max);
	if (is_sysroot(path))
		return lucas_sysroot_list_dir(path, out, max);
	int count = lucas_static_list_dir(path, out, max);
	/* Complete the operator root with mount points absent from the static tree. */
	if (strcmp(path, "/") == 0 && count >= 0) {
		static const char *extra[] = {
		    "tmp", "dev", "var", "run", "mnt", "opt"};
		for (size_t i = 0;
		     i < sizeof(extra) / sizeof(extra[0]) && count < max;
		     i++) {
			int duplicate = 0;
			for (int j = 0; j < count; j++) {
				if (strcmp(out[j].name, extra[i]) == 0) {
					duplicate = 1;
					break;
				}
			}
			if (duplicate)
				continue;
			strncpy(out[count].name, extra[i], 31);
			out[count].name[31] = '\0';
			out[count].size = 0;
			out[count].kind = 2;
			memset(out[count].pad, 0, sizeof(out[count].pad));
			count++;
		}
	}
	return count;
}

static int
read_file(const char *path, void *buf, size_t max)
{
	if (!path || !*path)
		return -2;
	if (is_sotfs(path))
		return lucas_sotfs_read_file(path, buf, max);
	if (is_sysroot(path))
		return lucas_sysroot_read_abs(path, buf, max);
	int count = lucas_static_read_file(path, buf, max);
	/* Canary and persistence aliases may live in the writable store. */
	if (count == -2) {
		int stored = lucas_sotfs_read_file(path, buf, max);
		if (stored >= 0)
			return stored;
	}
	return count;
}

static int
read_at(const char *path, uint32_t off, uint8_t *out, uint32_t max)
{
	if (!path || !*path)
		return -2;
	if (is_sysroot(path))
		return lucas_sysroot_read_abs_at(path, out, max, (int64_t)off);
	/* READ_AT retains its existing store route, without CAT's static fallback. */
	return lucas_sotfs_read_at(path, off, out, max);
}

static const char *
graph_path(const char *path)
{
	if (!path)
		return "/";
	/* Historical mkdir/unlink behavior strips the four-byte prefix, including
	 * /tmpfile. Changing it requires a separate path-semantics correction. */
	if (strncmp(path, "/tmp", 4) == 0) {
		const char *rest = path + 4;
		return *rest ? rest : "/";
	}
	return path;
}

/* Missing request words remain zero. Copy through words without aliasing the
 * request structure as a sot_word_t array. Every request begins with path[128]. */
static void
decode_request(
    const sot_msg_t *in, void *request, size_t size, sot_word_t request_words)
{
	memset(request, 0, size);
	size_t words = size / sizeof(sot_word_t);
	if (request_words < words)
		words = request_words;
	for (size_t i = 0; i < words; i++) {
		sot_word_t word = (sot_word_t)sot_msg_get(in, (unsigned)i);
		memcpy((char *)request + i * sizeof(word), &word, sizeof(word));
	}
	((char *)request)[ORCH_SOTFS_PATH_MAX - 1] = '\0';
}

static void
reply_data(const void *data, size_t size)
{
	sot_msg_t _m = {0};
	size_t words = size / sizeof(sot_word_t);
	for (size_t i = 0; i < words; i++) {
		sot_word_t word;
		memcpy(
		    &word, (const char *)data + i * sizeof(word), sizeof(word));
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, i, (uint64_t)(word));
	}
	_m.label = 0;
	_m.len = words;
	sot_msg_reply(&_m);
}

static void
reply_status(int rc)
{
	sot_msg_t _m = {0};
	sot_msg_init(&_m, 0);
	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)rc));
	_m.label = rc != 0 ? 1 : 0;
	_m.len = 1;
	sot_msg_reply(&_m);
}

static void
handle_list(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_path_req_t req;
	decode_request(in, &req, sizeof(req), words);
	orch_sotfs_ls_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	sotfs_dirent_t entries[ORCH_SOTFS_LS_MAX_ENTRIES];
	int count =
	    list_directory(req.path, entries, ORCH_SOTFS_LS_MAX_ENTRIES);
	/* The existing LS wire reply represents backend errors as an empty list. */
	if (count >= 0) {
		reply.entry_count = (uint32_t)count;
		for (int i = 0; i < count && i < ORCH_SOTFS_LS_MAX_ENTRIES;
		     i++) {
			memcpy(reply.entries[i].name, entries[i].name, 32);
			reply.entries[i].size = entries[i].size;
			reply.entries[i].kind = entries[i].kind;
		}
	}
	reply_data(&reply, sizeof(reply));
	printf(
	    "[orch] sotShell SOTFS_LS path=%s · %d entries\n", req.path, count);
}

static void
handle_cat(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_path_req_t req;
	decode_request(in, &req, sizeof(req), words);
	orch_sotfs_cat_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	int count = read_file(req.path, reply.data, ORCH_SOTFS_CAT_MAX_BYTES);
	reply.rc = count < 0 ? count : 0;
	reply.data_len = count < 0 ? 0 : (uint32_t)count;
	reply_data(&reply, sizeof(reply));
	/* Operator reads use the system ring (slot -1, pid 0), after replying. */
	if (count >= 0)
		trace_emit_fs(-1, 0, SG_EV_FS_READ, (uint64_t)count, req.path);
	printf(
	    "[orch] sotShell SOTFS_CAT path=%s · %d bytes\n", req.path, count);
}

static void
handle_install(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_install_req_t req;
	decode_request(in, &req, sizeof(req), words);
	if (req.content_len > ORCH_SOTFS_INSTALL_CONTENT_MAX)
		req.content_len = ORCH_SOTFS_INSTALL_CONTENT_MAX;
	int rc = lucas_sotfs_install(req.path, req.content, req.content_len);
	reply_status(rc);
	if (rc == 0)
		trace_emit_fs(
		    -1, 0, SG_EV_FS_WRITE, (uint64_t)req.content_len, req.path);
	printf("[orch] sotShell SOTFS_INSTALL path=%s len=%u rc=%d\n",
	    req.path,
	    req.content_len,
	    rc);
}

static void
handle_write(const sot_msg_t *in, sot_word_t words)
{
	sot_msg_t _m = {0};
	orch_sotfs_write_at_req_t req;
	decode_request(in, &req, sizeof(req), words);
	/* Native console callers bound len to the inline buffer. The existing
	 * protocol forwards this field unchanged; it is not a general VFS API. */
	int rc = lucas_sotfs_write_at(
	    req.path, req.offset, req.data, req.len, req.truncate);
	sot_msg_init(&_m, 0);
	_m.label = (unsigned)(rc < 0 ? -rc : 0);
	_m.len = 0;
	sot_msg_reply(&_m);
	printf(
	    "[orch] sotShell SOTFS_WRITE_AT path=%s off=%u len=%u trunc=%u rc=%d\n",
	    req.path,
	    req.offset,
	    req.len,
	    req.truncate,
	    rc);
}

static void
handle_read(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_read_at_req_t req;
	decode_request(in, &req, sizeof(req), words);
	orch_sotfs_read_at_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	uint32_t want = req.max > ORCH_SOTFS_READ_AT_CHUNK
	    ? ORCH_SOTFS_READ_AT_CHUNK
	    : req.max;
	int count = read_at(req.path, req.offset, reply.data, want);
	reply.rc = count;
	reply.len = count > 0 ? (uint32_t)count : 0;
	reply_data(&reply, sizeof(reply));
	/* Only the first nonempty page contributes a read trace. */
	if (count > 0 && req.offset == 0)
		trace_emit_fs(-1, 0, SG_EV_FS_READ, (uint64_t)count, req.path);
	printf("[orch] sotShell SOTFS_READ_AT path=%s off=%u rc=%d\n",
	    req.path,
	    req.offset,
	    count);
}

static void
handle_mkdir(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_path_req_t req;
	decode_request(in, &req, sizeof(req), words);
	int rc = lucas_sotfs_mkdir(graph_path(req.path), 0755);
	reply_status(rc);
	printf("[orch] sotShell SOTFS_MKDIR path=%s rc=%d\n", req.path, rc);
}

static void
handle_unlink(const sot_msg_t *in, sot_word_t words)
{
	orch_sotfs_path_req_t req;
	decode_request(in, &req, sizeof(req), words);
	int rc = lucas_sotfs_unlink(graph_path(req.path));
	reply_status(rc);
	printf("[orch] sotShell SOTFS_RM path=%s rc=%d\n", req.path, rc);
}

int
orch_operator_fs_dispatch(
    sot_word_t op, sot_word_t request_words, const sot_msg_t *in)
{
	switch (op) {
	case ORCH_OP_SOTFS_LS:
		handle_list(in, request_words);
		break;
	case ORCH_OP_SOTFS_CAT:
		handle_cat(in, request_words);
		break;
	case ORCH_OP_SOTFS_INSTALL:
		handle_install(in, request_words);
		break;
	case ORCH_OP_SOTFS_WRITE_AT:
		handle_write(in, request_words);
		break;
	case ORCH_OP_SOTFS_READ_AT:
		handle_read(in, request_words);
		break;
	case ORCH_OP_SOTFS_MKDIR:
		handle_mkdir(in, request_words);
		break;
	case ORCH_OP_SOTFS_RM:
		handle_unlink(in, request_words);
		break;
	default:
		return 0;
	}
	return 1;
}
