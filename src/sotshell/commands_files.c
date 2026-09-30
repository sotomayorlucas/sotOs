#include <sot/ipc.h>
/* Native operator filesystem commands and working-directory ownership.
 * Requests use the orchestrator IPC view, not the Linux guest ABI. */
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include "commands_files.h"
#include "command_catalog.h"

static char cwd[ORCH_SOTFS_PATH_MAX] = "/";

const char *
sotshell_files_cwd(void)
{
	return cwd;
}

static int
cmd_ls(sot_cap_t orch_ep, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "/tmp", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_LS;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	orch_sotfs_ls_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> ls %s · %u entries\n", req.path, reply.entry_count);
	for (uint32_t i = 0;
	     i < reply.entry_count && i < ORCH_SOTFS_LS_MAX_ENTRIES;
	     ++i) {
		const orch_sotfs_dirent_t *e = &reply.entries[i];
		const char *kind_str = (e->kind == 2) ? "dir" : "file";
		printf("  %-24s %4u bytes  %s\n", e->name, e->size, kind_str);
	}
	return 0;
}

static int
cmd_cat(sot_cap_t orch_ep, const char *path)
{
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	for (size_t i = 0; i < nwords; ++i)
		sot_SetMR(i, src[i]);
	sot_MessageInfo_t info =
	    sot_MessageInfo_new(ORCH_OP_SOTFS_CAT, 0, 0, nwords);
	info = sot_Call(orch_ep, info);

	orch_sotfs_cat_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = sot_MessageInfo_get_length(info);
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_GetMR(i);

	printf("sotos> cat %s\n", req.path);
	if (reply.rc < 0) {
		printf("[cat] error rc=%d\n", reply.rc);
		return 1;
	}

	/* A full CAT head may have more data. Continue with READ_AT until a
	 * short read, EOF, or error; continuation errors retain partial output. */
	uint32_t shown = reply.data_len;
	if (shown > ORCH_SOTFS_CAT_MAX_BYTES)
		shown = ORCH_SOTFS_CAT_MAX_BYTES;
	for (uint32_t k = 0; k < shown; ++k)
		putchar((char)reply.data[k]);

	uint32_t off = shown;
	while (shown == ORCH_SOTFS_CAT_MAX_BYTES) {
		orch_sotfs_read_at_req_t rreq;
		memset(&rreq, 0, sizeof(rreq));
		strncpy(rreq.path, req.path, ORCH_SOTFS_PATH_MAX - 1);
		rreq.offset = off;
		rreq.max = ORCH_SOTFS_READ_AT_CHUNK;
		size_t nw = sizeof(rreq) / sizeof(sot_word_t);
		sot_word_t *s2 = (sot_word_t *)&rreq;
		for (size_t i = 0; i < nw; ++i)
			sot_SetMR(i, s2[i]);
		sot_MessageInfo_t ri = sot_Call(orch_ep,
		    sot_MessageInfo_new(ORCH_OP_SOTFS_READ_AT, 0, 0, nw));
		orch_sotfs_read_at_reply_t rrep;
		memset(&rrep, 0, sizeof(rrep));
		size_t rl = sot_MessageInfo_get_length(ri);
		size_t rn = sizeof(rrep) / sizeof(sot_word_t);
		if (rl > rn)
			rl = rn;
		sot_word_t *d2 = (sot_word_t *)&rrep;
		for (size_t i = 0; i < rl; ++i)
			d2[i] = sot_GetMR(i);
		if (rrep.rc < 0 || rrep.len == 0)
			break;
		uint32_t got = rrep.len > ORCH_SOTFS_READ_AT_CHUNK
		    ? ORCH_SOTFS_READ_AT_CHUNK
		    : rrep.len;
		for (uint32_t k = 0; k < got; ++k)
			putchar((char)rrep.data[k]);
		off += got;
		if (got < ORCH_SOTFS_READ_AT_CHUNK)
			break; /* short read = EOF */
	}
	putchar('\n');
	return 0;
}

static int
cmd_install(sot_cap_t orch_ep, const char *path, const char *content)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_install_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);
	size_t clen = content ? strlen(content) : 0;
	if (clen >= ORCH_SOTFS_INSTALL_CONTENT_MAX)
		clen = ORCH_SOTFS_INSTALL_CONTENT_MAX - 1;
	memcpy(req.content, content ? content : "", clen);
	req.content_len = (uint32_t)clen;

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_INSTALL;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("sotos> install %s · %zu bytes · OK\n", req.path, clen);
	} else {
		printf("sotos> install %s · FAILED (rc=%lu)\n",
		    req.path,
		    (unsigned long)rc);
	}
	return (int)rc;
}

/* Copy a binstore name or absolute sotFS path into the writable binstore.
 * The installed name shadows the read-only entry when a process is spawned. */
static int
cmd_bininstall(sot_cap_t orch_ep, const char *args)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	/* The destination defaults to the source name. */
	char src[64] = {0};
	char dest[64] = {0};
	if (args) {
		while (*args == ' ')
			++args;
		size_t si = 0;
		while (args[si] && args[si] != ' ' && si < sizeof(src) - 1) {
			src[si] = args[si];
			++si;
		}
		src[si] = '\0';
		const char *d = args + si;
		while (*d == ' ')
			++d;
		size_t di = 0;
		while (d[di] && d[di] != ' ' && di < sizeof(dest) - 1) {
			dest[di] = d[di];
			++di;
		}
		dest[di] = '\0';
	}
	if (src[0] == '\0') {
		printf("sotos> usage: bininstall <src> [dest]\n");
		return -1;
	}
	if (dest[0] == '\0')
		strncpy(dest, src, sizeof(dest) - 1);

	orch_rwbin_install_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.src, src, sizeof(req.src) - 1);
	strncpy(req.dest, dest, sizeof(req.dest) - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *mr = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(mr[i]));
	_m.label = ORCH_OP_RWBIN_INSTALL;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("sotos> bininstall %s -> rwbinstore:%s · OK\n",
		    req.src,
		    req.dest);
	} else {
		printf("sotos> bininstall %s -> %s · FAILED (rc=%lu)\n",
		    req.src,
		    req.dest,
		    (unsigned long)rc);
	}
	return (int)rc;
}

static int
cmd_mkdir(sot_cap_t orch_ep, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_MKDIR;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("sotos> mkdir %s · OK\n", req.path);
	} else {
		printf("sotos> mkdir %s · FAILED (rc=%lu)\n",
		    req.path,
		    (unsigned long)rc);
	}
	return (int)rc;
}

static int
cmd_rm(sot_cap_t orch_ep, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_RM;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("sotos> rm %s · OK\n", req.path);
	} else {
		printf("sotos> rm %s · FAILED (rc=%lu)\n",
		    req.path,
		    (unsigned long)rc);
	}
	return (int)rc;
}

static int
cmd_tail(sot_cap_t orch_ep, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_CAT;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	orch_sotfs_cat_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> tail %s\n", req.path);
	if (reply.rc < 0) {
		printf("[tail] error rc=%d\n", reply.rc);
		return 1;
	}

	uint32_t data_len = reply.data_len;
	if (data_len >= ORCH_SOTFS_CAT_MAX_BYTES)
		data_len = ORCH_SOTFS_CAT_MAX_BYTES - 1;
	reply.data[data_len] = '\0';

	/* Find start of last 5 lines (scan backwards for 5 newlines). */
	const char *text = (const char *)reply.data;
	const char *start = text;
	int newlines = 0;
	const char *p = text + data_len;
	/* Skip trailing newline if present. */
	if (p > text && *(p - 1) == '\n')
		p--;
	while (p > text) {
		p--;
		if (*p == '\n') {
			newlines++;
			if (newlines >= 5) {
				start = p + 1;
				break;
			}
		}
	}
	printf("%s\n", start);
	return 0;
}

static int
cmd_grep(sot_cap_t orch_ep, const char *pattern, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path ? path : "", ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_CAT;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;

	orch_sotfs_cat_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> grep %s %s\n", pattern ? pattern : "", req.path);
	if (reply.rc < 0) {
		printf("[grep] error rc=%d\n", reply.rc);
		return 1;
	}

	uint32_t data_len = reply.data_len;
	if (data_len >= ORCH_SOTFS_CAT_MAX_BYTES)
		data_len = ORCH_SOTFS_CAT_MAX_BYTES - 1;
	reply.data[data_len] = '\0';

	/* Scan line by line, print those containing pattern. */
	char *text = (char *)reply.data;
	char *line_start = text;
	int matches = 0;
	while (*line_start) {
		char *nl = strchr(line_start, '\n');
		if (nl)
			*nl = '\0';
		if (!pattern || strstr(line_start, pattern)) {
			printf("%s\n", line_start);
			matches++;
		}
		if (nl) {
			*nl = '\n';
			line_start = nl + 1;
		} else {
			break;
		}
	}
	if (matches == 0) {
		printf("[grep] no matches\n");
	}
	return 0;
}

static const char *
resolve_op_path(const char *arg, char *out, size_t outsz)
{
	char joined[ORCH_SOTFS_PATH_MAX * 2];
	if (!arg)
		arg = "";
	while (*arg == ' ' || *arg == '\t')
		++arg;
	if (arg[0] == '/')
		snprintf(joined, sizeof(joined), "%s", arg);
	else if (arg[0] == '\0')
		snprintf(joined, sizeof(joined), "%s", cwd);
	else if (strcmp(cwd, "/") == 0)
		snprintf(joined, sizeof(joined), "/%s", arg);
	else
		snprintf(joined, sizeof(joined), "%s/%s", cwd, arg);

	/* Trim trailing whitespace from the argument tail. */
	size_t jl = strlen(joined);
	while (jl > 0 && (joined[jl - 1] == ' ' || joined[jl - 1] == '\t'))
		joined[--jl] = '\0';

	/* Normalize segments in place. */
	char *seg[64];
	int n = 0;
	for (char *p = strtok(joined, "/"); p; p = strtok(NULL, "/")) {
		if (strcmp(p, ".") == 0)
			continue;
		if (strcmp(p, "..") == 0) {
			if (n)
				n--;
			continue;
		}
		if (n < 64)
			seg[n++] = p;
	}
	if (n == 0) {
		snprintf(out, outsz, "/");
		return out;
	}
	size_t w = 0;
	out[0] = '\0';
	for (int k = 0; k < n && w + 1 < outsz; ++k)
		w += snprintf(out + w, outsz - w, "/%s", seg[k]);
	return out;
}

static int
cmd_pwd(void)
{
	printf("%s\n", cwd);
	return 0;
}

/* No operator stat op: cd records the path without checking existence.
 * An empty argument selects the operator home, "/". */
static int
cmd_cd(const char *arg)
{
	char resolved[ORCH_SOTFS_PATH_MAX];
	resolve_op_path((arg && *arg) ? arg : "/", resolved, sizeof(resolved));
	strncpy(cwd, resolved, sizeof(cwd) - 1);
	cwd[sizeof(cwd) - 1] = '\0';
	return 0;
}

static int
install_from_args(sot_cap_t orch_ep, const char *args)
{
	/* Split the raw tail once; content keeps any remaining spaces. */
	const char *rest = args;
	const char *sp = strchr(rest, ' ');
	if (!sp) {
		printf("[sotshell] install: usage: install <path> <content>\n");
		return 1;
	}
	char path_buf[128];
	size_t plen = (size_t)(sp - rest);
	if (plen >= sizeof(path_buf))
		plen = sizeof(path_buf) - 1;
	memcpy(path_buf, rest, plen);
	path_buf[plen] = '\0';
	const char *content = sp + 1;
	return cmd_install(orch_ep, path_buf, content);
}

static int
grep_from_args(sot_cap_t orch_ep, const char *args)
{
	/* The path is passed through, without cwd normalization. */
	const char *rest = args;
	const char *sp = strchr(rest, ' ');
	if (!sp) {
		printf("[sotshell] grep: usage: grep <pattern> <path>\n");
		return 1;
	}
	char pat_buf[64];
	size_t plen = (size_t)(sp - rest);
	if (plen >= sizeof(pat_buf))
		plen = sizeof(pat_buf) - 1;
	memcpy(pat_buf, rest, plen);
	pat_buf[plen] = '\0';
	const char *gpath = sp + 1;
	return cmd_grep(orch_ep, pat_buf, gpath);
}

bool
sotshell_files_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	char resolved[ORCH_SOTFS_PATH_MAX];

	if (id == SHELL_CMD_LS || id == SHELL_CMD_DIR) {
		*status = cmd_ls(
		    orch_ep, resolve_op_path(args, resolved, sizeof(resolved)));
	} else if (id == SHELL_CMD_CD) {
		*status = cmd_cd(args);
	} else if (id == SHELL_CMD_PWD) {
		*status = cmd_pwd();
	} else if (id == SHELL_CMD_CAT) {
		if (!*args) {
			printf("usage: cat <path>\n");
			*status = -1;
		} else {
			*status = cmd_cat(orch_ep,
			    resolve_op_path(args, resolved, sizeof(resolved)));
		}
	} else if (id == SHELL_CMD_INSTALL) {
		*status = install_from_args(orch_ep, args);
	} else if (id == SHELL_CMD_MKDIR) {
		*status = cmd_mkdir(
		    orch_ep, resolve_op_path(args, resolved, sizeof(resolved)));
	} else if (id == SHELL_CMD_RM) {
		*status = cmd_rm(
		    orch_ep, resolve_op_path(args, resolved, sizeof(resolved)));
	} else if (id == SHELL_CMD_TAIL) {
		*status = cmd_tail(
		    orch_ep, resolve_op_path(args, resolved, sizeof(resolved)));
	} else if (id == SHELL_CMD_GREP) {
		*status = grep_from_args(orch_ep, args);
	} else if (id == SHELL_CMD_BININSTALL) {
		*status = cmd_bininstall(orch_ep, args);
	} else {
		return false;
	}
	return true;
}
