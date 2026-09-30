#include <sot/ipc.h>
/* Wildcard matching and one-directory expansion into caller-owned storage.
 * Only the final path component is matched. Relative patterns scan /tmp. */
#include "glob.h"
#include <orch/proto.h>
#include <string.h>
#include <stdint.h>

/* Remember the latest star and retry its suffix at the next name byte.
 * This uses constant stack space, including for alternating stars/literals. */
int
glob_match(const char *pattern, const char *name)
{
	if (!pattern || !name)
		return 0;
	const char *suffix = NULL, *retry = NULL;
	while (*name) {
		if (*pattern == '*') {
			suffix = ++pattern;
			retry = name;
		} else if (*pattern == '?' || *pattern == *name) {
			pattern++;
			name++;
		} else if (suffix) {
			pattern = suffix;
			name = ++retry;
		} else {
			return 0;
		}
	}
	while (*pattern == '*')
		pattern++;
	return *pattern == '\0';
}

/* Split off the literal directory, using /tmp when there is no slash. */
static void
split_dir_pattern(
    const char *pattern, char *dir, size_t dirsz, const char **basename_out)
{
	const char *last_slash = strrchr(pattern, '/');
	if (!last_slash) {
		strncpy(dir, "/tmp", dirsz - 1);
		dir[dirsz - 1] = '\0';
		*basename_out = pattern;
		return;
	}
	size_t dlen = (size_t)(last_slash - pattern);
	if (dlen == 0) {
		strncpy(dir, "/", dirsz - 1);
	} else {
		if (dlen >= dirsz)
			dlen = dirsz - 1;
		memcpy(dir, pattern, dlen);
		dir[dlen] = '\0';
	}
	*basename_out = last_slash + 1;
}

/* Missing reply words stay zero; the historical label is not interpreted. */
static orch_sotfs_ls_reply_t
sotfs_ls_dir(sot_cap_t orch_ep, const char *path)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path, ORCH_SOTFS_PATH_MAX - 1);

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
	return reply;
}

static int
literal_result(
    const char *pattern, struct glob_result *result, char *buf, size_t capacity)
{
	size_t length = strlen(pattern);
	if (length + 1 > capacity)
		return -1;
	memcpy(buf, pattern, length + 1);
	result->out_paths[0] = buf;
	result->n_matches = 1;
	return 1;
}

/* glob_expand — see glob.h */
int
glob_expand(const char *pattern,
    sot_cap_t orch_ep,
    struct glob_result *result,
    char *buf,
    size_t bufsz)
{
	if (!pattern || !result || !buf)
		return -1;
	memset(result, 0, sizeof(*result));

	/* No wildcard · single-match identity case. */
	if (!strpbrk(pattern, "*?"))
		return literal_result(pattern, result, buf, bufsz);

	char dir[MAX_GLOB_PATH_LEN];
	const char *base_pat = NULL;
	split_dir_pattern(pattern, dir, sizeof(dir), &base_pat);

	/* List directory via VFS. */
	orch_sotfs_ls_reply_t reply = sotfs_ls_dir(orch_ep, dir);

	size_t buf_used = 0;
	int n = 0;
	for (uint32_t i = 0; i < reply.entry_count &&
	     i < ORCH_SOTFS_LS_MAX_ENTRIES && n < MAX_GLOB_EXPANSIONS;
	     ++i) {
		/* A wire name may occupy all 32 bytes without a NUL. */
		char name[sizeof(reply.entries[i].name) + 1];
		memcpy(
		    name, reply.entries[i].name, sizeof(reply.entries[i].name));
		name[sizeof(name) - 1] = '\0';
		if (!glob_match(base_pat, name))
			continue;

		/* Compose full path "<dir>/<name>" into buf. */
		size_t dlen = strlen(dir);
		size_t nlen = strlen(name);
		int need_slash = (dlen > 0 && dir[dlen - 1] != '/');
		size_t total = dlen + (need_slash ? 1 : 0) + nlen + 1;
		if (buf_used + total > bufsz)
			break;

		char *p = buf + buf_used;
		memcpy(p, dir, dlen);
		size_t pos = dlen;
		if (need_slash)
			p[pos++] = '/';
		memcpy(p + pos, name, nlen);
		pos += nlen;
		p[pos] = '\0';

		result->out_paths[n++] = p;
		buf_used += total;
	}
	result->n_matches = n;

	/* No accepted path, including insufficient space: preserve the literal. */
	return n ? n : literal_result(pattern, result, buf, bufsz);
}
