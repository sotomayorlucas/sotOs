/* Prepare native command lines and execute the existing redirection subset.
 * Pipes execute only their first command. cat/tail/grep redirection uses CAT
 * then INSTALL, bounded by the IPC payload; it is not a libc stdout capture.
 * Other redirections retain the diagnostic and normal command fallback. */
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>

#include "execute.h"
#include "parser.h"

static int dispatch_argv(
    seL4_CPtr orch_ep, const struct cmd *c, sotshell_dispatch_fn dispatch);

static int
execute_pipeline(seL4_CPtr orch_ep,
    const struct parsed_pipeline *pl,
    sotshell_dispatch_fn dispatch)
{
	if (pl->n_cmds == 0)
		return 0;

	if (pl->n_cmds > 1) {
		printf(
		    "[parser] pipes not yet supported · running first command only\n");
	}

	const struct cmd *c = &pl->cmds[0];
	if (c->argc == 0)
		return 0;

	/* Redirection-to-file via cat-based shim.                                */
	/* If the first argv is a sotfs-backed reader (cat/tail/grep) and we have */
	/* stdout_path, capture its output by re-issuing ORCH_OP_SOTFS_CAT and    */
	/* writing through ORCH_OP_SOTFS_INSTALL.  Limited to 256 bytes by the     */
	/* INSTALL payload cap.                                                     */
	if (c->stdout_path && c->argc >= 2) {
		const char *cmd0 = c->argv[0];
		const char *src_path = NULL;
		const char *pattern = NULL;
		int is_grep = 0;
		if (strcmp(cmd0, "cat") == 0 || strcmp(cmd0, "tail") == 0) {
			src_path = c->argv[1];
		} else if (strcmp(cmd0, "grep") == 0 && c->argc >= 3) {
			pattern = c->argv[1];
			src_path = c->argv[2];
			is_grep = 1;
		}

		if (src_path) {
			/* Read source file via SOTFS_CAT. */
			orch_sotfs_path_req_t req;
			memset(&req, 0, sizeof(req));
			strncpy(req.path, src_path, ORCH_SOTFS_PATH_MAX - 1);
			size_t nwords = sizeof(req) / sizeof(seL4_Word);
			seL4_Word *src = (seL4_Word *)&req;
			for (size_t i = 0; i < nwords; ++i)
				seL4_SetMR(i, src[i]);
			seL4_MessageInfo_t info = seL4_MessageInfo_new(
			    ORCH_OP_SOTFS_CAT, 0, 0, nwords);
			info = seL4_Call(orch_ep, info);

			orch_sotfs_cat_reply_t reply;
			memset(&reply, 0, sizeof(reply));
			size_t rlen = seL4_MessageInfo_get_length(info);
			size_t rnwords = sizeof(reply) / sizeof(seL4_Word);
			if (rlen > rnwords)
				rlen = rnwords;
			seL4_Word *dst = (seL4_Word *)&reply;
			for (size_t i = 0; i < rlen; ++i)
				dst[i] = seL4_GetMR(i);

			if (reply.rc < 0) {
				printf(
				    "[parser] redir source read failed rc=%d\n",
				    reply.rc);
				return 1;
			}

			uint32_t dl = reply.data_len;
			if (dl >= ORCH_SOTFS_CAT_MAX_BYTES)
				dl = ORCH_SOTFS_CAT_MAX_BYTES - 1;
			reply.data[dl] = '\0';

			/* Filter for grep. */
			char filt[ORCH_SOTFS_INSTALL_CONTENT_MAX];
			size_t flen = 0;
			const char *to_write = (const char *)reply.data;
			size_t to_write_len = dl;
			if (is_grep) {
				char *p = (char *)reply.data;
				while (*p && flen < sizeof(filt) - 1) {
					char *nl = strchr(p, '\n');
					if (nl)
						*nl = '\0';
					if (strstr(p, pattern)) {
						size_t L = strlen(p);
						if (flen + L + 1 >=
						    sizeof(filt))
							break;
						memcpy(filt + flen, p, L);
						flen += L;
						filt[flen++] = '\n';
					}
					if (!nl)
						break;
					*nl = '\n';
					p = nl + 1;
				}
				filt[flen] = '\0';
				to_write = filt;
				to_write_len = flen;
			}

			/* Install into destination path. */
			orch_sotfs_install_req_t preq;
			memset(&preq, 0, sizeof(preq));
			strncpy(
			    preq.path, c->stdout_path, ORCH_SOTFS_PATH_MAX - 1);
			size_t wlen = to_write_len;
			if (wlen >= ORCH_SOTFS_INSTALL_CONTENT_MAX)
				wlen = ORCH_SOTFS_INSTALL_CONTENT_MAX - 1;
			memcpy(preq.content, to_write, wlen);
			preq.content_len = (uint32_t)wlen;

			size_t pnw = sizeof(preq) / sizeof(seL4_Word);
			seL4_Word *psrc = (seL4_Word *)&preq;
			for (size_t i = 0; i < pnw; ++i)
				seL4_SetMR(i, psrc[i]);
			seL4_MessageInfo_t pinfo = seL4_MessageInfo_new(
			    ORCH_OP_SOTFS_INSTALL, 0, 0, pnw);
			pinfo = seL4_Call(orch_ep, pinfo);
			seL4_Word rc = seL4_MessageInfo_get_label(pinfo);
			printf("[parser] redir %s → %s · %zu bytes · rc=%lu\n",
			    src_path,
			    c->stdout_path,
			    wlen,
			    (unsigned long)rc);
			return (int)rc;
		}

		printf("[parser] redirection for command '%s' not yet wired · "
		       "running normally\n",
		    cmd0);
	}

	/* No redirection (or unhandled) · dispatch first command normally. */
	return dispatch_argv(orch_ep, c, dispatch);
}

/* Rebuild a single line "argv[0] argv[1] ..." and feed back into the
 * command dispatch.  Avoids duplicating dispatch logic. */
static int
dispatch_argv(
    seL4_CPtr orch_ep, const struct cmd *c, sotshell_dispatch_fn dispatch)
{
	char line[MAX_LINE_LEN];
	size_t pos = 0;
	for (int i = 0; i < c->argc; ++i) {
		const char *w = c->argv[i];
		size_t wl = strlen(w);
		if (i > 0) {
			if (pos + 1 >= sizeof(line))
				break;
			line[pos++] = ' ';
		}
		if (pos + wl >= sizeof(line))
			break;
		memcpy(line + pos, w, wl);
		pos += wl;
	}
	line[pos] = '\0';
	/* Bound reconstructed-line re-entry. The parser still runs on that line;
	 * a further pipeline reconstruction returns 1 instead of recursing again. */
	static int reentry_guard = 0;
	if (reentry_guard)
		return 1;
	reentry_guard = 1;
	int rc = sotshell_execute(orch_ep, line, dispatch);
	reentry_guard = 0;
	return rc;
}

/* Keep the parsed storage alive until the handler returns. Parser failure
 * retains the raw-line fallback; this extraction does not change shell syntax. */
int
sotshell_execute(
    seL4_CPtr orch_ep, const char *line, sotshell_dispatch_fn dispatch)
{
	struct parsed_pipeline pl;
	/* Suppress recursive parsing only while the parser itself is active. */
	static int in_parser = 0;
	if (!in_parser) {
		in_parser = 1;
		int prc = sotshell_parse(line, &pl);
		in_parser = 0;
		if (prc == 0 && pl.n_cmds > 0) {
			if (pl.has_pipes_or_redir) {
				return execute_pipeline(orch_ep, &pl, dispatch);
			}
			if (pl.has_glob_or_quote && pl.expanded_line[0]) {
				line = pl.expanded_line;
				/* The expanded line is borrowed from pl until dispatch returns. */
			}
		}
	}

	return dispatch(orch_ep, line);
}
