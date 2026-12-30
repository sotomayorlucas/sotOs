#include <sot/ipc.h>
/* Process inspection, policy changes, and operator-requested launches.
 * Requests use the native orchestrator endpoint; each launch keeps its own
 * tier, trust and pledge settings. Command success need not mean child exit. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include <lucas/pledge.h>
#include <sotos/string.h>
#include "commands_files.h"
#include "commands_process.h"
#include "command_catalog.h"
#include "spawn.h"

/* Every box orch has, live and dead: it answers a page at a time and says how
 * many there are.  Boxes come and go between two pages; the count that matters
 * is the one of the last answer. */
#define STATUS_ROOM 64
static uint32_t
query_status(sot_cap_t orch_ep, orch_status_entry_t *out)
{
	uint32_t got = 0;

	for (;;) {
		sot_msg_t _m = {0};
		orch_status_reply_t reply;

		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, 0, got);
		_m.label = ORCH_OP_QUERY_STATUS;
		_m.len = 1;
		sot_msg_call(orch_ep, &_m);
		memset(&reply, 0, sizeof(reply));
		sot_word_t *dst = (sot_word_t *)&reply;
		for (size_t i = 0;
		     i < _m.len && i < sizeof(reply) / sizeof(sot_word_t);
		     ++i)
			dst[i] = sot_msg_get(&_m, i);
		for (uint32_t i = 0; i < reply.entry_count &&
		     i < ORCH_STATUS_MAX_ENTRIES && got < STATUS_ROOM;
		     ++i)
			out[got++] = reply.entries[i];
		if (reply.entry_count == 0 || got >= reply.total ||
		    got >= STATUS_ROOM)
			return got;
	}
}

static int
cmd_sotinfo(sot_cap_t orch_ep)
{
	static orch_status_entry_t boxes[STATUS_ROOM];
	const uint32_t n = query_status(orch_ep, boxes);

	printf("sotos> sotinfo\n");
	printf("sotOs v0.4.3-cap-ext-lucas-orch\n");
	printf("-----------------------------------------\n");
	printf("kernel        sotKernel (capability microkernel)\n");
	printf("boot time     (this boot)\n\n");

	if (n == 0) {
		printf("LUCAS         no sotBoxes registered\n");
	} else {
		printf(
		    "LUCAS         %u sotBox entries (active + zombies):\n", n);
		for (uint32_t i = 0; i < n; ++i) {
			const orch_status_entry_t *e = &boxes[i];
			const char *state_name =
			    orch_sotbox_state_name(e->state);
			const char *tier_name;
			switch (e->tier) {
			case 0:
				tier_name = "Tier-0 (Pass-Through)";
				break;
			case 1:
				tier_name = "Tier-1 (Silenced Mode)";
				break;
			case 2:
				tier_name = "Tier-2 (Synth Mirror)";
				break;
			default:
				tier_name = "?";
				break;
			}
			const char *slot_kind = (e->slot_index == -2) ? "zombie"
			    : (e->slot_index >= 0)		      ? "active"
								      : "empty";
			/* Show the guest-visible PID alongside the internal synthetic PID
			 * used by operator requests, including retained zombie records. */
			if (e->tier == 2) {
				printf(
				    "              [sotBox pid=%u(slot=%d) %s] state=%-16s exit=%d %s · %d canary reads · synth_redirects=%u · curvature_alerts=%u\n",
				    (unsigned int)e->display_pid,
				    e->synthetic_pid,
				    slot_kind,
				    state_name,
				    e->exit_code,
				    tier_name,
				    e->canary_read_count,
				    (unsigned int)e->synth_redirects,
				    (unsigned int)e->curvature_alerts);
			} else if (e->tier == 1) {
				printf(
				    "              [sotBox pid=%u(slot=%d) %s] state=%-16s exit=%d %s · silenced_rollback=%d · synth_redirects=%u · curvature_alerts=%u\n",
				    (unsigned int)e->display_pid,
				    e->synthetic_pid,
				    slot_kind,
				    state_name,
				    e->exit_code,
				    tier_name,
				    e->silenced_write_count,
				    (unsigned int)e->synth_redirects,
				    (unsigned int)e->curvature_alerts);
			} else {
				printf(
				    "              [sotBox pid=%u(slot=%d) %s] state=%-16s exit=%d %s · synth_redirects=%u · curvature_alerts=%u\n",
				    (unsigned int)e->display_pid,
				    e->synthetic_pid,
				    slot_kind,
				    state_name,
				    e->exit_code,
				    tier_name,
				    (unsigned int)e->synth_redirects,
				    (unsigned int)e->curvature_alerts);
			}
			if (e->slot_index >= 0) {
				printf(
				    "              resources fds=%u vfs=%u sock=%u pipe=%u lazy=%u replycaps=%u threads=%u arena=%u\n",
				    (unsigned int)e->resource_open_fds,
				    (unsigned int)e->resource_vfs_fds,
				    (unsigned int)e->resource_socket_fds,
				    (unsigned int)e->resource_pipe_fds,
				    (unsigned int)e->resource_lazy_regions,
				    (unsigned int)e->resource_reply_caps,
				    (unsigned int)e->resource_threads,
				    (unsigned int)e->resource_arena_attached);
			}
			if (e->pledge_violations > 0) {
				printf("              pledge violations · %u\n",
				    e->pledge_violations);
			}
			if (e->anomaly_triggers > 0) {
				printf(
				    "              anomaly triggers · %u (A3 rule fired)\n",
				    e->anomaly_triggers);
			}
		}
	}
	printf("\n");
	printf("you are NOT on Linux. you are on sotOs.\n");
	printf("------------------------------------------\n");
	return 0;
}

static int
cmd_list(sot_cap_t orch_ep)
{
	static orch_status_entry_t boxes[STATUS_ROOM];
	const uint32_t n = query_status(orch_ep, boxes);

	printf("sotos> list · %u entries\n", n);
	for (uint32_t i = 0; i < n; ++i) {
		const orch_status_entry_t *e = &boxes[i];
		printf(
		    "  pid=%d tier=%d state=%s exit=%d fds=%u sock=%u replycaps=%u arena=%u\n",
		    e->synthetic_pid,
		    e->tier,
		    orch_sotbox_state_name(e->state),
		    e->exit_code,
		    (unsigned int)e->resource_open_fds,
		    (unsigned int)e->resource_socket_fds,
		    (unsigned int)e->resource_reply_caps,
		    (unsigned int)e->resource_arena_attached);
	}
	return 0;
}

static int
cmd_kill(sot_cap_t orch_ep, int pid)
{
	sot_msg_t _m = {0};

	sot_msg_init(&_m, 0);
	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)pid));
	_m.label = ORCH_OP_KILL;
	_m.len = 1;
	sot_msg_call(orch_ep, &_m);
	if (_m.label == 0)
		printf("[sotshell] kill · pid=%d terminated\n", pid);
	else
		printf(
		    "[sotshell] kill · no box with pid=%d (see `list`)\n", pid);
	return _m.label == 0 ? 0 : -1;
}

static int
cmd_promote(sot_cap_t orch_ep, int pid, int tier)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_info = 0;
	sot_msg_init(&_m, 0);
	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)pid));
	sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)tier));
	_m.label = ORCH_OP_PROMOTE_TIER;
	_m.len = 2;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label;
	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("[sotshell] pid=%d promoted to tier %d\n", pid, tier);
	} else if (rc == ORCH_PROMOTE_UNRECORDED) {
		printf(
		    "[sotshell] pid=%d still at its old tier · procd did not record the change"
		    " · a box going up is held until it does\n",
		    pid);
	} else {
		printf(
		    "[sotshell] promote failed (rc=%lu)\n", (unsigned long)rc);
	}
	return (int)rc;
}

static int
cmd_python(sot_cap_t orch_ep, const char *code, uint64_t pledge_mask)
{
	if (!code || !*code) {
		printf("usage: python [--pledge <template>] \"<code>\"\n");
		return -1;
	}
	static orch_spawn_msg_t py_msg;
	memset(&py_msg, 0, sizeof(py_msg));
	const char *py_argv[] = {"python3", "-c", code};
	strlcpy(py_msg.binname, "python3.12-static", ORCH_SPAWN_BINNAME_BYTES);
	py_msg.argc = 3;
	py_msg.profile = 0;
	py_msg.initial_tier = 0;
	py_msg.pledge = pledge_mask;
	size_t off = 0;
	for (int i = 0; i < 3; ++i) {
		size_t l = strlen(py_argv[i]) + 1;
		if (off + l >= ORCH_SPAWN_ARGV_BYTES)
			break;
		memcpy(py_msg.argv_pool + off, py_argv[i], l);
		off += l;
	}
	sot_word_t rc = sotshell_spawn(orch_ep, &py_msg);
	if (rc != 0) {
		printf("[python] spawn failed · rc=%lu\n", (unsigned long)rc);
	} else {
		printf("[python] spawn OK · pledge=0x%llx · running \"%s\"\n",
		    (unsigned long long)pledge_mask,
		    code);
	}
	return 0;
}

static int
cmd_inject_script(sot_cap_t orch_ep, const char *path)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	if (!path || !*path) {
		printf("usage: inject-script <sotfs-path>\n");
		return -1;
	}
	/* Skip spaces in the raw argument tail. */
	while (*path == ' ')
		++path;
	if (!*path) {
		printf("usage: inject-script <sotfs-path>\n");
		return -1;
	}

	/* Probe existence through the native filesystem endpoint. */
	orch_sotfs_path_req_t req;
	memset(&req, 0, sizeof(req));
	strncpy(req.path, path, ORCH_SOTFS_PATH_MAX - 1);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *src = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(src[i]));
	_m.label = ORCH_OP_SOTFS_CAT;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_len_info = _m.len;

	static orch_sotfs_cat_reply_t
	    reply; /* Static storage avoids a large per-call stack frame. */
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> inject-script %s\n", req.path);
	if (reply.rc < 0) {
		printf(
		    "[inject-script] script not found · rc=%d · install first\n",
		    reply.rc);
		return 1;
	}

	/* Launch Python in file mode after the existence probe. */
	static orch_spawn_msg_t py_msg;
	memset(&py_msg, 0, sizeof(py_msg));
	strlcpy(py_msg.binname, "python3.12-static", ORCH_SPAWN_BINNAME_BYTES);
	py_msg.argc = 2;
	py_msg.profile = 0;
	py_msg.initial_tier = 0;
	py_msg.pledge = PLEDGE_ALL;

	/* Translate sotfs-root path → VFS path the sotbox sees.
	 * sotfs is mounted at /tmp/ inside the sotbox, so a file installed at
	 * sotfs root "/<leaf>" appears as "/tmp/<leaf>" through Python's open().
	 * If the user already passed "/tmp/<...>", leave it alone. */
	char vfs_path[ORCH_SOTFS_PATH_MAX + 8];
	if (strncmp(req.path, "/tmp/", 5) == 0) {
		strlcpy(vfs_path, req.path, sizeof(vfs_path));
	} else {
		const char *leaf =
		    (req.path[0] == '/') ? req.path + 1 : req.path;
		snprintf(vfs_path, sizeof(vfs_path), "/tmp/%s", leaf);
	}

	const char *py_argv[2] = {"python3", vfs_path};
	size_t off = 0;
	int truncated = 0;
	for (int ai = 0; ai < 2; ++ai) {
		size_t l = strlen(py_argv[ai]) + 1;
		if (off + l > ORCH_SPAWN_ARGV_BYTES) {
			/* Keep the argv-pool bound even when the filesystem path bound is smaller. */
			truncated = 1;
			break;
		}
		memcpy(py_msg.argv_pool + off, py_argv[ai], l);
		off += l;
	}
	if (truncated) {
		printf("[inject-script] WARNING · path truncated\n");
	}

	sot_word_t rc = sotshell_spawn(orch_ep, &py_msg);
	if (rc != 0) {
		printf("[inject-script] spawn failed · rc=%lu\n",
		    (unsigned long)rc);
		return 1;
	}
	printf(
	    "[inject-script] spawn OK · sotfs=%s vfs=%s (file-mode, no size limit)\n",
	    req.path,
	    vfs_path);
	return 0;
}

static int
cmd_tcc(sot_cap_t orch_ep, const char *path)
{
	if (!path || !*path) {
		printf("usage: tcc <sotfs-path-to-.c>\n");
		return -1;
	}
	/* Skip spaces in the raw argument tail. */
	while (*path == ' ')
		++path;
	if (!*path) {
		printf("usage: tcc <sotfs-path-to-.c>\n");
		return -1;
	}

	static orch_spawn_msg_t tcc_msg;
	memset(&tcc_msg, 0, sizeof(tcc_msg));
	strlcpy(tcc_msg.binname, "tcc.bin", ORCH_SPAWN_BINNAME_BYTES);
	tcc_msg.profile = 0;
	tcc_msg.initial_tier = 0;
	tcc_msg.trusted = 1; /* The compiler requires trusted execution. */
	tcc_msg.pledge = (uint64_t)-1;

/* Inject the sysroot paths and default to a static executable.
 * Forward the operator tokens, including -nostdlib for freestanding
 * sources; -run removes the injected -static below. */
#define TCC_MAX_ARGV 24
	const char *argv[TCC_MAX_ARGV];
	int argc = 0;
	argv[argc++] = "tcc";
	argv[argc++] = "-I/usr/include";
	argv[argc++] = "-B/usr/lib";
	/* -static slot · index 3 · may be dropped below if -run is present. */
	int static_idx = argc;
	argv[argc++] = "-static";
	/* tokenize the operator's line in-place (whitespace-split). */
	static char linebuf[256];
	strlcpy(linebuf, path, sizeof(linebuf));
	char *p = linebuf;
	int op_first = argc; /* first operator-token slot */
	while (*p && argc < TCC_MAX_ARGV) {
		while (*p == ' ')
			*p++ = '\0';
		if (!*p)
			break;
		argv[argc++] = p;
		while (*p && *p != ' ')
			++p;
	}
	/* -run JIT-executes in-process; -static conflicts with -run in TinyCC, so
	 * drop the injected -static (shift the operator tokens down one slot).
	 * Scan the FINALIZED tokens (they are NUL-terminated only after the loop
	 * places the next separator). */
	int have_run = 0;
	for (int i = op_first; i < argc; ++i)
		if (strcmp(argv[i], "-run") == 0) {
			have_run = 1;
			break;
		}
	if (have_run) {
		for (int i = static_idx; i + 1 < argc; ++i)
			argv[i] = argv[i + 1];
		--argc;
	}
	tcc_msg.argc = argc;

	size_t off = 0;
	int truncated = 0;
	for (int i = 0; i < argc; ++i) {
		size_t l = strlen(argv[i]) + 1;
		if (off + l > ORCH_SPAWN_ARGV_BYTES) {
			truncated = 1;
			break;
		}
		memcpy(tcc_msg.argv_pool + off, argv[i], l);
		off += l;
	}
	if (truncated) {
		printf("[tcc] WARNING · argv truncated\n");
		return -1;
	}

	sot_word_t rc = sotshell_spawn(orch_ep, &tcc_msg);
	if (rc != 0) {
		printf("[tcc] spawn failed · rc=%lu\n", (unsigned long)rc);
		return 1;
	}
	printf("[tcc] spawn OK · trusted tier-0 · argc=%d\n", argc);
	return 0;
}

static int
cmd_run(sot_cap_t orch_ep, const char *path)
{
	while (*path == ' ')
		++path;
	if (!*path || path[0] != '/') {
		printf("usage: run /tmp/<elf> [args...]\n");
		return -1;
	}
	/* Copy the executable path. This command currently sends argv[0] only
	 * and ignores trailing arguments. */
	char pbuf[64];
	int pi = 0;
	while (path[pi] && path[pi] != ' ' && pi < (int)sizeof(pbuf) - 1) {
		pbuf[pi] = path[pi];
		++pi;
	}
	pbuf[pi] = '\0';

	/* basename for argv[0]. */
	const char *base = pbuf;
	for (const char *q = pbuf; *q; ++q)
		if (*q == '/')
			base = q + 1;

	static orch_spawn_msg_t run_msg;
	memset(&run_msg, 0, sizeof(run_msg));
	strlcpy(run_msg.binname, pbuf, ORCH_SPAWN_BINNAME_BYTES);
	run_msg.argc = 1;
	run_msg.profile = 0;
	run_msg.initial_tier = 0;
	run_msg.trusted = 0; /* Observed execution; no trusted pin. */
	run_msg.pledge = (uint64_t)-1; /* PLEDGE_ALL */

	size_t off = 0;
	size_t l = strlen(base) + 1;
	if (l > ORCH_SPAWN_ARGV_BYTES) {
		printf("[run] argv too long\n");
		return -1;
	}
	memcpy(run_msg.argv_pool + off, base, l);

	sot_word_t rc = sotshell_spawn(orch_ep, &run_msg);
	if (rc != 0) {
		printf("[run] spawn '%s' failed · rc=%lu\n",
		    pbuf,
		    (unsigned long)rc);
		return 1;
	}
	printf("[run] spawn OK · untrusted · %s\n", pbuf);
	return 0;
}

/* Local CLI spellings; masks are shared with LucAs. */
struct shell_pledge_template {
	const char *name;
	uint64_t mask;
};

static const struct shell_pledge_template shell_pledge_templates[] = {
    {"none", PLEDGE_ALL},
    {"T_TRUSTED_ROOT", PLEDGE_T_TRUSTED_ROOT},
    {"T_SHELL", PLEDGE_T_SHELL},
    {"T_DAEMON_NETWORK", PLEDGE_T_DAEMON_NETWORK},
    {"T_CANARY_TARGET", PLEDGE_T_CANARY_TARGET},
    {"T_PYTHON_SANDBOX", PLEDGE_T_PYTHON_SANDBOX},
    {"T_COMPUTE_ONLY", PLEDGE_T_COMPUTE_ONLY},
    {"T_PIPELINE_STAGE", PLEDGE_T_PIPELINE_STAGE},
    {"T_NET_CLIENT", PLEDGE_T_NET_CLIENT},
    {"T_HONEY_SESSION", PLEDGE_T_HONEY_SESSION},
};

/* OpenBSD-style promise classes (lowercase tokens) · mirrors the table
 * in src/lucas/pledge.c.  Used only when --pledge value contains a
 * space-separated promise list rather than a T_* template name. */
struct shell_pledge_class {
	const char *name;
	uint64_t bit;
};

static const struct shell_pledge_class shell_pledge_classes[] = {
    {"stdio", PLEDGE_STDIO},
    {"rpath", PLEDGE_RPATH},
    {"wpath", PLEDGE_WPATH},
    {"inet", PLEDGE_INET},
    {"unix", PLEDGE_UNIX},
    {"proc", PLEDGE_PROC},
    {"exec", PLEDGE_EXEC},
    {"setid", PLEDGE_SETID},
    {"fattr", PLEDGE_FATTR},
    {"vminfo", PLEDGE_VMINFO},
    {"tty", PLEDGE_TTY},
    {"lucas", PLEDGE_LUCAS},
    {"sotfs", PLEDGE_SOTFS},
    {"privop", PLEDGE_PRIVOP},
};

static uint64_t
shell_resolve_pledge(const char *arg, int *ok)
{
	*ok = 1;
	if (!arg || !*arg)
		return PLEDGE_ALL;

	/* First try template name lookup (exact, case-sensitive). */
	size_t ntpl =
	    sizeof(shell_pledge_templates) / sizeof(shell_pledge_templates[0]);
	for (size_t i = 0; i < ntpl; ++i) {
		if (strcmp(arg, shell_pledge_templates[i].name) == 0) {
			return shell_pledge_templates[i].mask;
		}
	}

	/* Fallback: OpenBSD-style promise list (must contain a space or be
	 * a recognised single class name).  We accept space, tab, or comma
	 * as separators · matches src/lucas/pledge.c pledge_parse(). */
	uint64_t mask = 0;
	int saw_token = 0;
	const char *p = arg;
	size_t ncls =
	    sizeof(shell_pledge_classes) / sizeof(shell_pledge_classes[0]);
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		const char *tok_start = p;
		while (*p && *p != ' ' && *p != '\t' && *p != ',')
			p++;
		size_t tok_len = (size_t)(p - tok_start);
		int matched = 0;
		for (size_t i = 0; i < ncls; ++i) {
			const char *name = shell_pledge_classes[i].name;
			if (strlen(name) == tok_len &&
			    strncmp(tok_start, name, tok_len) == 0) {
				mask |= shell_pledge_classes[i].bit;
				matched = 1;
				saw_token = 1;
				break;
			}
		}
		if (!matched) {
			/* Unknown token anywhere in the promise list → reject. */
			*ok = 0;
			return PLEDGE_ALL;
		}
	}
	if (!saw_token) {
		*ok = 0;
		return PLEDGE_ALL;
	}
	return mask;
}

int
sotshell_process_canary_shell(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_r = 0;
	printf(
	    "[sotshell] bbsh · launching interactive busybox sh -i (Tier-2 canary) · type 'exit' to return · F12 = operator console\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_BBSH;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_r = _m.label; /* blocks until busybox exits / F12 */
	int label = (int)_lbl_r; /* 3 = exited via F12 */
	if (label == 3) {
		printf(
		    "\n[sotshell] bbsh · F12 → switching to operator console\n");
	} else {
		printf(
		    "\n[sotshell] bbsh · busybox exited · back at sotShell\n");
	}
	return label;
}

static int
cmd_shell(sot_cap_t orch_ep, int trusted)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_r = 0;
	if (!trusted)
		return sotshell_process_canary_shell(orch_ep);
	printf(
	    "[sotshell] shell --trusted · launching Tier-0e busybox sh -i with REAL egress\n"
	    "           (python3 / pip install reach the live internet) · 'exit' to return · F12 = operator console\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_BBSH_TRUSTED;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_r = _m.label; /* blocks until shell exits / F12 */
	int label = (int)_lbl_r; /* 3 = exited via F12 */
	if (label == 3) {
		printf(
		    "\n[sotshell] shell --trusted · F12 → switching to operator console\n");
	} else {
		printf(
		    "\n[sotshell] shell --trusted · busybox exited · back at sotShell\n");
	}
	return label;
}

static int
cmd_bbsh_auto(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	printf(
	    "[sotshell] bbsh-auto · if a keyboard is present, dropping into busybox sh -i (else continue)\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_BBSH_AUTO;
	_m.len = 0;
	sot_msg_call(orch_ep,
	    &_m); /* blocks until busybox exits (interactive) or returns at once (headless) */
	return 0;
}

int
sotshell_process_exec(sot_cap_t orch_ep, const char *line)
{
	while (*line == ' ')
		++line;
	if (!*line)
		return 0;

	static orch_spawn_msg_t m;
	memset(&m, 0, sizeof(m));
	strlcpy(m.binname, "busybox-static.bin", ORCH_SPAWN_BINNAME_BYTES);
	m.argc = 3;
	m.profile = 0;
	m.initial_tier = 0; /* Operator view. */
	m.trusted = 0; /* Observed execution; no trusted pin. */
	m.pledge = (uint64_t)-1; /* PLEDGE_ALL */

	/* Run in the operator's cwd so relative paths match what `ls`/`cd` show. */
	char composed[ORCH_SPAWN_ARGV_BYTES];
	snprintf(composed,
	    sizeof(composed),
	    "cd '%s' 2>/dev/null; %s",
	    sotshell_files_cwd(),
	    line);

	const char *a0 = "sh", *a1 = "-c";
	size_t l0 = strlen(a0) + 1, l1 = strlen(a1) + 1,
	       l2 = strlen(composed) + 1;
	if (l0 + l1 + l2 > ORCH_SPAWN_ARGV_BYTES) {
		printf("[sotshell] command line too long for exec\n");
		return -1;
	}
	size_t off = 0;
	memcpy(m.argv_pool + off, a0, l0);
	off += l0;
	memcpy(m.argv_pool + off, a1, l1);
	off += l1;
	memcpy(m.argv_pool + off, composed, l2);

	sot_word_t rc = sotshell_spawn(orch_ep, &m);
	if (rc != 0) {
		printf(
		    "[sotshell] exec failed · rc=%lu (is busybox-static.bin staged?)\n",
		    (unsigned long)rc);
		return 1;
	}
	return 0;
}

static int
python_from_line(sot_cap_t orch_ep, const char *line, size_t i)
{
	const char *rest = (line[i] == ' ') ? line + i + 1 : "";
	/* Optional --pledge value: a template name or a quoted promise list. */
	while (*rest == ' ')
		++rest;
	uint64_t pledge_mask = PLEDGE_ALL;
	if (strncmp(rest, "--pledge", 8) == 0 &&
	    (rest[8] == ' ' || rest[8] == '=')) {
		const char *val = rest + 8;
		while (*val == ' ' || *val == '=')
			++val;
		/* Extract the value: a quoted string ("...") consumes up to
		 * the matching close-quote; an unquoted value consumes one
		 * whitespace-delimited token. */
		char val_buf[64];
		const char *val_end;
		if (*val == '"') {
			++val;
			val_end = strchr(val, '"');
			if (!val_end) {
				printf(
				    "[sotshell] error: unterminated quote in --pledge value\n");
				return 1;
			}
		} else {
			val_end = val;
			while (*val_end && *val_end != ' ')
				++val_end;
		}
		size_t vlen = (size_t)(val_end - val);
		if (vlen >= sizeof(val_buf))
			vlen = sizeof(val_buf) - 1;
		memcpy(val_buf, val, vlen);
		val_buf[vlen] = '\0';

		int ok = 0;
		pledge_mask = shell_resolve_pledge(val_buf, &ok);
		if (!ok) {
			printf(
			    "[sotshell] error: unknown pledge template '%s'\n",
			    val_buf);
			return 1;
		}
		/* Advance past the consumed value (and closing quote, if any). */
		rest = val_end;
		if (*rest == '"')
			++rest;
		while (*rest == ' ')
			++rest;
	}
	/* Only a quoted inline argument reaches cmd_python. File names, options
	 * and bare Python commands use the BusyBox fallback with the original
	 * line, preserving the existing parser/dispatch interaction. */
	if (*rest != '"') {
		return sotshell_process_exec(orch_ep, line);
	}
	const char *code = rest;
	/* Strip surrounding quotes if present */
	char code_buf[256];
	if (*code == '"') {
		const char *end = strrchr(code, '"');
		if (end && end > code) {
			size_t len = end - code - 1;
			if (len >= sizeof(code_buf))
				len = sizeof(code_buf) - 1;
			memcpy(code_buf, code + 1, len);
			code_buf[len] = '\0';
			code = code_buf;
		}
	}
	return cmd_python(orch_ep, code, pledge_mask);
}

bool
sotshell_process_dispatch(
    sot_cap_t orch_ep, const char *name, const char *line, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	size_t i = strlen(name);
	const char *args = line[i] == ' ' ? line + i + 1 : "";

	if (id == SHELL_CMD_SOTINFO) {
		*status = cmd_sotinfo(orch_ep);
	} else if (id == SHELL_CMD_LIST) {
		*status = cmd_list(orch_ep);
	} else if (id == SHELL_CMD_KILL) {
		*status = cmd_kill(orch_ep, atoi(args));
	} else if (id == SHELL_CMD_PROMOTE) {
		int pid = 0, tier = 0;
		if (line[i] == ' ')
			sscanf(args, "%d %d", &pid, &tier);
		*status = cmd_promote(orch_ep, pid, tier);
	} else if (id == SHELL_CMD_SILENCE) {
		*status = cmd_promote(orch_ep, atoi(args), 1);
	} else if (id == SHELL_CMD_SYNTH) {
		*status = cmd_promote(orch_ep, atoi(args), 2);
	} else if (id == SHELL_CMD_BBSH) {
		*status = sotshell_process_canary_shell(orch_ep);
	} else if (id == SHELL_CMD_SHELL) {
		*status = cmd_shell(orch_ep, strstr(line, "--trusted") != NULL);
	} else if (id == SHELL_CMD_BBSH_AUTO) {
		*status = cmd_bbsh_auto(orch_ep);
	} else if (id == SHELL_CMD_INJECT_SCRIPT && line[i] == ' ') {
		*status = cmd_inject_script(orch_ep, args);
	} else if (id == SHELL_CMD_TCC) {
		*status = cmd_tcc(orch_ep, args);
	} else if (id == SHELL_CMD_RUN) {
		*status = cmd_run(orch_ep, args);
	} else if (id == SHELL_CMD_PYTHON &&
	    (line[i] == ' ' || line[i] == '\0')) {
		*status = python_from_line(orch_ep, line, i);
	} else {
		return false;
	}
	return true;
}
