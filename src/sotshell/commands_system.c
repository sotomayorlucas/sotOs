#include <sot/ipc.h>
/* Operator system requests. Orchestrator owns the delegated workloads. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include <sotabi/proto.h>
#include <lucas/persona_session.h>
#include "commands_system.h"
#include "command_catalog.h"
#include "commands_deception.h"

static int
cmd_banner(const char *text)
{
	printf(
	    "\n═══════════════════════════════════════════════════════════\n");
	printf("  %s\n", (text && *text) ? text : "");
	printf("═══════════════════════════════════════════════════════════\n");
	return 0;
}

static int
cmd_verify(sot_cap_t orch_ep, const char *args)
{
	sot_msg_t _m = {0};
	uint64_t _len_info = 0;
	char path[ORCH_SOTFS_PATH_MAX] = {0};
	char want[64] = {0};
	if (args) {
		while (*args == ' ')
			++args;
		size_t pi = 0;
		while (args[pi] && args[pi] != ' ' && pi < sizeof(path) - 1) {
			path[pi] = args[pi];
			++pi;
		}
		path[pi] = '\0';
		const char *w = args + pi;
		while (*w == ' ')
			++w;
		size_t wi = 0;
		while (w[wi] && w[wi] != ' ' && wi < sizeof(want) - 1) {
			want[wi] = w[wi];
			++wi;
		}
		want[wi] = '\0';
	}
	if (path[0] == '\0') {
		printf("[verify] usage: verify <path> <expected-substr>\n");
		return -1;
	}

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

	orch_sotfs_cat_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t rlen = _len_info;
	size_t rnwords = sizeof(reply) / sizeof(sot_word_t);
	if (rlen > rnwords)
		rlen = rnwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < rlen; ++i)
		dst[i] = sot_msg_get(&_m, i);

	if (reply.rc < 0) {
		printf("[verify] %s · READ FAILED rc=%d\n", path, reply.rc);
		return 1;
	}
	uint32_t shown = reply.data_len;
	if (shown > ORCH_SOTFS_CAT_MAX_BYTES)
		shown = ORCH_SOTFS_CAT_MAX_BYTES;
	int found = 0;
	if (want[0]) {
		size_t wl = strlen(want);
		for (uint32_t k = 0; wl <= shown && k + wl <= shown && !found;
		     ++k)
			if (memcmp(&reply.data[k], want, wl) == 0)
				found = 1;
	} else {
		found = (shown > 0);
	}
	if (found)
		printf("[verify] %s OK · real data intact\n", path);
	else
		printf("[verify] %s MISMATCH · expected substring not found\n",
		    path);
	return found ? 0 : 1;
}

static int
cmd_bench(sot_cap_t orch_ep, const char *name)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_info = 0;
	char shortn[20] = {0};
	if (name) {
		while (*name == ' ')
			++name;
		size_t i = 0;
		while (name[i] && name[i] != ' ' && i < sizeof(shortn) - 1) {
			shortn[i] = name[i];
			++i;
		}
		shortn[i] = '\0';
	}
	if (shortn[0] == '\0')
		strncpy(shortn, "baseline", sizeof(shortn) - 1);

	orch_bench_req_t req;
	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "sotOs-bench_%s", shortn);

	size_t nwords = sizeof(req) / sizeof(sot_word_t);
	sot_word_t *mr = (sot_word_t *)&req;
	sot_msg_init(&_m, 0);
	for (size_t i = 0; i < nwords; ++i)
		sot_msg_set(&_m, i, (uint64_t)(mr[i]));
	_m.label = ORCH_OP_SPAWN_BENCH;
	_m.len = nwords;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label;

	sot_word_t rc = _lbl_info;
	if (rc == 0)
		printf(
		    "sotos> bench %s · spawned (%s) · see ===BENCH-JSON=== block below\n",
		    shortn,
		    req.name);
	else
		printf("sotos> bench %s · FAILED (rc=%lu)\n",
		    shortn,
		    (unsigned long)rc);
	return (int)rc;
}

int
sotshell_system_simreboot(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	printf("[sotshell] requesting simreboot...\n");
	sot_msg_init(&_m, 0);
	sot_msg_set(&_m, 0, (uint64_t)(0));
	_m.label = SOTOS_OP_SIMREBOOT;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	if (_m.label != 0 && _m.len == 0) {
		/* orch serves it only with no box alive, and answers without a result. */
		printf(
		    "[sotshell] simreboot · NOT done: a session or a program is still running (`list`, `kill <pid>`)\n");
		return -1;
	}
	int rc = (int)sot_msg_get(&_m, 0);
	printf("[sotshell] simreboot returned rc=%d\n", rc);
	return rc;
}

/* The scripted demo opens a program that does not end by itself, leaves it on
 * screen and closes it; one kernel tick is a millisecond. */
static int
sleep_from_args(sot_cap_t orch_ep, const char *input)
{
	int seconds = atoi(input);

	(void)orch_ep;
	if (seconds < 1 || seconds > 3600) {
		printf("usage: sleep <seconds>   (1 to 3600)\n");
		return -1;
	}
	sot_sleep((uint64_t)seconds * 1000);
	return 0;
}

static int
cmd_quit(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_SHUTDOWN;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	return SOTSHELL_QUIT_SIGNAL;
}

int
sotshell_system_poweroff(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	printf("sotos> poweroff · persisting state + powering off the VM...\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_POWEROFF;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	/* Reaching here means the VM did not power off (ACPI port unavailable);
	 * fall through to a normal shell exit. */
	printf(
	    "sotos> poweroff returned · VM still alive (ACPI port unavailable)\n");
	return SOTSHELL_QUIT_SIGNAL;
}

static int
cmd_sotctl(sot_cap_t orch_ep, const char *sub)
{
	sot_msg_t _m = {0};
	int op = SOTABI_OP_SESSIONS;
	uint32_t arg = 0; /* Operation-specific argument. */
	if (sub && *sub) {
		if (strncmp(sub, "sessions", 8) == 0)
			op = SOTABI_OP_SESSIONS;
		else if (strncmp(sub, "process", 7) == 0)
			op = SOTABI_OP_PROCESS;
		else if (strncmp(sub, "ps", 2) == 0)
			op = SOTABI_OP_PROCESS;
		else if (strncmp(sub, "anomaly", 7) == 0)
			op = SOTABI_OP_ANOMALY;
		else if (strncmp(sub, "trace", 5) == 0)
			op = SOTABI_OP_TRACE;
		else if (strncmp(sub, "wal", 3) == 0)
			op = SOTABI_OP_WAL;
		else if (strncmp(sub, "replay", 6) == 0)
			op = SOTABI_OP_REPLAY;
		else if (strncmp(sub, "canary", 6) == 0)
			op = SOTABI_OP_CANARY;
		else if (strncmp(sub, "sentinel", 8) == 0) {
			op = SOTABI_OP_SENTINEL;
			/* `sentinel reset` zeroes the counters, so one probe run can be
			 * measured on its own rather than as the sum of the session. */
			const char *a = sub + 8;
			while (*a == ' ')
				++a;
			if (strncmp(a, "reset", 5) == 0)
				arg = SOTABI_SENTINEL_RESET;
		} else if (strncmp(sub, "persona", 7) == 0) {
			op = SOTABI_OP_PERSONA;
			/* `persona` / `persona list` only show (SOTABI_PERSONA_LIST, no
			 * pin).  `persona set <name>` and plain `persona <name>` pin the
			 * persona of NEW sessions; the arg is the INDEX in the catalog and
			 * the policies live in SOTABI_PERSONA_* outside that range. */
			const char *a = sub + 7;
			while (*a == ' ')
				++a;
			if (strncmp(a, "set", 3) == 0) {
				a += 3;
				while (*a == ' ')
					++a;
			}
			if (strncmp(a, "list", 4) == 0) {
				a += 4;
				while (*a == ' ')
					++a;
			}
			if (*a == '\0') {
				arg = SOTABI_PERSONA_LIST;
			} else if (strncmp(a, "auto", 4) == 0 ||
			    strncmp(a, "rr", 2) == 0) {
				arg = SOTABI_PERSONA_AUTO;
			} else if (strncmp(a, "default", 7) == 0) {
				/* "As shipped": nobody has to spell the default persona in a
				 * second place. */
				arg = SOTABI_PERSONA_DEFAULT;
			} else {
				/* THE CATALOG RESOLVES THE NAME, not this parser: adding a
				 * row makes it selectable without touching this code, and an
				 * unknown name never falls back to "auto" silently. */
				char nm[LUCAS_PERSONA_NAME_MAX];
				size_t k = 0;
				while (
				    a[k] && a[k] != ' ' && k + 1 < sizeof(nm)) {
					nm[k] = a[k];
					++k;
				}
				nm[k] = '\0';
				int idx = lucas_persona_find(nm);
				if (idx >= 0) {
					arg = (uint32_t)idx;
				} else {
					printf(
					    "[sotshell] persona '%s' %s · available:\n",
					    nm,
					    idx == -2
						? "es ambigua"
						: "is not in the catalog");
					for (int i = 0;
					     i < lucas_persona_count();
					     ++i) {
						const lucas_persona_t *q =
						    lucas_persona_at(i);
						if (q)
							printf(
							    "[sotshell]   %-8s (%s · %s/%s)\n",
							    q->os_id,
							    q->name,
							    q->libc,
							    q->pkg);
					}
					printf(
					    "[sotshell]   auto     (round-robin · cycles the catalog)\n");
					return 0;
				}
			}
		} else if (strncmp(sub, "policy", 6) == 0) {
			/* policy net <on|off|guarded|status>: attacker egress policy.
			 * guarded=allowlist plus DNS, on=open, off=synth-only; status queries.
			 * This selector does not change the operator shell egress. */
			op = SOTABI_OP_POLICY_NET;
			const char *a = sub + 6;
			while (*a == ' ')
				++a;
			if (strncmp(a, "ssh", 3) == 0) {
				/* policy ssh <on|off|status> · el SSH del honeypot. */
				op = SOTABI_OP_POLICY_SSH;
				a += 3;
				while (*a == ' ')
					++a;
				arg = strncmp(a, "off", 3) == 0 ? 0
				    : strncmp(a, "on", 2) == 0	? 1
								: 2;
			} else if (strncmp(a, "dave", 4) == 0) {
				/* policy dave <mascara hex|query> · la politica de las
				 * cajas Windows de la sesion (Hito 5). */
				op = SOTABI_OP_POLICY_DAVE;
				a += 4;
				while (*a == ' ')
					++a;
				if (!*a || strncmp(a, "query", 5) == 0 ||
				    strncmp(a, "status", 6) == 0)
					arg = SOTABI_POLICY_DAVE_QUERY;
				else
					arg = (uint32_t)strtoul(a, NULL, 0);
			} else if (strncmp(a, "net", 3) == 0) {
				a += 3;
				while (*a == ' ')
					++a;
			}
			if (op != SOTABI_OP_POLICY_NET)
				; /* policy dave ya fijo su arg */
			else if (strncmp(a, "off", 3) == 0)
				arg = 0;
			else if (strncmp(a, "guarded", 7) == 0)
				arg = 3;
			else if (strncmp(a, "on", 2) == 0)
				arg = 1;
			else
				arg = 2; /* status / query */
		} else
			op = SOTABI_OP_HELP;
	}
	printf(
	    "[sotshell] sotctl · spawning the NATIVE sotctl (world-#3 · sotabi op=%d arg=%u)\n",
	    op,
	    arg);
	sot_msg_init(&_m, 0);
	sot_msg_set(&_m, 0, (uint64_t)(0));
	sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)op));
	sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)arg));
	_m.label = ORCH_OP_SOTCTL;
	_m.len = 3;
	sot_msg_call(orch_ep, &_m);
	printf("[sotshell] sotctl · handler returned\n");
	return 0;
}

int
sotshell_system_sotctl(sot_cap_t orch_ep, const char *sub)
{
	return cmd_sotctl(orch_ep, sub);
}

static int
banner_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)orch_ep;

	return cmd_banner(input);
}

static int
verify_from_args(sot_cap_t orch_ep, const char *input)
{
	return cmd_verify(orch_ep, input);
}

static int
bench_from_args(sot_cap_t orch_ep, const char *input)
{
	return cmd_bench(orch_ep, input);
}

static int
simreboot_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return sotshell_system_simreboot(orch_ep);
}

static int
quit_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;
	return cmd_quit(orch_ep);
}

static int
poweroff_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;
	return sotshell_system_poweroff(orch_ep);
}

static int
sotctl_from_args(sot_cap_t orch_ep, const char *input)
{
	const char *rest = input;
	while (*rest == ' ')
		++rest;
	return cmd_sotctl(orch_ep, rest);
}

/* `persona` at top level: choosing the identity a box presents is as routine
 * an operator decision as `sessions` or `canary`, and hiding it behind
 * `sotctl persona set ...` buried it.  The catalog resolves the name. */
static int
persona_from_args(sot_cap_t orch_ep, const char *input)
{
	char sub[96];
	size_t k = 0;
	memcpy(sub, "persona", 7);
	k = 7;
	while (*input == ' ')
		++input;
	if (*input) {
		sub[k++] = ' ';
		while (*input && k + 1 < sizeof(sub))
			sub[k++] = *input++;
	}
	sub[k] = '\0';
	return cmd_sotctl(orch_ep, sub);
}

/* `sentinel dump --last`: what the sentinel saw (the truth underneath, what was
 * shown, and where it was asked from).  It belongs to the OPERATOR, not the
 * session: whoever is inside has no business reading it. */
static int
sentinel_from_args(sot_cap_t orch_ep, const char *input)
{
	char sub[96];
	size_t k = 0;
	memcpy(sub, "sentinel", 8);
	k = 8;
	while (*input == ' ')
		++input;
	if (*input) {
		sub[k++] = ' ';
		while (*input && k + 1 < sizeof(sub))
			sub[k++] = *input++;
	}
	sub[k] = '\0';
	return cmd_sotctl(orch_ep, sub);
}

static int
deception_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;
	return sotshell_deception_rearm(orch_ep);
}

/* cmd_dave: ORCH_OP_DAVE.  Load and run a PE32+ x64 as an NT-ABI box: the same
 * sotbox slot and fault loop as a Linux box, with dispatch going to the Nt*
 * table.  The binary imports nothing; it issues `syscall` directly. */
static int
cmd_dave(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_info = 0;
	printf("[sotshell] dave · loading a PE32+ x64 as an NT-ABI box\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_DAVE;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label;
	if (_lbl_info != 0) {
		printf(
		    "[sotshell] dave · orch refused (is the .exe missing from the binstore?)\n");
		return -1;
	}
	printf("[sotshell] dave · handler returned\n");
	return 0;
}

/* `dave demo`: ORCH_OP_DAVE_DEMO.  A short subset of the battery that orch
 * draws on the operator console in English (the full `dave` battery only
 * reaches the serial).  orch replies before running, so nothing is printed
 * here afterwards: the next prompt follows orch's own last line. */
static int
cmd_dave_demo(sot_cap_t orch_ep)
{
	sot_msg_t _m = {0};
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_DAVE_DEMO;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	if (_m.label != 0) {
		printf(
		    "[sotshell] dave demo · orch refused (antivm.exe and ransom.exe missing from the binstore?)\n");
		return -1;
	}
	return 0;
}

/* `dave <name.exe>`: one loose .exe by name (up to 64 bytes, in MR 0..7). */
static int
cmd_dave_run(sot_cap_t orch_ep, const char *name)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_info = 0;
	char nbuf[64];
	memset(nbuf, 0, sizeof(nbuf));
	size_t l = strlen(name);
	if (l >= sizeof(nbuf))
		l = sizeof(nbuf) - 1;
	memcpy(nbuf, name, l);

	sot_word_t words[8];
	memcpy(words, nbuf, sizeof(nbuf));
	sot_msg_init(&_m, 0);
	for (int k = 0; k < 8; ++k)
		sot_msg_set(&_m, k, (uint64_t)(words[k]));

	printf("[sotshell] dave %s · loading as an NT-ABI box\n", nbuf);
	_m.label = ORCH_OP_DAVE_RUN;
	_m.len = 8;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label;
	if (_lbl_info != 0) {
		printf(
		    "[sotshell] dave %s · NOT in the binstore (see `dave list`)\n",
		    nbuf);
		return -1;
	}
	return 0;
}

static int
dave_from_args(sot_cap_t orch_ep, const char *input)
{
	sot_msg_t _m = {0};
	const char *arg = input;
	while (*arg == ' ')
		arg++;
	if (strcmp(arg, "demo") == 0)
		return cmd_dave_demo(orch_ep);
	if (strcmp(arg, "list") == 0) {
		printf("[sotshell] dave list · inventario .exe/.macho\n");
		sot_msg_init(&_m, 0);
		_m.label = ORCH_OP_DAVE_LIST;
		_m.len = 0;
		sot_msg_call(orch_ep, &_m);
		return 0;
	}
	if (*arg)
		return cmd_dave_run(orch_ep, arg);
	return cmd_dave(orch_ep);
}

static int
linux_bins_from_args(sot_cap_t orch_ep, const char *input)
{
	sot_msg_t _m = {0};
	(void)input;
	printf("[sotshell] linux-bins · inventario Linux\n");
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_LINUX_BINS;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	return 0;
}

/* `syscalltest [gtest_filter]`: gVisor's syscall suite as a Tier-0 guest.
 * Failures are the POINT: the same ELF runs on the Linux host and the diff is
 * the finding (tools/gvisor-oracle-diff.sh). */
static int
syscalltest_from_args(sot_cap_t orch_ep, const char *input)
{
	sot_msg_t _m = {0};
	uint64_t _lbl_info = 0;
	const char *filter = input;
	while (*filter == ' ')
		filter++;
	printf("[sotshell] syscalltest · gVisor syscall oracle (Tier-0)%s%s\n",
	    filter[0] ? " · filter=" : "",
	    filter[0] ? filter : "");
	/* 248 bytes over 31 MRs.  This was 64 and truncated in SILENCE (a filter
	 * naming seven suites is ~90 chars), so over-long input now REFUSES
	 * rather than silently dropping whole suites. */
	char buf[SOTOS_SYSCALLTEST_FILTER_MAX];
	memset(buf, 0, sizeof(buf));
	if (strlen(filter) >= sizeof(buf)) {
		printf(
		    "[sotshell] syscalltest · filter is %u chars, max %u · REFUSING "
		    "(a truncated filter silently drops whole suites)\n",
		    (unsigned)strlen(filter),
		    (unsigned)(sizeof(buf) - 1));
		return -1;
	}
	strncpy(buf, filter, sizeof(buf) - 1);
	for (size_t i = 0; i < SOTOS_SYSCALLTEST_FILTER_WORDS; ++i) {
		sot_word_t w = 0;
		memcpy(&w, buf + i * 8, 8);
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, i, (uint64_t)(w));
	}
	_m.label = ORCH_OP_SYSCALLTEST;
	_m.len = SOTOS_SYSCALLTEST_FILTER_WORDS;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label;
	if (_lbl_info != 0) {
		printf(
		    "[sotshell] syscalltest · orch refused (oracle not baked in?)\n");
		return -1;
	}
	printf("[sotshell] syscalltest · handler returned\n");
	return 0;
}

/* These commands have no shell-side payload. The orchestrator chooses the
 * binary, arguments, policy and lifecycle. Historical handlers ignore the
 * reply label and return zero; their messages are not completion verdicts. */
struct delegated_command {
	enum sotshell_command_id id;
	sot_word_t opcode;
	const char *before;
	const char *after;
};

static const struct delegated_command delegated[] = {
    {SHELL_CMD_VALIDATE,
	ORCH_OP_VALIDATE,
	"[validate] requesting concurrent 3-malware validation run\n",
	"[validate] validation run returned\n"},
    {SHELL_CMD_DOOM,
	ORCH_OP_DOOM,
	"[sotshell] doom · launching doomgeneric (Tier-0 trusted)\n",
	"[sotshell] doom · handler returned\n"},
    {SHELL_CMD_GITDEMO,
	ORCH_OP_GITDEMO,
	"[sotshell] gitdemo · launching real git (Tier-0 · init/commit/log)\n",
	"[sotshell] gitdemo · handler returned\n"},
    {SHELL_CMD_EGRESS_DNS,
	ORCH_OP_EGRESS_DNS,
	"[sotshell] egress-dns · dnsprobe Tier-0e (example.com) + Tier-2 canary\n",
	"[sotshell] egress-dns · handler returned\n"},
    {SHELL_CMD_EGRESS_HTTP,
	ORCH_OP_EGRESS_HTTP,
	"[sotshell] egress-http · Tier-0e busybox wget http://example.com (real egress)\n",
	"[sotshell] egress-http · handler returned\n"},
    {SHELL_CMD_EGRESS_INSTALL,
	ORCH_OP_EGRESS_INSTALL,
	"[sotshell] egress-install · wget a real .deb over verified HTTPS → dpkg-deb -x\n",
	"[sotshell] egress-install · handler returned\n"},
    {SHELL_CMD_EGRESS_PYTHON,
	ORCH_OP_EGRESS_PYTHON,
	"[sotshell] egress-python · python3 HTTPS GET (in-process _ssl)\n",
	"[sotshell] egress-python · handler returned\n"},
    {SHELL_CMD_ARENA_CHURN,
	ORCH_OP_ARENA_CHURN,
	"[sotshell] arena-churn · python mmap+free 1 MiB ×300 (reclaim validation)\n",
	"[sotshell] arena-churn · handler returned\n"},
    {SHELL_CMD_EGRESS_PIP,
	ORCH_OP_EGRESS_PIP,
	"[sotshell] egress-pip · python -m pip install six from PyPI (verified egress)\n",
	"[sotshell] egress-pip · handler returned\n"},
    {SHELL_CMD_EGRESS_PIPDEPS,
	ORCH_OP_EGRESS_PIPDEPS,
	"[sotshell] egress-pipdeps · pip install requests + deps from PyPI\n",
	"[sotshell] egress-pipdeps · handler returned\n"},
    {SHELL_CMD_TOOLS_FS,
	ORCH_OP_TOOLS_FS,
	"[sotshell] tools-fs · GNU tar nested extract + cp -r + rm -rf\n",
	"[sotshell] tools-fs · handler returned\n"},
    {SHELL_CMD_PY_E2E,
	ORCH_OP_PY_E2E,
	"[sotshell] py-e2e · python HTTPS GET → parse → write fs → verify sha256\n",
	"[sotshell] py-e2e · handler returned\n"},
    {SHELL_CMD_EGRESS_PIPBUILD,
	ORCH_OP_EGRESS_PIP_BUILD,
	"[sotshell] egress-pipbuild · download sdist + setuptools build_wheel in-process\n",
	"[sotshell] egress-pipbuild · handler returned\n"},
    {SHELL_CMD_GLIBC,
	ORCH_OP_GLIBC,
	"[sotshell] glibc · launching glibc-static probe (Tier-0)\n",
	"[sotshell] glibc · handler returned\n"},
    {SHELL_CMD_GNU,
	ORCH_OP_GNU,
	"[sotshell] gnu · launching GNU coreutils/grep/sed/gawk (Tier-0)\n",
	"[sotshell] gnu · handler returned\n"},
    {SHELL_CMD_GLIBCDYN,
	ORCH_OP_GLIBCDYN,
	"[sotshell] glibcdyn · launching glibc-dynamic via ld-linux (Tier-0)\n",
	"[sotshell] glibcdyn · handler returned\n"},
    {SHELL_CMD_DPKG_INSTALL,
	ORCH_OP_INSTALL,
	"[sotshell] dpkg-install · dpkg-deb -x /tmp/hello.deb /tmp/root (Tier-0)\n",
	"[sotshell] dpkg-install · handler returned\n"},
    {SHELL_CMD_DOOMWL,
	ORCH_OP_DOOMWL,
	"[sotshell] doomwl · launching doomgeneric over real wayland (sw/wl_shm)\n",
	"[sotshell] doomwl · handler returned\n"},
    {SHELL_CMD_GTKSPIKE,
	ORCH_OP_GTKSPIKE,
	"[sotshell] gtkspike · launching GTK3 over real wayland (cairo/wl_shm)\n",
	"[sotshell] gtkspike · handler returned\n"},
    {SHELL_CMD_GTK3_DEMO,
	ORCH_OP_GTK3DEMO,
	"[sotshell] gtk3-demo · launching the UNMODIFIED off-the-shelf GTK3 app\n",
	"[sotshell] gtk3-demo · handler returned\n"},
    {SHELL_CMD_GTK3_WIDGET_FACTORY,
	ORCH_OP_WIDGETFACTORY,
	"[sotshell] gtk3-widget-factory · launching the UNMODIFIED GTK widget showcase\n",
	"[sotshell] gtk3-widget-factory · handler returned\n"},
    {SHELL_CMD_MAPFIXED,
	ORCH_OP_MAPFIXED,
	"[sotshell] mapfixed · launching the MAP_FIXED-low gate fixture (Wine-prep)\n",
	"[sotshell] mapfixed · handler returned\n"},
    {SHELL_CMD_PROTNONE,
	ORCH_OP_PROTNONE,
	"[sotshell] protnone · launching the PROT_NONE symmetry fixture\n",
	"[sotshell] protnone · handler returned\n"},
    {SHELL_CMD_WINE,
	ORCH_OP_WINE,
	"[sotshell] wine · launching `wine /usr/lib/wine/hello.exe` (real wineboot path)\n",
	"[sotshell] wine · handler returned\n"},
    {SHELL_CMD_WINE_CRT,
	ORCH_OP_WINE_CRT,
	"[sotshell] wine-crt · launching `wine /usr/lib/wine/hello_crt.exe` (real msvcrt PE)\n",
	"[sotshell] wine-crt · handler returned\n"},
    {SHELL_CMD_WINE_GUI,
	ORCH_OP_WINE_GUI,
	"[sotshell] wine-gui · launching `wine /usr/lib/wine/hello_gui.exe` (Win32 window → winewayland)\n",
	"[sotshell] wine-gui · handler returned\n"},
    {SHELL_CMD_WINE_BAKED,
	ORCH_OP_WINE_BAKED,
	"[sotshell] wine-baked · BAKED PREFIX · launching `wine /usr/lib/wine/hello.exe`\n"
	"[sotshell]   (prefix is PRE-BAKED into /.wine · wineboot SKIPPED · NOT full in-guest bootstrap)\n",
	"[sotshell] wine-baked · handler returned\n"},
};

struct command_entry {
	enum sotshell_command_id id;
	int (*run)(sot_cap_t, const char *);
};

static const struct command_entry commands[] = {
    {SHELL_CMD_BANNER, banner_from_args},
    {SHELL_CMD_VERIFY, verify_from_args},
    {SHELL_CMD_BENCH, bench_from_args},
    {SHELL_CMD_SLEEP, sleep_from_args},
    {SHELL_CMD_SIMREBOOT, simreboot_from_args},
    {SHELL_CMD_QUIT, quit_from_args},
    {SHELL_CMD_POWEROFF, poweroff_from_args},
    {SHELL_CMD_SOTCTL, sotctl_from_args},
    {SHELL_CMD_SHUTDOWN, poweroff_from_args},
    {SHELL_CMD_PERSONA, persona_from_args},
    {SHELL_CMD_SENTINEL, sentinel_from_args},
    {SHELL_CMD_DECEPTION, deception_from_args},
    {SHELL_CMD_DAVE, dave_from_args},
    {SHELL_CMD_LINUX_BINS, linux_bins_from_args},
    {SHELL_CMD_SYSCALLTEST, syscalltest_from_args},
};

bool
sotshell_system_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status)
{
	sot_msg_t _m = {0};
	enum sotshell_command_id id = sotshell_catalog_find(name);

	for (size_t i = 0; i < sizeof(delegated) / sizeof(delegated[0]); i++) {
		const struct delegated_command *command = &delegated[i];
		if (id != command->id)
			continue;
		fputs(command->before, stdout);
		sot_msg_init(&_m, 0);
		_m.label = command->opcode;
		_m.len = 0;
		sot_msg_call(orch_ep, &_m);
		fputs(command->after, stdout);
		*status = 0;
		return true;
	}
	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		if (id == commands[i].id) {
			*status = commands[i].run(orch_ep, args);
			return true;
		}
	}
	return false;
}
