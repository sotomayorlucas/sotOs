#include <stdio.h>
#include <string.h>
#include <orch/sotbox.h>
#include <lucas/functor.h>
#include "spawn.h"
#include "program_image.h"
#include "launch_pool.h"
#include "launch_env.h"
#include "deferred_launch.h"

/* Console services supplied by the LucAs runtime. */
void lucas_console_set_focus(int slot);
void lucas_shell_out_write(int slot, const uint8_t *data, uint32_t size);

/* These instances never move: argv/envp entries point into their own arrays.
 * Only this module publishes and consumes pending state. */
static int doom_pending;
static struct {
	int pending, argc, refused;
	char storage[65536];
	const char *argv[16];
} python;
static struct {
	int pending, argc, sudo;
	uint32_t session;
	char storage[16384];
	const char *argv[16];
} apt;

#define SOT_PKG_Q_DEPTH 4
struct sot_pkg_req {
	char pool[256];
	const char *argv[16];
	uint32_t cow_session;
};
static struct {
	int pending, head, tail, count;
	struct sot_pkg_req entries[SOT_PKG_Q_DEPTH];
} apk;
static struct {
	int pending;
	const void *image;
	unsigned long size;
	uint32_t session;
	uint8_t euid_root;
	char args[16384], env[16384];
	const char *argv[16], *envp[32];
} heavy;

static int
orch_pack_strv(const char *const in[],
    char *pool,
    size_t poolsz,
    const char **out,
    int outmax,
    const char *what)
{
	size_t off = 0;
	int i = 0;
	for (; in && in[i] && i < outmax - 1; i++) {
		size_t l = strlen(in[i]) + 1;
		if (off + l > poolsz) {
			printf(
			    "[%s] arg pool full at entry %d (%lu bytes, pool %lu used %lu)"
			    " · REFUSING · dropping entries would run a different command\n",
			    what,
			    i,
			    (unsigned long)l,
			    (unsigned long)poolsz,
			    (unsigned long)off);
			out[0] = NULL;
			return -1;
		}
		memcpy(pool + off, in[i], l);
		out[i] = pool + off;
		off += l;
	}
	if (in && in[i]) { /* ran out of slots, not of pool */
		printf(
		    "[%s] more than %d entries · REFUSING\n", what, outmax - 1);
		out[0] = NULL;
		return -1;
	}
	out[i] = NULL;
	return i;
}

static void
orch_spawn_doom_pool(void)
{
	lucas_state_t *bx = orch_demo_acquire("doom");
	if (!bx)
		return;
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("chocodoom.bin", &elf, &sz, &src) != 0 &&
	    orch_program_load("doom.bin", &elf, &sz, &src) != 0 &&
	    orch_program_load("doomsdl.bin", &elf, &sz, &src) != 0) {
		printf("[doom] (terminal) chocodoom/doom not found\n");
		return;
	}
	/* -mb 8 caps Chocolate's zone to fit the 32 MiB / 8192-cslot arena
	 * (doomgeneric ignores it). */
	const char *argv[] = {"doom", "-iwad", "/doom1.wad", "-mb", "8", NULL};
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	printf("[doom] (terminal) spawn rc=%d slot=%d\n",
	    rc,
	    rc == 0 ? bx->slot_index : -1);
}

static void
orch_record_python_argv(const char *const argv[])
{
	int n = orch_pack_strv(argv,
	    python.storage,
	    sizeof(python.storage),
	    python.argv,
	    16,
	    "python");
	python.refused = (n < 0);
	python.argc = (n < 0) ? 0 : n;
}

static void
orch_spawn_python_pool(bool trusted_egress)
{
	/* Dos a la vez: un `python3 -m http.server &` de fondo y otro python en
	 * primer plano es el uso normal; con un solo dueño el segundo no corria. */
	lucas_state_t *bx = orch_demo_acquire("python");
	if (!bx)
		bx = orch_demo_acquire("python2");
	if (!bx)
		return;
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf("[python] (canary) python3.12-static not found\n");
		return;
	}
	if (python.refused) {
		/* An empty vector requests the REPL; a rejected vector must not.
		 * Refusal is consumed only after a box and image are available. */
		printf("[python] (canary) argv was refused · not spawning\n");
		python.refused = 0;
		return;
	}
	if (python.argc == 0) { /* bare `python` → interactive-style banner */
		python.argv[0] = "python3";
		python.argv[1] = NULL;
		python.argc = 1;
	}
	/* Sample foreground policy when consuming the request. Python and the
	 * pip-to-Python path share the trusted shell environment. */
	int py_tier = 2;
	bool py_trusted = false;
	if (trusted_egress) {
		py_tier = FUNCTOR_TIER_EGRESS;
		py_trusted = true;
		sotbox_spawn_set_envp_next(TRUSTED_SHELL_PY_ENVP);
	}
	printf("[python] (%s) spawn argc=%d argv0=%s · %lu bytes · %s\n",
	    py_trusted ? "trusted-egress" : "canary",
	    python.argc,
	    python.argv[0],
	    sz,
	    src);
	int rc = sotbox_spawn_into(
	    bx, elf, sz, python.argv, py_tier, /*pledge=*/0, py_trusted);
	printf("[python] (%s) spawn rc=%d slot=%d\n",
	    py_trusted ? "trusted-egress" : "canary",
	    rc,
	    rc == 0 ? bx->slot_index : -1);
	/* Focus follows a successful spawn; normal reap releases it. */
	if (rc == 0) {
		lucas_console_set_focus(bx->slot_index);
	}
}

static void
orch_record_apt_argv(const char *const argv[])
{
	/* Preserve the existing empty-vector fallback after a packing failure. */
	int n = orch_pack_strv(
	    argv, apt.storage, sizeof(apt.storage), apt.argv, 16, "apt");
	apt.argc = (n < 0) ? 0 : n;
}

static void
orch_ssh_shell_emit(const char *s)
{
	/* Use the shared output coalescer to preserve ordering and convert LF to
	 * CRLF. The legacy destination is slot 0, without session correlation. */
	for (; *s; ++s) {
		if (*s == '\n') {
			uint8_t cr = '\r';
			lucas_shell_out_write(0, &cr, 1);
		}
		lucas_shell_out_write(0, (const uint8_t *)s, 1);
	}
}

static void
orch_spawn_apt_pool(bool ssh_active)
{
	lucas_state_t *bx = orch_demo_acquire("apt");
	if (!bx)
		return;
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	const char *bin =
	    (apt.argc > 0 && apt.argv[0]) ? apt.argv[0] : "apt-get";
	for (const char *p = bin; *p; ++p)
		if (*p == '/')
			bin = p + 1; /* basename */
	if (orch_program_load(bin, &elf, &sz, &src) != 0) {
		printf("[apt] (canary) %s not found in binstore\n", bin);
		if (ssh_active)
			orch_ssh_shell_emit(
			    "E: Unable to locate package (temporary resolver failure)\n");
		return;
	}
	printf(
	    "[apt] (canary) spawn argc=%d argv0=%s sess=%u · %lu bytes · %s\n",
	    apt.argc,
	    apt.argv[0] ? apt.argv[0] : "?",
	    apt.session,
	    sz,
	    src);
	/* The apt image is small, but its index cache and method children
	 * require a heavy arena. */
	sotbox_request_heavy_next();
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    apt.argv,
	    /*tier=*/2,
	    /*pledge=*/0,
	    /*trusted=*/false);
	if (rc == 0) {
		/* Spawn clears session metadata. Restore it before the next fault pass. */
		bx->cow_session = apt.session;
		bx->console_interactive = 1;
		bx->console_src = LUCAS_CONSOLE_SRC_SSH_RING;
		/* Pass the requested effective UID to apt and its children. */
		bx->euid_root = (uint8_t)apt.sudo;
		bx->pkg_install =
		    1; /* exempt apt's mass-file-ops from the RANSOMWARE curvature alert */
		lucas_console_set_focus(bx->slot_index);
	}
	apt.sudo = 0;
	printf("[apt] (canary) spawn rc=%d slot=%d\n",
	    rc,
	    rc == 0 ? bx->slot_index : -1);
	if (rc != 0 && ssh_active)
		orch_ssh_shell_emit(
		    "E: Could not get lock /var/lib/dpkg/lock-frontend (resource temporarily unavailable)\n");
}

static void
sot_pkg_enqueue(struct sot_pkg_req *q,
    int *tail,
    int *n,
    const char *const argv[],
    uint32_t cow_session,
    const char *tag)
{
	if (*n >= SOT_PKG_Q_DEPTH) {
		printf("[%s] request queue full · dropping\n", tag);
		return;
	}
	struct sot_pkg_req *r = &q[*tail];
	size_t off = 0;
	int i = 0;
	for (; argv && argv[i] && i < 15; i++) {
		size_t l = strlen(argv[i]) + 1;
		if (off + l > sizeof(r->pool))
			break;
		memcpy(r->pool + off, argv[i], l);
		r->argv[i] = r->pool + off;
		off += l;
	}
	r->argv[i] = NULL;
	r->cow_session = cow_session;
	*tail = (*tail + 1) % SOT_PKG_Q_DEPTH;
	(*n)++;
}

static void
orch_enqueue_apk(const char *const argv[], uint32_t cow_session)
{
	sot_pkg_enqueue(
	    apk.entries, &apk.tail, &apk.count, argv, cow_session, "apk");
}

static void
orch_spawn_apk_pool(bool ssh_active)
{
	if (apk.count == 0)
		return;
	lucas_state_t *bx = orch_demo_acquire("apk");
	if (!bx) {
		apk.pending = 1;
		return;
	}
	struct sot_pkg_req *r = &apk.entries[apk.head];
	apk.head = (apk.head + 1) % SOT_PKG_Q_DEPTH;
	apk.count--;
	if (apk.count > 0)
		apk.pending = 1; /* more queued · keep draining */
	if (!r->argv[0]) {
		r->argv[0] = "apk";
		r->argv[1] = NULL;
	} /* bare apk → usage banner */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("apk.static", &elf, &sz, &src) != 0) {
		printf("[apk] (canary) apk.static not found in binstore\n");
		if (ssh_active)
			orch_ssh_shell_emit(
			    "ERROR: unable to select packages (temporary error · retry)\n");
		return;
	}
	printf(
	    "[apk] (canary) spawn argv0=%s sess=%u · %lu bytes · %s · q=%d\n",
	    r->argv[0],
	    r->cow_session,
	    sz,
	    src,
	    apk.count);
	sotbox_request_heavy_next();
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    r->argv,
	    /*tier=*/2,
	    /*pledge=*/0,
	    /*trusted=*/false);
	if (rc == 0) {
		/* Restore the originating session and package context. APK does not
		 * read stdin, so it does not take console focus. */
		bx->cow_session = r->cow_session;
		bx->console_interactive = 1;
		bx->console_src = LUCAS_CONSOLE_SRC_SSH_RING;
		bx->euid_root = 1;
		bx->pkg_install =
		    1; /* exempt apk's mass-file-ops from the RANSOMWARE curvature alert */
	}
	printf("[apk] (canary) spawn rc=%d slot=%d\n",
	    rc,
	    rc == 0 ? bx->slot_index : -1);
	if (rc != 0 && ssh_active)
		orch_ssh_shell_emit(
		    "ERROR: unable to select packages (temporary error · retry)\n");
}

static void
orch_record_hx(const char *const argv[], const char *const envp[])
{
	/* Preserve the existing empty-vector result on packing failure. Unlike
	 * Python, this path currently does not cancel the launch. */
	(void)orch_pack_strv(argv,
	    heavy.args,
	    sizeof(heavy.args),
	    heavy.argv,
	    16,
	    "heavyexec-argv");
	(void)orch_pack_strv(envp,
	    heavy.env,
	    sizeof(heavy.env),
	    heavy.envp,
	    32,
	    "heavyexec-envp");
}

static void
orch_spawn_heavy_exec_pool(bool ssh_active)
{
	lucas_state_t *bx = orch_demo_acquire("heavyexec");
	if (!bx)
		return;
	if (!heavy.image || heavy.size == 0) {
		printf("[heavyexec] no staged binary\n");
		return;
	}
	printf("[heavyexec] spawn '%s' · %lu bytes · heavy arena · sess=%u\n",
	    heavy.argv[0] ? heavy.argv[0] : "?",
	    heavy.size,
	    heavy.session);
	sotbox_require_heavy_next();
	sotbox_spawn_set_envp_next(heavy.envp);
	int rc = sotbox_spawn_into(bx,
	    heavy.image,
	    heavy.size,
	    heavy.argv,
	    /*tier=*/2,
	    /*pledge=*/0,
	    /*trusted=*/false);
	if (rc == -2) {
		/* Retry when the heavy arena is busy. Only the pointer is retained;
		 * this does not protect the staged bytes from other writers. The legacy
		 * retry counter is cumulative across requests, not reset on success. */
		static long s_hx_retries = 0;
		if (++s_hx_retries < 4000000L) {
			if ((s_hx_retries & 0x3FFFF) == 1)
				printf(
				    "[heavyexec] heavy pool busy · re-queueing '%s'\n",
				    heavy.argv[0] ? heavy.argv[0] : "?");
			heavy.pending =
			    1; /* re-arm · heavy.image/heavy.size preserved */
			return;
		}
		s_hx_retries = 0;
		printf(
		    "[heavyexec] heavy pool never freed · giving up on '%s'\n",
		    heavy.argv[0] ? heavy.argv[0] : "?");
		if (ssh_active)
			orch_ssh_shell_emit(
			    "bash: cannot execute binary: Resource temporarily unavailable\n");
		heavy.image = NULL;
		heavy.size = 0;
		return;
	}
	if (rc == 0) {
		bx->cow_session = heavy.session;
		bx->console_interactive = 1;
		bx->console_src = LUCAS_CONSOLE_SRC_SSH_RING;
		bx->euid_root = heavy.euid_root;
		/* Focus follows the new interactive process; normal reap releases it. */
		lucas_console_set_focus(bx->slot_index);
	}
	heavy.image = NULL;
	heavy.size = 0; /* Drop the borrow; no staging reservation existed. */
	printf("[heavyexec] spawn rc=%d slot=%d\n",
	    rc,
	    rc == 0 ? bx->slot_index : -1);
	if (rc != 0 && ssh_active)
		orch_ssh_shell_emit(
		    "bash: cannot execute binary: Resource temporarily unavailable\n");
}

void
orch_launch_request_doom(void)
{
	doom_pending = 1;
}
void
orch_launch_request_python(const char *const argv[])
{
	orch_record_python_argv(argv);
	python.pending = 1;
}
void
orch_launch_request_apt(const char *const argv[], uint32_t session, bool root)
{
	orch_record_apt_argv(argv);
	apt.session = session;
	apt.sudo = root;
	apt.pending = 1;
}
void
orch_launch_request_apk(const char *const argv[], uint32_t session)
{
	orch_enqueue_apk(argv, session);
	apk.pending = 1;
}
void
orch_launch_request_heavy(const orch_launch_image_t *request)
{
	orch_record_hx(request->argv, request->envp);
	heavy.image = request->bytes;
	heavy.size = request->size;
	heavy.session = request->session;
	heavy.euid_root = request->euid_root;
	heavy.pending = 1;
}
void
orch_launch_poll(bool trusted_egress, bool ssh_active)
{
	if (doom_pending) {
		doom_pending = 0;
		orch_spawn_doom_pool();
	}
	if (python.pending) {
		python.pending = 0;
		orch_spawn_python_pool(trusted_egress);
	}
	if (apt.pending) {
		apt.pending = 0;
		orch_spawn_apt_pool(ssh_active);
	}
	if (apk.pending) {
		apk.pending = 0;
		orch_spawn_apk_pool(ssh_active);
	}
	if (heavy.pending) {
		heavy.pending = 0;
		orch_spawn_heavy_exec_pool(ssh_active);
	}
}
