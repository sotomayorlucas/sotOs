#include <sot/ipc.h>
/* Git and GNU/glibc compatibility sequences. Each step runs a fresh process;
 * writes in the shared filesystem remain visible to subsequent steps. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include <lucas/operator_fs.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"

static int
gitdemo_run(
    orch_demo_context_t *demo, const char *const argv[], const char *label)
{
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load("git", &e, &s, &sr) != 0) {
		printf("[gitdemo] reload 'git' failed (%s) · ABORT\n", label);
		return -1;
	}
	if (demo->used[0]) {
		printf("[gitdemo] pool slot 0 busy · ABORT\n");
		return -1;
	}
	printf("[gitdemo] === git %s ===\n", label);
	lucas_state_t *bx = orch_demo_acquire("git");
	if (!bx)
		return -1;
	int rc = sotbox_spawn_into(bx,
	    e,
	    s,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[gitdemo] spawn (%s) rc=%d · ABORT\n", label, rc);
		return -1;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep()); /* run THIS git to completion */
	demo->used[0] = false;
	return 0;
}

void
orch_handle_gitdemo(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[gitdemo] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("git", &elf, &sz, &src) != 0) {
		printf(
		    "[gitdemo] 'git' not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[gitdemo] git found via %s · %lu bytes\n", src, sz);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run the sequence below */

	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0); /* Tier-0 · real writes + sysroot libs */

	static const char *const A_INIT[] = {
	    "git", "init", "/tmp/gitrepo", NULL};
	static const char *const A_ADD[] = {"git",
	    "-c",
	    "safe.directory=*",
	    "-C",
	    "/tmp/gitrepo",
	    "add",
	    "README",
	    NULL};
	static const char *const A_COMMIT[] = {"git",
	    "-c",
	    "safe.directory=*",
	    "-c",
	    "user.name=sotOs",
	    "-c",
	    "user.email=root@sotos.local",
	    "-c",
	    "gc.auto=0",
	    "-c",
	    "maintenance.auto=false",
	    "-C",
	    "/tmp/gitrepo",
	    "commit",
	    "--allow-empty",
	    "-m",
	    "track README on sotOs",
	    NULL};
	static const char *const A_LSFILES[] = {"git",
	    "-c",
	    "safe.directory=*",
	    "-C",
	    "/tmp/gitrepo",
	    "ls-files",
	    NULL};
	static const char *const A_LOG[] = {"git",
	    "--no-pager",
	    "-c",
	    "safe.directory=*",
	    "-C",
	    "/tmp/gitrepo",
	    "log",
	    "--oneline",
	    NULL};

	if (gitdemo_run(demo, A_INIT, "init /tmp/gitrepo") != 0)
		goto done;
	/* Seed a file into the working tree git just created.  lucas_sotfs_install_at
	 * resolves the nested parent /gitrepo (the root-only lucas_sotfs_install can't).
	 * Overwrites on a re-boot (WAL-persisted repo) — harmless. */
	{
		static const char README[] =
		    "sotOs - a capability-based deception & compatibility host on a capability microkernel.\n"
		    "This file is tracked by REAL git running as a Tier-0 sotbox.\n";
		int ir = lucas_sotfs_install_at(
		    "/tmp/gitrepo/README", README, sizeof(README) - 1);
		printf("[gitdemo] seeded /tmp/gitrepo/README rc=%d\n", ir);
	}
	if (gitdemo_run(demo, A_ADD, "add README") != 0)
		goto done;
	if (gitdemo_run(demo, A_COMMIT, "commit --allow-empty") != 0)
		goto done;
	if (gitdemo_run(demo, A_LSFILES, "ls-files (tracked?)") != 0)
		goto done;
	(void)gitdemo_run(demo, A_LOG, "log --oneline");
done:
	printf("[gitdemo] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_glibc(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[glibc] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("glibc-probe", &elf, &sz, &src) != 0) {
		printf(
		    "[glibc] 'glibc-probe' not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[glibc] glibc-probe found via %s · %lu bytes\n", src, sz);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell */

	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0); /* Tier-0 trusted compat workload */
	if (demo->used[0]) {
		printf("[glibc] pool slot 0 busy · ABORT\n");
		goto done;
	}
	{
		const char *argv[] = {"glibc-probe", NULL};
		lucas_state_t *bx = orch_demo_acquire("glibc");
		if (!bx)
			return;
		int rc = sotbox_spawn_into(bx,
		    elf,
		    sz,
		    argv,
		    /*initial_tier=*/0,
		    /*pledge=*/0,
		    /*trusted=*/true);
		if (rc != 0) {
			printf("[glibc] sotbox_spawn_into rc=%d · ABORT\n", rc);
			goto done;
		}
		demo->used[0] = true;
		orch_fault_loop(
		    orch_get_fault_ep()); /* run glibc-probe to completion */
		demo->used[0] = false;
	}
done:
	printf("[glibc] handler DONE alive=%d\n", sotbox_alive_count());
}

static int
gnu_run(orch_demo_context_t *demo,
    const char *binname,
    const char *const argv[],
    const char *label)
{
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load(binname, &e, &s, &sr) != 0) {
		printf("[gnu] '%s' not found in binstore · skip (%s)\n",
		    binname,
		    label);
		return -1;
	}
	if (demo->used[0]) {
		printf("[gnu] pool slot 0 busy · ABORT\n");
		return -1;
	}
	printf("[gnu] === %s ===\n", label);
	lucas_state_t *bx = orch_demo_acquire("gnu");
	if (!bx)
		return -1;
	int rc = sotbox_spawn_into(
	    bx, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
	if (rc != 0) {
		printf("[gnu] spawn (%s) rc=%d · ABORT\n", label, rc);
		return -1;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	return 0;
}

void
orch_handle_gnu(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[gnu] handler START\n");
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load("grep", &e, &s, &sr) != 0) {
		printf("[gnu] GNU tools not staged in binstore · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);
	gnu_run(demo,
	    "coreutils",
	    (const char *const[]){
		"coreutils", "--coreutils-prog=ls", "-la", "/tmp", NULL},
	    "GNU coreutils ls -la /tmp");
	gnu_run(demo,
	    "coreutils",
	    (const char *const[]){
		"coreutils", "--coreutils-prog=cat", "/etc/passwd", NULL},
	    "GNU coreutils cat /etc/passwd");
	gnu_run(demo,
	    "coreutils",
	    (const char *const[]){
		"coreutils", "--coreutils-prog=wc", "-l", "/etc/passwd", NULL},
	    "GNU coreutils wc -l /etc/passwd");
	gnu_run(demo,
	    "grep",
	    (const char *const[]){"grep", "-c", "", "/etc/passwd", NULL},
	    "GNU grep -c (line count via empty pattern)");
	gnu_run(demo,
	    "grep",
	    (const char *const[]){"grep", "root", "/etc/passwd", NULL},
	    "GNU grep root /etc/passwd");
	gnu_run(demo,
	    "sed",
	    (const char *const[]){"sed", "s/root/ROOT/g", "/etc/passwd", NULL},
	    "GNU sed s/root/ROOT/g");
	gnu_run(demo,
	    "gawk",
	    (const char *const[]){
		"gawk", "-F:", "{ print \"user=\" $1 }", "/etc/passwd", NULL},
	    "GNU awk -F: print usernames");
	printf("[gnu] handler DONE alive=%d\n", sotbox_alive_count());
}

static int
glibcdyn_run(orch_demo_context_t *demo,
    const char *binname,
    const char *const argv[],
    const char *label)
{
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load(binname, &e, &s, &sr) != 0) {
		printf("[glibcdyn] '%s' not in binstore · skip (%s)\n",
		    binname,
		    label);
		return -1;
	}
	if (demo->used[0]) {
		printf("[glibcdyn] pool slot 0 busy · ABORT\n");
		return -1;
	}
	printf("[glibcdyn] === %s ===\n", label);
	lucas_state_t *bx = orch_demo_acquire("glibcdyn");
	if (!bx)
		return -1;
	int rc = sotbox_spawn_into(
	    bx, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
	if (rc != 0) {
		printf("[glibcdyn] spawn (%s) rc=%d · ABORT\n", label, rc);
		return -1;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	return 0;
}

void
orch_handle_toolsfs(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	static const char *const TOOLSFS_ENVP[] = {
	    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	    "HOME=/root",
	    NULL};
	printf("[tools-fs] handler START\n");
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	static const char *const BASH_ARGV[] = {"bash",
	    "-c",
	    "set -e\n"
	    "cd /tmp\n" /* relative paths · mkdir -p never touches / */
	    "rm -rf tb; mkdir -p tb/src/a/b/c\n"
	    "echo deepfile-contents > tb/src/a/b/c/deep.txt\n"
	    "echo topfile > tb/src/top.txt\n"
	    "echo '  [1] GNU tar -cf (archive the nested tree)'\n"
	    "tar -cf tb/arc.tar -C tb src\n"
	    "mkdir -p tb/out\n"
	    "echo '  [2] GNU tar -xf (extract -> recreate nested dirs via dir-fd)'\n"
	    "tar -xf tb/arc.tar -C tb/out\n"
	    "echo \"  [3] read back the deep file: $(cat tb/out/src/a/b/c/deep.txt)\"\n"
	    "echo '  [4] cp -r (recursive copy)'\n"
	    "cp -r tb/out/src tb/copy\n"
	    "echo \"  [5] copy has the deep file: $(cat tb/copy/a/b/c/deep.txt)\"\n"
	    "echo '  [6] rm -rf (recursive remove · scandir+unlinkat by dir-fd)'\n"
	    "rm -rf tb/copy\n"
	    "[ ! -e tb/copy ] && echo '  [7] copy removed'\n"
	    "echo TOOLS_FS_OK nested-tar-extract+cat+cp-r+rm-rf\n",
	    NULL};
	sotbox_spawn_set_envp_next(
	    TOOLSFS_ENVP); /* PATH so bash finds tar/cp/rm/cat */
	glibcdyn_run(demo,
	    "debian-bash",
	    BASH_ARGV,
	    "real-tools fs battery · GNU tar nested extract + cp -r + rm -rf");
	printf("[tools-fs] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_glibcdyn(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[glibcdyn] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("hello-glibc-dyn", &elf, &sz, &src) != 0) {
		printf(
		    "[glibcdyn] 'hello-glibc-dyn' not in binstore · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf(
	    "[glibcdyn] hello-glibc-dyn found via %s · %lu bytes\n", src, sz);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	/* the fixture hello (the loader smoke test) */
	glibcdyn_run(demo,
	    "hello-glibc-dyn",
	    (const char *const[]){"hello-glibc-dyn", NULL},
	    "fixture hello (glibc PIE via ld-linux)");
	/* REAL off-the-shelf DEBIAN binaries (glibc PIE · their closures resolve from
	 * the sysroot multiarch dir).  /bin/ls -la / exercises the VFS-root stat fix. */
	glibcdyn_run(demo,
	    "debian-ls",
	    (const char *const[]){"ls", "-la", "/", NULL},
	    "Debian /bin/ls -la /");
	glibcdyn_run(demo,
	    "debian-ls",
	    (const char *const[]){"ls", "-la", "/tmp", NULL},
	    "Debian /bin/ls -la /tmp");
	glibcdyn_run(demo,
	    "debian-cat",
	    (const char *const[]){"cat", "/etc/passwd", NULL},
	    "Debian cat /etc/passwd");
	glibcdyn_run(demo,
	    "debian-uname",
	    (const char *const[]){"uname", "-a", NULL},
	    "Debian uname -a");
	glibcdyn_run(demo,
	    "debian-head",
	    (const char *const[]){"head", "-n", "1", "/etc/passwd", NULL},
	    "Debian head -n1 /etc/passwd");
	glibcdyn_run(demo,
	    "debian-env",
	    (const char *const[]){"env", NULL},
	    "Debian env");
	/* clock fidelity · `date -u` prints the wall clock via the rewired
	 * clock_gettime → a believable 202x persona year (NOT 1970). */
	glibcdyn_run(demo,
	    "debian-date",
	    (const char *const[]){"date", "-u", NULL},
	    "Debian date -u");
	/* CROSS-DISTRO · a FEDORA binary running on the Debian glibc runtime
	 * (Fedora 40 glibc 2.39 ≤ Debian 2.41 → forward-compatible). */
	glibcdyn_run(demo,
	    "fedora-uname",
	    (const char *const[]){"uname", "-a", NULL},
	    "Fedora uname -a (on Debian glibc)");
	glibcdyn_run(demo,
	    "fedora-cat",
	    (const char *const[]){"cat", "/etc/passwd", NULL},
	    "Fedora cat /etc/passwd (on Debian glibc)");

	/* A REAL glibc SHELL · GNU bash 5.2.  `bash -c` exercises the parser + builtins
	 * (loop, arithmetic, parameter expansion, conditionals) — no TTY, no external
	 * exec needed.  libtinfo.so.6 joins the closure. */
	glibcdyn_run(demo,
	    "debian-bash",
	    (const char *const[]){"bash", "--version", NULL},
	    "Debian bash --version");
	glibcdyn_run(demo,
	    "debian-bash",
	    (const char *const[]){"bash",
		"-c",
		"echo 'GNU bash on sotOs'; "
		"for i in 1 2 3; do echo \"  iter $i\"; done; "
		"x=$((6 * 7)); echo \"  arithmetic 6*7=$x\"; "
		"s=sotos; echo \"  upcase=${s^^}\"; "
		"[ \"$x\" = 42 ] && echo '  conditional OK'",
		NULL},
	    "Debian bash -c (loop/arith/param-expand/conditional)");

	printf("[glibcdyn] handler DONE alive=%d\n", sotbox_alive_count());

	/* A5 · TUI editors · off-the-shelf Debian glibc-dynamic PIEs (less/nano/
	 * vim-tiny) via the real ld-linux.  ncurses/tinfo closure ships in the
	 * sysroot (libtinfo/libncursesw + vim's libm/libselinux/libacl/libpcre2-8);
	 * the xterm terminfo is at /usr/share/terminfo/x.  --version proves each one
	 * loads+links+runs non-interactively (interactive use over SSH = Task A6). */
	glibcdyn_run(demo,
	    "less",
	    (const char *const[]){"less", "--version", NULL},
	    "less --version");
	glibcdyn_run(demo,
	    "nano",
	    (const char *const[]){"nano", "--version", NULL},
	    "nano --version");
	glibcdyn_run(demo,
	    "vim",
	    (const char *const[]){"vim", "--version", NULL},
	    "vim --version");
	printf("[tui] handler DONE\n");

	/* Install-arc P0.1 · the real Debian dpkg toolchain (glibc-dynamic PIEs via
	 * the real ld-linux).  --version proves each tool loads+links+runs (its NEW
	 * lib closure libmd/libz/liblzma/libzstd/libbz2/liblz4/libxxhash resolves
	 * from the sysroot multiarch dir).  Phase 0.2 does the real `dpkg-deb -x`. */
	glibcdyn_run(demo,
	    "dpkg-deb",
	    (const char *const[]){"dpkg-deb", "--version", NULL},
	    "dpkg-deb --version");
	glibcdyn_run(demo,
	    "dpkg",
	    (const char *const[]){"dpkg", "--version", NULL},
	    "dpkg --version");
	glibcdyn_run(demo,
	    "dpkg-split",
	    (const char *const[]){"dpkg-split", "--version", NULL},
	    "dpkg-split --version");
	glibcdyn_run(demo,
	    "tar",
	    (const char *const[]){"tar", "--version", NULL},
	    "tar --version");
	glibcdyn_run(demo,
	    "xz",
	    (const char *const[]){"xz", "--version", NULL},
	    "xz --version");
	glibcdyn_run(demo,
	    "gzip",
	    (const char *const[]){"gzip", "--version", NULL},
	    "gzip --version");
	glibcdyn_run(demo,
	    "zstd",
	    (const char *const[]){"zstd", "--version", NULL},
	    "zstd --version");
	printf("[dpkg-stage] DONE alive=%d\n", sotbox_alive_count());
}
