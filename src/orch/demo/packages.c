#include <sot/ipc.h>
/* Exercise the staged dpkg toolchain and installed binaries on writable sotFS. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"

static const char *const install_envp[] = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root",
    "TERM=xterm",
    "DPKG_COLORS=never",
    NULL,
};

static int
install_run(orch_demo_context_t *demo,
    const char *binname,
    const char *const argv[],
    const char *label)
{
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load(binname, &e, &s, &sr) != 0) {
		printf("[install] '%s' not in binstore · skip (%s)\n",
		    binname,
		    label);
		return -1;
	}
	if (demo->used[0]) {
		printf("[install] pool slot 0 busy · ABORT\n");
		return -1;
	}
	printf("[install] === %s ===\n", label);
	lucas_state_t *bx = orch_demo_acquire("install");
	if (!bx)
		return -1;
	sotbox_spawn_set_envp_next(install_envp);
	int rc = sotbox_spawn_into(
	    bx, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
	if (rc != 0) {
		printf("[install] spawn (%s) rc=%d · ABORT\n", label, rc);
		return -1;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	return 0;
}

void
orch_handle_install(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[install] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("dpkg-deb", &elf, &sz, &src) != 0) {
		printf("[install] 'dpkg-deb' not in binstore · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[install] dpkg-deb found via %s · %lu bytes\n", src, sz);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	/* The real extraction: dpkg-deb -x unpacks data.tar.xz → /tmp/root tree.
	 * dpkg-deb mkdir's /tmp/root and each subdir, execve's `tar`+`xz`, and
	 * writes /tmp/root/usr/bin/hello (the ELF) via the sotfs write path. */
	install_run(demo,
	    "dpkg-deb",
	    (const char *const[]){
		"dpkg-deb", "-x", "/tmp/hello.deb", "/tmp/root", NULL},
	    "dpkg-deb -x /tmp/hello.deb /tmp/root");

	/* Prove the tree landed: list the extracted /usr/bin (the hello ELF) with
	 * the REAL off-the-shelf Debian /bin/ls (glibc-dynamic · binstore 'debian-
	 * ls') — a busybox applet would not load via orch_program_load (it's not a
	 * binstore entry). */
	install_run(demo,
	    "debian-ls",
	    (const char *const[]){"ls", "-la", "/tmp/root/usr/bin", NULL},
	    "ls -la /tmp/root/usr/bin (extracted tree)");

	install_run(demo,
	    "dpkg",
	    (const char *const[]){
		"/usr/bin/dpkg", "-i", "/tmp/hello.deb", NULL},
	    "dpkg -i /tmp/hello.deb");
	/* RUN the just-installed binary · orch_program_load("/usr/bin/hello") reads the
	 * ELF from the sotfs overlay upper (where dpkg unpacked it). */
	install_run(demo,
	    "/usr/bin/hello",
	    (const char *const[]){"/usr/bin/hello", NULL},
	    "/usr/bin/hello (the installed binary → Hello, world!)");

	/* P1b · a package with a REAL postinst.  dpkg -i unpacks sotmark.deb, then
	 * `configure` runs /var/lib/dpkg/info/sotmark.postinst via fork+execve
	 * /bin/sh (binfmt_script shebang → busybox sh), which writes /etc/sotmark.conf
	 * into the writable /etc union upper — the maintainer-script + /etc-side-effect
	 * proof.  Then read it back with the real glibc-dynamic Debian `cat` to show
	 * the side effect is observable (and the honey base is otherwise intact). */
	install_run(demo,
	    "dpkg",
	    (const char *const[]){
		"/usr/bin/dpkg", "-i", "/tmp/sotmark.deb", NULL},
	    "dpkg -i /tmp/sotmark.deb (postinst writes /etc)");
	install_run(demo,
	    "debian-cat",
	    (const char *const[]){"cat", "/etc/sotmark.conf", NULL},
	    "cat /etc/sotmark.conf (the postinst /etc side effect)");

	/* argv[0] must be the full /usr/bin/dpkg path: dpkg locates its
	 * sibling dpkg-deb relative to that directory. */

	printf("[install] handler DONE alive=%d\n", sotbox_alive_count());
}
