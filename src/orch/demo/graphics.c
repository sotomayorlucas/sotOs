#include <sot/ipc.h>
/* Doom and GTK launchers. Interactive GTK applications can keep the nested
 * fault loop running until the application exits or the VM is stopped. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"

void
orch_handle_doom(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[doom] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	/* Prefer Chocolate Doom, then the direct and SDL fallback fixtures. */
	if (orch_program_load("chocodoom.bin", &elf, &sz, &src) != 0 &&
	    orch_program_load("doom.bin", &elf, &sz, &src) != 0 &&
	    orch_program_load("doomsdl.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[doom] chocodoom/doom/doomsdl not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[doom] doom.bin found via %s · %lu bytes\n", src, sz);

	/* Use pool slot 0 (same as validate). */
	int p = 0;
	if (demo->used[p]) {
		printf("[doom] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	/* -mb 8 caps the engine zone heap at 8 MiB (Chocolate's default is 16 MiB,
	 * which alone needs 4096 frame-cslots + a 16 MiB arena slice; 8 MiB keeps
	 * the footprint comfortably inside the 32 MiB / 8192-cslot arena). doom-
	 * generic ignores the unknown arg; Chocolate honours it. */
	const char *argv[] = {"doom", "-iwad", "/doom1.wad", "-mb", "8", NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0); /* Tier-0: pass-through, not silenced-suppressed */

	sotbox_arena_trace(
	    0); /* corruption root cause fixed · per-frame trace off */
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		sotbox_arena_trace(0);
		printf("[doom] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[doom] spawned doom.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	sotbox_arena_trace(
	    0); /* ARENA-DBG off · trace covered spawn + fault loop */
	printf("[doom] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}

void
orch_handle_doomwl(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[doom-wl] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("doomwl.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[doom-wl] doomwl.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[doom-wl] doomwl.bin found via %s · %lu bytes\n", src, sz);

	int p =
	    0; /* Validation slot 0; the busy guard also handles nested requests. */
	if (demo->used[p]) {
		printf("[doom-wl] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"doom", "-iwad", "/doom1.wad", NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0); /* Tier-0: pass-through, not silenced-suppressed */

	sotbox_arena_trace(0);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[doom-wl] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[doom-wl] spawned doomwl.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[doom-wl] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}

void
orch_handle_gtkspike(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[gtk-wl] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("gtkspike.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[gtk-wl] gtkspike.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[gtk-wl] gtkspike.bin found via %s · %lu bytes\n", src, sz);

	int p = 0;
	if (demo->used[p]) {
		printf("[gtk-wl] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"gtkspike", NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	sotbox_request_heavy_next(); /* GTK's library closure and heap require the heavy arena. */
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[gtk-wl] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[gtk-wl] spawned gtkspike.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[gtk-wl] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}

void
orch_handle_gtk3demo(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[gtk3-demo] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("gtk3-demo.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[gtk3-demo] gtk3-demo.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[gtk3-demo] gtk3-demo.bin found via %s · %lu bytes\n", src, sz);

	int p = 0;
	if (demo->used[p]) {
		printf("[gtk3-demo] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"gtk3-demo", NULL};
	/* launcher-provided Linux env — gtk3-demo (unmodified) does not self-setenv
	 * the way gtkspike does; the loader must give it a real desktop-less env. */
	static const char *gtk_envp[] = {"XDG_RUNTIME_DIR=/run/user/1000",
	    "WAYLAND_DISPLAY=wayland-0",
	    "GDK_BACKEND=wayland",
	    "GSETTINGS_BACKEND=memory",
	    "NO_AT_BRIDGE=1",
	    "XDG_DATA_DIRS=/usr/share",
	    "FONTCONFIG_FILE=/usr/share/fontconfig/fonts.conf",
	    "GDK_PIXBUF_MODULE_FILE=/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
	    "XCURSOR_PATH=/usr/share/icons",
	    "XCURSOR_THEME=Adwaita",
	    "HOME=/root",
	    "PATH=/usr/bin",
	    NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	sotbox_request_heavy_next(); /* GTK's closure + heap needs the heavy arena */
	sotbox_spawn_set_envp_next(gtk_envp);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[gtk3-demo] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[gtk3-demo] spawned gtk3-demo.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[gtk3-demo] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}

void
orch_handle_widgetfactory(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[widget-factory] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("widget-factory.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[widget-factory] widget-factory.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[widget-factory] widget-factory.bin found via %s · %lu bytes\n",
	    src,
	    sz);

	int p = 0;
	if (demo->used[p]) {
		printf("[widget-factory] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"gtk3-widget-factory", NULL};
	/* launcher-provided Linux env — identical to gtk3-demo (the widget-factory is
	 * unmodified and does not self-setenv); the loader supplies the desktop-less env. */
	static const char *gtk_envp[] = {"XDG_RUNTIME_DIR=/run/user/1000",
	    "WAYLAND_DISPLAY=wayland-0",
	    "GDK_BACKEND=wayland",
	    "GSETTINGS_BACKEND=memory",
	    "NO_AT_BRIDGE=1",
	    "XDG_DATA_DIRS=/usr/share",
	    "FONTCONFIG_FILE=/usr/share/fontconfig/fonts.conf",
	    "GDK_PIXBUF_MODULE_FILE=/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
	    "XCURSOR_PATH=/usr/share/icons",
	    "XCURSOR_THEME=Adwaita",
	    "HOME=/root",
	    "PATH=/usr/bin",
	    NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	sotbox_request_heavy_next(); /* GTK's closure + heap needs the heavy arena */
	sotbox_spawn_set_envp_next(gtk_envp);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf(
		    "[widget-factory] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[widget-factory] spawned widget-factory.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	/* The unmodified application waits on its Wayland connection after
	 * rendering. The fault loop therefore has no fixed completion deadline. */
	orch_fault_loop(orch_get_fault_ep());
	printf(
	    "[widget-factory] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}
