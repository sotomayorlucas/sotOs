#include <sot/ipc.h>
/* Wine launcher scenarios with explicit prefix and PE selection. Memory
 * capacity and wineboot completeness remain separate compatibility work. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"

void
orch_handle_wine(orch_demo_context_t *demo, int baked, int pe_mode)
{
    sot_msg_t _m = {0};
	printf("[wine] handler START%s\n",
	    baked
		? " · BAKED PREFIX MODE (Track M1 · PE execution · wineboot SKIPPED)"
		: "");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("wine", &elf, &sz, &src) != 0) {
		printf(
		    "[wine] `wine` loader not found in binstore · run tools/wine-stage.sh + rebuild · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[wine] wine loader found via %s · %lu bytes\n", src, sz);

	int p = 0;
	if (demo->used[p]) {
		printf("[wine] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	/* Run the test PE from the x86_64-windows arch dir so its app-dir (the first
	 * entry of wine's DLL search path) is /usr/lib/wine/x86_64-windows — beside the
	 * builtin kernel32/kernelbase/etc., which the launcher then resolves on the
	 * first probe (no WINEBOOTSTRAPMODE needed; the arch-subdir append is gated). */
	/* pe_mode selects the main PE: 0=M1 CRT-less, 1=M2 real-CRT (msvcrt
	 * printf/malloc), 2=GUI (Win32 window → user32/gdi32 → winewayland).  Same
	 * launcher/wineboot path; the PE (and, for GUI, the display env) differ. */
	const char *pe = pe_mode == 2
	    ? "/usr/lib/wine/x86_64-windows/hello_gui.exe"
	    : pe_mode == 1 ? "/usr/lib/wine/x86_64-windows/hello_crt.exe"
			   : "/usr/lib/wine/x86_64-windows/hello.exe";
	const char *argv[] = {"/usr/bin/wine", pe, NULL};
	/* Wine env · console PE, no GUI surface (DISPLAY empty), winewayland deferred.
	 * argv[0]=/usr/bin/wine → /proc/self/exe → wine's bindir=/usr/bin → its dll
	 * dir <bindir>/../lib/wine = /usr/lib/wine (ntdll.so lives there).  The VFS
	 * aliases /usr/bin/wine[-preloader] to the /usr/lib/wine copies the preloader
	 * open()s.  WINEDLLPATH points at the unix .so set + the PE dlls. */
	static const char *wine_envp[] = {"WINELOADER=/usr/bin/wine",
	    "WINEDLLPATH=/usr/lib/wine/x86_64-unix:/usr/lib/wine/x86_64-windows",
	    /* The baked prefix is seeded as .wine in the writable sotFS root,
	     * exposed at /tmp. A prefix at /.wine would select the read-only mount. */
	    "WINEPREFIX=/tmp/.wine",
	    /* Keep loader, module, exception and server diagnostics for the
	     * fresh-prefix fixture; CRT/GUI scenarios reduce this below. */
	    "WINEDEBUG=+loaddll,+module,+seh,+server",
	    "HOME=/root",
	    "PATH=/usr/bin",
	    "DISPLAY=",
	    /* Wine GUI · winewayland connects to our honest compositor at
	     * $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY (the GTK/SDL/Doom path).  With DISPLAY
	     * empty + WAYLAND set, wine selects the wayland driver.  Loaded LAZILY on
	     * the first USER32 call, so console PEs (M1/M2) ignore these. */
	    "XDG_RUNTIME_DIR=/run/user/1000",
	    "WAYLAND_DISPLAY=wayland-0",
	    /* C.UTF-8 so wine's init_unix_codepage resolves a UTF-8 codepage instead
	     * of the unrecognized 'ASCII' that bare LANG=C yields. */
	    "LANG=C.UTF-8",
	    NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	/* The launcher stays in a regular arena. Heavy routing belongs to
	 * the wineboot fork-child; reserving it here can starve that child. */
	/* Seed a version-matched prefix to skip wineboot when requested.
	 * This mode validates PE execution, not in-guest prefix creation. */
	if (baked) {
		int src = lucas_seed_baked_wineprefix();
		printf("[wine] baked-prefix seed rc=%d · %s\n",
		    src,
		    src == 0 ? "wine will load /.wine and SKIP wineboot"
			     : "seed FAILED · wine falls back to wineboot");
	}
	/* CRT/GUI execution uses quieter tracing. This static environment
	 * retains that choice on later requests, matching the existing behavior. */
	if (pe_mode != 0)
		wine_envp[3] =
		    "WINEDEBUG=fixme-all"; /* CRT/GUI just need to RUN */
	/* The multi-process GUI closure still exceeds the current memory
	 * budget. Keep regular-arena routing until that allocation policy is fixed. */
	sotbox_spawn_set_envp_next(wine_envp);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[wine] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf(
	    "[wine] spawned wine loader · slot=%d pid=%d · argv=[wine /usr/lib/wine/hello.exe] · prefix=%s\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid,
	    baked ? "PRE-BAKED (wineboot skipped · Track M1)"
		  : "fresh (real wineboot path)");

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[wine] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}
