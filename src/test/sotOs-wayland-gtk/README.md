# v2.4 · GTK3 over real Wayland (cairo software / wl_shm, NO EGL) — RENDERS ✅

A real, unmodified **GTK3 3.24** app over the honest compositor — the second real
toolkit after SDL2.  GTK3's wayland backend renders a plain window through a cairo
image surface backed by a `wl_shm` pool/buffer (no `GtkGLArea` → no EGL/GL).

**MILESTONE (verified): GTK renders.** `gtk_init OK` → valid `GdkDisplay` →
`window shown` → cairo `draw callback` fires repeatedly → the compositor reads
genuine **320x240 wl_shm commits whose `px0` == the cairo fill colour
(`0xff7d5921`)**, **0 faults**.  Gate: `tools/gtk-gate.sh`; boot: `just run-gtk`.

It took **9 walls** to get here (see UPDATE notes below + the wayland memory):
dynamic-loader caps (lazy regions / sysroot handles / anon-bss-overlay / binstore
cap), the multi-thread **futex-wake** register-restore, **wl_seat completion**
(wl_data_device_manager + v5 + name), baked **xkb keymap data**, **read-only
MAP_SHARED** file mmap, the **statfs ABI** 8-byte overflow, and the **heavy
arena** routing.  The window is **undecorated** (`gtk_window_set_decorated FALSE`)
to skip GTK's client-side-decoration titlebar, whose symbolic button icons need a
gdk-pixbuf PNG loader that isn't registering yet (built-in png in libgdk_pixbuf
isn't taking effect; a bare drawing-area window needs no icons).  The pixbuf
loaders.cache is emptied (gtkspike needs no image modules).

`gtkspike.c`: `gtk_init` → `GtkWindow` + `GtkDrawingArea` → a cairo "draw" callback
(`cairo_paint`) → a few GLib-main-loop ticks → quit.  Env makes GTK survive a
desktop-less, dbus-less host: `GSETTINGS_BACKEND=memory`, `NO_AT_BRIDGE=1`,
`XDG_DATA_DIRS=/usr/share`, `FONTCONFIG_FILE`, `GDK_PIXBUF_MODULE_FILE`.

## Status (2026-06-08): loads + connects + threads, then BLOCKED on a threading wall

The spike drove GTK through five walls.  Four are FIXED (a separate commit —
generic dynamic-loader improvements, verified non-regressing via sdlspike/doomwl):

1. lazy-region table 8 → 256 (`state.h`) — one per mapped `.so`; 57-lib closure.
2. sysroot backend handle pool 16 → 128 (`backends_sysroot.c`) — a lazy mmap pins
   one handle per lib; **+ release on sotbox teardown** (the global pool leaked).
3. anon `MAP_FIXED` `.bss`-overlay onto an EAGERLY-mapped (<64 KiB) lib
   (`handlers_mem.c`) — the eager path missed the overlay the lazy path caught.
4. binstore `MAX_ENTRIES` 16 → 32 (`binstore.h`) — room for `gtkspike.bin`.

With those, GTK now: **loads all 57 libs · runs `main()` · CONNECTS to the
compositor over wayland** (`[wayland] connect ... -> OK` — the byte-stream
transport works for GTK's libwayland) · spawns GLib worker pthreads
(`[clone] thread create tid=1, tid=2`).

**The 5th wall (UNFIXED):** a worker thread faults `VMFault faultIP=0x14003902c
rsp=0x0` right after a futex WAIT returns `-EAGAIN` — a thread running libc/pthread
code with a **zero stack pointer**, faulting on a `call` (writes `[rsp-8]` →
`0xfffffffffffffff8`).  Thread *creation* sets `rsp=newsp` correctly
(`threading.c:639`) and futex-wake uses `seL4_Send` (kernel preserves regs), so
the bug is in the **multi-threaded Linux-ABI worker-thread syscall/futex resume
path** — something single-threaded SDL2/doomgeneric never exercised.  Needs a
focused threading arc (the procd-cond/futex gates depend on that path — do not
rush it).

`gtkspike` is an **on-demand** sotShell command (`ORCH_OP_GTKSPIKE`), deliberately
NOT in the auto-demo (it would fault 64× — contained — every boot).  Re-add the
`"gtkspike"` `demo_commands[]` entry once the threading wall is fixed.

## Fixture (committed, repo-reproducible — no /tmp)

- `lib/` — the 57-lib GTK3 closure (named by SONAME) + 11 gdk-pixbuf loaders,
  staged into the sysroot `/usr/lib`.  `libc.musl-x86_64.so.1` is omitted (the
  in-tree ld-musl provides it).
- `share/` — `glib-2.0/schemas/gschemas.compiled` (GtkSettings aborts without it),
  `fonts/dejavu/DejaVuSans.ttf`, `fontconfig/fonts.conf` (a minimal config).
- `gtkspike.bin` — baked into the binstore.  Interpreter = in-tree ld-musl.

## Rebuilding (alpine:3.20, musl-consistent)

```sh
apk add gcc musl-dev gtk+3.0-dev pkgconf font-dejavu gdk-pixbuf
gcc -O2 $(pkg-config --cflags gtk+-3.0) -o gtkspike gtkspike.c $(pkg-config --libs gtk+-3.0)
# closure: for each ldd entry, copy the real file named by its DT_SONAME (skip
# libc.musl-x86_64.so.1); + gschemas.compiled + a font + a minimal fonts.conf +
# the gdk-pixbuf-2.0/2.10.0/loaders + loaders.cache.  git add -f the result.
```
