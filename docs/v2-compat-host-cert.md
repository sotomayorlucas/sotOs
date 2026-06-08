# v2 Compatibility-Host Arc — Consolidation Cert

**Branch:** `feat/v2-real-vfs` (34 commits ahead of `main`).
**Thesis (v1 = deception-host, v2 = hosts real software without special cases):**
run real, unmodified Linux/wayland software on sotOs over the real VFS + the honest
Wayland compositor — compatibility as deception's multiplier.

This cert records what shipped in the arc, the gates that prove it, and the
reusable LUCAS/kernel fixes it produced.  Honest scope: these are bring-up
milestones with focused gates, not a full desktop.

## Milestones (each with a gate)

| Milestone | What | Gate |
|-----------|------|------|
| real-VFS | recursive symlink-aware `/usr` sysroot tree; LNK runtime, O_NOFOLLOW, getdents64 hierarchy; dynamic `.so`-via-SONAME-symlink load | `just test-sysroot-pack`, `real-vfs` demo (`[real-vfs] … OK`) |
| Wayland M1/M2 | real libwayland client over a byte-stream sendmsg/recvmsg transport + SCM_RIGHTS; `xdg_shell` window | demo `wayland-*` markers |
| Wayland M3 | **SDL2 software rendering over real wayland via wl_shm, NO EGL** (patches/sdl2/0002 adds the wl_shm framebuffer SDL lacked; 2.30.9) | `sdlspike` (FULL PATH GREEN) |
| Wayland M4 | wl_shm pool lifetime/refcount — create/destroy/resize/exit reclaim everything | `sdlspike` (alloc==freed+force-free, 0 EPROTO) |
| v2.3-M5 | **Doom over real wayland** — doomgeneric → dynamic patched SDL2 → wl_shm | `tools/doomwl-gate.sh`, `just run-doomwl` |
| v2.4 | **GTK3 renders over real wayland** — real Alpine GTK3 3.24, cairo over wl_shm, NO EGL | `tools/gtk-gate.sh`, `just run-gtk` |

## Verification (one authoritative full-demo boot, regression-inclusive)

`tools/gtk-gate.sh` boots the auto-demo (which runs sdlspike → doomwl → gtkspike →
real-vfs → … → the deception/persona/procd suite) and asserts the v2 milestones +
regression.  Last run: **GTK-OVER-WAYLAND (v2.4): PASS** (11/11), with:

- GTK: gtk_init OK → GdkDisplay → window shown → 27 cairo draws → **26 320×240
  wl_shm commits, px0=0xff7d5921 == the exact cairo fill colour**.
- doomwl: 200 frames ticked over wl_shm; sdlspike FULL PATH GREEN.
- real-vfs probes OK; deception canary `0x3719b2be` + keymap `0x51b0745b` intact.
- procd-unit ALL PASS; **procd-cond-test 3-waiter FUTEX_WAIT_BITSET PASS** (the
  futex-wake fix's risk surface).
- **0 cap/syscall/VM/User faults, 0 EPROTO.**

## Reusable LUCAS / kernel fixes (benefit ANY guest, not just GTK)

These are the lasting value of the arc — general Linux-ABI correctness uncovered by
running real toolkits:

- **multi-thread futex WAKE register restore** (`81d4fbe`) — a woken parked thread
  was resumed with `rsp=0` (the wake skipped the register fixup for multi-thread
  boxes); fixed by recording the parked TCB per waiter + restoring its regs. Any
  multi-threaded guest.
- **statfs/fstatfs ABI** (`3daa6f0`) — `struct statfs` was 128 bytes vs the 120-byte
  x86_64 ABI (`f_fsid` uint64[2]→uint32[2]); `(f)statfs` overran every caller's
  buffer by 8 bytes (latent for Python, fatal for fontconfig's stack canary).
- **read-only `MAP_SHARED` file mmap** (`191d938`) — was rejected wholesale; a
  read-only shared map needs no write-back (≡ a private seeded map). Any app that
  mmaps data files (libxkbcommon, …).
- **dynamic-loader caps + leaks** (`ca0d003`) — lazy-region table 8→256, sysroot
  backend handle pool 16→128 + release on teardown, anon `MAP_FIXED` `.bss` overlay
  onto eagerly-mapped small libs, binstore `MAX_ENTRIES` 16→32. Any large `.so`
  closure.
- **`.bss` anon-overlay zeroing** (`c1fac25`) — musl whole-segment over-map must be
  zeroed (the original SDL2 spike fix).
- **heavy-arena one-shot routing** (`191d938`) — a small ELF with a large runtime
  footprint can request the 64 MiB arena.

## Compositor / fixture additions

- honest compositor: wl_seat (v5 + capabilities + name) + wl_output + region +
  real frame callbacks + **wl_data_device_manager** (GTK's GdkSeat gate); wl_shm
  pool refcount/free; obj-table recycle.
- committed repo-reproducible fixtures (no /tmp): the patched SDL2 2.30.9 closure +
  sdlspike; doomgeneric `doomwl.bin`; the GTK3 57-lib closure + xkeyboard-config +
  gschemas + a font + gtkspike.

## Known limits / deferred (honest)

- **GTK image loading (gdk-pixbuf) — FIXED in v2.5** (was misdiagnosed here as "the
  builtin PNG loader isn't registering"). The real cause: gdk-pixbuf 2.42 is built
  with GIO sniffing (`GDK_PIXBUF_USE_GIO_MIME`), so auto-detect routes through
  `g_content_type_guess()`/xdgmime, which needs the **shared-mime-info DB** at
  `/usr/share/mime/mime.cache` — the sysroot shipped none, so *every* gdk-pixbuf
  auto-detect returned `UNKNOWN_TYPE` (png builtin AND bmp/svg external alike;
  `new_with_type` worked because it resolves by name). Fix = ship the 352 KB mime
  DB + the real `loaders.cache` + `libpixbufloader-svg.so` (no code/layout change).
  png/bmp now auto-detect+decode; svg is *detected* (fails only at module-load
  until librsvg ships). Regression-gated (`gtk-gate.sh` asserts `[gtkspike] PNG
  auto-detect load OK`). See `src/test/sotOs-wayland-gtk/README.md` §v2.5.
- **GTK DECORATED window — DONE in v2.6.** A real GTK3 app now renders a full
  client-side-decoration window (titlebar + content, 372x329 wl_shm commits, 0
  faults). Required: ship `librsvg` + the Adwaita symbolic icons + cursor theme, a
  sotfs.img **layout bump** (sysroot 48→64 MiB, image 128→144 MiB — the `librsvg`
  4-lib closure + cursors overflowed 48 MiB), and **THE reusable LUCAS fix —
  `fallocate` (syscall 285)**: libwayland-cursor sizes its cursor `wl_shm` pool via
  `posix_fallocate` (memfd_create then posix_fallocate, *not* ftruncate); LUCAS
  returned `ENOSYS` → the pool failed → `wl_cursor_theme_load` returned NULL → the
  CSD aborted on a `cursor_theme_name` assertion. `lucas_sys_fallocate` (size-extend
  on a memfd, mirrors ftruncate) unblocks it — and any guest using `posix_fallocate`.
  Localized empirically (raw `wl_cursor_theme_load` probe + `[lucas] ENOSYS
  sysno=285` in the wire trace). Gate `tools/gtk-gate.sh` updated for the decorated
  dims + the cursor-theme/fallocate assertions. *(Remaining fidelity: theme CSS /
  widget styling polish; the pointer-cursor name resolution is a headless-irrelevant
  follow-up.)*
- **EGL/Mesa still deferred** — the DRM/GBM/device-node path; everything here is
  software (cairo / SDL software / wl_shm).
- **Single-client compositor object table** (latest-binding-wins) — per-connection
  object tables are a future multi-client refinement.
- Gates are focused bring-up proofs in the dev sandbox, judged by marker presence +
  regression-delta (deep boot tails may not fully complete here; see
  project_sandbox_smoke_baseline).

## Checkpoint adversarial review (3-lens workflow × verify)

Reviewed the arc's NEW reusable fixes for what the boot gates can't see.
**Confirmed-OK (the load-bearing safety claims hold):** read-only MAP_SHARED is a
genuinely PRIVATE seeded copy (no cross-box sharing; a later mprotect→writable
re-rights only the box's own frame); the wl_data_device_manager stubs store no
selection/offer data and are reachable only by the bound client; the statfs fix is
correct + complete (no statfs64 path still writes 128); the bumped caps fit their
budgets.

**Fixed at the checkpoint:**
- HIGH · fork-alias double-free/UAF of the GLOBAL VFS handle pool — `*child =
  *parent` (fork.c) copies `lazy_regions[]` verbatim, so a forked dynamic child
  aliased the parent's pinned handles and would double-free them on teardown.
  Fixed: only the non-forked OWNER releases (sotbox_table.c `if (!st->forked)`);
  the ordered teardown reaps sharers first.  (Latent — no current dynamic fixture
  forks; static/forking fixtures have zero lazy regions.)
- LOW · read-only file mmap accepted the invalid "neither MAP_PRIVATE nor
  MAP_SHARED" combo (Linux → EINVAL) — now returns EINVAL (handlers_mem.c).

**Documented follow-ups (latent, not reachable by current fixtures/gates):**
- MEDIUM · the sysroot backend handle pool (128) is a process-GLOBAL shared
  across sotboxes — fine for the current single-dynamic-box-at-a-time model +
  per-launch teardown, but N concurrent dynamic guests (the "many GUI apps" v2
  goal) could starve each other.  Fix: per-box quota / per-box sub-pool.
- MEDIUM · the multi-thread parked-thread register restore (the futex-wake fix)
  is NOT yet applied to the sibling blocking paths (recvfrom/accept/console park
  in iomux.c), which still restore `client_tcb` — a multi-threaded guest blocking
  on those in a worker would hit the same class of bug.  No multi-threaded guest
  uses them today.  Fix: thread `parked_tcb` through those park/resume paths too.
- LOW · the anon `.bss` overlay swallows a `lucas_copy_to_client` failure (could
  leave stale bytes if the zero-copy ever fails); add a checked return.
- the GTK CSD/icon cascade (PNG-loader registration → symbolic-SVG/librsvg →
  theme CSS) — the undecorated-window deferral.

## Next

Operator-driven: squash `feat/v2-real-vfs` → `main` as the v2 super-PR + a version
tag, per the stacked-PR release workflow.
