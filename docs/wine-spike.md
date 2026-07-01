# Wine on sotOs — bring-up checkpoint

*Checkpoint, not a generalized "Wine works" claim.* This records the current state
of running Windows PEs under Wine on sotOs (the v2 compatibility-host frontier).
Console PEs (M0–M2) **run end-to-end with zero host faults**; the GUI path is a
spike at a documented wall. Findings are from `alpine:3.20 · wine-9.0-r0` (the
same musl toolchain that builds the GTK/SDL/Doom fixtures).

## Status at a glance

| Milestone | What it proves | Status | Evidence |
| --- | --- | --- | --- |
| **M0 — loader/threading + MAP_FIXED-low** | the preloader can reserve the Windows low address range (PROT_NONE) and commit into it; nested clone-from-worker | ✅ **DONE** | `just gate-mapfixed` **PASS (9/9, live)** — frame-less reserve, MAP_FIXED RW commit, mprotect commit, high-water skip, DOS-base map, 0 faults. M0 hardening `3c8e9ec`, MAP_FIXED-low `a243efa`. |
| **M1 — headless console PE** | preloader→ld-musl→ntdll/kernel32/kernelbase→NLS→wineserver IPC→PE load→entry→WriteFile | ✅ **DONE** | `wine .../hello.exe` prints `hello from a Windows PE on sotOs`, exit 0, **0 host faults** (`f5344ef7`). `tools/wine-gate.sh` re-run **live: PASS (no host fault)** — bootstrap reached preloader-reserve→wineserver IPC→PE-dll closure; the print needs the full-wineboot window (M1 runs no baked prefix), which the 70s gate window outran — **M2 below (its superset, baked prefix) prints live**. |
| **M2 — real C-runtime PE** | msvcrt.dll DllMain locale/NLS (cp 20127) + mingw CRT startup + malloc/printf/free + clean CRT exit | ✅ **DONE · LIVE-RECONFIRMED** | `wine hello_crt.exe` → **`hello from msvcrt printf on sotOs (malloc=0x410e1ef0)` printed THIS run**, exit 0, **0 host faults** (`tools/wine-crt-gate.sh` 4/4 PASS, live · `malloc` differs from the committed `0x410d1eb0` → fresh run, not a replay). Code `dfea2618`/`59f994ac`; prefix `5890fca2`, USD mmap `4991a8c5`. |
| **GUI spike — Win32 window** | user32/gdi32/win32u → winewayland → wl_shm/xdg_shell on the honest compositor | 🟡 **SPIKE** | Win32 DLL closure resolves (case-insensitive sysroot fallback for uppercase imports `GDI32.dll`); wall = the GUI multi-process **memory budget** (`daad4c4e`/`5ff74bdc`). Console PEs unaffected. |
| **M3 — a real shipped .exe** | a non-trivial native Win32 app as a deception/compat showcase | ⬜ next | — |

Test PEs are committed at `src/test/sotOs-wine/{hello.exe, hello_crt.exe, hello_gui.exe}`.

## The architecture decision that de-risked everything: winewayland, not Xwayland

Alpine's wine-9.0 ships `winewayland.so` (Wine's native Wayland driver) alongside
`winex11.so`:

```
/usr/lib/wine/x86_64-unix/{win32u.so, winewayland.so, winex11.so}
```

→ **No Xwayland.** Wine renders directly to the honest compositor over
`wl_shm`/`xdg_shell` — the exact path GTK3, SDL2, and Doom already drive. Xwayland
would have meant porting an X11 server *plus* Wine (two swamps); winewayland
collapses it to one. `DISPLAY=` empty + `WAYLAND_DISPLAY=wayland-0` + force the
wayland driver; GL deferred (winewayland does software `wl_shm`, matching the
no-EGL stance).

## What Wine is (process model)

Not one binary. A Wine "session" is:

1. **`wineserver`** — a per-session daemon; every wine process connects over an
   AF_UNIX socket + shared memory for all Windows kernel objects (handles,
   threads, registry, sync). sotOs hosts it as a long-lived process; the AF_UNIX
   (wayland) + cross-vspace shared frames (wl_shm pools, bytepipes) primitives are
   reused.
2. **`wine`/`wine64` + `wine-preloader`** — the preloader `mmap`s and reserves the
   Windows low address range (DOS area `0x10000` + the ~1.7 GiB low + a top-down
   window) with PROT_NONE MAP_FIXED *before* the real loader runs, then COMMITs
   sub-ranges. **This is M0** (`just gate-mapfixed`).
3. The **PE loader inside the ELF process** — ntdll.so bootstraps a second
   (Windows PE) loader on the ELF one, builds the TEB/PEB, sets up the `%fs`/`%gs`
   segment ABI, SEH, APCs; heavy threading.

## Closure / size

`wine-9.0` installed = 350 MiB / 81-pkg closure. A *headless console* PE needs only
a tiny slice (the x86_64-unix loader `.so`s + wineserver + the wine/wine-preloader
loaders + a handful of x86_64-windows PE dlls) ≈ **5–10 MiB** — `tools/wine-stage.sh`
stages it into `build/wine-sysroot/` (gitignored, regenerated on demand). i386
(171 MiB) is dropped (x86_64-only); GUI/mesa/GL/alsa/16-bit `.drv` dropped.

## Prerequisites mapped to sotOs

| Need | sotOs state |
|------|-------------|
| Wayland display + AF_UNIX/shared-mem IPC (wineserver) | ✅ honest compositor + wl_shm/xdg_shell + AF_UNIX |
| `mmap` fixed low-address reservation (preloader) | ✅ **M0** — large PROT_NONE reserve frame-less; MAP_FIXED + mprotect commit into it; high-water skips reserved ranges (`just gate-mapfixed` 9/9) |
| Dynamic loader (huge lib closure, lazy bind) | ✅ ld-musl runs ntdll.so + the DLL closure (M1) |
| Heavy multithreading (clone/pthread) | ✅ M0 nested clone-from-worker fixed; wine bootstrap (launcher→wineboot→services.exe) runs 0 host faults |
| Windows segment ABI (`%fs`/`%gs` TEB/PEB), SEH | ✅ exercised end-to-end by M1/M2 |
| Real C runtime (msvcrt DllMain NLS, CRT startup) | ✅ **M2** |
| GUI (user32/gdi32/win32u → winewayland) | 🟡 DLL closure resolves; memory-budget wall |

## Verified outputs

- **M0 (LIVE this checkpoint):** `just gate-mapfixed` → `MAP_FIXED-LOW (Wine-prep): PASS`, 9/9 checks, 0 cap/VM/User faults.
- **M1 (committed `f5344ef7`; LIVE re-run = no host fault):** `wine .../hello.exe` → `hello from a Windows PE on sotOs`, exit 0, 0 host faults — full path preloader→ld-musl→ntdll/kernel32/kernelbase→NLS→wineserver IPC→PE load→entry→WriteFile→write_serial; the multiprocess bootstrap (launcher→wineboot→services.exe + DLL closure) runs faultless, wineboot exits 0. The live `wine-gate.sh` re-run PASSed on the no-host-fault criterion and reached the wineserver-IPC + PE-dll-closure markers; its 70s observation window ended mid-wineboot (no baked prefix) before the stdout flush, so the print is committed-verified, not captured live — M2's baked-prefix run below covers the same console-PE path live.
- **M2 (LIVE this checkpoint):** `wine hello_crt.exe` → **`hello from msvcrt printf on sotOs (malloc=0x410e1ef0)` — printed on the serial THIS run**, exit 0, 0 host faults (`tools/wine-crt-gate.sh` 4/4 PASS). msvcrt.dll loads + DllMain locale/NLS (cp 20127) + mingw CRT startup → `main()` → malloc/snprintf/printf → console → free → clean CRT exit. The `malloc` address differs from the committed `0x410d1eb0` → a genuine fresh run.

## Reusable LUCAS / orch fixes (the bring-up cleared these)

The console path hardened a long ladder of generic Linux-ABI gaps, each reusable
beyond Wine: MAP_FIXED-low reservation + commit; report the wine launcher's fds
0/1/2 as **non-tty** (so wine keeps `CONSOLE_HANDLE_SHELL_NO_WINDOW` and WriteFile
reaches `write_serial` — the final M1 wall); a POSIX scheduler-syscall family
(`handlers_sched.c`); free the top of user-space for guests (sel4utils vspace
patch, `ccf554e8`); stage `apisetschema.dll` (`2fd3520f`); the spawned-wineboot
NULL-ProcessHeap fix (`da62fe7d`); a navigable Windows prefix (`C:\windows`
chdir-able + idempotent mkdir, `5890fca2`); tolerate seed-read EISDIR on an
unlinked tmpmap for USD section mmap (`4991a8c5`); a case-insensitive sysroot
lookup fallback (uppercase `GDI32.dll` imports vs lowercase staged files,
`daad4c4e`); a static-ET_EXEC-from-dynamic-parent auxv reset with the
wine-preloader excepted (`61ace0ee`); and a wait4-wake reply-cap teardown order
fix (delete-before-free, `7ddf32c4`).

## Reproduce

```bash
just gate-mapfixed                 # M0 · live, no staging needed (PASS 9/9)
bash tools/wine-stage.sh           # stage the minimal console-Wine subset (podman · alpine:3.20)
just build                         # ship the staged subset into the image
bash tools/wine-gate.sh            # M1 · wine hello.exe (Phase-5 hard assertion)
bash tools/wine-crt-gate.sh        # M2 · wine hello_crt.exe (msvcrt print assertion)
```

M0 needs no Wine staging (the preloader pattern is decoupled in `mapfixed.bin`).
M1/M2 require the staged `build/wine-sysroot/` (gitignored) + a rebuild.

## Honest frontier

- **Console PEs (M0–M2): done, faultless.** The real C-runtime path runs end to
  end — this is a genuine "a Windows program runs on a seL4 deception host" result.
- **GUI: a spike at the memory-budget wall.** The Win32 DLL closure resolves and
  the winewayland path is wired; the blocker is the GUI multi-process memory
  budget (a heavy-arena sizing task, like the GTK 64→128 MiB OOM), not a missing
  capability. Next is M3 (a real shipped .exe) once the GUI budget lands.
- This is **checkpointed bring-up, not "Wine works"** — regressions in
  loader/preloader/segment-ABI semantics would surface as host faults; the gates
  (`wine-gate`, `wine-crt-gate`) keep them honest (PASS = "fails like Wine, never
  like sotOs").
