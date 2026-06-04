# Doom on sotOs — Phase 1a (doomgeneric, headless render-verified) — design

**Goal:** prove sotOs is POSIX-complete enough to compile + run **Doom**. Phase 1a:
doomgeneric (the platform-agnostic Doom port) runs as a LUCAS Linux sotbox,
statically linked against musl, executes the title-screen **demo loop**, and
**presents** each rendered frame to orch which dumps + verifies it. Headless — no
real scanout (that is Phase 1b). The marquee POSIX consecration, phase one.

## Scope decisions (settled in brainstorming)
- **Success = hybrid:** Phase 1a is headless render-verified (this spec); Phase 1b
  (real QEMU-window scanout + interactive input) is a separate later arc.
- **Framebuffer = shared-mmap + "present":** the shim hands the rendered frame to
  orch, which maps + reads the client's framebuffer pages (the existing
  `vspace_get_cap` + `dup_and_map` idiom that `write_serial` uses) — no
  pre-mapped SHM region.
- **Compile = static musl:** one self-contained ELF (`doom.bin`), no dynamic
  linker (the N3 path is reserved for Phase 2 / Chocolate+SDL).
- **Input = none in 1a:** Doom auto-plays demos at the title screen, so
  `DG_GetKey` returns "no key" and the game advances on its own. Real input is
  Phase 1b.

## Architecture
`doom.bin` = doomgeneric engine + a ~150-line sotOs platform shim, cross-compiled
+ statically linked against the in-tree Alpine musl (`src/test/musl-x86_64/lib/
libc.a` + `crt1.o`, the D3 sysroot). It runs as an ordinary LUCAS sotbox (World B
— the same path busybox uses), driving the demo loop. Per frame it calls a
**present** path; orch's present handler reads the frame and dumps/verifies it.

## Components

### 1. `external/doomgeneric` (vendored, gitignored — built into `doom.bin`)
Upstream ozkl/doomgeneric: the Doom engine + the generic platform layer.
`DG_ScreenBuffer` is `uint32_t[DOOMGENERIC_RESX * DOOMGENERIC_RESY]` (default
640×400 = 1 MiB, ARGB/XRGB). Vendored under `external/` (like `external/bearssl`),
applied/built by the fixture recipe; NOT committed (a `patches/` + bootstrap or a
fetch script per the bearssl/openssl precedent).

### 2. `src/test/sotOs-doom/doomgeneric_sotos.c` (the shim, ~150 lines)
Implements the 5 doomgeneric platform callbacks:
- `DG_Init()` — open the present fd: `g_fb = open("/dev/fb0", O_WRONLY)`.
- `DG_DrawFrame()` — **present**: `write(g_fb, DG_ScreenBuffer,
  DOOMGENERIC_RESX*DOOMGENERIC_RESY*4)`. (fbdev-authentic enough; reuses LUCAS's
  write client-buffer-mapping. A real mmap'd fbdev is a Phase-1b refinement.)
- `DG_GetKey(int* pressed, unsigned char* key)` — return 0 (no key → demo runs).
- `DG_SetWindowTitle(const char*)` — no-op (optional: write the title to stdout).
- `DG_GetTicksMs()` / `DG_SleepMs(ms)` — `gettimeofday` / `nanosleep`.
`main()` sets `myargc/myargv` (WAD path + `-iwad /doom1.wad`), calls
`doomgeneric_Create(argc, argv)` then loops `doomgeneric_Tick()` for a bounded
number of frames (e.g. 200) then `exit(0)` — Phase 1a is a finite render run.

### 3. `/dev/fb0` framebuffer device (LUCAS)
- Add `/dev/dev` dir + `/dev/fb0` to the static VFS so `open("/dev/fb0")` resolves.
- `open("/dev/fb0")` → a new fd kind `LUCAS_FD_FB`.
- `write(fb_fd, buf, len)` routed (in `lucas_sys_write`) to a **present handler**:
  map the client's `buf` pages into orch (the `write_serial` dup_and_map idiom),
  treat the bytes as the ARGB frame, then: bump a per-sotbox frame counter,
  compute `fnv1a` over the frame, emit `[doom] frame=N fnv1a=0x…`, and on a chosen
  frame (e.g. frame 120, after the title fades in) dump the frame as a **PPM
  base64-encoded over serial** (delimited markers `[doom-ppm-begin]` …
  `[doom-ppm-end]`) so the gate decodes it host-side with no sotfs extraction
  tooling. Returns `len` (the client believes the write succeeded).
- `ioctl(fb_fd, FBIOGET_VSCREENINFO/FBIOGET_FSCREENINFO, …)` — return a canned
  640×400 ARGB mode so a vanilla fbdev consumer is satisfied (the shim writes a
  fixed-size frame, so this is mostly cosmetic; implement the two GET ioctls).

### 4. `doom1.wad` provisioning
Shareware `doom1.wad` (~4 MiB) served via **binstore** (the busybox-static.bin
path) and exposed at a VFS path doomgeneric finds (`/doom1.wad`). doomgeneric
`fopen` → LUCAS `open`/`read`/`lseek` → binstore-backed VFS. Validates the
large-file read path (busybox is 1.1 MiB; the WAD is ~4× — the same path, new
size). The WAD is committed prebuilt (`git add -f`, like the `*.bin` fixtures).

## Data flow
`doom.bin` (sotbox) → `doomgeneric_Tick()` renders the demo into `DG_ScreenBuffer`
→ `DG_DrawFrame` → `write("/dev/fb0", frame, 1 MiB)` → **fault to orch** → present
handler maps + reads the frame → `fnv1a` + `[doom] frame=N` + (chosen frame) PPM
dump → gate verifies Doom rendered.

## ABI surface (already in LUCAS — busybox exercises it)
`open/read/close/lseek` (WAD) · `mmap/munmap/brk` (malloc + doomgeneric buffers) ·
`write` (stdout messages + the present) · `gettimeofday/clock_gettime/nanosleep`
(timing) · `ioctl` (the two fbdev GETs — new canned returns) · `exit_group`.
**The only genuinely new kernel-side piece is the `/dev/fb0` present handler +
the two fbdev ioctls.**

## Error handling
- WAD open/read failure → doomgeneric aborts with a message; the gate fails on a
  missing `[doom] frame=` marker.
- Present write before `/dev/fb0` is wired → the gate catches a 0-frame run.
- Clock returning a constant → the demo never advances; the gate asserts the
  frame counter increments AND the frame `fnv1a` changes across frames (a moving
  demo), not just that one frame rendered.
- Static-musl link gaps (a syscall musl needs that LUCAS lacks) → surface at boot
  as an unhandled syscall; resolve per-syscall (the busybox bring-up pattern).

## Testing — `tools/doom-gate.sh`
Boot → spawn `doom.bin` → assert:
1. `[doom]` WAD loaded (doomgeneric prints the IWAD + lump count) — POSIX file I/O.
2. `≥ K` frames presented (`[doom] frame=N` with N advancing) — the loop runs.
3. Frame `fnv1a` is non-trivial (not all-zero/constant) AND **changes** across
   frames — Doom actually rendered a moving demo, not a blank/static buffer.
4. The gate decodes the `[doom-ppm-begin]…[doom-ppm-end]` base64 frame to a PPM
   and the human eyeballs the title screen ("self-consistent ≠ truth" per the
   honey-screenshot lesson: a human confirms it looks like Doom).
5. Zero MAC/cap/unhandled-syscall faults; clean `exit_group`.

## Out of scope (Phase 1a)
Interactive input (1b) · real scanout to a QEMU window (1b) · sound · save/load ·
networking · SDL / Chocolate Doom (Phase 2) · the dynamic linker (static musl).

## Risks
- doomgeneric host assumptions (paths, file layout) → the shim isolates them; set
  the WAD path explicitly via argv.
- 4 MiB WAD over binstore/VFS → same path as busybox 1.1 MiB; validate the large
  read (chunked `read` loop, `lseek` correctness).
- Demo timing → ensure `gettimeofday`/`clock_gettime` actually advance (LUCAS
  must return a moving clock, not a constant) or the demo won't play.
- Static musl ↔ LUCAS syscall gaps → bring up per-syscall like busybox did; most
  are already covered.

## Execution outline (for the plan)
C1 vendor + cross-build `doom.bin` (static musl) + serve `doom1.wad` (binstore) +
boot far enough to open the WAD. C2 `/dev/fb0` + `LUCAS_FD_FB` + present handler
(fnv1a + frame counter) + fbdev ioctls → frames presented. C3 PPM dump + the
`doom-gate.sh` + eyeball the title. Super-PR `v0.87.0-doom-phase1a`.
