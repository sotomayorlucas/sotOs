# Doom Phase 1a (doomgeneric, headless render-verified) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Compile + run Doom on sotOs: doomgeneric, statically linked against musl, runs as a LUCAS sotbox, plays the title-screen demo loop, and presents each frame to orch which verifies + dumps it (headless).

**Architecture:** `doom.bin` = vendored doomgeneric + a ~150-line sotOs platform shim, built with the musl-cross toolchain as a static Linux ELF, bundled into orch's CPIO alongside `freedoom1.wad`. It runs like busybox (World B / LUCAS). Each frame is presented via `write("/dev/fb0", frame, 1MiB)`; a new LUCAS `/dev/fb0` (`LUCAS_FD_FB`) present handler maps the client's framebuffer pages (the `write_serial` `dup_and_map` idiom), counts frames, hashes them (fnv1a), and base64-dumps one frame over serial for a PPM eyeball.

**Tech Stack:** C (C99), musl-cross (`/tmp/x86_64-linux-musl-cross`, static), doomgeneric (ozkl), seL4/LUCAS, freedoom1.wad, CMake/CPIO bundling.

**Testing idiom note:** this codebase verifies by **host-unit-tests** (pure modules: `just test-*`) and **boot-gates** (integration: a `tools/*-gate.sh` boots QEMU and greps the serial), NOT pytest. Each task below uses the matching idiom. Per standing rules: never `pkill` the operator QEMU (check `ps -C qemu-system-x86_64`; report BLOCKED on the sotfs.img write-lock); judge boots by regression-delta; `LC_ALL=C grep -a` the serial; prebuilt `*.bin`/assets via `git add -f`; one boot/verify/commit at a time; commits end with the `Co-Authored-By` trailer.

**Prerequisite (host, one-time):** the musl-cross toolchain at `/tmp/x86_64-linux-musl-cross` (same as the hello-ssl fixture). If absent: `curl -L https://musl.cc/x86_64-linux-musl-cross.tgz | tar -xz -C /tmp`.

---

## Task 1: Vendor doomgeneric + the sotOs shim + static-musl build

**Files:**
- Create: `external/doomgeneric/` (vendored upstream — gitignored; built into the .bin only)
- Create: `src/test/sotOs-doom/doomgeneric_sotos.c` (the platform shim)
- Create: `src/test/sotOs-doom/Makefile.fixture` (the static-musl build recipe)
- Create: `src/test/sotOs-doom/fetch-doomgeneric.sh` (vendoring script, mirrors `fetch-openssl.sh`)
- Create: `src/test/sotOs-doom/README.md`
- Modify: `.gitignore` (add `external/doomgeneric/`)

- [ ] **Step 1: Vendor doomgeneric.** Write `src/test/sotOs-doom/fetch-doomgeneric.sh`:

```bash
#!/usr/bin/env bash
# Vendors doomgeneric (ozkl) into external/doomgeneric for the static-musl build.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
DEST=external/doomgeneric
rm -rf "$DEST"; mkdir -p external
git clone --depth 1 https://github.com/ozkl/doomgeneric.git "$DEST"
echo "vendored doomgeneric → $DEST/doomgeneric (the engine C sources)"
```

Run it: `bash src/test/sotOs-doom/fetch-doomgeneric.sh`. The engine sources are under `external/doomgeneric/doomgeneric/*.c` (note the doubled path) and include `doomgeneric.h` (the platform API: `DG_Init`, `DG_DrawFrame`, `DG_GetKey`, `DG_SetWindowTitle`, `DG_GetTicksMs`, `DG_SleepMs`, `doomgeneric_Create`, `doomgeneric_Tick`, `extern uint32_t* DG_ScreenBuffer`, `DOOMGENERIC_RESX`, `DOOMGENERIC_RESY`).

- [ ] **Step 2: Add `external/doomgeneric/` to `.gitignore`** (vendored, not committed — like `external/bearssl`):

```
external/doomgeneric/
```

- [ ] **Step 3: Write the shim** `src/test/sotOs-doom/doomgeneric_sotos.c`:

```c
/* sotOs platform shim for doomgeneric (Phase 1a · headless render-verified).
 * Implements the 5 DG_* callbacks. Present = write the ARGB frame to /dev/fb0;
 * LUCAS's /dev/fb0 handler hashes + dumps it. No input in 1a (demo auto-plays). */
#include "doomgeneric.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/time.h>

static int g_fb = -1;
#define DOOM_MAX_FRAMES 200   /* Phase 1a is a finite render run */
static int g_frames = 0;

void DG_Init(void) {
    g_fb = open("/dev/fb0", O_WRONLY);
    if (g_fb < 0) fprintf(stderr, "[doom-shim] /dev/fb0 open failed\n");
}

void DG_DrawFrame(void) {
    if (g_fb >= 0)
        write(g_fb, DG_ScreenBuffer,
              (size_t)DOOMGENERIC_RESX * DOOMGENERIC_RESY * 4);
}

int DG_GetKey(int* pressed, unsigned char* key) {
    (void)pressed; (void)key;
    return 0;   /* no key → the title demo plays itself (input = Phase 1b) */
}

void DG_SetWindowTitle(const char* title) { (void)title; }

uint32_t DG_GetTicksMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}

void DG_SleepMs(uint32_t ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(int argc, char** argv) {
    (void)argc; (void)argv;
    char* av[] = { "doom", "-iwad", "/freedoom1.wad", NULL };
    doomgeneric_Create(3, av);
    for (g_frames = 0; g_frames < DOOM_MAX_FRAMES; ++g_frames)
        doomgeneric_Tick();
    printf("[doom-shim] %d frames ticked · exiting\n", g_frames);
    return 0;
}
```

- [ ] **Step 4: Write the build recipe** `src/test/sotOs-doom/Makefile.fixture`:

```makefile
# Static-musl build of doomgeneric + the sotOs shim → doom.bin.
#   bash fetch-doomgeneric.sh   # first · vendors external/doomgeneric
#   make -f Makefile.fixture
MUSL_CROSS ?= /tmp/x86_64-linux-musl-cross
CC  := $(MUSL_CROSS)/bin/x86_64-linux-musl-gcc
TOP := $(shell git rev-parse --show-toplevel)
DG  := $(TOP)/external/doomgeneric/doomgeneric
SRC := $(filter-out $(DG)/doomgeneric_xlib.c $(DG)/doomgeneric_sdl.c \
                    $(DG)/doomgeneric_allegro.c $(DG)/doomgeneric_soundtest.c,\
        $(wildcard $(DG)/*.c))

doom.bin: doomgeneric_sotos.c $(SRC)
	$(CC) -static -O2 -DNORMALUNIX -DLINUX -DDOOMGENERIC \
	      -I$(DG) -o $@ doomgeneric_sotos.c $(SRC) -lm
	strip $@
	@echo "built $@ ($$(stat -c%s $@) bytes)"

.PHONY: clean
clean:
	rm -f doom.bin
```

- [ ] **Step 5: Build it on the host:**

Run: `cd src/test/sotOs-doom && bash fetch-doomgeneric.sh && make -f Makefile.fixture`
Expected: `built doom.bin (N bytes)` with N in the ~1–3 MB range, no link errors. If musl flags a missing symbol (e.g. a doomgeneric file pulling X11), exclude that `.c` in the `filter-out` list and rebuild. Confirm it is a static ELF: `file doom.bin` → `ELF 64-bit … statically linked`.

- [ ] **Step 6: Write `src/test/sotOs-doom/README.md`** documenting the two-command rebuild (fetch + make), the musl-cross prerequisite, and that `doom.bin` + `freedoom1.wad` are committed prebuilt (`git add -f`).

- [ ] **Step 7: Commit** (the shim + recipe + scripts; `doom.bin` is committed in Task 2 with the WAD + CPIO wiring):

```bash
git add src/test/sotOs-doom/doomgeneric_sotos.c src/test/sotOs-doom/Makefile.fixture \
        src/test/sotOs-doom/fetch-doomgeneric.sh src/test/sotOs-doom/README.md .gitignore
git commit -m "feat(doom): doomgeneric sotOs platform shim + static-musl build recipe

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Provision freedoom1.wad + bundle doom.bin + WAD into the image, spawn + open the WAD

**Files:**
- Create: `src/test/sotOs-doom/fetch-wad.sh` (WAD provisioning)
- Create: `src/test/sotOs-doom/CMakeLists.txt` (defines `DOOM_BIN` + `DOOM_WAD`)
- Modify: `src/orch/CMakeLists.txt` (add `${DOOM_BIN}` + `${DOOM_WAD}` to `ORCH_CHILD_BINS`)
- Modify: `src/lucas/backends_static.c` (serve `/freedoom1.wad` from binstore/CPIO — or confirm the binstore path already resolves CPIO names)
- Modify: a spawn trigger (e.g. `src/orch/main.c` shell-window `SPAWN` of `doom.bin`, or a dedicated `cmd_doom`) — mirror the busybox spawn path
- Commit (force-add): `src/test/sotOs-doom/doom.bin`, `src/test/sotOs-doom/freedoom1.wad`

- [ ] **Step 1: Provision the WAD.** Write `src/test/sotOs-doom/fetch-wad.sh` (freedoom — freely redistributable, BSD-style; doomgeneric loads it as an IWAD):

```bash
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
URL=https://github.com/freedoom/freedoom/releases/download/v0.13.0/freedoom-0.13.0.zip
curl -L "$URL" -o /tmp/freedoom.zip
unzip -o /tmp/freedoom.zip -d /tmp/freedoom
cp /tmp/freedoom/freedoom-0.13.0/freedoom1.wad ./freedoom1.wad
echo "freedoom1.wad → $(stat -c%s freedoom1.wad) bytes"
```

Run it. Expected `freedoom1.wad` ~25 MB. (If size is a concern for the CPIO, the shareware `doom1.wad` (~4 MB) is the lighter alternative; either works — freedoom is chosen for redistributability.)

- [ ] **Step 2: Define the CMake fixture** `src/test/sotOs-doom/CMakeLists.txt` (mirrors `src/test/lucas_busybox/CMakeLists.txt`):

```cmake
set(DOOM_BIN "${CMAKE_CURRENT_SOURCE_DIR}/doom.bin"
    CACHE FILEPATH "Prebuilt static-musl doomgeneric (see README.md)" FORCE)
set(DOOM_WAD "${CMAKE_CURRENT_SOURCE_DIR}/freedoom1.wad"
    CACHE FILEPATH "Doom IWAD asset (freedoom)" FORCE)
foreach(f "${DOOM_BIN}" "${DOOM_WAD}")
    if(NOT EXISTS "${f}") 
        message(WARNING "sotOs-doom: ${f} not found · run fetch + make per README.md")
    endif()
endforeach()
```

Ensure this dir is `add_subdirectory`'d where the other `src/test/*` fixtures are (grep `add_subdirectory(lucas_busybox` and add `sotOs-doom` beside it).

- [ ] **Step 3: Bundle into orch's CPIO.** In `src/orch/CMakeLists.txt`, add to the `ORCH_CHILD_BINS` list (after `${WL_EVIL_BIN}` / near the Honey asset, with a comment):

```cmake
    # Doom Phase 1a · doomgeneric static-musl fixture + its IWAD asset.
    "${DOOM_BIN}"
    "${DOOM_WAD}"
```

- [ ] **Step 4: Confirm the WAD resolves as a VFS path.** doomgeneric `fopen("/freedoom1.wad")` → LUCAS `open("/freedoom1.wad")`. Check how busybox-static.bin (a CPIO asset) is fetched at runtime (binstore/`cpio_get_file`) and ensure a plain `open("/freedoom1.wad")` from a sotbox routes to the same store. If the static VFS does not already fall through to the CPIO/binstore for unknown `/X` names, add a binstore-backed VFS resolution for `/freedoom1.wad` in `src/lucas/backends_static.c` (or the binstore backend `backends_binstore.c`) so `open`/`read`/`lseek` serve the WAD bytes. (Reference: `src/orch/execve.c` binstore_lookup/read for the busybox re-exec; `src/lucas/backends_binstore.c` for the read API.)

- [ ] **Step 5: Add a spawn trigger.** Mirror the busybox demo spawn (`src/root/main.c` / `src/orch/main.c` use `binname="busybox-static.bin"` via `ORCH_OP_SPAWN`/`SPAWN_NATIVE`). Add an equivalent that spawns `doom.bin` (Tier-0 / trusted, so it can mmap freely; argv `["doom","-iwad","/freedoom1.wad"]`). Simplest: a new `cmd_doom` shell-window op, or a one-shot spawn in the demo sequence gated behind a flag, following the validate/soak spawn pattern (`sotbox_spawn_into` or the SPAWN handler). Keep it OFF the default demo path if it would slow other gates; the gate drives it explicitly.

- [ ] **Step 6: Force-add the prebuilt assets:**

```bash
git add -f src/test/sotOs-doom/doom.bin src/test/sotOs-doom/freedoom1.wad
```

- [ ] **Step 7: Build + boot, verify the WAD opens.** Per standing rules check `ps -C qemu-system-x86_64`, then `rm build/images/sotfs.img && just build`. Boot (a temporary inline QEMU run or an early `doom-gate.sh` skeleton) and trigger the doom spawn. 
Expected serial: doomgeneric's IWAD banner (it prints the WAD name + version + `W_Init: adding /freedoom1.wad` / lump count) — proves POSIX `open`/`read`/`lseek` served the 25 MB WAD. **Bring-up loop:** if a syscall faults (`[lucas] unhandled syscall NR` / an UnknownSyscall), add/extend that handler (the busybox bring-up pattern) and re-boot. Likely candidates musl-static needs that busybox already exercises: none new expected — but `mmap` for a large malloc arena and `clock_gettime(CLOCK_MONOTONIC)` are the ones to confirm return sane values.

- [ ] **Step 8: Commit:**

```bash
git add src/test/sotOs-doom/CMakeLists.txt src/orch/CMakeLists.txt src/lucas/backends_static.c src/orch/main.c
git commit -m "feat(doom): bundle doom.bin + freedoom1.wad · spawn path · WAD opens over POSIX VFS

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: `/dev/fb0` + `LUCAS_FD_FB` + the present handler (frame counter + fnv1a) + fbdev ioctls

**Files:**
- Modify: `src/lucas/state.h` (add `LUCAS_FD_FB` to the fd-kind enum)
- Modify: `src/lucas/backends_static.c` (add `/dev`, `/dev/fb0` entries to the profiles the doom box uses)
- Create: `src/lucas/handlers_fb.c` (the present handler + ioctls + fnv1a)
- Modify: `src/lucas/handlers_fs.c` (`lucas_sys_open` recognises `/dev/fb0` → `LUCAS_FD_FB`; `lucas_sys_write` routes `LUCAS_FD_FB` → `lucas_fb_present`)
- Modify: `src/lucas/dispatch.c` / the ioctl handler (route `FBIOGET_*` for `LUCAS_FD_FB`)
- Modify: `src/lucas/CMakeLists.txt` (add `handlers_fb.c`)
- Test: `src/test/doom_ppm_unit/` (host-unit-test for the fnv1a + base64 helpers — pure, testable)

- [ ] **Step 1: Add the fd kind.** In `src/lucas/state.h`, after `LUCAS_FD_SOCKET = 5,` add:

```c
    LUCAS_FD_FB         = 6,   /* Doom · /dev/fb0 present sink (write(frame)→orch dump) */
```

- [ ] **Step 2: Add `/dev/fb0` to the static VFS.** In `src/lucas/backends_static.c`, in the profile(s) the doom box runs under (Tier-0 → alpine/ubuntu; add to all three to be safe), add a `/dev` dir + `/dev/fb0` regular-file entry (so `open("/dev/fb0")` resolves; content is empty — the kind is reassigned in open):

```c
    ENTRY("/dev",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/dev/fb0",            "",                  LX_S_IFCHR | 0666, LX_DT_CHR),
```

(Use `LX_S_IFCHR` if defined; else `LX_S_IFREG` — the present routing keys on the path, not the mode. Confirm `LX_DT_CHR` exists in `include/lucas/vfs.h`; if not, use `LX_DT_REG`.)

- [ ] **Step 3: Write the present handler + helpers** `src/lucas/handlers_fb.c`:

```c
/* Doom Phase 1a · /dev/fb0 present handler. write(fb_fd, frame, len) lands here:
 * map the client's frame pages (the write_serial dup_and_map idiom), hash it,
 * count it, and base64-dump one chosen frame over serial for a PPM eyeball. */
#include "state.h"
#include <lucas/vfs.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>

#define DOOM_RESX 640
#define DOOM_RESY 400
#define DOOM_DUMP_FRAME 120   /* dump the PPM after the title fades in */

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                  void *buf, size_t size);

uint32_t lucas_fnv1a(const uint8_t *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; }
    return h;
}

/* Base64-encode `n` bytes of `src` to serial in delimited markers; chunked so a
 * giant frame doesn't overflow any line buffer. */
static void fb_base64_dump_line(const uint8_t *src, size_t n) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char out[77]; int oi = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = src[i] << 16;
        if (i + 1 < n) v |= src[i+1] << 8;
        if (i + 2 < n) v |= src[i+2];
        out[oi++] = T[(v>>18)&63]; out[oi++] = T[(v>>12)&63];
        out[oi++] = (i+1<n) ? T[(v>>6)&63] : '=';
        out[oi++] = (i+2<n) ? T[v&63]     : '=';
        if (oi >= 72) { out[oi] = 0; printf("%s\n", out); oi = 0; }
    }
    if (oi) { out[oi] = 0; printf("%s\n", out); }
}

/* Called from lucas_sys_write when the fd is LUCAS_FD_FB. Returns `count`
 * (the client believes the present succeeded). */
int64_t lucas_fb_present(lucas_state_t *st, uint64_t buf_vaddr, uint64_t count) {
    static uint8_t frame[DOOM_RESX * DOOM_RESY * 4];
    size_t n = (count < sizeof(frame)) ? (size_t)count : sizeof(frame);
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, frame, n) != 0)
        return (int64_t)count;   /* still claim success */

    uint32_t h = lucas_fnv1a(frame, n);
    int f = ++st->doom_frame;
    printf("[doom] frame=%d fnv1a=0x%08x bytes=%zu\n", f, h, n);

    if (f == DOOM_DUMP_FRAME) {
        /* Minimal PPM (P6 binary header, then RGB from ARGB). Header + the RGB
         * payload are base64'd between markers so doom-gate.sh decodes it. */
        printf("[doom-ppm-begin] %dx%d\n", DOOM_RESX, DOOM_RESY);
        char hdr[32]; int hl = 0;
        const char *p = "P6\n640 400\n255\n";
        while (p[hl]) hdr[hl] = p[hl], hl++;
        fb_base64_dump_line((const uint8_t*)hdr, (size_t)hl);
        /* ARGB→RGB row by row (drop alpha). One row = 640*3 = 1920 B. */
        static uint8_t row[DOOM_RESX * 3];
        for (int y = 0; y < DOOM_RESY; ++y) {
            const uint8_t *src = frame + (size_t)y * DOOM_RESX * 4;
            for (int x = 0; x < DOOM_RESX; ++x) {
                row[x*3+0] = src[x*4+2];  /* R (ARGB little-endian: B,G,R,A) */
                row[x*3+1] = src[x*4+1];  /* G */
                row[x*3+2] = src[x*4+0];  /* B */
            }
            fb_base64_dump_line(row, sizeof(row));
        }
        printf("[doom-ppm-end]\n");
    }
    return (int64_t)count;
}

/* fbdev GET ioctls · canned 640x400 ARGB mode so a vanilla fbdev consumer is
 * satisfied. Returns 0 on the two GETs, -EINVAL otherwise. */
int64_t lucas_fb_ioctl(lucas_state_t *st, uint64_t request, uint64_t argp) {
    /* FBIOGET_VSCREENINFO=0x4600, FBIOGET_FSCREENINFO=0x4602 (asm-generic). We
     * write a minimal struct fb_var_screeninfo / fb_fix_screeninfo. Since the
     * shim writes a fixed-size frame, only xres/yres/bits_per_pixel matter; zero
     * the rest. Implement by copying a small canned buffer to argp. */
    /* (Full struct layout: see <linux/fb.h>. For Phase 1a we copy a 160-byte
     *  zeroed buffer with xres=640,yres=400,bits_per_pixel=32 at the right
     *  offsets for VSCREENINFO; FSCREENINFO line_length=640*4.) */
    extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t v, const void *s, size_t n);
    uint8_t buf[160]; memset(buf, 0, sizeof(buf));
    if (request == 0x4600) {            /* FBIOGET_VSCREENINFO */
        ((uint32_t*)buf)[0] = DOOM_RESX;  /* xres */
        ((uint32_t*)buf)[1] = DOOM_RESY;  /* yres */
        ((uint32_t*)buf)[6] = 32;         /* bits_per_pixel (offset 24) */
        lucas_copy_to_client(st, (uintptr_t)argp, buf, sizeof(buf));
        return 0;
    }
    if (request == 0x4602) {            /* FBIOGET_FSCREENINFO */
        lucas_copy_to_client(st, (uintptr_t)argp, buf, sizeof(buf));
        return 0;
    }
    return -(int64_t)22;   /* -EINVAL */
}
```

Add `int doom_frame;` to `lucas_state_t` in `state.h` (near the other per-sotbox counters), and `extern int64_t lucas_fb_present(...)` / `lucas_fb_ioctl(...)` / `uint32_t lucas_fnv1a(...)` declarations to a header (or `state.h`).

- [ ] **Step 4: Route open + write + ioctl.** In `src/lucas/handlers_fs.c`:
  - `lucas_sys_open`: after path resolution, if the resolved path is `"/dev/fb0"`, set the new fd's `kind = LUCAS_FD_FB` (instead of the VFS kind) and return the fd.
  - `lucas_sys_write`: in the `switch (e->kind)`, add `case LUCAS_FD_FB: ret = lucas_fb_present(st, buf_vaddr, count); break;`.
  - `lucas_sys_ioctl` (wherever ioctl dispatches by fd kind): add `if (e->kind == LUCAS_FD_FB) return lucas_fb_ioctl(st, request, argp);`.

- [ ] **Step 5: Add `handlers_fb.c` to the build** in `src/lucas/CMakeLists.txt` (next to `handlers_fs.c`).

- [ ] **Step 6: Host-unit-test the pure helpers.** Create `src/test/doom_ppm_unit/doom_ppm_unit.c` that `#include`s the fnv1a + base64 logic (or links the functions) and asserts: `lucas_fnv1a("",0)==2166136261`, `lucas_fnv1a("a",1)==0xe40c292c`, and that base64 of `"Man"` is `"TWFu"`. Wire a `just test-doom-ppm-unit` target mirroring `just test-ssh-kex-unit`.

Run: `just test-doom-ppm-unit` → Expected: PASS (3/3 vectors).

- [ ] **Step 7: Build + boot, verify frames present.** `rm build/images/sotfs.img && just build`; boot + trigger doom.
Expected serial: a stream of `[doom] frame=N fnv1a=0x…` with N incrementing 1→200 AND the fnv1a CHANGING across frames (a moving demo), plus one `[doom-ppm-begin]…[doom-ppm-end]` block at frame 120. Zero MAC/cap/unhandled-syscall faults. Bring-up loop as in Task 2 for any new syscall.

- [ ] **Step 8: Commit:**

```bash
git add src/lucas/state.h src/lucas/backends_static.c src/lucas/handlers_fb.c \
        src/lucas/handlers_fs.c src/lucas/dispatch.c src/lucas/CMakeLists.txt \
        src/test/doom_ppm_unit/ 
git commit -m "feat(doom): /dev/fb0 present handler — frame counter + fnv1a + PPM base64 dump + fbdev ioctls

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: `doom-gate.sh` + decode the PPM + eyeball the title

**Files:**
- Create: `tools/doom-gate.sh` (the boot-gate)
- Create: `tools/doom-ppm-decode.py` (serial base64 → PPM, host-side)

- [ ] **Step 1: Write the PPM decoder** `tools/doom-ppm-decode.py`:

```python
#!/usr/bin/env python3
# Extract the [doom-ppm-begin]…[doom-ppm-end] base64 block from a serial log and
# write it to a .ppm for eyeballing. Usage: doom-ppm-decode.py SERIAL_LOG OUT.ppm
import sys, base64, re
log, out = sys.argv[1], sys.argv[2]
data = open(log, 'rb').read().decode('latin-1')
m = re.search(r'\[doom-ppm-begin\].*?\n(.*?)\[doom-ppm-end\]', data, re.S)
if not m: sys.exit("no PPM block in serial")
b64 = ''.join(l.strip() for l in m.group(1).splitlines()
              if re.fullmatch(r'[A-Za-z0-9+/=]+', l.strip()))
open(out, 'wb').write(base64.b64decode(b64))
print(f"wrote {out} ({len(b64)} b64 chars)")
```

- [ ] **Step 2: Write the gate** `tools/doom-gate.sh` (mirrors `tools/ssh-busybox-gate.sh` structure):

```bash
#!/usr/bin/env bash
# Doom Phase 1a gate: boot, spawn doom.bin, assert the WAD loads, frames present
# (counter advances + fnv1a changes = a moving demo), and a PPM is dumped.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
SLOG=/tmp/sotos-doom-serial.log
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[doom-gate] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do [ -f "$t" ] || { echo "[doom-gate] missing $t"; exit 2; }; done
rm -f "$SLOG"
echo "[doom-gate] booting + running doom..."
# (Boot line + the doom trigger — copy the QEMU invocation from ssh-busybox-gate.sh,
#  drop the hostfwd if unused; drive the doom spawn via the Task-2 trigger, e.g. a
#  serial command or an auto-run flag. timeout 240.)
timeout 240 qemu-system-x86_64 -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  < /dev/null > "$SLOG" 2>&1 || true
echo "=== DOOM PHASE-1a gate ==="; fail=0
sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }
[ "$(LC_ALL=C grep -aci 'freedoom1.wad\|IWAD\|W_Init' "$SLOG")" -ge 1 ] && echo "PASS · WAD loaded (POSIX file I/O)" || { echo "FAIL · WAD not loaded"; fail=1; }
nframes=$(LC_ALL=C grep -aoE '\[doom\] frame=[0-9]+' "$SLOG" | sed -E 's/.*=//' | sort -n | tail -1)
[ "${nframes:-0}" -ge 100 ] && echo "PASS · $nframes frames presented" || { echo "FAIL · only ${nframes:-0} frames"; fail=1; }
uniqhash=$(LC_ALL=C grep -aoE 'fnv1a=0x[0-9a-f]+' "$SLOG" | sort -u | wc -l)
[ "$uniqhash" -ge 5 ] && echo "PASS · $uniqhash distinct frame hashes (moving demo, not blank)" || { echo "FAIL · only $uniqhash distinct hashes (static/blank)"; fail=1; }
if LC_ALL=C grep -aq '\[doom-ppm-begin\]' "$SLOG"; then
  python3 tools/doom-ppm-decode.py "$SLOG" /tmp/doom-title.ppm && echo "PASS · PPM dumped → /tmp/doom-title.ppm (eyeball it)"
else echo "WARN · no PPM block"; fi
{ [ "$(sg 'Invocation of invalid cap')" -eq 0 ] && [ "$(sg 'unhandled syscall')" -eq 0 ]; } && echo "PASS · no cap/syscall fault" || { echo "FAIL · fault"; fail=1; }
echo "=== $( [ $fail -eq 0 ] && echo 'DOOM PHASE-1a: PASS' || echo 'DOOM PHASE-1a: FAIL' ) ==="
echo "(serial: $SLOG · ppm: /tmp/doom-title.ppm)"; exit $fail
```

- [ ] **Step 3: Run the gate:**

Run: `chmod +x tools/doom-gate.sh tools/doom-ppm-decode.py && bash tools/doom-gate.sh`
Expected: `DOOM PHASE-1a: PASS` — WAD loaded · ≥100 frames · ≥5 distinct hashes · PPM dumped · no fault.

- [ ] **Step 4: Eyeball the title.** Open `/tmp/doom-title.ppm` (the operator views it — `SendUserFile` or convert to PNG with `pnmtopng`/`convert`). Confirm it looks like the Doom/Freedoom title screen ("self-consistent ≠ truth": a human verifies it's really Doom, not noise).

- [ ] **Step 5: Commit:**

```bash
git add tools/doom-gate.sh tools/doom-ppm-decode.py
git commit -m "feat(doom): doom-gate.sh + PPM decoder — Phase 1a render-verified gate

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## After all tasks
- Super-PR `v0.87.0-doom-phase1a` (the stacked-PR workflow: branch → super-PR squashed to main → tag → prune).
- Update memory: `project_doom_posix.md` (Phase 1a SHIPPED + the bring-up gotchas) + the MEMORY.md index line.
- Phase 1b (real QEMU-window scanout + interactive input via DG_GetKey ← the SSH/console input path or wl_seat) is the next arc.

## Plan self-review notes
- **Spec coverage:** shim+build (T1) · WAD+bundle+spawn+open (T2) · /dev/fb0+present+fnv1a+ioctls (T3) · gate+PPM+eyeball (T4) — every spec section maps to a task.
- **Bring-up reality:** T2/T3 carry explicit "if a syscall faults, add it and re-boot" loops — doomgeneric-on-musl may surface a handler gap (the busybox bring-up precedent); these are integration tasks, not pure-TDD, so the verification is the boot-gate, not pytest.
- **Type consistency:** `LUCAS_FD_FB=6`, `lucas_fb_present`, `lucas_fb_ioctl`, `lucas_fnv1a`, `st->doom_frame`, `DOOM_RESX/RESY=640/400`, markers `[doom] frame=`, `[doom-ppm-begin/end]` are used identically across T3 (impl) and T4 (gate).
