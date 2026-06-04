# Doom Phase 2 (Chocolate Doom / SDL2) — status & continuation (overnight, 2026-06-04)

**Where it stands:** SDL2 **builds** static-musl for sotOs; an SDL2-backed Doom
(`doomsdl.bin`) links and spawns, but **crashes during early init on sotOs**
(before SDL or doomgeneric print anything). This is the milestone + the blocker.
NOT merged to main (main stays at v0.88.0-doom-input, the working render+input
Doom). Work lives on branch `doom-chocolate`.

## DONE — SDL2 static-musl builds for sotOs ✅
- `external/SDL2` (release-2.30.x, vendored/gitignored). CMake configure with
  musl-cross + a **headless** config succeeds and builds `libSDL2.a` (2.3 MB):
  ```
  cmake -S external/SDL2 -B /tmp/sdl2-build \
    -DCMAKE_C_COMPILER=/tmp/x86_64-linux-musl-cross/bin/x86_64-linux-musl-gcc \
    -DCMAKE_SYSTEM_NAME=Linux -DSDL_STATIC=ON -DSDL_SHARED=OFF \
    -DSDL_X11=OFF -DSDL_WAYLAND=OFF -DSDL_KMSDRM=OFF -DSDL_OPENGL=OFF -DSDL_VULKAN=OFF \
    -DSDL_ALSA=OFF -DSDL_PULSEAUDIO=OFF -DSDL_PIPEWIRE=OFF -DSDL_JACK=OFF -DSDL_SNDIO=OFF -DSDL_OSS=OFF \
    -DSDL_DBUS=OFF -DSDL_IBUS=OFF -DSDL_LIBUDEV=OFF -DSDL_HIDAPI=OFF \
    -DSDL_JOYSTICK=OFF -DSDL_HAPTIC=OFF -DSDL_SENSOR=OFF -DSDL_POWER=OFF \
    -DSDL_DUMMYAUDIO=ON -DSDL_OFFSCREEN=ON -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/sdl2-build --target SDL2-static -j$(nproc)
  ```
  Drivers selected: DUMMYVIDEO + OFFSCREEN + DUMMYAUDIO; X11/Wayland/ALSA OFF.
- `src/test/sotOs-doom/doomgeneric_sotos_sdl.c` — an SDL2 shim exercising the
  REAL SDL2 path (SDL_Init / SDL_CreateWindow / SDL_CreateRenderer(SOFTWARE) /
  SDL_CreateTexture / SDL_RenderCopy / SDL_RenderPresent / SDL_PollEvent) with
  `SDL_VIDEODRIVER=dummy`, then also `write(/dev/fb0, DG_ScreenBuffer)` for capture.
- `src/test/sotOs-doom/Makefile.fixture.sdl` — links the engine + the shim against
  `libSDL2.a` → `doomsdl.bin` (1.9 MB, static no-pie). **It builds clean.**
- Wired into the binstore (`DOOMSDL_BIN` in CMake) + `orch_handle_doom` tries
  `doomsdl.bin` first. `external/chocolate-doom` is also vendored (CMake build,
  SDL2 + SDL2_mixer + SDL2_net — the full faithful port, the eventual target).

## BLOCKER — SDL2/doomsdl crashes during early init on sotOs
Live trace (the doomsdl spawn region):
```
[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x400661, phnum=6
[lucas] client resumed · executing Linux ELF
[lucas] arch_prctl SET_FS · base=0x819338            ← musl _start ran
[mmap] pid=1 ... len=1024020 ...                      ← an early ~1 MiB mmap
sel4utils_reserve_range_at_no_alloc@vspace.c:595 Range not available at 0x9800000
[lucas] sys_mmap: vspace_reserve_range_at failed at 0x9800000 (pages=1)   ← a mmap at the JITTERED BRK base fails
[lucas] FAULT VMFault (slot=0) · faultIP=0x0 addr=0x0 ifetch=1 fsr=0x14    ← call through a NULL pointer
[lucas]   regs: rip=0x0 rsp=0x10100e48 rbp=0x3 rax=0x0 rdi=0x9801018 rsi=0xfa000(=1024000) rdx=0 rcx=0xfe
```
- The crash is a **null function-call** (rip=0x0) that happens AFTER musl TLS init
  (arch_prctl ran) but BEFORE any doomgeneric/SDL print → it is in musl startup,
  an SDL2 init_array constructor, or the very first SDL_Init internals (printf may
  be buffered + lost at the crash).
- It correlates with a **mmap-at-the-brk-base reservation failure** (0x9800000 =
  the per-spawn jittered brk). `rsi=0xfa000` (=1024000 = the 320×200×... or a
  ~1 MiB region) + `rdi` near the failed mmap suggests a memset/copy over a region
  whose allocation just failed, then an indirect call to a null result.
- The non-SDL `doom.bin` (same musl, same doomgeneric, no pthread) does NOT hit
  this — the delta is **SDL2 + libpthread** (doomsdl links `-lpthread`). musl's
  pthread-enabled malloc/TLS likely changes the early heap/mmap layout and trips
  LUCAS's mmap/brk reservation, after which a null-init pointer is called.

## Next debug steps (for continuation)
1. **Confirm where the null call is.** Add a `write(2,"M1\n",3)` (raw syscall, not
   buffered printf) at the very top of `main()` in the SDL shim + before/after
   `doomgeneric_Create` + at the top of `DG_Init` → see the last marker before the
   crash (is it pre-main init_array, or in doomgeneric, or in SDL_Init?).
2. **Investigate the brk-base mmap failure** (`vspace_reserve_range_at failed at
   0x9800000`): LUCAS's mmap handler can't reserve a page at the jittered brk base.
   musl-pthread's malloc may `mmap(brk_base,…)`; the non-pthread path didn't. Either
   make LUCAS's mmap tolerate/relocate a reservation that collides with the brk
   region, or disable the brk-jitter for this box, or give musl a MAP_ANONYMOUS
   region away from brk. (See `src/lucas/handlers_mem.c` sys_mmap + the brk-jitter
   in `sotbox_spawn_into`.)
3. **Rule out the SDL constructor:** link with `-Wl,--gc-sections` won't help, but
   try a minimal `SDL_Init(0)` + immediate exit shim to isolate SDL vs doomgeneric.
4. Once SDL_Init runs: the dummy-video + software-renderer + SDL_RenderReadPixels
   path → /dev/fb0 should capture frames; then build **full Chocolate Doom**
   (needs SDL2_mixer + SDL2_net built static-musl too — both small, same recipe).

## Rebuild recipe (host)
`bash src/test/sotOs-doom/fetch-doomgeneric.sh` (already vendored) · the SDL2
cmake block above · `cd src/test/sotOs-doom && make -f Makefile.fixture.sdl` ·
`git clone … chocolate-doom external/chocolate-doom` (vendored).

## Night's shipped Doom progress (on main)
v0.87.0-doom-phase1a (Doom runs · title screen PPM) · v0.88.0-doom-input (Doom
interactive · E1M1 gameplay). Phase 2 (this) is the SDL/Chocolate frontier.
