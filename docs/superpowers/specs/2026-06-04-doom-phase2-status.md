# Doom Phase 2 (Chocolate Doom / SDL2) — status & continuation (overnight, 2026-06-04)

**RESOLVED — SDL2 RUNS ON sotOs.** SDL2 builds static-musl for sotOs AND now runs:
an SDL2-backed doomgeneric (`doomsdl.bin`) does the full real SDL2 path
(SDL_Init → SDL_CreateWindow → SDL_CreateRenderer(SOFTWARE) → SDL_CreateTexture →
SDL_UpdateTexture/RenderCopy/RenderPresent → SDL_PollEvent) headless and renders
517 frames of Doom (title → scripted-input → E1M1 gameplay), zero faults, clean
exit. **The fix: SDL2's Dynamic-API jump table.** Every public SDL function is
dispatched through a lazily-initialized `jump_table`; under static-musl on sotOs
that init wasn't running, so the FIRST SDL call (SDL_SetMainReady) jumped through
a NULL slot → `rip=0x0` crash. Disabling it (`SDL_DYNAMIC_API 0`, which SDL guards
against `-D` — must EDIT `src/dynapi/SDL_dynapi.h`, captured as
`patches/sdl2/0001-disable-dynamic-api-for-static-musl.patch`) makes all SDL calls
direct → no jump table → it runs. This is the Phase-2 core milestone (SDL2 on
sotOs); **full Chocolate Doom is now the remaining step** (same SDL2 + SDL2_mixer
+ SDL2_net + the bigger engine). Shipped as v0.89.0-doom-sdl.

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

---

## Chocolate Doom — built + spawns, crashes in musl early-init (needs instrumented debug)

**DONE:** Chocolate Doom **builds** static-musl for sotOs and **links** + **spawns**:
- `external/chocolate-doom` (vendored). CMake cross-build: toolchain file
  (`/tmp/musl-toolchain.cmake`, FIND_ROOT_PATH=/tmp/sdl2-prefix, MODE_PACKAGE
  ONLY so host PNG/zlib/samplerate aren't found) + `-DENABLE_SDL2_MIXER=OFF
  -DENABLE_SDL2_NET=OFF` (→ DISABLE_SDL2MIXER/NET, no sound/net deps) + SDL2
  INSTALLED to a prefix (`cmake --install /tmp/sdl2-build --prefix
  /tmp/sdl2-prefix` — needs a FULL `cmake --build` first so libSDL2main.a /
  libSDL2_test.a exist, else install aborts) + `-DCMAKE_C_FLAGS="-no-pie -fno-pie
  -DNORMALUNIX"` + `-DCMAKE_EXE_LINKER_FLAGS="-static -no-pie"`. → `chocolate-doom`
  2.2 MB static no-pie ET_EXEC.
- Patches to `external/chocolate-doom/src/i_video.c`: `video_driver = "dummy"`
  (headless), and in I_FinishUpdate after SDL_LowerBlit, `write("/dev/fb0",
  argbbuffer->pixels, 320*200*4)` + a 600-frame bounded `exit(0)` (Chocolate's
  argbbuffer is the native 320x200 RGBA; the present handler is now
  size-adaptive: 320x200 OR 640x400). chocodoom.bin force-added; orch_handle_doom
  tries it first.

**BLOCKER:** chocodoom crashes during musl early-init (`__init_tls` region,
faultIP=0x54b930) BEFORE any Chocolate/SDL output — a WRITE to addr=0x0
(fsr=0x6), regs rbp=0 rax=0x89f200 rdi=<valid stack>. **doomsdl (doomgeneric +
the SAME SDL2/musl/flags, runs fine, shipped v0.89.0) does NOT hit it**, and the
program-header structure is IDENTICAL between the two (6 phdrs, same LOAD/NOTE/
RELRO). Ruled out: it is NOT the link/flags (a single-gcc relink of Chocolate's
.o's with doomsdl's exact flags crashes identically) and NOT obviously the
AT_PHNUM auxv (crashes with AT_PHNUM=0 and =6). **The data is contradictory** —
0x54b930 sits inside __init_tls's phdr-walk loop, which `je`-skips when
AT_PHNUM==0, yet it crashes there with AT_PHNUM==0 too. This needs INSTRUMENTED
debugging (GDB-on-QEMU `target remote`, or a musl built with markers / a
breakpoint at __init_tls) rather than guess-and-boot — the boots also turned
flaky under heavy host load. NOT merged (main stays v0.89, doomsdl works).

**Next-debug steps:** (1) `qemu -s -S` + `x86_64-linux-musl-gdb chocodoom.bin`,
`break *0x54b930`, inspect the REAL faulting insn + rdi/rax/r9 + the aux array;
(2) confirm whether 0x54b930's symbol (nm-nearest = static_init_tls) is accurate
or the function boundary is mislabeled; (3) build a MINIMAL CMake SDL2 program
(SDL_Init+exit) — if it also crashes, it's the CMake/musl-init combo, not
Chocolate's code; (4) compare doomsdl vs chocodoom musl __libc_start_main aux
discovery (envc/auxv stack offsets). The SDL2-on-sotOs milestone (doomsdl,
v0.89.0) already proves the SDL2 runtime works.

---

## Chocolate Doom — SYSTEMATIC DEBUG (2026-06-04, instrumented): root-cause LOCALIZED

The earlier "guess-and-boot" gave a contradictory faultIP. A systematic-debugging
pass (ground-truth instrumentation in LUCAS, not guessing) cracked it down to a
precise locus. The branch `doom-chocolate2` carries the debug instrumentation
(fault_loop.c doom-dbg dump · elf_segments.c `lucas_verify_text_pages` · spawn.c
two-point verify) — NOT merged.

**Conclusively RULED OUT (all empirical):**
- SDL_DYNAMIC_API NULL-jump — both chocodoom & doomsdl have the jump table
  compiled out (`nm` shows no jump_table / SDL_DYNAPI_entry).
- IFUNC / R_X86_64_IRELATIVE relocations — `readelf -r` shows ZERO relocations in
  all three (static no-pie, fully linked).
- auxv corruption — fault-time dump of musl's de-interleaved `aux[]` is correct:
  AT_PHDR=0x400040, AT_PHENT=0x38, **AT_PHNUM=0** (so __init_tls's phdr loop is
  correctly skipped; the reported faultIP=0x54b930 inside that loop is spurious).
- Load corruption — a post-load AND a pre-resume `lucas_verify_text_pages` pass
  (re-reads every PT_LOAD page from the client vspace, memcmp vs the ELF file)
  reports **mismatched=0** at BOTH points. The text is byte-correct right up to
  `lucas_client_resume`.

**What ground-truth showed (the real picture):**
- The reported `faultIP=0x54b930 addr=0x0 fsr=0x6` is a WRITE fault, but the
  bytes the box executes at 0x54b930 at fault time are the ASCII string
  "C02_ALL_FEATURES" (a `43 30 32` = `xor %sil,(%r10)` with r10=0 → store to 0).
  That string is NOT anywhere in chocodoom.bin or the root image → it is FOREIGN
  frame content. So the text page 0x54b000 — verified CORRECT at pre-resume —
  is clobbered with foreign data during the box's OWN early execution.
- The box DOES run: after resume it does `arch_prctl SET_FS · base=0x491b78`
  then a `mmap` (hint 0x2c92000) that FAILS ("Range not available"), then a run
  of malloc mmaps, THEN faults in clobbered text.
- **THE smoking gun:** chocodoom's thread-pointer (FS base) comes out **0x491b78
  — an address in the MIDDLE of the SDL_GameController* functions (TEXT)**, not
  near its `builtin_tls` (0x8a0860). doomsdl (works) gets FS=0x713198. A bogus
  thread pointer ⇒ subsequent `%fs`-relative writes corrupt memory (incl. text)
  ⇒ the clobber ⇒ crash. Triggered only by the LARGER binary (chocodoom text 452
  pages vs doomsdl 340) — a size threshold in the frame/vspace machinery.

**Root-cause class:** musl's TLS thread-pointer is computed/installed wrong for
chocodoom (lands in .text), cascading to a failed mmap + memory corruption. With
no PT_TLS (confirmed) the TP should derive from builtin_tls (0x8a0860); 0x491b78
is garbage, so the box's bss/stack (main_tls, the aux array, __copy_tls inputs)
is already inconsistent as it runs — pointing at a vspace/frame-mapping
inconsistency that only the larger binary's page count triggers (same family as
the v0.86 client-vspace bookkeeping work).

**Next step (focused, needs more boots / GDB):** single-step `__copy_tls` /
`__init_tp` (0x54b7d2) under `qemu -s -S` + musl-gdb to watch where TP becomes
0x491b78; OR audit the per-page frame caps the client vspace actually maps for a
>340-page static load vs what `vspace_get_cap` records (page-table vs bookkeeping
divergence). Fix likely in the arena vka (src/orch/arena.c) or the client-vspace
mapping path (src/orch/spawn.c). doomsdl (v0.89) still proves SDL2 runs on sotOs.

---

## Chocolate Doom — DEBUG ROUND 2 (paddr instrumentation): narrowed to external frame overwrite

Added `seL4_X86_Page_GetAddress` paddr/cap logging at post-stack, pre-resume, and
fault, plus a box-vspace paddr-alias scan. Decisive result for chocodoom's text
page 0x54b000:

```
post-stack:  paddr=0x3158000 cap=376  content CORRECT (verify mismatched=0)
pre-resume:  paddr=0x3158000 cap=376  content CORRECT
FAULT:       paddr=0x3158000 cap=376  content = "#ifndef…" foreign garbage
             + "no paddr alias found" (scanned text+data+bss+stack+mmap window)
```

**Interpretation:** the box's mapping is STABLE — same physical frame (0x3158000),
same cap (376) throughout — and NO other vaddr in the box's own vspace aliases
that physical frame. Yet the frame's CONTENTS change from correct code to foreign
"#ifndef"/"C02_ALL_FEATURES" text between pre-resume and the fault. So an agent
**outside the box's vspace** writes physical frame 0x3158000 while it is still the
box's text. This ELIMINATES (a) box-vspace bookkeeping divergence and (b)
box-internal physical aliasing. Remaining single suspect: **orch (or the arena
re-handing the frame) writes paddr 0x3158000** — e.g. an arena `seL4_Untyped_Retype`
that returns the SAME physical region already in use as the box's text (a
free-index / double-allocation issue), or an orch staging / dup_and_map mapping
that physically overlaps it. The foreign content is C-header/config text → matches
orch's reused staging buffer (g_stage_base, holds leftover from prior staged
binaries) or a sysroot frame.

**Next focused step (one boot):** instrument `arena_utspace_alloc` (src/orch/arena.c)
to `seL4_X86_Page_GetAddress` every frame it retypes for the doom box and flag any
that returns 0x3158000-class paddr already handed out → confirms/locates the
double-allocation. If the arena is clean, instrument orch's staging
(`orch_spawn_stage`) + `sel4utils_dup_and_map` paddrs. Fix then lands in
src/orch/arena.c (retype/free-index) or the staging/window physical placement.

---

## Chocolate Doom — DEBUG ROUND 3 (arena retype trace): arena double-alloc RULED OUT

Instrumented `arena_utspace_alloc` to `seL4_X86_Page_GetAddress` every frame the
doom box's arena retypes and flag any physical frame handed out twice (trace
spans spawn + the whole fault loop, set in orch_handle_doom). Result:
**0 `[arena-dbg] DUP` lines** — the arena never re-hands a physical frame within
the box's life. So the clobber of physical 0x3158000 is NOT an arena
double-allocation (consistent with seL4: retype only advances the untyped's free
index; nothing rewinds it short of Revoke, which is teardown-only).

**Hypotheses eliminated with hard data (7):** dynapi NULL-jump · IFUNC/relocs ·
auxv/PHNUM · load-correctness · box-vspace bookkeeping divergence · box-internal
physical aliasing · arena double-allocation.

**Remaining locus (narrow):** physical frame 0x3158000 is the box's text (arena,
retyped once, cap 376) and is overwritten with foreign C-header text AFTER resume
by an agent OUTSIDE the box's vspace and OUTSIDE the arena's allocations. The only
orch path that physically touches a box frame is `sel4utils_dup_and_map` (copies
the box's frame cap into orch + maps it — used by `lucas_copy_to_client` /
`lucas_copy_from_client` and the loader temp path). So a `copy_to_client`-class
write (a syscall handler writing a client vaddr that resolves to the text frame),
or a dup_and_map cslot/cap mix-up, writes 0x3158000 during the box's early run.

**Next focused step (one boot):** instrument `lucas_copy_to_client` (and
dup_and_map callers) to log the paddr + R/W + client vaddr for the doom box during
the fault loop, and flag any WRITE whose paddr == the text frame's. That names the
exact errant call; fix lands there or in dup_and_map cslot handling. doomsdl (v0.89)
still proves SDL2 runs on sotOs.

---

## Round 4 (2026-06-04) — write-path paddr watch → the clobber is NOT an orch client-write. Content IDENTIFIED.

Instrumented a paddr watch (`lucas_doom_watch_set`/`lucas_doom_watch_frame`,
handlers_fs.c) armed by `lucas_verify_text_pages` with the REAL text-frame paddr
(0x3158000), checked at EVERY client-frame WRITE site: `copy_to_client`,
`mmap-seed`, `mmap-overlay`, `lazy-back`. Boot `/tmp/choco-watch.log` (1.27M lines).

**Result: `CLOBBER` total = 0.** No instrumented orch client-write touched the
text frame. The prior 3-round theory ("a `copy_to_client`-class orch write
clobbers 0x3158000") is **REFUTED**.

**The corrupting CONTENT is identified — byte-exact `external/musllibc/include/sys/mtio.h`:**
- `@0x54b000` = `23 69 66 6e 64 65 66 20` = `#ifndef ` → mtio.h line 1 `#ifndef _SYS_MTIO_H`
- `@0x54b8b6` = `43 48 49 56 45 5f 32 30` = `CHIVE_20` → `MT_ISARCHIVE_2060L`
- rip `@0x54b930` = `43 30 32 5f 41 4c 4c 5f 46 45 41 54 55 52 45 53` = `C02_ALL_FEATURES` → `MT_ISQIC02_ALL_FEATURES`

So chocodoom's text frame (phys 0x3158000) is overwritten with the on-disk bytes of
a **musl header from the sysroot region of sotfs.img**.

**Data-flow established (storage):** `virtio_blk_read_sector` ALWAYS DMAs into the
fixed request frame `g_req` (logged `paddr=0x40004000` — DISJOINT from 0x3158000;
the disk does NOT DMA onto the text frame). `backends_sysroot.c op_read` then
`memcpy`s `g_req` → a `static uint8_t sec[512]` (orch BSS) → the VFS caller `buf` →
(for a client read) `lucas_copy_to_client` into the reading box. Every client-frame
write in that chain is watched → 0 hits at 0x3158000.

**Therefore the mtio.h bytes reach 0x3158000 via an UNTRACKED mapping** — not any
instrumented client-write path, not the disk DMA buffer, and not a box-vaddr alias
(FAULT alias scan over box ranges = "no paddr alias found"). The frame's PHYSICAL
content changes between pre-resume (verify mismatched=0, cap 376, real read) and the
first fault (28911) — a tiny window in which NO client-write ran.

**Two remaining untracked candidates (Phase-1, not yet eliminated):**
1. **orch-self overlap** — an orch-side buffer (e.g. the `static sec[512]` in
   `backends_sysroot.c op_read`, or another orch BSS/heap/global-vka allocation)
   is physically at/near 0x3158000 because orch memory overlaps the arena pool's
   physical range. Orch writing its own data then clobbers the box text.
   *Test:* print `&sec`'s paddr (and orch BSS symbol paddrs) and compare to 0x3158000.
2. **a second mapping of 0x3158000 inside ORCH's vspace** (a dup_and_map window left
   mapped, or a persistent orch mapping) that the alias scan never covered (it scans
   only BOX vaddr ranges). *Test:* extend the alias scan to ORCH's own vspace.

**Next focused step (one boot):** in `backends_sysroot.c op_read`, immediately
after the `virtio_blk_read_sector` + `memcpy`, (a) print `seL4_X86_Page_GetAddress`
of the frame backing `&sec` and of `buf`'s page, and (b) re-read chocodoom's text
via the stashed text-frame cap and detect the exact op where its first 8 bytes
flip to `#ifndef `. That names the precise corrupting operation. The watch + the
content-ID already prove it is an orch-internal physical overlap, NOT a
capability-mediated client write. Fix will land in the arena/orch physical-memory
partitioning (ensure orch BSS/heap + global-vka allocations never share physical
frames with the arena untyped pool). doomsdl (v0.89) still proves SDL2 on sotOs.

---

## Round 5+6 (2026-06-04) — victim-content probe → the writer is a DEVICE DMA (by elimination).

Built a victim-content probe (`lucas_doom_probe`, handlers_fs.c): stash the doom box
st at arm time, then any orch code path re-reads 0x54b000 (→ cap 376 → paddr
0x3158000) and trips the instant its first bytes become `#ifndef ` (mtio.h).
Placed it: per-syscall in the fault loop, 3× inside sysroot `op_read`, after
`lucas_client_resume`, and bracketing `seL4_TCB_Resume` in client_setup.c.

**Round 5 (`/tmp/choco-probe.log`): 0 trips** — because the corruption window has no
syscall/op_read hook (see below) and after the 64-fault storm chocodoom is reaped
(cap 376 gone → `copy_from_client` returns -1 → probe silently skips).

**Round 6 (`/tmp/choco-handoff.log` + `/tmp/choco-resume.log`): TRIP at
`client_resume:PRE-TCB_Resume`.** The pre-resume verify two lines earlier reads
0x54b000 CORRECT (`mismatched=0`); the probe — still BEFORE `seL4_TCB_Resume`, box
not yet scheduled — reads mtio.h. The box's subsequent fault executing 0x54b930
(real PTE → 0x3158000) confirms the physical frame genuinely holds mtio.h (not a
probe artifact).

**Elimination is now complete — the writer is a DEVICE DMA:**
- NOT orch-main: the code between verify-end and the probe does no write to any box
  frame; the verify only READS (and reads chocodoom's in-memory ELF, not disk — it
  has no mtio.h source).
- NOT a concurrent orch thread: orch has NO helper threads (no `pthread_create` /
  `sel4utils_start_thread` anywhere in src/orch). Single-threaded during spawn.
- NOT the box: the probe fires BEFORE `seL4_TCB_Resume` — the box has not executed.
- NOT a cap-mediated client write (round 4 watch: CLOBBER=0), NOT bootstrap untyped
  overlap (arena uts are excluded from the global allocman → physically disjoint
  from the disk DMA buffer at 0x40004000), NOT a box-vaddr alias (FAULT scan).

By elimination the only actor that can write physical RAM in this window is a
**virtio device DMA** — a descriptor whose `addr` points into the chocodoom text
frame [0x3158000,0x3159000). The true window is [verify reads 0x54b000 → probe]:
the verify reads 0x54b000 early then does ~530 more page-reads before printing
`mismatched=0` (never re-checking 0x54b000), so a DMA has ample time. Likely a
STALE/async virtio write to a buffer that physical frame held in a prior life
(a previous sotbox in the same arena, reaped + arena-revoked, chocodoom reacquired
0x3158000), OR a mis-computed descriptor `addr`. Size-triggered because chocodoom
(2.1MB / 537 pages) is the first box whose arena retypes far enough to land a text
frame on a physical address a virtio buffer also used.

**Next focused step (one boot):** instrument the virtio-blk + virtio-net descriptor
submit paths (storage_virtio_blk.c / storage_virtio_net.c) to log every descriptor
`addr` and FLAG any `addr ∈ [0x3158000, 0x3159000)` (or, more general, ∈ any live
arena untyped's physical range). That names the exact device + op whose DMA targets
the text frame. ALSO extend the FAULT alias scan to walk ORCH's own parent_vspace
(ORCH_PARENT_VSPACE_BASE..LIMIT + the per-slot windows) for a 2nd mapping of
0x3158000. FIX class: ensure virtio DMA descriptor buffers are never physically
aliased by the arena pool (dedicate the virtio DMA frames from a reserved region
excluded from arena untypeds, and/or scrub/retire descriptors on buffer free).
doomsdl (v0.89, 340 text pages) stays under the threshold → SDL2-on-sotOs holds.

---

## Round 7 (2026-06-04) — PIVOT: the instrumentation (copy_from_client) is UNRELIABLE; the "corruption" is likely a phantom.

Added a per-page bisect inside `lucas_verify_text_pages` (re-read 0x54b000 after each
page-read). It "tripped" after the FIRST page (vaddr=0x400000) in the post-stack
pass — **yet the same pass reports `mismatched=0`**. So two `copy_from_client(0x54b000)`
reads IN THE SAME PASS disagree: the verify's own read = correct chocodoom text;
the bisect's read = mtio.h. **`copy_from_client` / `sel4utils_dup_and_map` returns
inconsistent (stale-window) data.** Therefore EVERY probe/fault-dump reading from
rounds 1-6 that used `copy_from_client` (the "0x3158000 = mtio.h", the rip-bytes,
the PROBE-TRIPs) is SUSPECT — a measurement artifact, not proven physical state.

**Ground truth from the on-disk binary (objdump, no boot):** chocodoom.bin at the
faulting rip is `54b930: 48 03 47 20  add 0x20(%rdi),%rax` — a READ inside
`__init_tls` (a phdr-walk loop `54b8cf..54b934`). A `add mem,reg` cannot produce a
WRITE fault (`fsr=0x6` = write/user/not-present) to `addr=0x0`. So the fault is NOT
this clean instruction faulting normally — it is either genuinely-corrupt text, OR
(more likely given the unreliable reads) the box is in `__init_tls` with bad state.

**Concrete anomaly in the fault dump (independent of the page content):**
`auxv: AT_PHNUM=0` and the de-interleaved `aux[] a5=0x0` (AT_PHNUM) — but the ELF
loader logged `phnum=6`. So the **auxv handoff passes AT_PHNUM=0** to the box.
`__init_tls`/`__init_libc` walk the phdrs to find PT_TLS; AT_PHNUM=0 (or the
phdr-walk reading wrong fields) → `__init_tls` computes a bogus thread pointer
(the round-1 `SET_FS=0x491b78`, which is INSIDE .text, vs doomsdl's 0x713198) →
a later `%fs`-relative TLS store faults. doomsdl differs (works) — compare its
auxv AT_PHNUM and its `__init_tls` path.

**This is the systematic-debugging "stop trusting the tool" signal.** Several rounds
were spent chasing a "physical DMA corruption" that the unreliable `copy_from_client`
likely invented.

**Next focused steps (fresh context):**
1. Build a RELIABLE frame-read primitive that does NOT use sel4utils dup_and_map:
   raw `seL4_X86_Page_Map(cap376, orch_vspace, dedicated_fresh_vaddr, …)` +
   explicit TLB invalidate + read + unmap. Use it to settle definitively whether
   physical 0x3158000 holds correct text or mtio.h. (If correct → the corruption
   was a phantom; pivot fully to the TLS/auxv bug.)
2. Investigate WHY `copy_from_client`/dup_and_map returns stale data here (window
   vaddr reuse without TLB flush? unmap-then-remap ordering? the g_parent_vspace
   bump path) — this is itself a real bug worth fixing (it corrupts orch's view of
   client memory, affecting honey reads etc.).
3. Fix the auxv `AT_PHNUM=0` handoff (should be 6) in the stack/auxv setup
   (spawn.c / stack_setup) and re-check chocodoom's `__init_tls` thread pointer.
doomsdl (v0.89, works) is the reference for both the auxv and the TLS path.

---

## Round 8 (2026-06-04) — corruption is REAL & RELIABLE; physical 0x3158000 is DOUBLE-USED (oscillates).

Multi-sample reliability test (read 0x54b000 3× + control 0x400000) settled the
round-7 doubt: 3 reads ALL = mtio.h (`23 69 66 6e 64 65 66 20`), control 0x400000
= `7f 45 4c 46` (correct). So `copy_from_client` is RELIABLE — the frame genuinely
holds mtio.h. (Correct text would be `89 fb 51 e8 78 00 00 00`, from objdump.)

iter-0 cap/paddr capture: `0x54b000 → cap=376 paddr=0x3158000` — IDENTICAL to the
end-of-verify print. No remap. Same physical frame throughout.

**Therefore physical frame 0x3158000 (cap 376, chocodoom text page 0x54b000)
OSCILLATES content across the spawn (all reliable reads, same frame):**
verify-iter0=mtio.h → verify-iter~331=correct(mismatched=0) → pre-resume=correct →
pre-TCB_Resume=mtio.h → fault=mtio.h.

Single-threaded orch + same frame + reliable reads + oscillation ⇒ **0x3158000 is
DOUBLE-USED**: it is BOTH chocodoom's arena text frame AND an orch/disk staging
buffer that mtio.h is read into. The ELF loader writes correct text to it; a disk
read of mtio.h (sysroot `op_read`'s `static sec[512]`, `sys_read`'s `static
bounce[4096]`, the binstore/sotfs staging, or the virtio g_req path) writes mtio.h
to the SAME physical RAM. They alternate → the box ends up executing mtio.h. This is
an **arena↔orch physical-memory aliasing bug**: the arena handed chocodoom a frame
that physically overlaps an orch buffer. Size-triggered: chocodoom (537 text pages)
is the first box whose arena retypes far enough to land a text frame on a physical
address an orch staging buffer already occupies. (mtio.h fills >512B at 0x3158000 →
points at `bounce[4096]` in `sys_read` rather than `sec[512]`.)

NOTE: rounds 4-6 "device DMA" conclusion was wrong (descriptors all → 0x40004000);
round 7 "phantom/unreliable copy_from_client" was also wrong (round-8 multi-sample
proves it reliable). The corruption is REAL and the frame is genuinely shared.

**Next focused step (one boot, decisive):** SENTINEL TEST — find which orch buffer
aliases 0x3158000. In `sys_read` (after the `ops->read` into `bounce`) and in
`backends_sysroot op_read` (after `virtio_blk_read_sector` into `sec`), write a
known sentinel (e.g. 0xAA pattern) to bounce[0..8]/sec[0..8], then read 0x3158000
via `copy_from_client(g_doom_st,…)`; if 0x3158000 shows the sentinel, THAT buffer is
physically 0x3158000. (Arm g_doom_st at chocodoom verify; mtio.h reads happen as TCC
compiles, after chocodoom spawns + while it fault-loops, so g_doom_st is valid.)
ALSO: dump the physical ranges of the arena pool untypeds at boot (paddr+size from
bootstrap `ut_paddr`) and check whether 0x3158000 falls in BOTH an arena range and a
region orch's image/BSS occupies — i.e. a bootstrap delegating in-use memory as an
arena untyped. FIX class: ensure arena untypeds never overlap orch's own
image/BSS/global-vka allocations (correct the bootstrap untyped selection or reserve
orch staging out of the arena-eligible pool). doomsdl (v0.89) stays under the size
threshold → SDL2-on-sotOs holds.

---

## Round 9 (2026-06-04, analysis-only — NO boot) — corruption confirmed REAL by KERNEL ground truth; round-8 MECHANISM doubtful; tool-reliability is the open crux. CHOCOLATE PARKED by operator.

Pure static analysis (objdump + source read), no flaky boot. Three corrections to the
prior rounds, all from evidence that does NOT depend on the suspect `copy_from_client`:

1. **Corruption is REAL — proven by the KERNEL fault IPC, not `copy_from_client`.**
   The kernel reports `faultIP=0x54b930 fsr=0x6` (write to a NOT-present page, addr=0).
   `objdump chocodoom.bin` → `54b930: 48 03 47 20  add 0x20(%rdi),%rax` — a READ inside
   `__init_tls`'s phdr-walk loop (54b8cf..54b934: `dec %r9; add 0x20(%rdi),%rax; jmp`).
   A `add mem,reg` CANNOT produce a write-fault to 0. So the bytes EXECUTING at 0x54b930
   are NOT the on-disk instruction → the text is genuinely corrupt in memory. This settles
   the round7(phantom)↔round8(real) flip-flop **using kernel state that bypasses the
   suspect read tool**: corruption is real. (What the corrupt content IS — "mtio.h" — still
   rests on `copy_from_client`, so the *content identity* is less certain than the *fact* of
   corruption.)

2. **The `AT_PHNUM=0` theory is DEAD.** `src/lucas/stack_setup.c:265`:
   `phnum_val = st->is_dynamic ? st->bin_phnum : 0`. AT_PHNUM=0 is BY DESIGN for static
   binaries — and doomsdl (works) is ALSO static → also gets AT_PHNUM=0. So PHNUM=0 is the
   normal, correct path, not the chocodoom↔doomsdl differentiator. (Round 7 revived this; it
   is refuted.) The differentiator remains SIZE (chocodoom ~537 text pages vs doomsdl 340).

3. **Round-8's MECHANISM (arena untyped physically overlaps orch image/BSS) is
   architecturally DOUBTFUL.** `src/root/main.c:578-602`: the root delegates an untyped to
   orch ONLY if `sel4utils_copy_cap_to_process` (→ `seL4_CNode_Copy` → deriveCap/
   `ensureNoChildren`) SUCCEEDS; if root's allocman already retyped that untyped to back
   orch's image, the copy fails with `seL4_RevokeFirst` and it is skipped. So pristine
   untypeds only → they should be physically DISJOINT from orch's image frames. Also: seL4
   ZEROES frames on retype, so an arena text frame cannot passively retain a prior box's
   mtio.h bytes — an active writer (or an incomplete load) is required. The corruption is
   real but its *cause* is probably NOT the round-8 overlap.

**The real open crux = the reliability of `copy_from_client`/`sel4utils_dup_and_map`.**
Round 7's strongest single datum (two reads of the SAME addr in the SAME verify pass
disagreed) was never resolved; round 8's "3 consecutive reads agree" does NOT refute it
(consecutive reads reuse the same dup_and_map window vaddr → same stale TLB entry). Every
"content = mtio.h / frame = 0x3158000" claim flows through this one tool.

**The decisive experiment that was DESIGNED but NOT run (R9, deferred — Chocolate parked):**
ONE boot, tool-independent where it matters —
  (a) RELIABLE read: map chocodoom's text-frame cap via RAW `seL4_X86_Page_Map` to a
      dedicated never-reused orch scratch vaddr + explicit `seL4_X86_Page_Unmap` (TLB flush),
      read, and compare to `dup_and_map`'s read of the same addr at `pre-TCB_Resume`. Differ
      → tool lies (collapse the mtio.h narrative, refocus on loader/TLS for >340-page loads);
      agree+mtio.h → corruption confirmed at pre-resume.
  (b) PADDR overlap (via `seL4_X86_Page_GetAddress` + bootinfo `ut_paddr`, no dup_and_map):
      dump each arena untyped's [paddr, paddr+2^size_bits) vs the paddr of orch's `bounce`
      (`handlers_fs.c:609`) / `sec` (`backends_sysroot.c:102`) → confirm/kill the overlap with
      hard physical math.

**STATUS: operator PARKED Chocolate (2026-06-04) to pivot to "sotOs interactivo" (live QEMU
display-out + real keyboard/mouse input).** Chocolate resumes from R9 above. doomsdl (v0.89)
still proves SDL2-on-sotOs. Branch doom-chocolate2 carries rounds 1-8 instrumentation.

---

## Round 10 (2026-06-05) — SENTINEL + RELIABLE READ: corruption REAL (ground truth), bounce double-use REFUTED, copy_from_client false-green exposed.

Built the round-9 decisive experiment. Two new primitives in the instrumentation:
- **Sentinel** (`lucas_doom_sentinel_probe`, handlers_fs.c): write a unique marker
  into the sys_read bounce (`g_rd_bounce`, now file-scope), then read chocodoom's
  text page (0x54b000 → cap 376 → paddr 0x3158000). A freshly-written marker can
  only appear in the box frame if they share RAM → robust positive even vs a
  stale read.
- **Reliable read** (in the same probe): cnode_copy cap 376 → `sel4utils_map_page`
  to a FRESH bumped orch vaddr (allocates the intermediate PTs) → read → explicit
  `seL4_X86_Page_Unmap`. No dup_and_map window reuse → ground truth. (First attempt
  used raw `seL4_X86_Page_Map` and FAILED rc=-1 — missing page table; fixed with
  sel4utils_map_page which allocates PTs.)

Called from `lucas_verify_text_pages` end (post-stack + pre-resume), after cap376
is captured + g_doom_st armed.

**RESULT (both checkpoints, post-stack AND pre-resume):**
```
[doom-sentinel] cap=376 paddr=0x3158000
  copy_from_client(rc=0): 2369666e64656620   (= "#ifndef " · mtio.h)
  reliable-rawmap(rc=0):  2369666e64656620   (= "#ifndef " · mtio.h · GROUND TRUTH)
  RESULT: no overlap with bounce
```

**Three hard conclusions:**
1. **Corruption is REAL.** The reliable read (fresh cap+vaddr+PT+unmap, independent
   of dup_and_map) confirms physical frame 0x3158000 holds mtio.h at pre-resume.
   (Settles round-9's "maybe a copy_from_client phantom" doubt: it's real.)
2. **Round-8 "bounce/sec double-use" is REFUTED.** The sentinel marker (0xAABBCC…)
   written to g_rd_bounce did NOT appear in the box frame → bounce is NOT physically
   0x3158000. The arena↔orch staging-buffer-overlap mechanism is wrong.
3. **`copy_from_client`/dup_and_map IS unreliable → the rounds-1-9 "text correct at
   pre-resume" was a FALSE GREEN.** `lucas_verify_text_pages` reads 0x54b000 via the
   SAME copy_from_client and reports `mismatched=0` (correct text), yet the reliable
   read of the SAME frame = mtio.h. The verify's in-sequence read returns stale-
   correct data; reading the page in isolation (sentinel + reliable) returns the true
   mtio.h. So the text was mtio.h ALL ALONG — the verify never actually saw correct
   text. (Round 7 was right that the tool is unreliable; round 8's "3 consecutive
   reads agree" was 3 hits of the same stale window.)

**Therefore the corruption is present from post-stack (LOAD TIME), not an external
post-load overwrite of a staging buffer.** Two remaining hypotheses:
(a) the ELF loader READ mtio.h instead of chocodoom's text for the 0x54b000 page (a
    binstore/disk-read offset or staging-buffer contamination bug, size-triggered:
    chocodoom 2.2MB is the largest binary → highest binstore offset); or
(b) the loader wrote chocodoom's text correctly to frame X, but the box's 0x54b000
    PTE points to a DIFFERENT frame Y=0x3158000 that already held mtio.h (a client-
    vspace bookkeeping divergence, the v0.86 family) — size-triggered at >340 pages.

**NEXT (round 11, one boot): in `lucas_elf_load_into_client`, right AFTER writing the
0x54b000 text page, RELIABLE-read it back (the round-10 fresh-cap+vaddr primitive).
- correct text right after the loader write → corruption is between load and
  post-stack (hypothesis b: the write+read use different frames → vspace divergence);
- mtio.h right after the loader write → the loader's SOURCE had mtio.h (hypothesis a:
  binstore/staging read contamination — then dump the staging buffer offset vs
  chocodoom.bin).
ALSO: replace `lucas_verify_text_pages`'s copy_from_client with the reliable read so
the verify stops false-greening.** Branch doom-chocolate2.

---

## Round 11 (2026-06-05) — ★ ROOT CAUSE FOUND + FIXED: sotfs.img binstore/sysroot region OVERLAP. Chocolate Doom now boots.

The round-10 reliable read proved 0x3158000 genuinely holds mtio.h. Round 11 traced
the SOURCE: instrumented `lucas_verify_text_pages` to print the ELF staging-buffer
bytes (loader input) vs a reliable frame read for 0x54b000:
```
[doom-r11] pre-resume 0x54b000 ELF-src: 23 69 66 6e 64 65 66 20 | reliable-frame: 23 69 66 6e 64 65 66 20
```
ELF-src == frame == "#ifndef " (mtio.h) → the loader faithfully copied mtio.h; the
**in-memory chocodoom ELF (the binstore staging buffer) was already contaminated**.
Then the host check settled it:
- `strings chocodoom.bin` (on disk): NO mtio.h. `xxd -s 0x14b000`: `89 fb 51 e8` (CORRECT).
- So the ELF on disk is clean — the **binstore READ (disk→staging) returned mtio.h**.

**ROOT CAUSE (a build-layout bug, NOT kernel/vspace/dup_and_map):** the binstore
region was `[28 MiB, 60 MiB)` (32 MiB); chocodoom (off=62537728≈59.6 MiB, size
2.2 MiB) ENDS at ≈61.7 MiB — PAST the 60 MiB `SOTFS_SYSROOT_OFFSET`. The sysroot
packer writes from 60 MiB and OVERWROTE chocodoom's tail with sysroot files (mtio.h
among them). chocodoom file-offset 0x14b000 = disk 63894528 ≈ 60.93 MiB > 60 MiB →
overwritten. So `binstore_read` (correct sector loop) reads the sysroot's mtio.h
sectors. **Size-triggered EXACTLY as observed across rounds 1-10:** chocodoom is the
single binary large enough to push the binstore data past the sysroot boundary
(doomsdl/doom/others stay under). The "size threshold at >340 text pages", the
"oscillation", the "DMA", the "double-use" — all artifacts/red herrings; the real
cause was the disk file being half-overwritten at build time.

**FIX (include/sotfs/layout.h + scripts):** binstore `[28 MiB, 64 MiB)` (32→36 MiB),
`SOTFS_SYSROOT_OFFSET` 60→64 MiB, sysroot `[64, 80)`; rwbinstore [80,92)/WAL [92,96)/
img 96 MiB unchanged (sysroot 14.4 MiB fits in 16). `scripts/build-sysroot.sh`
SYSROOT_OFFSET 60→64. `scripts/build-binstore.sh` now has a HARD bound check (errors
if binstore data would cross SOTFS_SYSROOT_OFFSET) so this can never silently recur.

**RESULT (verified):** chocodoom loads CORRECT text (ELF-src + reliable-frame =
89 fb 51 e8 at pre-resume), TLS init now correct (`arch_prctl SET_FS base=0x8a0878`,
near builtin_tls — the round-8 garbage 0x491b78 TP was a SYMPTOM of executing
corrupt code), and **Chocolate Doom 3.1.1 prints its banner + runs `Z_Init`** — no
0x54b930 crash. Sysroot intact at 64 MiB (tcc selftest OK, /usr mounted, 233
entries). copy_from_client false-green note from round 10 still stands (the verify
should switch to the reliable read), but is now moot for this bug.

**NEXT (Chocolate bring-up, no longer the corruption mystery):** `Kernel entry via
Unknown syscall, word: 65` — Chocolate/SDL2 needs a syscall LUCAS doesn't implement
yet (x86-64 65 = semop). Implement/stub it + continue the engine init → I_InitGraphics
→ frames → /dev/fb0. Also: trim the round-10/11 debug instrumentation (sentinel/r11/
doom-dbg) before shipping; this was the PARKED blocker and it is GONE.

---

## Round 12 (ea2125e) — Chocolate runs FULL engine init · "syscall 65" was a red herring

`Kernel entry via Unknown syscall, word: 65` is the **kernel halt** message
printed *as the orchestrator aborted*, not a syscall Chocolate needs. The real
blocker after the corruption fix was **arena resource exhaustion**:

```
[arena] cspace exhausted (4096/4096)
new_pages ... Failed to allocate page number: 3110 out of 8193
Untyped Retype: Insufficient memory (0 bytes available)
Assertion failed: error == seL4_NoError ... perform_reservation  ← libsel4utils, uncatchable
seL4 root server abort()ed
```

Chocolate Doom + SDL2 ≫ doomgeneric. Its default **16 MiB zone** = 4096 frame
cslots = the whole old 4096-cslot arena, and 16 MiB+binary+SDL overflows a 16 MiB
(24-bit) arena untyped. The client-vspace bookkeeping alloc then fails *inside*
`perform_reservation`, which `assert()`s → root abort (a client OOM crashing orch).

**Fix (scale the arena so it never drains during a Doom spawn):**
- `SOTBOX_ARENA_MIN_BITS` 23→25 (every arena ≥ 32 MiB; only the lone 24-bit
  block is stranded to the allocman, which keeps a 512 MiB block for orch's
  28 MiB staging).
- `SOTBOX_ARENA_CSLOTS` 4096→8192 (8×8192 = 65536, half of orch's 1<<17 CNode).
- doom handler caps the zone with `-mb 8` (proven-good; doomgeneric ignores it).

**RESULT — zero faults through the entire engine init:**
`Z_Init` (8 MiB zone) → `V_Init` → `M_LoadDefaults` → `W_Init` (WAD mounted) →
DOOM Shareware banner → `I_Init` → SDL `clone` (POSIX-thread).

**NEXT BLOCKER — SDL2 thread/signal busy-loop.** After `M_SetMusicPackDir` a
thread spins on `rt_sigprocmask(SIG_SETMASK, mask=0x0)` — ~733k calls, *nothing*
interleaved (no nanosleep/futex/clock). 4 `UserException`s (#UD, `ifetch=0x10206`
→ vector 6) fire first but are absorbed by the per-slot fault cap (64).
Pinpointing the loop via `regs.rip` is **defeated** by chocodoom's
internally-inconsistent UnknownSyscall fault MRs: `ReadRegisters` returns stale
`rip`/`rcx` that disassemble to SSE pixel-conversion code (no `syscall` there),
even though the syscall *args* dispatch correctly. Needs a stack-walk /
single-step technique, or to find the SDL2 timer/audio thread loop in source.
Also disabled: rounds-10/11 per-syscall doom-probe + per-frame arena paddr trace.

---

## Round 13 (b6d0b43) — ✅ CHOCOLATE DOOM RUNS · 600 frames of E1M1 on sotOs

The `rt_sigprocmask` spin + the follow-on `pthread_setcanceltype` fault were
TWO thread/ABI bugs, both **latent until Chocolate** (the first sotbox to spawn
a POSIX thread that actually uses TLS — doomgeneric/doomsdl never open audio, so
never `clone`):

**Bug 1 — child-thread register writeback (`fault_loop.c`).** All pthread
children share the sotbox's badged fault EP (clone configures `fault_ep` = slot 1
in the shared CSpace), so a child's syscall arrives keyed by the PARENT's badge
and the loop used `st->client_tcb` for Read/WriteRegisters. The return value +
RIP advance landed on the PARENT's TCB while the child resumed UNCHANGED via the
implicit reply cap → re-faulted the identical syscall forever (the ~733k
`rt_sigprocmask` spin). FIX: resolve the faulting TCB by matching the fault
message's SP (`MR[16]`, captured pre-clobber) to each thread's saved `rsp`;
read/write THAT tcb. Single-thread hot path untouched (matches `client_tcb` on
the first read; only `n_threads>0` boxes with an rsp mismatch search `thread_list`).

**Bug 2 — `clone()` tls/child_tid ABI swap (`handlers_proc.c`).** x86-64 raw clone
is `(flags, stack, parent_tid, child_tid=r10, tls=r8)`; the dispatcher passes args
positionally `(a0..a5 = rdi,rsi,rdx,r10,r8,r9)` so `a3=r10=child_tid`,
`a4=r8=tls`. The handler NAMED them `(tls, ctid)` → `CLONE_SETTLS` handed the
child_tid POINTER to `seL4_TCB_SetTLSBase` instead of the TLS base → the child's
`%fs:0` self-pointer was bogus → `pthread_setcanceltype` (`mov %fs:0,%rcx;
movzbl 0x41(%rcx)`) faulted on `addr=0x41`, draining the per-slot fault cap →
box suspended. FIX: bind `a3→ctid`, `a4→tls` (swap the param names).

**RESULT:** full engine init `Z/V/M/W/I/HU/NET/P/R(refresh daemon)/S/ST_Init` +
`I_InitGraphics` + **600 frames to /dev/fb0, 428 distinct** = real animated E1M1
gameplay. Decoded PPM (`tools/doom-ppm-decode.py`) shows the 3D hangar, an enemy
firing, `PICKED UP THE ARMOR`, full HUD (AMMO/HEALTH/ARMS/face/ARMOR). 320×200×4
native res (i_video.c writes argbbuffer→/dev/fb0). Zero crashes. Sound is absent
(`OPL_Init: Failed`, `Dude. The Adlib isn't responding.` — non-fatal). No
regression: raw-clone pthread fixtures (tls=0) identical; `cond-test` timeout is
pre-existing (futex-wake-via-parent-TCB, threading.c:102-107, unrelated).

**PHASE 2 (Chocolate Doom / SDL2) COMPLETE.** Remaining polish: route the OPL
sound thread's failure more gracefully; wire Chocolate frames through the
interactive virtio-gpu blit (v0.90/91 path) + real keyboard; super-PR doom-chocolate2.
