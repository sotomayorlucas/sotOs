# Interactive Console — PR3: live Doom on the virtio-gpu plane — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`).

**Goal:** Make Doom render live in the QEMU window: each `/dev/fb0` frame Doom presents is blitted (integer-scaled) into the virtio-gpu framebuffer and flushed.

**Architecture:** Doom already writes 640×400 BGRX frames via `write(/dev/fb0)` → `lucas_fb_present` (`src/lucas/handlers_fb.c`), which today only hashes + PPM-dumps. PR3 adds: when the virtio-gpu framebuffer exists, scale-fill the Doom frame into it (`gpu_fb()`) and `gpu_flush()`. A new pure `fb_blit_scale_fill` (host-tested) does the integer-scale nearest-neighbor centered blit. The existing hash/PPM path stays (gated) so the headless doom-gate is unchanged.

**Tech Stack:** C, the PR1 virtio-gpu driver. Doom frames are BGRX (byte order B,G,R,A) — identical layout to the gpu fb (B,G,R,X) → straight 4-byte copy, no conversion.

**Scope note:** PR3 of M1 (spec Componente 4). Builds on PR1 (gpu) + PR2 (console). PR4 = virtio-input keyboard.

**Reference reality:**
- `src/lucas/handlers_fb.c` — `int64_t lucas_fb_present(lucas_state_t *st, uint64_t buf_vaddr, uint64_t count)`: copies the client frame into `static uint8_t frame[640*400*4]`, fnv1a-hashes, `printf("[doom] frame=%d ...")`, and dumps frame `DOOM_DUMP_FRAME` as base64 PPM. Dims derived from byte count: 320×200×4 or 640×400×4. Pixel bytes are `[B,G,R,A]`.
- `gpu_fb(int*w,int*h,int*stride)` (BGRX fb or NULL), `gpu_flush(x,y,w,h)` — `include/orch/virtio_gpu.h`.
- Doom is spawned by the demo (`doom` command) → presents to `/dev/fb0`; in `just run-interactive` this happens automatically after the gpu/console are up.

---

## File Structure
- **Create** `include/orch/fb_blit.h` — `fb_blit_scale_fill(...)`.
- **Create** `src/orch/fb_blit.c` — the pure integer-scale centered blit.
- **Create** `src/test/fb_blit_unit/fb_blit_unit.c` — host test.
- **Modify** `src/lucas/handlers_fb.c` — blit Doom frame to the gpu fb + flush when active.
- **Modify** `src/orch/CMakeLists.txt` — add `fb_blit.c`.
- **Modify** `justfile` — `test-fb-blit-unit`.

---

## Task 1: pure scale-fill blit + host test

**Files:** Create `include/orch/fb_blit.h`, `src/orch/fb_blit.c`, `src/test/fb_blit_unit/fb_blit_unit.c`; modify `justfile`.

- [ ] **Step 1: `include/orch/fb_blit.h`:**
```c
#ifndef ORCH_FB_BLIT_H
#define ORCH_FB_BLIT_H
#include <stdint.h>
/* Integer-scale (nearest-neighbor) a BGRX source image to the largest integer
 * factor that fits dst, centered, letterboxed with black. 4 bytes/pixel. */
void fb_blit_scale_fill(uint8_t *dst, int dw, int dh, int dstride,
                        const uint8_t *src, int sw, int sh);
#endif
```

- [ ] **Step 2: failing host test `src/test/fb_blit_unit/fb_blit_unit.c`:**
```c
/*  cc -I include src/test/fb_blit_unit/fb_blit_unit.c src/orch/fb_blit.c -o /tmp/fbb && /tmp/fbb  */
#include <orch/fb_blit.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)
int main(void){
    /* 2x2 src → 4x4 dst, factor 2, no letterbox (fills exactly). */
    uint8_t src[2*2*4];
    /* pixel (0,0)=blue(B=255), (1,0)=green(G=255), (0,1)=red(R=255), (1,1)=white */
    memset(src,0,sizeof src);
    src[0*4+0]=255;                 /* (0,0) B */
    src[1*4+1]=255;                 /* (1,0) G */
    src[(2+0)*4+2]=255;             /* (0,1) R */
    src[(2+1)*4+0]=src[(2+1)*4+1]=src[(2+1)*4+2]=255; /* (1,1) white */
    uint8_t dst[4*4*4]; memset(dst,0xEE,sizeof dst);
    fb_blit_scale_fill(dst,4,4,4*4,src,2,2);
    /* dst (0,0) and (1,0) both come from src(0,0)=blue. */
    CHECK(dst[0*16+0*4+0]==255 && dst[0*16+1*4+0]==255);
    /* dst (2,0) from src(1,0)=green. */
    CHECK(dst[0*16+2*4+1]==255);
    /* dst (0,2) from src(0,1)=red. */
    CHECK(dst[2*16+0*4+2]==255);
    /* letterbox test: 2x2 src into 4x6 dst → factor 2, 4x4 image centered, top/bottom rows black. */
    uint8_t dst2[4*6*4]; memset(dst2,0x77,sizeof dst2);
    fb_blit_scale_fill(dst2,4,6,4*4,src,2,2);
    /* row 0 should be black letterbox (image is rows 1..4). */
    CHECK(dst2[0*16+0*4+0]==0 && dst2[0*16+0*4+1]==0 && dst2[0*16+0*4+2]==0);
    if(!fails) printf("fb_blit_unit: ALL PASS\n");
    return fails?1:0;
}
```

- [ ] **Step 3: justfile target:**
```
# host unit test for the pure framebuffer scale-fill blit.
test-fb-blit-unit:
    cc -I include src/test/fb_blit_unit/fb_blit_unit.c src/orch/fb_blit.c -o /tmp/fbb
    /tmp/fbb
```

- [ ] **Step 4: run → FAIL** (`just test-fb-blit-unit`).

- [ ] **Step 5: implement `src/orch/fb_blit.c`:**
```c
#include <orch/fb_blit.h>
#include <string.h>

void fb_blit_scale_fill(uint8_t *dst, int dw, int dh, int dstride,
                        const uint8_t *src, int sw, int sh) {
    if (dw<=0||dh<=0||sw<=0||sh<=0) return;
    int fx = dw / sw, fy = dh / sh;
    int f = fx < fy ? fx : fy;            /* largest integer factor that fits */
    if (f < 1) f = 1;
    int ow = sw * f, oh = sh * f;          /* on-screen image size */
    int ox = (dw - ow) / 2, oy = (dh - oh) / 2;  /* centering offset */
    /* black letterbox (clear whole dst). */
    for (int y=0; y<dh; ++y) memset(dst + (size_t)y*dstride, 0, (size_t)dw*4);
    for (int sy=0; sy<sh; ++sy) {
        const uint8_t *srow = src + (size_t)sy*sw*4;
        for (int ry=0; ry<f; ++ry) {
            int dy = oy + sy*f + ry;
            if ((unsigned)dy >= (unsigned)dh) continue;
            uint8_t *drow = dst + (size_t)dy*dstride + (size_t)ox*4;
            for (int sx=0; sx<sw; ++sx) {
                const uint8_t *sp = srow + (size_t)sx*4;
                for (int rx=0; rx<f; ++rx) {
                    int dx = sx*f + rx;
                    if ((unsigned)(ox+dx) >= (unsigned)dw) continue;
                    uint8_t *dp = drow + (size_t)dx*4;
                    dp[0]=sp[0]; dp[1]=sp[1]; dp[2]=sp[2]; dp[3]=0xFF;
                }
            }
        }
    }
}
```

- [ ] **Step 6: run → PASS** (`fb_blit_unit: ALL PASS`). Fix until green.

- [ ] **Step 7: commit:**
```bash
git add include/orch/fb_blit.h src/orch/fb_blit.c src/test/fb_blit_unit/fb_blit_unit.c justfile
git commit -m "feat(fb): pure integer-scale centered BGRX blit (host-tested)"
```

---

## Task 2: blit Doom frames to the gpu plane + boot-gate

**Files:** Modify `src/lucas/handlers_fb.c`, `src/orch/CMakeLists.txt`.

- [ ] **Step 1: In `src/lucas/handlers_fb.c`,** add includes near the top:
```c
#include <orch/virtio_gpu.h>
#include <orch/fb_blit.h>
```
In `lucas_fb_present`, AFTER the existing copy into `frame` and the `w`/`ht` dimension derivation (the code that sets `w` and `ht` from `n`), and BEFORE (or after) the PPM-dump block, add the live blit:
```c
    /* Live plane: if the virtio-gpu console is up, scale-fill this Doom frame
     * into the scanout and flush — Doom renders live in the QEMU window.
     * (The hash + PPM dump above stay for the headless doom-gate.) */
    if (w) {
        int gw, gh, gstride;
        uint8_t *gfb = gpu_fb(&gw, &gh, &gstride);
        if (gfb) {
            fb_blit_scale_fill(gfb, gw, gh, gstride, frame, w, ht);
            gpu_flush(0, 0, gw, gh);
        }
    }
```
(`frame`, `w`, `ht` are the existing locals: the copied client frame and its width/height. If their names differ, read the function and use the real names. `w` is 0 when the byte count matched neither 320×200 nor 640×400 — the guard skips the blit then.)

- [ ] **Step 2: CMake.** Add `fb_blit.c` to the orch sources in `src/orch/CMakeLists.txt` (mirror `console_fb.c`). NOTE: `handlers_fb.c` is in the lucas lib but calls `gpu_fb`/`gpu_flush`/`fb_blit_scale_fill` (orch lib) — they resolve at the final orch link (same pattern as the console tap in handlers_fs.c). Confirm the build links.

- [ ] **Step 3: build + host tests (NO boot):**
`just build` → clean. `just test-fb-blit-unit`, `just test-console-fb-unit`, `just test-virtio-modern-unit` → ALL PASS.

- [ ] **Step 4: commit:**
```bash
git add src/lucas/handlers_fb.c src/orch/CMakeLists.txt
git commit -m "feat(doom): blit /dev/fb0 frames to the virtio-gpu plane — live Doom in the window"
```

---

## Controller boot-gate (after Task 2)
Boot `-display none -vga none -device virtio-gpu-pci` with a monitor socket; wait for `[doom] frame=` in the serial (Doom is presenting); `screendump /tmp/doom.ppm` while frames are flowing; convert + verify it's a Doom frame (not the console text, not blank — a busy mid-tone image; sample shows varied color across the 1280×800). Send the PNG to the operator. Confirm headless `just run` + the doom-gate path are unchanged (the hash/PPM block still runs; doom-gate `tools/doom-gate.sh` logic — frame counts/PPM — intact, since the blit is additive and gpu-gated).

## Self-Review notes
- 640×400→2×, 320×200→4× both land exactly on 1280×800 (factor = min(dw/sw,dh/sh)); odd sizes letterbox.
- BGRX→BGRX direct copy (no conversion); alpha forced to 0xFF.
- gpu-gated: `gpu_fb()` NULL → no blit → headless + doom-gate unchanged.
- Per-frame full-screen flush (4 MB) at Doom's frame rate — acceptable under KVM (PR1/doomsdl precedent); a dirty-rect optimization is a follow-up.
- Doom owns the screen while running (overwrites the console) — intended (spec C3.4).
