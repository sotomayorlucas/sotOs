# Interactive Console — PR2: on-screen text console (serial mirror) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Render the orch serial stream (boot log + busybox shell) as text on the virtio-gpu framebuffer, so `just run-interactive` shows a live on-screen console.

**Architecture:** A new `src/orch/console_fb.c` owns an 8×8 bitmap-font text grid drawn into the PR1 virtio-gpu framebuffer (`gpu_fb()`/`gpu_flush()`). `serial_putc` (the single orch serial output point) is tapped to also feed `console_putc`. A minimal CSI parser swallows/colors the shell's ANSI escapes. Everything is gated on the framebuffer existing, so headless boots are unchanged.

**Tech Stack:** C, the PR1 virtio-gpu driver (`include/orch/virtio_gpu.h`), the vendored public-domain `font8x8_basic.h`.

**Scope note:** PR2 of M1 (spec `docs/superpowers/specs/2026-06-04-sotos-interactive-console-design.md`, Componente 3). Builds on PR1 (display-out, shipped on branch `interactive-console`). PR3 = /dev/fb0 Doom plane; PR4 = virtio-input keyboard.

**Already done by the controller:** `src/orch/console_font8x8.h` is vendored (public domain, dhepper/font8x8). Format: `char font8x8_basic[128][8]` — 128 ASCII glyphs, 8 bytes each (row-major, top→bottom); within a row byte, bit `i` (LSB-first) = pixel at column `i`. Verified: `'A'` (index 65) = `{0x0C,0x1E,0x33,0x33,0x3F,0x33,0x33,0x00}`.

**Reference reality:**
- `gpu_fb(int*w,int*h,int*stride)` returns the BGRX framebuffer (4 bytes/px, byte order B,G,R,X) or NULL if no gpu; `gpu_flush(x,y,w,h)` transfers+flushes a rect. (`include/orch/virtio_gpu.h`, `src/orch/virtio_gpu.c`.)
- `serial_putc(char c)` — `src/lucas/handlers_fs.c:72` → `seL4_DebugPutChar(c)`. THE single tap point for all orch serial output.
- gpu_init() is called in `src/orch/main.c` (the `bootstrapped` block) and currently paints a gradient test pattern on success — PR2 replaces that with `console_fb_init()`.
- Host unit-test convention: `cc -I include <test>.c <src>.c -o /tmp/x && /tmp/x`, justfile `test-*-unit` target.

---

## File Structure
- **Create** `include/orch/console_fb.h` — `console_fb_init()`, `console_fb_putc(char)`, `console_fb_active()`.
- **Create** `src/orch/console_fb.c` — font renderer + console state machine + CSI parser. Pure rendering split so it host-tests.
- **Create** `src/test/console_fb_unit/console_fb_unit.c` — host test: render into a malloc'd buffer, assert glyph + cursor + scroll pixels.
- **Modify** `src/lucas/handlers_fs.c:72` — tap `serial_putc` → `console_fb_putc`.
- **Modify** `src/orch/main.c` — replace the PR1 test-pattern with `console_fb_init()`.
- **Modify** `src/orch/CMakeLists.txt` — add `console_fb.c`.
- **Already vendored:** `src/orch/console_font8x8.h`.

---

## Task 1: console_fb renderer + state machine (+ host test)

**Files:**
- Create: `include/orch/console_fb.h`, `src/orch/console_fb.c`, `src/test/console_fb_unit/console_fb_unit.c`
- Modify: `justfile`

- [ ] **Step 1: Create `include/orch/console_fb.h`:**
```c
#ifndef ORCH_CONSOLE_FB_H
#define ORCH_CONSOLE_FB_H
/* On-screen text console over the virtio-gpu framebuffer. */
void console_fb_init(void);       /* clear screen, home cursor; no-op if no gpu */
void console_fb_putc(char c);     /* render one char; no-op if console inactive */
int  console_fb_active(void);     /* 1 if a framebuffer console is live */
#endif
```

- [ ] **Step 2: Write the failing host test `src/test/console_fb_unit/console_fb_unit.c`.** It points the renderer at a malloc'd fake framebuffer (via a test-only hook) and checks that a glyph lights the expected pixels and that `\n`+scroll move correctly.
```c
/* Host test for the pure console_fb renderer.
 *   cc -DCONSOLE_FB_HOST_TEST -I include src/test/console_fb_unit/console_fb_unit.c \
 *      src/orch/console_fb.c -o /tmp/cfb && /tmp/cfb
 * The seL4/gpu calls are #ifdef-guarded out; the test installs a fake fb. */
#include <orch/console_fb.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* test hook implemented in console_fb.c under CONSOLE_FB_HOST_TEST */
void console_fb_test_install(uint8_t *fb, int w, int h, int stride);

static int fails = 0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)

int main(void) {
    int W=64,H=32,stride=W*4;
    uint8_t *fb = calloc((size_t)stride*H,1);
    console_fb_test_install(fb, W, H, stride);
    console_fb_init();
    console_fb_putc('A');               /* glyph at cell (0,0), 8x8 */
    /* 'A' row0 = 0x0C = cols 2,3 set. pixel (col2,row0) must be foreground (non-zero). */
    uint8_t *p_on  = fb + 0*stride + 2*4;
    uint8_t *p_off = fb + 0*stride + 0*4;   /* col0 row0 = background */
    CHECK(p_on[0]||p_on[1]||p_on[2]);       /* foreground non-black */
    CHECK(!(p_off[0]||p_off[1]||p_off[2])); /* background black */
    /* cursor advanced to col 1: 'B' lands at x=8. */
    console_fb_putc('B');
    uint8_t *b_on = fb + 0*stride + (8+1)*4; /* 'B' col? just check some fg pixel in cell 1 */
    int any=0; for(int yy=0;yy<8;++yy) for(int xx=8;xx<16;++xx){uint8_t*q=fb+yy*stride+xx*4; if(q[0]||q[1]||q[2])any=1;}
    CHECK(any);
    (void)b_on;
    if (!fails) printf("console_fb_unit: ALL PASS\n");
    return fails?1:0;
}
```

- [ ] **Step 3: justfile target:**
```
# host unit test for the pure framebuffer text-console renderer.
test-console-fb-unit:
    cc -DCONSOLE_FB_HOST_TEST -I include src/test/console_fb_unit/console_fb_unit.c src/orch/console_fb.c -o /tmp/cfb
    /tmp/cfb
```

- [ ] **Step 4: Run → expect FAIL** (`just test-console-fb-unit`; no console_fb.c yet).

- [ ] **Step 5: Implement `src/orch/console_fb.c`.** The seL4/gpu calls are guarded so the host test links a fake fb. Re-entrancy guard prevents recursion if gpu_flush errors → printf → serial_putc → console_fb_putc.
```c
#include <orch/console_fb.h>
#include "console_font8x8.h"   /* char font8x8_basic[128][8] (public domain) */
#include <stdint.h>
#include <string.h>

#ifndef CONSOLE_FB_HOST_TEST
#include <orch/virtio_gpu.h>
#else
/* host test stubs */
static uint8_t *g_test_fb; static int g_test_w,g_test_h,g_test_stride;
uint8_t *gpu_fb(int*w,int*h,int*s){ if(w)*w=g_test_w; if(h)*h=g_test_h; if(s)*s=g_test_stride; return g_test_fb; }
void gpu_flush(int x,int y,int w,int h){ (void)x;(void)y;(void)w;(void)h; }
void console_fb_test_install(uint8_t*fb,int w,int h,int stride){ g_test_fb=fb; g_test_w=w; g_test_h=h; g_test_stride=stride; }
#endif

static uint8_t *g_fb; static int g_w, g_h, g_stride;
static int g_cols, g_rows, g_cx, g_cy;
static uint32_t g_fg = 0x00C0C0C0, g_bg = 0x00000000;  /* BGRX: light grey on black */
static int g_in;            /* re-entrancy guard */
/* CSI parser state */
static int g_esc;           /* 0 none, 1 saw ESC, 2 inside CSI */
static int g_params[8], g_nparam;

static void put_px(int x, int y, uint32_t bgrx) {
    if ((unsigned)x >= (unsigned)g_w || (unsigned)y >= (unsigned)g_h) return;
    uint8_t *p = g_fb + (size_t)y*g_stride + (size_t)x*4;
    p[0]=(uint8_t)bgrx; p[1]=(uint8_t)(bgrx>>8); p[2]=(uint8_t)(bgrx>>16); p[3]=0xFF;
}
static void draw_glyph(int cx, int cy, unsigned char c) {
    const char *g = (c < 128) ? font8x8_basic[c] : font8x8_basic[(int)'?'];
    for (int row=0; row<8; ++row)
        for (int col=0; col<8; ++col)
            put_px(cx*8+col, cy*8+row, ((g[row]>>col)&1) ? g_fg : g_bg);
}
static void clear_all(void) {
    for (int y=0;y<g_h;++y) for (int x=0;x<g_w;++x) put_px(x,y,g_bg);
}
static void scroll_up(void) {
    /* move rows [8..h) up by 8, clear the last text row. */
    memmove(g_fb, g_fb + (size_t)8*g_stride, (size_t)(g_h-8)*g_stride);
    for (int y=g_h-8; y<g_h; ++y) for (int x=0;x<g_w;++x) put_px(x,y,g_bg);
    gpu_flush(0,0,g_w,g_h);
}
static void newline(void) {
    g_cx = 0; g_cy++;
    if (g_cy >= g_rows) { scroll_up(); g_cy = g_rows-1; }
}

void console_fb_init(void) {
    int w,h,s; uint8_t *fb = gpu_fb(&w,&h,&s);
    if (!fb) { g_fb = 0; return; }
    g_fb=fb; g_w=w; g_h=h; g_stride=s;
    g_cols=w/8; g_rows=h/8; g_cx=0; g_cy=0; g_esc=0; g_nparam=0;
    g_fg=0x00C0C0C0; g_bg=0x00000000;
    clear_all();
    gpu_flush(0,0,w,h);
}
int console_fb_active(void){ return g_fb != 0; }

/* 16-colour ANSI → BGRX (indices 30-37 / 90-97 foreground). */
static uint32_t ansi_fg(int code) {
    static const uint32_t pal[8] = {0x000000,0x0000C0,0x00C000,0x00C0C0,
                                    0xC00000,0xC000C0,0xC0C000,0xC0C0C0};
    /* note: stored as 0xRRGGBB here; convert to BGRX below. */
    uint32_t rgb = pal[code & 7];
    uint8_t r=(rgb>>16)&0xFF,gg=(rgb>>8)&0xFF,b=rgb&0xFF;
    return ((uint32_t)b) | ((uint32_t)gg<<8) | ((uint32_t)r<<16);
}

void console_fb_putc(char ch) {
    if (!g_fb) return;
    if (g_in) {            /* recursion (gpu error → printf → serial_putc) */
#ifndef CONSOLE_FB_HOST_TEST
        return;
#endif
    }
    g_in = 1;
    unsigned char c = (unsigned char)ch;
    /* --- minimal CSI parser: ESC [ params... final --- */
    if (g_esc == 1) { g_esc = (c=='[') ? 2 : 0; if(g_esc==2){g_nparam=0;g_params[0]=0;} g_in=0; return; }
    if (g_esc == 2) {
        if (c>='0'&&c<='9') { g_params[g_nparam] = g_params[g_nparam]*10 + (c-'0'); g_in=0; return; }
        if (c==';') { if(g_nparam<7){g_nparam++;g_params[g_nparam]=0;} g_in=0; return; }
        /* final byte */
        if (c=='m') { for(int i=0;i<=g_nparam;++i){int p=g_params[i];
                        if(p==0)g_fg=0x00C0C0C0; else if(p>=30&&p<=37)g_fg=ansi_fg(p-30);
                        else if(p>=90&&p<=97)g_fg=ansi_fg(p-90);} }
        else if (c=='J') { clear_all(); g_cx=0; g_cy=0; gpu_flush(0,0,g_w,g_h); }
        else if (c=='H') { g_cy=g_params[0]?g_params[0]-1:0; g_cx=g_nparam>=1&&g_params[1]?g_params[1]-1:0;
                           if(g_cy>=g_rows)g_cy=g_rows-1; if(g_cx>=g_cols)g_cx=g_cols-1; }
        g_esc = 0; g_in=0; return;
    }
    switch (c) {
        case 0x1b: g_esc = 1; break;
        case '\n': newline(); gpu_flush(0,(g_cy>0?g_cy-1:0)*8,g_w,16); break;
        case '\r': g_cx = 0; break;
        case '\b': if (g_cx>0) g_cx--; break;
        case '\t': g_cx = (g_cx + 8) & ~7; if (g_cx>=g_cols){newline();} break;
        default:
            if (c >= 0x20 && c < 0x7f) {
                draw_glyph(g_cx, g_cy, c);
                gpu_flush(g_cx*8, g_cy*8, 8, 8);
                g_cx++;
                if (g_cx >= g_cols) newline();
            }
            break;
    }
    g_in = 0;
}
```
NOTE on the recursion guard in the host test: the `#ifndef CONSOLE_FB_HOST_TEST` around the early `return` lets the test call putc normally (g_in is reset each call there anyway since gpu_flush is a stub that can't recurse). In the real build, a re-entrant call (only possible via a gpu error printf) is dropped.

- [ ] **Step 6: Run host test → expect PASS** (`just test-console-fb-unit` → `console_fb_unit: ALL PASS`). Fix until green.

- [ ] **Step 7: Commit.**
```bash
git add include/orch/console_fb.h src/orch/console_fb.c src/orch/console_font8x8.h src/test/console_fb_unit/console_fb_unit.c justfile
git commit -m "feat(console): framebuffer text console — 8x8 font renderer + CSI parser (host-tested)"
```

---

## Task 2: tap serial_putc + wire into orch boot + boot-gate

**Files:**
- Modify: `src/lucas/handlers_fs.c` (tap), `src/orch/main.c` (init), `src/orch/CMakeLists.txt`

- [ ] **Step 1: Tap `serial_putc`.** In `src/lucas/handlers_fs.c`, add `#include <orch/console_fb.h>` near the top, and change `serial_putc` (line ~72):
```c
static void serial_putc(char c)
{
    seL4_DebugPutChar(c);
    console_fb_putc(c);      /* mirror to the on-screen console (no-op if headless) */
}
```
(If `serial_putc` has more body, keep it; just add the `console_fb_putc(c);` call after the existing `seL4_DebugPutChar(c);`.)

- [ ] **Step 2: Init the console in orch.** In `src/orch/main.c`, find the PR1 success block:
```c
    if (gpu_init() == 0) {
        int w,h,stride; uint8_t *fb = gpu_fb(&w,&h,&stride);
        for (int y=0;y<h;++y) for (int x=0;x<w;++x) { ... gradient ... }
        gpu_flush(0,0,w,h);
        printf("[orch] interactive display ONLINE · test pattern flushed %dx%d\n", w, h);
    } else {
        printf("[orch] headless (no virtio-gpu)\n");
    }
```
Replace the success-branch body (remove the gradient) with:
```c
    if (gpu_init() == 0) {
        console_fb_init();
        printf("[orch] interactive console ONLINE\n");   /* first line rendered on-screen */
    } else {
        printf("[orch] headless (no virtio-gpu)\n");
    }
```
Add `#include <orch/console_fb.h>` near the other includes. (The `printf` above now goes through serial_putc → console_fb_putc, so it is the first text drawn — a good smoke signal.)

- [ ] **Step 3: CMake.** Add `console_fb.c` to the orch sources in `src/orch/CMakeLists.txt` (mirror `virtio_gpu.c`).

- [ ] **Step 4: Build + host tests.**
Run: `just build` → clean. `just test-console-fb-unit` and `just test-virtio-modern-unit` → ALL PASS.
DO NOT run a boot — the controller runs the boot-gate.

- [ ] **Step 5: Commit.**
```bash
git add src/lucas/handlers_fs.c src/orch/main.c src/orch/CMakeLists.txt
git commit -m "feat(console): tap serial_putc → on-screen console; orch inits it after gpu_init"
```

---

## Controller boot-gate (after Task 2)
Boot `-display none -vga none -device virtio-gpu-pci` with a QEMU monitor socket; after boot, `screendump /tmp/con.ppm`; convert + confirm the screenshot shows TEXT (the boot/demo log + shell prompt), not blank/gradient (sample pixels: many non-uniform fg/bg cells; mean well below the gradient's 0.49, structured rows). Send the PNG to the operator. Also confirm `just run` (headless) still boots clean (`[orch] headless (no virtio-gpu)`), no regression.

## Self-Review notes
- Recursion guard (`g_in`) prevents the gpu-error→printf→serial_putc→console loop.
- `char` font index guarded (`c<128`); non-printable chars skipped; signed-char glyph access uses the unsigned `c`.
- Per-glyph flush (8×8) keeps transfers tiny; full-screen flush only on scroll/clear. (If boot-log render is too slow, a follow-up can batch per-line.)
- Headless: `gpu_fb()` NULL → `console_fb_init` sets g_fb=0 → `console_fb_putc` no-ops. Zero overhead, no regression.
