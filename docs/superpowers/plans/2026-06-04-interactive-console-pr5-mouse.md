# Interactive Console — PR5: virtio-tablet mouse → on-screen cursor — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`).

**Goal:** A mouse (QEMU `virtio-tablet-pci`, absolute pointer) moves a cursor on the on-screen sotOs console.

**Architecture:** A new `src/orch/virtio_mouse.c` drives a SECOND virtio-input device (the tablet is also device id 0x1052 — probed as `nth=1` after the keyboard) using the SAME modern-transport eventq RX-ring pattern as the keyboard. It parses `EV_ABS` (ABS_X/ABS_Y, range 0..32767) → screen coordinates and `EV_KEY` button events. A small cursor sprite is composited onto the virtio-gpu framebuffer (save-under / restore-on-move) and re-flushed. Polled from the same place the keyboard is polled. Gated on the device → headless unchanged. **OUT of scope (follow-up):** mouse→Doom mouse-look (needs the doom fixture rebuilt + a cross-vspace event ring, like keyboard→Doom).

**Tech Stack:** C, the PR1 modern virtio transport, the PR1 gpu framebuffer (`gpu_fb`/`gpu_flush`), virtio-tablet (EV_ABS).

**Scope:** PR5 of M1 (mouse half of Componente 5). Builds on PR1 (gpu) + PR2 (console) + PR4 (virtio-input machinery).

**Reference reality:**
- Transport: `virtio_modern_probe(0x1052, nth, &dev)` — keyboard is nth=0, tablet is nth=1. Then `negotiate`/`setup_queue(0=eventq)`/`driver_ok`. The eventq RX-ring pattern is in `src/orch/virtio_input.c` (copy it).
- `virtio_input_event { uint16_t type, code; uint32_t value; }`. EV_KEY=1, EV_ABS=3, EV_SYN=0. ABS_X=0, ABS_Y=1. BTN_LEFT=0x110. Tablet absolute range is 0..32767 (QEMU default); map to screen: `sx = abs_x * W / 32768`.
- `gpu_fb(int*w,int*h,int*stride)` (BGRX), `gpu_flush(x,y,w,h)`. Console renders text into the same fb (PR2).
- Keyboard is polled via `kbd_ready()`/`kbd_poll()` from `lucas_console_data_ready` (handlers_fs.c). Poll the mouse from the SAME spot (add `mouse_poll()` there).
- `kbd_init()` is called in `src/orch/main.c` after gpu_init; add `mouse_init()` right after.
- `justfile` `run-interactive` has `-device virtio-keyboard-pci`; add `-device virtio-tablet-pci`.

---

## File Structure
- **Create** `include/orch/virtio_mouse.h` — `mouse_init`, `mouse_poll`, `mouse_render`.
- **Create** `src/orch/virtio_mouse.c` — tablet driver + abs→screen + cursor compositing.
- **Create** `src/test/virtio_mouse_unit/virtio_mouse_unit.c` — host test for abs→screen mapping.
- **Modify** `src/lucas/handlers_fs.c` — poll the mouse alongside the keyboard.
- **Modify** `src/orch/main.c` — `mouse_init()` after kbd_init.
- **Modify** `src/orch/CMakeLists.txt`, `justfile`.

---

## Task 1: virtio-tablet driver + abs→screen (+ host test)

**Files:** Create `include/orch/virtio_mouse.h`, `src/orch/virtio_mouse.c`, `src/test/virtio_mouse_unit/virtio_mouse_unit.c`; modify `justfile`.

- [ ] **Step 1: `include/orch/virtio_mouse.h`:**
```c
#ifndef ORCH_VIRTIO_MOUSE_H
#define ORCH_VIRTIO_MOUSE_H
#include <stdint.h>
int  mouse_init(void);   /* probe virtio-tablet (2nd virtio-input) + eventq; -1 if none */
void mouse_poll(void);   /* drain events → update cursor x/y/buttons + redraw cursor */
/* pure, host-tested: map an absolute axis value (0..32767) to a screen pixel. */
int  mouse_abs_to_screen(uint32_t absval, int screen_dim);
#endif
```

- [ ] **Step 2: failing host test `src/test/virtio_mouse_unit/virtio_mouse_unit.c`:**
```c
/*  cc -DVIRTIO_MOUSE_HOST_TEST -I include src/test/virtio_mouse_unit/virtio_mouse_unit.c \
       src/orch/virtio_mouse.c -o /tmp/vmo && /tmp/vmo  */
#include <orch/virtio_mouse.h>
#include <stdio.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)
int main(void){
    CHECK(mouse_abs_to_screen(0, 1280) == 0);
    CHECK(mouse_abs_to_screen(32767, 1280) == 1279);   /* clamps to last px */
    CHECK(mouse_abs_to_screen(16384, 1280) == 640);    /* mid */
    CHECK(mouse_abs_to_screen(32767, 800) == 799);
    if(!fails) printf("virtio_mouse_unit: ALL PASS\n");
    return fails?1:0;
}
```

- [ ] **Step 3: justfile target:**
```
# host unit test for the pure tablet abs->screen mapping.
test-virtio-mouse-unit:
    cc -DVIRTIO_MOUSE_HOST_TEST -I include src/test/virtio_mouse_unit/virtio_mouse_unit.c src/orch/virtio_mouse.c -o /tmp/vmo
    /tmp/vmo
```

- [ ] **Step 4: run → FAIL.**

- [ ] **Step 5: implement `src/orch/virtio_mouse.c`.** Pure `mouse_abs_to_screen` always compiled; the seL4/transport + cursor code under `#ifndef VIRTIO_MOUSE_HOST_TEST`. Mirror `virtio_input.c`'s eventq RX ring exactly (probe nth=1, alloc event page, post qsz buffers, drain used, re-post). Maintain `g_mx,g_my` (screen coords) + `g_btn`. The cursor compositing:
```c
int mouse_abs_to_screen(uint32_t absval, int screen_dim){
    if (screen_dim <= 0) return 0;
    uint64_t v = (uint64_t)absval * (uint64_t)screen_dim / 32768u;
    if ((int)v >= screen_dim) v = screen_dim - 1;
    return (int)v;
}
```
For the cursor (under `#ifndef VIRTIO_MOUSE_HOST_TEST`): a CURSOR_W×CURSOR_H (e.g. 8×12) sprite. On each move: restore the saved pixels under the OLD position, save the pixels under the NEW position, draw the cursor (a simple filled triangle/arrow or a white box with black border) into `gpu_fb()`, then `gpu_flush` the union of old+new rects. Keep a `static uint8_t g_under[CURSOR_W*CURSOR_H*4]` save buffer + `g_have_under`. In `mouse_poll`: drain eventq; on EV_ABS code 0→abs_x, code 1→abs_y (store raw, map on SYN); EV_KEY BTN_LEFT→g_btn; on EV_SYN, if x/y changed, recompute g_mx/g_my via mouse_abs_to_screen and redraw the cursor. `mouse_init` mirrors `kbd_init` but `virtio_modern_probe(0x1052, 1, ...)` (the SECOND virtio-input). Host-build stubs: `int mouse_init(void){return -1;} void mouse_poll(void){}`.

- [ ] **Step 6: run host test → `virtio_mouse_unit: ALL PASS`.**

- [ ] **Step 7: commit:**
```bash
git add include/orch/virtio_mouse.h src/orch/virtio_mouse.c src/test/virtio_mouse_unit/virtio_mouse_unit.c justfile
git commit -m "feat(input): virtio-tablet mouse driver — eventq + abs->screen (host-tested)"
```

---

## Task 2: cursor compositing + poll + init + boot-gate

**Files:** Modify `src/lucas/handlers_fs.c`, `src/orch/main.c`, `src/orch/CMakeLists.txt`, `justfile`.

- [ ] **Step 1: Poll the mouse alongside the keyboard.** In `src/lucas/handlers_fs.c`, add `#include <orch/virtio_mouse.h>`. In `lucas_console_data_ready()` (right after the `kbd_ready()` line), add `mouse_poll();` so the tablet is drained on the same cadence (mouse_poll never blocks; it just updates the cursor). It must NOT change the return value (mouse motion isn't stdin-readable):
```c
int lucas_console_data_ready(void)
{
    if (kbd_ready()) return 1;
    mouse_poll();           /* drain + redraw the cursor; never gates stdin */
    ...existing UART code...
}
```

- [ ] **Step 2: Init the mouse.** In `src/orch/main.c`, add `#include <orch/virtio_mouse.h>` and, right after `if (kbd_init() == 0) printf("[orch] keyboard ONLINE\n");`:
```c
        if (mouse_init() == 0) printf("[orch] mouse ONLINE\n");
```

- [ ] **Step 3: CMake + justfile.** Add `virtio_mouse.c` to orch sources. Add `-device virtio-tablet-pci` to the `run-interactive` target (after `virtio-keyboard-pci`).

- [ ] **Step 4: build + host tests (NO boot):** `just build` clean; `just test-virtio-mouse-unit` + the other 4 `test-*-unit` ALL PASS.

- [ ] **Step 5: commit:**
```bash
git add src/lucas/handlers_fs.c src/orch/main.c src/orch/CMakeLists.txt justfile
git commit -m "feat(input): mouse cursor on the console — poll tablet + composite cursor"
```

---

## Controller boot-gate (after Task 2)
Boot `-display none -vga none -device virtio-gpu-pci -device virtio-tablet-pci,id=vtab` + QMP. After the console is up, move the pointer via QMP `input-send-event` abs events:
`{"type":"abs","data":{"axis":"x","value":16384}}` + `{"type":"abs","data":{"axis":"y","value":8000}}` (then a SYN is auto-sent). `screendump` → confirm a cursor sprite is drawn at the mapped screen position (sample pixels around (W*16384/32768, H*8000/32768) are the cursor color, distinct from the surrounding console). Confirm `[orch] mouse ONLINE`. Headless `just run` unchanged.

## Self-Review notes
- Tablet = 2nd virtio-input (probe nth=1); reuses the keyboard's eventq RX-ring verbatim.
- Cursor compositing saves/restores the pixels under it so console text isn't corrupted by cursor motion.
- mouse_poll on the keyboard's cadence (console_data_ready) — fine for human pointer motion; never gates stdin readability.
- Headless-safe: mouse_init -1 → mouse_poll no-ops.
- OUT of scope: mouse→Doom mouse-look (doom fixture rebuild + event ring).
