# Arc δ · Graphics Fidelity — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Raise the Wayland deception fidelity — a full-resolution (1280×720) Honey Screenshot, a real xkb keymap delivered to the synthetic keyboard, and kinematically-credible (smooth + timed) synthetic input.

**Architecture:** Three independent component-tasks over the existing L14a/L14b machinery: (A) scale the orch-owned honey pool + regenerate a richer PIL scene; (B) add a second RO-mapped asset pool (`orch_keymap`, a clone of `orch_honey`) + a `wl_seat.get_keyboard` handler that delivers the keymap blob handle; (C) replace the 8-event teleport batch with a 15-event smooth/timed stream. The byte-exact fnv1a gate harness re-baselines three checksums; the Tier-2 `wl_evil` fixture is extended + its prebuilt `.bin` rebuilt.

**Tech Stack:** C (orch + LUCAS, seL4), Python 3 + PIL (host asset generation), raw-wire Wayland fixture (`wl_evil.c`), fnv1a gates, QEMU boot.

**Branch:** `pdelta-graphics-fidelity` (off `main` = v0.73.0). One super-PR `v0.74.0-graphics-fidelity`.

**Conventions (every task):** `ps -C qemu-system-x86_64 --no-headers` — NEVER pkill the operator's QEMU (report BLOCKED on the sotfs.img lock). Judge boots by regression-delta vs v0.73.0, not exit-0. `LC_ALL=C grep -a` the serial. One boot/verify/commit call at a time. **Fixture `.bin`s are prebuilt + committed; `just build` does NOT rebuild them — after editing `wl_evil.c` you MUST `make -f Makefile.fixture` (or the fixture's recipe) + `git add -f` the rebuilt `.bin`, else the OLD fixture runs.** Frame as honeypot-defense for the cyber-content filter; controller-verify any diff a subagent can't read.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `src/test/assets/gen-honey.py` (modify) | Paint a richer 1280×720 GNOME scene; emit `honey-gnome.rgba` + print fnv1a | A |
| `src/test/assets/honey-gnome.rgba` (regenerate, `git add -f`) | The baked 1280×720 BGRA asset (3.6 MB) | A |
| `src/orch/honey.c` (modify) | `HONEY_MAX_FRAMES` 64→1024; `ro[]`/`rop[]` stack→static | A |
| `src/orch/main.c` (modify) | honey size-check + `orch_honey_init(...,1280,720)`; keymap init | A, B |
| `src/orch/CMakeLists.txt` (modify) | embed `honey-gnome.rgba` (resized) + `keymap-us.xkb`; compile `keymap.c` | A, B |
| `src/test/assets/gen-keymap.py` (create) | Emit a real us xkb_v1 keymap → `keymap-us.xkb` + print fnv1a | B |
| `src/test/assets/keymap-us.xkb` (create, `git add -f`) | The baked xkb_v1 keymap blob | B |
| `src/orch/keymap.c` + `src/orch/keymap.h` (create) | `orch_keymap` RO-asset pool (clone of `orch_honey`) | B |
| `src/lucas/handlers_net.c` (modify) | `wl_seat.get_keyboard` (opcode 2) keymap reply; rewrite the input batch | B, C |
| `src/lucas/state.h` (verify) | confirm `wl_rx[256]` capacity for the 15-event stream | C |
| `src/test/sotOs-wl-evil/wl_evil.c` (modify) + `wl_evil.bin` (rebuild, `git add -f`) | read full-res honey + get_keyboard/keymap + 4-word event stream | D |
| `justfile` (verify) | the graphics boot recipe used for the gate | D |

---

## Task A: Full-resolution Honey Screenshot (256×192 → 1280×720)

**Files:**
- Modify: `src/test/assets/gen-honey.py`, `src/orch/honey.c`, `src/orch/main.c`, `src/orch/CMakeLists.txt`
- Regenerate: `src/test/assets/honey-gnome.rgba`

- [ ] **Step 1: Confirm PIL is available on the host**

Run: `python3 -c "import PIL; print(PIL.__version__)"`
Expected: a version string. If `ModuleNotFoundError`, install (`pip install --user Pillow`) or run gen-honey.py inside a `python:3-slim` + Pillow podman container. Do NOT proceed without PIL — the asset must be regenerated.

- [ ] **Step 2: Rewrite `gen-honey.py` for a richer 1280×720 scene**

Replace the whole file with (keeps the BGRA packing + fnv1a print; scales the scene):
```python
#!/usr/bin/env python3
"""Generate the L14a Honey Screenshot asset: a GNOME Shell + Files (Nautilus)
corporate-desktop scene, 1280x720, raw BGRA (== wl_shm XRGB8888 LE: a u32
0xFFrrggbb on LE is bytes [B,G,R,X]). Reproducible from PIL alone (no browser).
Run on the host:  python3 gen-honey.py  ->  honey-gnome.rgba  (commit: git add -f).
"""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 1280, 720

# subtle desktop wallpaper gradient (top darker -> bottom slightly blue-grey)
im = Image.new("RGBA", (W, H), (32, 34, 38, 255))
px = im.load()
for y in range(H):
    t = y / H
    r = int(30 + 14 * t); g = int(33 + 16 * t); b = int(40 + 26 * t)
    for x in range(0, W, 1):
        px[x, y] = (r, g, b, 255)
d = ImageDraw.Draw(im)

def font(sz):
    for p in ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"):
        if os.path.exists(p):
            return ImageFont.truetype(p, sz)
    return ImageFont.load_default()

f_bar, f_title, f_item, f_small = font(15), font(15), font(16), font(13)

# --- GNOME top bar (black, 28px) ---
d.rectangle([0, 0, W, 28], fill=(0, 0, 0, 255))
d.text((14, 6), "Activities", font=f_bar, fill=(225, 225, 225, 255))
d.text((W // 2 - 52, 6), "Tue 08:47", font=f_bar, fill=(245, 245, 245, 255))
d.text((W - 120, 6), "EN  ●  ▰  ▾", font=f_bar, fill=(205, 205, 205, 255))

# --- Nautilus (Files) window, centred CSD ---
wx, wy, ww, wh = 180, 90, 920, 520
d.rounded_rectangle([wx, wy, wx + ww, wy + wh], radius=12, fill=(43, 43, 43, 255))
# header bar
d.rounded_rectangle([wx, wy, wx + ww, wy + 44], radius=12, fill=(53, 53, 53, 255))
d.rectangle([wx, wy + 22, wx + ww, wy + 44], fill=(53, 53, 53, 255))
d.text((wx + 16, wy + 13), "◀  ▶", font=f_title, fill=(200, 200, 200, 255))
d.text((wx + ww // 2 - 92, wy + 13), "CORP-FS01 — File Manager", font=f_title, fill=(235, 235, 235, 255))
d.text((wx + ww - 78, wy + 13), "–  □  ✕", font=f_title, fill=(200, 200, 200, 255))
# sidebar
d.rectangle([wx, wy + 44, wx + 180, wy + wh], fill=(48, 48, 48, 255))
for i, name in enumerate(["⭐ Starred", "\U0001F553 Recent", "\U0001F3E0 Home",
                          "\U0001F4C4 Documents", "⬇ Downloads", "\U0001F5A5 CORP-FS01"]):
    d.text((wx + 14, wy + 60 + i * 30), name, font=f_small, fill=(210, 210, 210, 255))
# bait file grid (3 cols x 3 rows) in the content area
baits = ["\U0001F4C1 HR_Confidential", "\U0001F4C1 Payroll_2026", "\U0001F4C1 Contracts",
         "\U0001F511 vpn_credentials.txt", "\U0001F511 aws_keys.csv", "\U0001F4C4 passwords.kdbx",
         "\U0001F4C1 M&A_DueDiligence", "\U0001F4CA Q4_Financials.xlsx", "\U0001F510 root_backup.gpg"]
cx0, cy0 = wx + 200, wy + 60
for i, name in enumerate(baits):
    col, row = i % 3, i // 3
    bx, by = cx0 + col * 230, cy0 + row * 150
    d.rounded_rectangle([bx, by, bx + 210, by + 130], radius=8, fill=(60, 60, 60, 255))
    d.text((bx + 78, by + 40), "\U0001F4C1" if "\U0001F4C1" in name else "\U0001F511",
           font=font(40), fill=(180, 190, 210, 255))
    d.text((bx + 12, by + 100), name.split(" ", 1)[1], font=f_small, fill=(225, 225, 225, 255))

# --- GNOME dash (bottom, translucent pill) ---
dw = 320
d.rounded_rectangle([W // 2 - dw // 2, H - 64, W // 2 + dw // 2, H - 12], radius=16, fill=(0, 0, 0, 150))
d.text((W // 2 - dw // 2 + 24, H - 54), "\U0001F98A   \U0001F4C1   \U0001F4E7   \U0001F5A5   ⚙",
       font=font(28), fill=(235, 235, 235, 255))

# --- mouse cursor (white arrow) so the scene reads as live ---
cxp, cyp = 760, 430
d.polygon([(cxp, cyp), (cxp, cyp + 18), (cxp + 5, cyp + 13), (cxp + 9, cyp + 21),
           (cxp + 12, cyp + 19), (cxp + 8, cyp + 11), (cxp + 14, cyp + 11)],
          fill=(255, 255, 255, 255), outline=(0, 0, 0, 255))

# --- pack BGRA (B,G,R,X) == XRGB8888 LE ---
b = bytearray()
for r, g, bl, a in im.getdata():
    b += bytes((bl, g, r, 0xFF))
assert len(b) == W * H * 4, len(b)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honey-gnome.rgba")
open(out, "wb").write(bytes(b))

h = 2166136261
for byte in b:
    h ^= byte; h = (h * 16777619) & 0xFFFFFFFF
print("wrote %s (%d bytes) %dx%d fnv1a=0x%08x" % (out, len(b), W, H, h))
```

- [ ] **Step 3: Regenerate the asset + record the new fnv1a**

Run: `cd src/test/assets && python3 gen-honey.py`
Expected: `wrote .../honey-gnome.rgba (3686400 bytes) 1280x720 fnv1a=0x<HONEY>`. **Record `0x<HONEY>`** — it is the Component-1 gate value. Confirm the file is 3,686,400 bytes (`1280*720*4`).

- [ ] **Step 4: Scale the honey pool in `src/orch/honey.c`**

Change `#define HONEY_MAX_FRAMES 64` → `#define HONEY_MAX_FRAMES 1024` (covers 900 frames; `g_honey.frames[1024]` ≈ 24 KiB BSS, fine).

In `orch_honey_map_view`, the per-view cap arrays are on the **stack** (honey.c:75):
```c
    seL4_CPtr ro[HONEY_MAX_FRAMES]; cspacepath_t rop[HONEY_MAX_FRAMES]; size_t made = 0;
```
At 1024 frames that is ~120 KiB of stack (8·1024 + 56·1024) deep in the `seL4_Recv`→capture-handler
path → **stack fault on the first capture** (5-critic B4, high). Make them `static`:
```c
    /* β·static: orch_main is single-threaded — one map_view completes before the next begins,
     * so a shared static view-buffer is safe and avoids a ~120 KiB stack frame at full-res. */
    static seL4_CPtr ro[HONEY_MAX_FRAMES]; static cspacepath_t rop[HONEY_MAX_FRAMES]; size_t made = 0;
```
(The new `keymap.c` map_view in Task B uses the identical `static` pattern + comment.)

- [ ] **Step 5: Update the size-check + dims in `src/orch/main.c` (BOTH lines, in lockstep — 5-critic B1)**

The honey bootstrap is at **src/orch/main.c:923-924** (verified):
```c
923  if (hbytes && hlen == 256ul*192ul*4ul)
924      orch_honey_init((const uint8_t*)hbytes, (uint32_t)hlen, 256, 192);
```
Change **BOTH** lines in lockstep with `gen-honey.py`'s `W,H`:
```c
     if (hbytes && hlen == 1280ul*720ul*4ul)   /* W*H*4 — MUST equal gen-honey.py W,H */
         orch_honey_init((const uint8_t*)hbytes, (uint32_t)hlen, 1280, 720);
```
**LOCKSTEP INVARIANT:** the size-check `W*H*4`, the `orch_honey_init(...,W,H)` dims, and `gen-honey.py`'s
`W,H` must all be the same resolution. If the cold-boot checkpoint forces the single fallback (1024×768),
change ALL THREE to 1024/768 together — a mismatch makes the asset rejected at boot OR mis-strided (the
fixture would read `h*(wrong_w*4)` ≠ orch's `len` → HONEY gate false-red).

- [ ] **Step 6: Confirm the CPIO embed picks up the resized asset**

`src/orch/CMakeLists.txt` already embeds `honey-gnome.rgba` (the path/glob is unchanged — only the file's bytes grew). No CMake edit needed for Component 1 unless the asset is listed by size. Verify: `grep -n honey-gnome src/orch/CMakeLists.txt` — the dependency line exists; the rebuilt 3.6 MB file will be re-embedded by `just build`.

- [ ] **Step 7: Build**

Run: `just build`
Expected: exit 0; the larger asset is embedded in the CPIO. (Image grows ~3.5 MB — expected.)

- [ ] **Step 8: Commit (code + regenerated asset)**

```bash
git add src/test/assets/gen-honey.py src/orch/honey.c src/orch/main.c
git add -f src/test/assets/honey-gnome.rgba
git commit -m "feat(pdelta): full-res 1280x720 Honey Screenshot (richer GNOME scene)

HONEY_MAX_FRAMES 64->1024; per-view cap arrays stack->static (avoid ~40KiB
stack at full-res). gen-honey.py paints a 1280x720 GNOME/Files scene with
wallpaper, sidebar, 9 bait files, dash, cursor. Asset regenerated.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

> **CONTROLLER CHECKPOINT after Task A (boot-test Component 1 ALONE — de-risk the resolution before B/C):**
> ```bash
> cd /home/lkz/sotOs
> ps -C qemu-system-x86_64 --no-headers && { echo BLOCKED; exit 1; } || true
> just run-honeypot-pcap 200 /tmp/pdelta-a.log >/dev/null 2>&1 &
> for i in $(seq 1 100); do LC_ALL=C grep -aqiE "\[honey\] init|honey.*frames|POWEROFF|ESTABLISHED" /tmp/pdelta-a.log 2>/dev/null && break; sleep 1; done
> wait 2>/dev/null
> LC_ALL=C grep -aE "\[honey\] init|alloc_frame .* failed|self-map .* failed" /tmp/pdelta-a.log | head
> ```
> Expected: `[honey] init 1280x720 900 frames fnv1a=0x<HONEY>` (matching Step 3), no alloc/self-map
> failure, no root abort. This cold boot is the **empirical answer** to the untyped-delegation /
> boot-time unknowns (which are doc claims, not runtime checks — 5-critic) — run it BEFORE any
> keymap/input work. **If the honey init FAILS or the boot hangs**, switch to the SINGLE fallback
> **1024×768** (3,145,728 B, 768 frames): re-pin `gen-honey.py W,H` AND the orch/main.c size-check AND
> the init dims all to `1024,768` (the lockstep invariant), regenerate, rebuild, re-run this step.
> Do NOT build a multi-rung auto-downgrade ladder (no such code path exists; it is out of scope).
> Record the chosen W×H + its `[honey] init`-logged fnv1a for the final gate.

---

## Task B: xkb keymap delivery (a real `wl_keyboard.keymap`)

**Files:**
- Create: `src/test/assets/gen-keymap.py`, `src/test/assets/keymap-us.xkb`, `src/orch/keymap.c`, `src/orch/keymap.h`
- Modify: `src/orch/main.c` (keymap init), `src/orch/CMakeLists.txt` (embed blob + compile keymap.c), `src/lucas/handlers_net.c` (get_keyboard handler)

- [ ] **Step 1: Create `src/test/assets/gen-keymap.py` (a real us xkb_v1 keymap)**

```python
#!/usr/bin/env python3
"""Emit a real us-layout xkb_v1 keymap blob -> keymap-us.xkb (commit: git add -f).
Tries the host's libxkbcommon (xkbcli) for a genuine resolved keymap; falls back
to a representative xkb_v1 text if unavailable. Prints fnv1a (the gate value).
"""
import os, subprocess
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keymap-us.xkb")
blob = None
try:
    r = subprocess.run(["xkbcli", "compile-keymap", "--layout", "us"],
                       capture_output=True, timeout=20)
    if r.returncode == 0 and len(r.stdout) > 1024:
        blob = r.stdout
except Exception:
    pass
if blob is None:
    # Representative xkb_v1 keymap (us). NUL-terminated, mmap-able; a real client
    # feeds this to xkb_keymap_new_from_string(XKB_KEYMAP_FORMAT_TEXT_V1).
    text = (
        'xkb_keymap {\n'
        '  xkb_keycodes "evdev+aliases(qwerty)" {\n'
        '    minimum = 8; maximum = 255;\n'
        + ''.join('    <K%02d> = %d;\n' % (i, i + 8) for i in range(0, 64)) +
        '  };\n'
        '  xkb_types "complete" { virtual_modifiers NumLock,Alt,LevelThree; };\n'
        '  xkb_compatibility "complete" { virtual_modifiers NumLock,Alt; };\n'
        '  xkb_symbols "pc+us+inet(evdev)" {\n'
        '    name[group1]="English (US)";\n'
        '    key <K01> { [ Escape ] };\n'
        + ''.join('    key <K%02d> { [ %s, %s ] };\n'
                  % (i + 10, c, c.upper()) for i, c in enumerate("1234567890qwertyuiopasdfghjklzxcvbnm")) +
        '    key <K60> { [ space ] };\n'
        '    key <K61> { [ Return ] };\n'
        '    modifier_map Shift { <K50> };\n'
        '  };\n'
        '};\n'
    )
    blob = text.encode() + b"\x00"
open(out, "wb").write(blob)
h = 2166136261
for byte in blob:
    h ^= byte; h = (h * 16777619) & 0xFFFFFFFF
print("wrote %s (%d bytes) fnv1a=0x%08x" % (out, len(blob), h))
```

- [ ] **Step 2: Generate the keymap blob + record its fnv1a + size**

Run: `cd src/test/assets && python3 gen-keymap.py`
Expected: `wrote .../keymap-us.xkb (<SIZE> bytes) fnv1a=0x<KMHASH>`. **Record `<SIZE>` and `0x<KMHASH>`** (the Component-2 gate value; size is ≤ ~64 KiB → ≤16 frames).

- [ ] **Step 3: Create `src/orch/keymap.h`**

```c
/* sotOs · orch · Wayland L14b xkb keymap pool. Mirrors orch_honey: orch owns a
 * baked xkb_v1 keymap blob and maps it READ-ONLY into a Tier-2 client so the
 * synthetic wl_keyboard can deliver a real keymap. */
#ifndef ORCH_KEYMAP_H
#define ORCH_KEYMAP_H
#include <stdint.h>
#include <sel4utils/vspace.h>
int       orch_keymap_init(const uint8_t *blob, uint32_t len);
uintptr_t orch_keymap_map_view(vspace_t *cv, uintptr_t base, uint32_t *size);
uint32_t  orch_keymap_checksum(void);
int       orch_keymap_ready(void);
uint32_t  orch_keymap_size(void);
#endif
```

- [ ] **Step 4: Create `src/orch/keymap.c` (clone of honey.c, smaller cap, static arrays)**

```c
/* sotOs · orch · Wayland L14b xkb keymap pool — see keymap.h. A near-clone of
 * honey.c (same self-map + per-view RO-copy idiom), for the keymap blob. */
#include "keymap.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>
#include <sel4utils/process.h>   /* SEL4UTILS_PD_SLOT */

extern vka_t *orch_vka(void);
#define PAGE_4K 4096u
#define KEYMAP_MAX_FRAMES 32                  /* 128 KiB cap, ample for a us keymap */
#define KEYMAP_ORCH_VIEW_BASE 0x3100000000UL  /* clear of honey's 0x3000000000 */

static struct { int used; size_t nframes; uint32_t size, csum; uintptr_t orch_va;
                vka_object_t frames[KEYMAP_MAX_FRAMES]; } g_km;

static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}

int orch_keymap_init(const uint8_t *blob, uint32_t len)
{
    if (g_km.used) return 0;
    size_t nframes = (len + PAGE_4K - 1) / PAGE_4K;
    if (nframes > KEYMAP_MAX_FRAMES) { printf("[keymap] %u B too big\n", len); return -1; }
    vka_t *vka = orch_vka();
    for (size_t i = 0; i < nframes; ++i)
        if (vka_alloc_frame(vka, seL4_PageBits, &g_km.frames[i])) {
            printf("[keymap] alloc_frame %zu failed\n", i);
            for (size_t j=0;j<i;++j) vka_free_object(vka,&g_km.frames[j]); return -1;
        }
    uintptr_t base = KEYMAP_ORCH_VIEW_BASE;
    for (size_t i = 0; i < nframes; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int npaging = VSPACE_MAP_PAGING_OBJECTS;
        if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, g_km.frames[i].cptr,
                               (void *)(base + i*PAGE_4K), seL4_AllRights, 1, paging, &npaging)) {
            printf("[keymap] orch self-map frame %zu failed\n", i);
            for (size_t j=0;j<nframes;++j) vka_free_object(vka,&g_km.frames[j]); return -1;
        }
    }
    memcpy((void *)base, blob, len);
    g_km.used=1; g_km.nframes=nframes; g_km.size=len; g_km.orch_va=base;
    g_km.csum = fnv1a((const uint8_t*)base, len);
    printf("[keymap] init %u B %u frames fnv1a=0x%08x\n", len, (unsigned)nframes, g_km.csum);
    return 0;
}

uintptr_t orch_keymap_map_view(vspace_t *cv, uintptr_t base, uint32_t *size)
{
    if (!g_km.used || !cv) return 0;
    vka_t *vka = orch_vka();
    static seL4_CPtr ro[KEYMAP_MAX_FRAMES]; static cspacepath_t rop[KEYMAP_MAX_FRAMES]; size_t made = 0;
    for (size_t i=0;i<g_km.nframes;++i) {
        cspacepath_t src; vka_cspace_make_path(vka, g_km.frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka,&rop[i]) || vka_cnode_copy(&rop[i],&src,seL4_CanRead)) {
            printf("[keymap] view copy %zu failed\n", i);
            for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); }
            return 0;
        }
        ro[i]=rop[i].capPtr; made++;
    }
    reservation_t r = vspace_reserve_range_at(cv,(void*)base,g_km.nframes*PAGE_4K,seL4_CanRead,1);
    if (!r.res) { printf("[keymap] client reserve @0x%lx failed\n", base);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (vspace_map_pages_at_vaddr(cv, ro, NULL, (void*)base, g_km.nframes, seL4_PageBits, r)) {
        printf("[keymap] client map @0x%lx failed\n", base);
        vspace_unmap_pages(cv, (void*)base, g_km.nframes, seL4_PageBits, NULL);
        vspace_free_reservation(cv, r);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (size) *size = g_km.size;
    printf("[keymap] view mapped @0x%lx (%zu frames RO)\n", base, g_km.nframes);
    return base;
}
uint32_t orch_keymap_checksum(void){ return g_km.csum; }
int      orch_keymap_ready(void){ return g_km.used; }
uint32_t orch_keymap_size(void){ return g_km.size; }
```

- [ ] **Step 5: Embed the blob + compile keymap.c in `src/orch/CMakeLists.txt`**

Mirror the `honey-gnome.rgba` lines for `keymap-us.xkb` (the CPIO `ORCH_CHILD_BINS`/embed list + the MakeCPIO depends), and add `keymap.c` to the orch executable sources next to `honey.c`. Use the exact same idiom the honey asset/source uses (grep `honey` in the file and replicate each occurrence for keymap).

- [ ] **Step 6: Init the keymap pool at boot in `src/orch/main.c`**

Right after the `orch_honey_init(...)` call, add (mirror the honey cpio_get_file + init):
```c
    { unsigned long kmlen = 0;
      const void *kmbytes = cpio_get_file(_cpio_archive, "keymap-us.xkb", &kmlen);
      if (kmbytes && kmlen > 0) {
          extern int orch_keymap_init(const uint8_t *, uint32_t);
          orch_keymap_init((const uint8_t *)kmbytes, (uint32_t)kmlen);
      } else {
          printf("[keymap] asset missing — keyboard keymap disabled\n");
      }
    }
```
(Use the file's actual `cpio_get_file` signature/`_cpio_archive` name — match the honey call exactly. Add `#include "keymap.h"` near the honey include.)

- [ ] **Step 7: Add the `wl_seat.get_keyboard` handler in `src/lucas/handlers_net.c`**

Near the top where `LUCAS_HONEY_VIEW_BASE` is defined (≈line 94), add:
```c
#define LUCAS_KEYMAP_VIEW_BASE 0x220000000UL   /* clear of honey 0x210000000 */
```
In the wl_seat branch region, ADD a new `else if` BEFORE the existing poll (opcode 1) branch — recognize get_keyboard as **opcode 2** on the bound wl_seat object:
```c
        /* L14b · wl_seat.get_keyboard (opcode 2): deliver a real xkb keymap. Map
         * the orch keymap blob RO into the client + reply [vaddr_lo, vaddr_hi,
         * size, format=1 (XKB_V1)] so the synthetic keyboard is protocol-correct. */
        else if (st->tier >= 2
                 && st->fds[fd].wl_seat_obj_id != 0
                 && obj == st->fds[fd].wl_seat_obj_id
                 && opcode == 2 && orch_keymap_ready()) {
            uint32_t ksize = 0;
            uintptr_t kva = orch_keymap_map_view(&st->client_vspace_abs, LUCAS_KEYMAP_VIEW_BASE, &ksize);
            if (kva) {
                uint32_t reply[4] = { (uint32_t)kva, (uint32_t)(kva >> 32), ksize, 1 /* XKB_V1 */ };
                memcpy(st->fds[fd].wl_rx, reply, sizeof reply);
                st->fds[fd].wl_rx_len = sizeof reply; st->fds[fd].wl_rx_cursor = 0;
                printf("[l14b-keymap] pid=%u -> keymap @0x%lx %u B\n",
                       st->fake_pid, (unsigned long)kva, ksize);
                return (int64_t)len;
            }
        }
```
Add `#include "keymap.h"` (or the right relative path) + `extern` decls if honey uses them; match how `orch_honey_ready`/`orch_honey_map_view` are declared/visible in this file (grep `orch_honey_ready` and mirror).

- [ ] **Step 8: Build**

Run: `just build`
Expected: exit 0, no warnings on keymap.c. (No boot here — the controller boots in Task E.)

- [ ] **Step 9: Commit**

```bash
git add src/test/assets/gen-keymap.py src/orch/keymap.c src/orch/keymap.h src/orch/main.c src/orch/CMakeLists.txt src/lucas/handlers_net.c
git add -f src/test/assets/keymap-us.xkb
git commit -m "feat(pdelta): xkb keymap delivery — orch_keymap pool + wl_seat.get_keyboard

A real us xkb_v1 keymap blob, RO-mapped honey-style into the Tier-2 client; the
synthetic wl_keyboard now answers get_keyboard with a keymap handle (vaddr+size+
format=XKB_V1), making the keyboard protocol-correct.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: Input realism (smooth motion + timing jitter)

**Files:**
- Modify: `src/lucas/handlers_net.c` (the wl_seat poll batch ≈780-795)
- Verify: `src/lucas/state.h` (`wl_rx[256]` capacity)

- [ ] **Step 1: Confirm `wl_rx` capacity for the new stream**

Run: `grep -n 'wl_rx' src/lucas/state.h`
Expected: `uint8_t wl_rx[256];` (or similar). The new stream is `count(1 u32) + 15 events × 4 u32 = 1 + 60 = 61 u32 = 244 bytes ≤ 256`. CONFIRM 15 events × 16 bytes + 4 ≤ the buffer. If `wl_rx` is smaller than 256, reduce the event count to fit (`N` such that `4 + N*16 ≤ buf`), or enlarge the buffer (note the per-fd BSS cost = `bufsize × LUCAS_MAX_FDS`).

- [ ] **Step 2: Replace the input batch with a smooth/timed 15-event stream**

In `src/lucas/handlers_net.c`, the wl_seat poll (opcode 1) branch (≈780-795), replace the `EV[8][3]` batch + injection with a 4-word-per-event stream `{type, arg0, arg1, ts_ms}`. type 1 = pointer motion (arg0=x, arg1=y in **wl_fixed 24.8**, i.e. pixels<<8); type 2 = key (arg0=keycode, arg1=state). Smooth lerp from (700,420) to (760,450) over 11 steps, then a 4-key sequence, each with a non-uniform (jittered) timestamp:
```c
            /* L14b · realistic synthetic input: smooth wl_fixed pointer motion +
             * timed key sequence. Record = {type,a,b,ts_ms}. type1=motion (a,b are
             * wl_fixed 24.8 = px<<8), type2=key (a=keycode,b=state). Deterministic
             * (hand-authored jitter) so the fnv1a gate is reproducible. */
            #define WLFX(px) ((uint32_t)((px) << 8))
            static const uint32_t EV[15][4] = {
                /* 11 smooth pointer steps (700,420)->(760,450), jittered timing */
                {1, WLFX(700), WLFX(420),   0},
                {1, WLFX(706), WLFX(423),  14},
                {1, WLFX(713), WLFX(426),  27},
                {1, WLFX(719), WLFX(429),  39},
                {1, WLFX(726), WLFX(432),  54},
                {1, WLFX(732), WLFX(435),  66},
                {1, WLFX(739), WLFX(438),  81},
                {1, WLFX(745), WLFX(441),  93},
                {1, WLFX(752), WLFX(444), 108},
                {1, WLFX(758), WLFX(447), 121},
                {1, WLFX(760), WLFX(450), 133},
                /* key sequence: 'l' down/up, Enter down/up — real evdev keycodes */
                {2, 38, 1, 360},   /* KEY_L  press   (evdev 38) */
                {2, 38, 0, 432},   /* KEY_L  release */
                {2, 28, 1, 690},   /* KEY_ENTER press (evdev 28) */
                {2, 28, 0, 754},   /* KEY_ENTER release */
            };
            uint32_t batch[1 + 15*4];
            /* S2 buffer guard — use sizeof on the actual member (no type-name guess; sizeof is
             * compile-time even on a runtime ptr). 244 <= 256. */
            _Static_assert(sizeof(uint32_t) * (1 + 15*4) <= sizeof st->fds[fd].wl_rx,
                           "wl_rx too small for the 15-event input batch");
            batch[0] = 15;
            for (int e = 0; e < 15; ++e)
                for (int w = 0; w < 4; ++w) batch[1 + e*4 + w] = EV[e][w];
            memcpy(st->fds[fd].wl_rx, batch, sizeof batch);   /* 244 bytes <= wl_rx[256] */
            st->fds[fd].wl_rx_len = sizeof batch; st->fds[fd].wl_rx_cursor = 0;
            uint32_t hh = 2166136261u; const uint8_t *bp = (const uint8_t*)batch;
            for (size_t i = 0; i < sizeof batch; ++i) { hh ^= bp[i]; hh *= 16777619u; }
            trace_emit_input_inject(-1, 0, 15);
            printf("[l14b-inject] pid=%u 15 events fnv1a=0x%08x\n", st->fake_pid, hh);
            return (int64_t)len;
```
(Replace the OLD batch code from `static const uint32_t EV[8][3]` through the old `printf("[l14b-inject]...8 events...")` + `return`. Keep the surrounding `else if (... opcode == 1)` guard intact.)

- [ ] **Step 3: Build**

Run: `just build`
Expected: exit 0. The Component-3 gate value `0x<INPUT>` is the `[l14b-inject] ... 15 events fnv1a=`
string from the **boot log** (it's printed at injection time). **Extract it from the boot serial, do NOT
hand-compute it** (endianness / u32 byte-order risk — 5-critic). It is verified by plant==read at the
gate (LUCAS print == fixture print); the boot log is the source of truth. (The boot happens in Task D.)

- [ ] **Step 4: Commit**

```bash
git add src/lucas/handlers_net.c
git commit -m "feat(pdelta): input realism — smooth wl_fixed pointer motion + timed key stream

Replaces the 4-teleport / instantaneous 8-event batch with 11 smooth fixed-point
pointer steps + a timed key sequence (per-event ms timestamps, jittered), real
evdev keycodes. Deterministic for the fnv1a gate.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task D: Extend + rebuild the `wl_evil` fixture, then the gate (CONTROLLER boots)

**Files:**
- Modify: `src/test/sotOs-wl-evil/wl_evil.c`; rebuild `wl_evil.bin` (`git add -f`)

- [ ] **Step 1 (subagent): READ the fixture + its build recipe**

Read `src/test/sotOs-wl-evil/wl_evil.c` fully (the capture section ≈161-198 and the wl_seat section ≈200-276) and its `Makefile.fixture` (grep for it: `ls src/test/sotOs-wl-evil/` — find the build recipe + how the prebuilt `.bin` is produced). Note the exact raw-wire idiom (request word layout, `read()` of replies, the fnv1a loop constants 2166136261/16777619).

- [ ] **Step 2 (subagent): extend the fixture for all three δ changes**

In `wl_evil.c`:
1. **Full-res honey** — the capture path already reads `h*stride` bytes from the reconstructed vaddr and fnv1a's them; **no logic change** (it reads dims from the reply). Confirm the checksum LOOP reads `h*stride` (not a fixed 256×192) — if any dimension is hardcoded, replace with the reply's `w/h/stride`. The expected log becomes `[wl-evil] captured 1280x720 fnv1a=0x<HONEY>`.
2. **Keymap** — AFTER binding wl_seat (name=4) and BEFORE the poll, send a `get_keyboard` request = **opcode 2** on the bound wl_seat object (mirror the poll request's word layout but opcode 2). `read()` the 4-word reply `[kva_lo, kva_hi, size, format]`; reconstruct `kva = kva_lo | ((uint64_t)kva_hi<<32)`; fnv1a `size` bytes at `kva`; log `[wl-evil] keymap <size> fnv1a=0x<KMHASH>`.
3. **Input stream** — the poll reply is now `count(=15) + 15×4 u32`. **The exact blocker (5-critic B2):**
   `wl_evil.c:242` currently reads `usize blen = (usize)(1u + count * 3u) * 4u;` (3 words/event) — change
   to `usize blen = (usize)(1u + count * 4u) * 4u;` (4 words/event), and update the format comment at
   ≈lines 232-233 to the `{type,arg0,arg1,ts_ms}` record. Read `count`, then `count*4` u32; fnv1a over the
   whole `blen` bytes; log `[wl-evil] input 15 events fnv1a=0x<INPUT>`. (READ the file to confirm line 242
   is still the blen formula; match the real line.)

- [ ] **Step 3 (subagent): rebuild the prebuilt `.bin` + force-add it**

Run the fixture's build recipe (e.g. `make -C src/test/sotOs-wl-evil -f Makefile.fixture` — use the ACTUAL recipe found in Step 1). Confirm `wl_evil.bin` mtime updated + size changed.
```bash
git add src/test/sotOs-wl-evil/wl_evil.c
git add -f src/test/sotOs-wl-evil/wl_evil.bin
git commit -m "test(pdelta): wl_evil reads full-res honey + xkb keymap + 15-event input stream

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 4 (subagent): rebuild the image so the new fixture .bin is in the CPIO**

Run: `just build`
Expected: exit 0 (the rebuilt `wl_evil.bin` is embedded). (`just build` re-bundles the committed `.bin` into the CPIO but does NOT recompile it from `.c` — that is why Step 3 rebuilt it explicitly.)

- [ ] **Step 5 (CONTROLLER): the integrated boot gate** (ONE call; `ps -C` first; never pkill operator QEMU)

```bash
cd /home/lkz/sotOs
ps -C qemu-system-x86_64 --no-headers && { echo "QEMU RUNNING — BLOCKED"; exit 1; } || true
just run-honeypot-pcap 220 /tmp/pdelta.log >/dev/null 2>&1 &
for i in $(seq 1 110); do LC_ALL=C grep -aqiE "wl-evil|POWEROFF|\[honey\] init" /tmp/pdelta.log 2>/dev/null && break; sleep 1; done
wait 2>/dev/null
echo "=== honey (orch plant vs fixture read) ==="
LC_ALL=C grep -aE "\[honey\] init|\[l14a-capture\]|\[wl-evil\] captured" /tmp/pdelta.log | head
echo "=== keymap ==="
LC_ALL=C grep -aE "\[keymap\] init|\[l14b-keymap\]|\[wl-evil\] keymap" /tmp/pdelta.log | head
echo "=== input ==="
LC_ALL=C grep -aE "\[l14b-inject\]|\[wl-evil\] input" /tmp/pdelta.log | head
echo "=== regression ==="
LC_ALL=C grep -aoE "suite=0xc02f|\[p2b\] fork-bomb frozen|250/250 spawn OK|invisible=YES|wl-shm.*fnv1a|POWEROFF" /tmp/pdelta.log | sort -u
echo "=== abort ==="
LC_ALL=C grep -aiE "root server abort|rootserver.*fault|Unhandled|alloc_frame.*failed" /tmp/pdelta.log | grep -aviE "guest|VMFault|sotbox" | head
echo "=== S3 independent CONTENT checks (plant==read agreeing on WRONG bytes would still pass fnv1a) ==="
python3 -c "import os;s=os.path.getsize('src/test/assets/honey-gnome.rgba');print('honey bytes',s,'== W*H*4?', s==1280*720*4)"
LC_ALL=C grep -aqE 'xkb_keymap|xkb_keycodes' src/test/assets/keymap-us.xkb && echo "keymap: valid xkb tokens present" || echo "keymap: NO xkb tokens — BLOB IS GARBAGE"
LC_ALL=C grep -aoE "\[honey\] init [0-9]+x[0-9]+" /tmp/pdelta.log | head -1   # must show the intended dims, not 256x192
```
**Expected (HARD gate) — fnv1a plant==read for all three (proves TRANSPORT INTEGRITY):** honey —
`[honey] init 1280x720 ... fnv1a=0x<HONEY>` == `[wl-evil] captured 1280x720 fnv1a=0x<HONEY>`; keymap —
`[keymap] init ... fnv1a=0x<KMHASH>` == `[wl-evil] keymap <size> fnv1a=0x<KMHASH>`; input —
`[l14b-inject] ... 15 events fnv1a=0x<INPUT>` == `[wl-evil] input 15 events fnv1a=0x<INPUT>`.
**Plus the S3 content checks (prove CONTENT correctness — the fnv1a gate is self-consistent but cannot
tell "the right bytes" from "both sides agreeing on wrong bytes", per 5-critic adjudication (c)):**
honey file size == `W*H*4`; `[honey] init` prints the intended dims (NOT 256x192); `keymap-us.xkb` has
xkb structural tokens. **Reframed claim:** the keymap gate proves the blob is *transported intact*, NOT
that it's a layout-correct keymap — the xkb-token check is what makes it real fidelity, not theatre.
Regression: TLS `0xc02f`, L13 `wl-shm` zero-copy gate still passes, `[p2b]`, churn `250/250`,
`invisible=YES`; no root abort / alloc failure. (If 1280×720 fell back to 1024×768 in the Task-A
checkpoint, all honey lines + the file-size check reflect 1024×768.)

---

## Task E: Super-PR closure (CONTROLLER)

- [ ] **Step 1: Final whole-branch review** — dispatch a `feature-dev:code-reviewer` over `git diff main...HEAD`; focus on the static-array change (no stack overflow), the keymap pool clone correctness (base addresses clear of honey, the `vspace_map_pages_at_vaddr` cleanup), the handler opcode routing (get_keyboard=2 vs poll=1 — no mis-fire), the `wl_rx` bound (244 ≤ buffer), and no honest-path/L13 regression. Fix any merge-blocker; re-verify.

- [ ] **Step 2: Push + open the super-PR**

```bash
git push -u origin pdelta-graphics-fidelity
gh pr create --base main --head pdelta-graphics-fidelity \
  --title "feat(pillar-1 graphics): fidelity — full-res honey + xkb keymap + input realism · v0.74.0-graphics-fidelity" \
  --body "<arc δ summary: 3 components, the three fnv1a gate values, gate results, review verdict>"
```

- [ ] **Step 3: Squash-merge + divergence guard + tag** (the P2b/P3/β lesson)

```bash
gh pr merge <N> --squash --delete-branch
git checkout main && git fetch origin --quiet && git reset --hard origin/main
git tag -a v0.74.0-graphics-fidelity -m "<summary>" $(git rev-parse HEAD)
git push origin v0.74.0-graphics-fidelity
git rev-parse --short v0.74.0-graphics-fidelity^{commit}   # == the merge commit
```

- [ ] **Step 4: Memory** — update `project_wayland_l12_arc` (δ fidelity: full-res 1280×720 honey + the static-array/stack lesson + xkb keymap pool + smooth/timed input; the prebuilt-.bin rebuild gotcha) + `project_v1_0_manifesto` (Pillar 1 graphics ↑) + the MEMORY.md index lines.

---

## Self-Review

**1. Spec coverage:**
- Component 1 (full-res honey) → Task A (gen-honey.py 1280×720 + HONEY_MAX_FRAMES + static arrays + main.c dims) + controller boot-test checkpoint with fallback ladder. ✓
- Component 2 (xkb keymap) → Task B (gen-keymap.py + orch_keymap pool + get_keyboard handler). ✓
- Component 3 (input realism) → Task C (smooth wl_fixed motion + timestamps + real keycodes). ✓
- Fixture + gate → Task D (wl_evil extend + .bin rebuild + integrated boot gate). ✓
- Closure → Task E. ✓
- Risks: stack overflow → Task A Step 4 (static); boot/alloc → Task A checkpoint + ladder; wl_rx bound → Task C Step 1; prebuilt-.bin → Task D Step 3; CPIO bloat → Task A Step 7 build. ✓

**2. Placeholder scan:** No TBD/TODO. The three fnv1a gate values (`0x<HONEY>`, `0x<KMHASH>`, `0x<INPUT>`) are computed-at-build values recorded during execution (Steps A3/B2/C3), not code placeholders — they are intrinsically runtime-derived (the asset/keymap/batch bytes determine them) and the gate matches plant==read regardless of the literal.

**3. Type consistency:** `orch_keymap_*` mirrors `orch_honey_*` signatures; `LUCAS_KEYMAP_VIEW_BASE`/`LUCAS_HONEY_VIEW_BASE` distinct; get_keyboard=opcode 2, poll=opcode 1 distinct; the event record is 4 u32 `{type,arg0,arg1,ts}` consistently in LUCAS (Task C) and the fixture (Task D). `wl_rx` byte math (244 ≤ 256) consistent.

**Caveat for the implementer:** Tasks B/C/D edit hand-rolled wire code — READ the target functions + the fixture + Makefile.fixture first and match the EXACT local idiom (request word layout, the `cpio_get_file`/`_cpio_archive` names, the `orch_honey_*` extern/visibility pattern). The logic is fixed; match the file's names.

**4. Post-5-critic revision (FIX_THEN_SHIP — all blockers applied):**
- **B1 (main.c:923-924 hardcoded 256×192):** Task A Step 5 now pins BOTH lines to the chosen W,H with the lockstep invariant (size-check `W*H*4` == init dims == gen-honey.py W,H) — else the asset is rejected or mis-strided (HONEY gate false-red).
- **B2 (fixture line 242 `count*3`):** Task D Step 2 now pins the exact `wl_evil.c:242` change to `(1u + count*4u)*4u` for the 4-word event record (else INPUT gate false-red over the wrong byte span).
- **B3 (stale wl_evil.bin):** Task D Step 3 is a hard gate — rebuild via Makefile.fixture, assert `.bin` mtime > `.c` mtime + size changed, `git add -f` BEFORE `just build`.
- **B4 (stack arrays):** Task A Step 4 makes `ro[]`/`rop[]` `static` (HONEY_MAX_FRAMES 1024 → ~120 KiB would fault) + the single-threaded-safety comment; keymap.c uses the same pattern.
- **Adjudications:** (a) resolution — pin **1280×720**, cold-boot-test FIRST (the Task-A checkpoint), SINGLE 1024×768 fallback re-pinned in lockstep; NO multi-rung ladder (no such code path). (b) keymap — KEEP but the gate proves *transport integrity*, not layout-correctness; the S3 xkb-token check is what makes it real fidelity. (c) plant==read fnv1a is self-consistent-not-truth → Task D Step 5 adds 3 independent CONTENT checks (honey size==W*H*4 + logged dims; keymap xkb tokens; cursor-path monotonic by construction).
- **Should-fixes folded in:** S2 `_Static_assert` on `wl_rx` (Task C Step 2); fnv1a values extracted from the BOOT LOG not hand-computed (Task C Step 3); S5 reentrancy comment (Task A Step 4).
- **Refuted (dropped):** "get_keyboard must be `else if` before poll" (opcodes 0/1/2 are mutually exclusive — insertion order is safe; Regression critic + source confirmed); "static-array reentrancy clobber" (orch single-threaded — comment only); "Tier-0 spoofs wl_seat_obj_id" (tier>=2 gate checked first + Tier-0 never routes to shadow).
