# Interactive Console — PR4: virtio-input keyboard → on-screen shell — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`).

**Goal:** A real keyboard (QEMU `virtio-keyboard-pci`) drives the on-screen sotOs shell: typed keys reach the interactive shell and its output renders on the framebuffer console.

**Architecture:** A new `src/orch/virtio_input.c` drives the virtio-input device (modern transport from PR1): it pre-posts buffers on the eventq, drains `virtio_input_event`s, tracks shift, and translates keycodes → ASCII into an in-orch ring. The two existing console-input primitives — `lucas_console_getbyte()` and `lucas_console_data_ready()` (`src/lucas/handlers_fs.c`) — are extended to also serve keyboard bytes, so the EXISTING `LUCAS_CONSOLE_SRC_SERIAL` shell transparently gains keyboard input (no new console_src, no shell respawn; its output already mirrors to the framebuffer console via PR2's serial tap). All gated on the device, so headless is unchanged.

**Tech Stack:** C, the PR1 modern virtio transport (`include/sotfs/virtio_modern.h`), virtio-input (device id 0x1052), Linux input-event-codes.

**Scope:** PR4 of M1 (spec Componente 5, the keyboard→shell half). **OUT of scope (follow-up PR4b):** keyboard→Doom `DG_GetKey` — that needs a cross-vspace key ring mapped into the doom box + the doom shim un-scripted + a doom.bin fixture rebuild (musl-cross), which is build-fragile and separable. This PR delivers the "type the on-screen shell" core.

**Reference reality:**
- Modern transport API (`include/sotfs/virtio_modern.h`): `virtio_modern_probe(0x1052, nth, &dev)`, `virtio_modern_negotiate(&dev, 0)`, `virtio_modern_setup_queue(&dev, 0, &vq)`, `virtio_modern_driver_ok(&dev)`. The `virtq_t` exposes `desc/avail/used/qsz/last_used` + `notify` for a hand-rolled RX ring.
- Console input injection points (`src/lucas/handlers_fs.c`): `static int lucas_console_getbyte(void)` (line ~88, reads UART 0x3F8) and `int lucas_console_data_ready(void)` (line ~102, UART LSR). The interactive shell (console_src=SERIAL) reads via these; `iomux.c:106` calls `lucas_console_data_ready` for poll(stdin) readiness.
- gpu_init() is called in `src/orch/main.c`; add `kbd_init()` right after it (same gating).
- `seL4_X86_Page_GetAddress`, `vka_alloc_frame`, `sel4utils_map_page(...,paging,&npaging)` patterns — see `src/sotfs/virtio_pci_modern.c`.

---

## File Structure
- **Create** `include/orch/virtio_input.h` — `kbd_init`, `kbd_poll`, `kbd_getbyte`, `kbd_ready`.
- **Create** `src/orch/virtio_input.c` — the driver + keycode→ASCII.
- **Create** `src/test/virtio_input_unit/virtio_input_unit.c` — host test for the keycode→ASCII translation (pure).
- **Modify** `src/lucas/handlers_fs.c` — `lucas_console_getbyte`/`lucas_console_data_ready` also serve the keyboard.
- **Modify** `src/orch/main.c` — `kbd_init()` after gpu_init.
- **Modify** `src/orch/CMakeLists.txt`, `justfile`.

---

## Task 1: virtio-input driver + keycode→ASCII (+ host test)

**Files:** Create `include/orch/virtio_input.h`, `src/orch/virtio_input.c`, `src/test/virtio_input_unit/virtio_input_unit.c`; modify `justfile`.

- [ ] **Step 1: `include/orch/virtio_input.h`:**
```c
#ifndef ORCH_VIRTIO_INPUT_H
#define ORCH_VIRTIO_INPUT_H
int  kbd_init(void);     /* probe virtio-keyboard + post eventq buffers; -1 if none */
void kbd_poll(void);     /* drain pending events → ASCII ring (call often) */
int  kbd_getbyte(void);  /* pop one ASCII byte, or -1 if none */
int  kbd_ready(void);    /* kbd_poll() then 1 if the ring has a byte */
/* pure, host-tested: translate a Linux keycode to ASCII (0 if none). */
char kbd_translate(uint16_t keycode, int shift);
#endif
```
(Add `#include <stdint.h>` for uint16_t.)

- [ ] **Step 2: failing host test `src/test/virtio_input_unit/virtio_input_unit.c`:**
```c
/*  cc -DVIRTIO_INPUT_HOST_TEST -I include src/test/virtio_input_unit/virtio_input_unit.c \
       src/orch/virtio_input.c -o /tmp/viu && /tmp/viu  */
#include <orch/virtio_input.h>
#include <stdio.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)
int main(void){
    /* Linux keycodes: KEY_A=30, KEY_Z=44, KEY_1=2, KEY_SPACE=57, KEY_ENTER=28 */
    CHECK(kbd_translate(30,0)=='a');
    CHECK(kbd_translate(30,1)=='A');
    CHECK(kbd_translate(2,0)=='1');
    CHECK(kbd_translate(2,1)=='!');
    CHECK(kbd_translate(57,0)==' ');
    CHECK(kbd_translate(28,0)=='\n');
    CHECK(kbd_translate(14,0)==8);      /* backspace */
    CHECK(kbd_translate(0,0)==0);       /* unmapped */
    if(!fails) printf("virtio_input_unit: ALL PASS\n");
    return fails?1:0;
}
```

- [ ] **Step 3: justfile target:**
```
# host unit test for the pure keycode->ASCII translation.
test-virtio-input-unit:
    cc -DVIRTIO_INPUT_HOST_TEST -I include src/test/virtio_input_unit/virtio_input_unit.c src/orch/virtio_input.c -o /tmp/viu
    /tmp/viu
```

- [ ] **Step 4: run → FAIL.**

- [ ] **Step 5: implement `src/orch/virtio_input.c`.** Pure `kbd_translate` is always compiled; the seL4/transport code is guarded by `#ifndef VIRTIO_INPUT_HOST_TEST`.
```c
#include <orch/virtio_input.h>
#include <stdint.h>
#include <string.h>

/* Linux input-event-codes → ASCII. Index = keycode (0..127). */
static const char k_lo[128] = {
 /*0*/0,27,'1','2','3','4','5','6','7','8',          /*0-9*/
 /*10*/'9','0','-','=',8,'\t','q','w','e','r',        /*14=BS 15=TAB*/
 /*20*/'t','y','u','i','o','p','[',']','\n',0,        /*28=ENTER 29=LCTRL*/
 /*30*/'a','s','d','f','g','h','j','k','l',';',
 /*40*/'\'','`',0,'\\','z','x','c','v','b','n',       /*42=LSHIFT*/
 /*50*/'m',',','.','/',0,'*',0,' ',0,0,               /*54=RSHIFT 57=SPACE*/
};
static const char k_hi[128] = {
 /*0*/0,27,'!','@','#','$','%','^','&','*',
 /*10*/'(',')','_','+',8,'\t','Q','W','E','R',
 /*20*/'T','Y','U','I','O','P','{','}','\n',0,
 /*30*/'A','S','D','F','G','H','J','K','L',':',
 /*40*/'"','~',0,'|','Z','X','C','V','B','N',
 /*50*/'M','<','>','?',0,'*',0,' ',0,0,
};
char kbd_translate(uint16_t keycode, int shift) {
    if (keycode >= 128) return 0;
    return shift ? k_hi[keycode] : k_lo[keycode];
}

#ifndef VIRTIO_INPUT_HOST_TEST
#include <sotfs/virtio_modern.h>
#include <sel4/sel4.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <sel4utils/mapping.h>
#include <sel4utils/process.h>
#include <stdio.h>
extern vka_t *orch_vka(void);

#define VIRTIO_INPUT_DEVID 0x1052
#define EV_KEY 1
struct virtio_input_event { uint16_t type, code; uint32_t value; } __attribute__((packed));

static virtio_dev_t g_kb;
static virtq_t      g_evq;
static struct virtio_input_event *g_evbuf;   /* qsz events, one per descriptor */
static uintptr_t    g_evbuf_pa;
static int          g_shift;
/* ASCII ring */
static uint8_t g_ring[256]; static volatile int g_rh, g_rt;
static int g_inited;

static void ring_push(uint8_t c){ int n=(g_rh+1)&255; if(n!=g_rt){ g_ring[g_rh]=c; g_rh=n; } }

static void *kbd_alloc_page(uintptr_t *pa){
    static uintptr_t va=0x31000000UL;
    vka_t *vka=orch_vka(); vka_object_t f;
    if (vka_alloc_frame(vka, seL4_PageBits, &f)) return NULL;
    void *v=(void*)va;
    vka_object_t pg[VSPACE_MAP_PAGING_OBJECTS]; int np=VSPACE_MAP_PAGING_OBJECTS;
    if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, f.cptr, v, seL4_AllRights, 1, pg, &np)) return NULL;
    va+=0x1000; *pa=(uintptr_t)seL4_X86_Page_GetAddress(f.cptr).paddr; memset(v,0,0x1000); return v;
}

int kbd_init(void){
    if (virtio_modern_probe(VIRTIO_INPUT_DEVID, 0, &g_kb)!=0){ printf("[kbd] no virtio-keyboard\n"); return -1; }
    if (virtio_modern_negotiate(&g_kb,0)!=0) return -1;
    if (virtio_modern_setup_queue(&g_kb,0,&g_evq)!=0) return -1;   /* eventq */
    virtio_modern_driver_ok(&g_kb);
    /* one page holds qsz events (8 bytes each; qsz<=256 → <=2048 bytes ≤ 1 page). */
    g_evbuf = kbd_alloc_page(&g_evbuf_pa);
    if (!g_evbuf) return -1;
    /* pre-post all qsz descriptors as device-writable event buffers. */
    for (int i=0;i<g_evq.qsz;++i){
        g_evq.desc[i].addr = g_evbuf_pa + (uintptr_t)i*sizeof(struct virtio_input_event);
        g_evq.desc[i].len  = sizeof(struct virtio_input_event);
        g_evq.desc[i].flags= VIRTQ_DESC_F_WRITE;
        g_evq.desc[i].next = 0;
        g_evq.avail->ring[i] = (uint16_t)i;
    }
    __atomic_store_n(&g_evq.avail->idx, (uint16_t)g_evq.qsz, __ATOMIC_RELEASE);
    *g_evq.notify = 0;
    g_evq.last_used = 0; g_inited = 1;
    printf("[kbd] virtio-keyboard ready (qsz=%u)\n", g_evq.qsz);
    return 0;
}

void kbd_poll(void){
    if (!g_inited) return;
    uint16_t ui = __atomic_load_n(&g_evq.used->idx, __ATOMIC_ACQUIRE);
    while (g_evq.last_used != ui){
        uint16_t slot = g_evq.last_used % g_evq.qsz;
        uint32_t id = g_evq.used->ring[slot].id;
        struct virtio_input_event *e = &g_evbuf[id];
        if (e->type == EV_KEY){
            uint16_t code=e->code; uint32_t val=e->value;
            if (code==42||code==54){ g_shift = (val!=0); }      /* L/R shift */
            else if (val==1 || val==2){                          /* press / autorepeat */
                char c = kbd_translate(code, g_shift);
                if (c) ring_push((uint8_t)c);
            }
        }
        /* re-post this descriptor. */
        uint16_t a = __atomic_load_n(&g_evq.avail->idx, __ATOMIC_RELAXED);
        g_evq.avail->ring[a % g_evq.qsz] = (uint16_t)id;
        __atomic_store_n(&g_evq.avail->idx, (uint16_t)(a+1), __ATOMIC_RELEASE);
        g_evq.last_used++;
    }
    *g_evq.notify = 0;   /* re-kick so the device knows buffers are available */
}

int kbd_getbyte(void){
    if (!g_inited) return -1;
    if (g_rt==g_rh) return -1;
    uint8_t c=g_ring[g_rt]; g_rt=(g_rt+1)&255; return (int)c;
}
int kbd_ready(void){ kbd_poll(); return (g_rt!=g_rh); }
#else
/* host build: provide no-op stubs so a test that only calls kbd_translate links. */
void kbd_poll(void){} int kbd_getbyte(void){return -1;} int kbd_ready(void){return 0;}
int kbd_init(void){return -1;}
#endif
```

- [ ] **Step 6: run host test → `virtio_input_unit: ALL PASS`. Fix until green.**

- [ ] **Step 7: commit.**
```bash
git add include/orch/virtio_input.h src/orch/virtio_input.c src/test/virtio_input_unit/virtio_input_unit.c justfile
git commit -m "feat(input): virtio-keyboard driver — eventq RX ring + keycode->ASCII (host-tested)"
```

---

## Task 2: feed the keyboard into the console + init + boot-gate

**Files:** Modify `src/lucas/handlers_fs.c`, `src/orch/main.c`, `src/orch/CMakeLists.txt`.

- [ ] **Step 1: Inject keyboard bytes into the console primitives.** In `src/lucas/handlers_fs.c`, add `#include <orch/virtio_input.h>` near the top. Then:
- In `lucas_console_getbyte()` (the UART reader), check the keyboard FIRST:
```c
static int lucas_console_getbyte(void)
{
    int kb = kbd_getbyte();
    if (kb >= 0) return kb;
    seL4_CPtr io = orch_get_io_port_cap();
    ... (existing UART code unchanged) ...
}
```
- In `lucas_console_data_ready()`, OR-in the keyboard:
```c
int lucas_console_data_ready(void)
{
    if (kbd_ready()) return 1;     /* drains the eventq + checks the ring */
    seL4_CPtr io = orch_get_io_port_cap();
    ... (existing UART LSR code unchanged) ...
}
```
(When headless, `kbd_getbyte`/`kbd_ready` return -1/0 — `g_inited` is false — so the UART path is unchanged.)

- [ ] **Step 2: Init the keyboard in orch.** In `src/orch/main.c`, after the `gpu_init()` success block (where `console_fb_init()` is called), add `#include <orch/virtio_input.h>` near the includes and:
```c
    if (kbd_init() == 0) printf("[orch] keyboard ONLINE\n");
```
Place it right after the `console_fb_init(); printf("[orch] interactive console ONLINE\n");` lines, inside the same gpu-present branch (the keyboard only matters with a display).

- [ ] **Step 3: CMake.** Add `virtio_input.c` to the orch sources in `src/orch/CMakeLists.txt` (mirror `virtio_gpu.c`).

- [ ] **Step 4: build + host tests (NO boot):**
`just build` → clean. `just test-virtio-input-unit`, `just test-console-fb-unit`, `just test-fb-blit-unit`, `just test-virtio-modern-unit` → ALL PASS.

- [ ] **Step 5: commit.**
```bash
git add src/lucas/handlers_fs.c src/orch/main.c src/orch/CMakeLists.txt
git commit -m "feat(input): keyboard feeds the console input path — type the on-screen shell"
```

---

## Controller boot-gate (after Task 2)
Boot `-display none -vga none -device virtio-gpu-pci -device virtio-keyboard-pci` with a monitor socket. After the demo settles to the interactive `sotos>` prompt (the shell on console_src=SERIAL parks reading stdin), inject keystrokes via the QEMU monitor `sendkey` (e.g. `sendkey s`,`sendkey o`,`sendkey t`,`sendkey i`,`sendkey n`,`sendkey f`,`sendkey o`,`sendkey ret` to type `sotinfo`+Enter, or a simpler known sotShell command). Confirm in the serial log that the shell received + ran the typed command (its output appears), and `screendump` shows the typed text + result on the console. Also confirm `[orch] keyboard ONLINE` in serial. Headless `just run` unchanged (`kbd_init` -1, no keyboard, UART path intact).

## Self-Review notes
- Keyboard = a second source for the EXISTING SERIAL console path → the interactive shell gains keys with zero shell/respawn changes; its stdout already renders on the fb console (PR2 tap).
- Headless-safe: `g_inited` false → `kbd_getbyte`/`kbd_ready` no-op → UART path unchanged; `kbd_init` only called when gpu present.
- The eventq is a hand-rolled RX ring (pre-post qsz buffers, drain used, re-post) — distinct from the request/response `virtio_modern_request`; uses the `virtq_t` fields directly.
- `kbd_poll` is driven from `lucas_console_data_ready` (called by iomux poll-readiness while the shell parks) — no separate timer needed.
- Shift tracked via KEY_LEFTSHIFT(42)/KEY_RIGHTSHIFT(54) press/release `value`.
- OUT of scope: keyboard→Doom (PR4b — needs doom fixture rebuild + cross-vspace key ring).
