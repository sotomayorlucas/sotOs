# N2-T · Inbound Framed/Multiplexed Transport — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the transport foundation for the inbound honeypot — a SEPARATE inbound byte-pipe carrying length-prefixed, `conn_id`-tagged frames between orch and the net-phantom process, proven with a throwaway ECHO responder serving two concurrent connections without mixing their bytes.

**Architecture:** A second SPSC ring pair at new vaddrs (`0xC/0xD`), mapped by root exactly like the outbound pair (`0xA/0xB`) but identical-direction (orch writes `in_c2p`, phantom writes `in_p2c`). A framing layer (`conn_id`+`local_port`+`len`) over the raw ring multiplexes connections. orch's TCP stack pushes an inbound request frame + rings a new inbound doorbell; net-phantom echoes per `conn_id`; orch drains the reply ring and `tcp_send_data`s back to the conn by `conn_id`. The outbound pipe + its responder are untouched.

**Tech Stack:** C, seL4 (cross-vspace `sel4utils_map_page` frame sharing), QEMU `hostfwd`, boot+grep verification.

**Spec:** `docs/superpowers/specs/2026-05-31-n2t-inbound-framed-transport-design.md`
**Branch:** `n2-transport` (off `main` = v0.61.0-sottrace-hardening)

---

## Conventions for every task
- **Build:** `just build`. **Boot:** `just run-headless 240 /tmp/n2t-tN.log` (regression boots); the multiplex gate (T7) uses `just run-honeypot` + host `ncat`.
- **Inspect serial:** `LC_ALL=C grep -a '<pat>' <log>`. Judge by **regression-delta vs parent**, not exit code.
- **Operator QEMU lock:** if `just run-*` fails on the `sotfs.img` write-lock, **report BLOCKED — never `pkill`** the operator's QEMU. (`run-headless` carries its own `pkill` in its recipe preamble — that's the recipe, not a manual kill; `run-honeypot` does NOT and must not.)
- **Host client:** this host has `ncat` (nmap), not GNU `nc` — use `ncat -w <secs>` (and `--send-only` only when not reading a reply).
- **Commit** after each task with the shown message + the `Co-Authored-By` trailer.
- **Direction recap (do not invert):** `in_c2p` (0xC) = orch→phantom (orch RW / phantom RO), carries the adversary REQUEST. `in_p2c` (0xD) = phantom→orch (phantom RW / orch RO), carries the REPLY. orch is `in_c2p` producer + `in_p2c` consumer; phantom is `in_c2p` consumer + `in_p2c` producer. Identical to the outbound pair.

---

## File Structure
**Create:** `include/sotnet/bytepipe_frame.h` (framing), `src/test/bytepipe_frame_unit/bytepipe_frame_unit.c` (host test).
**Modify:** `include/sotnet/bytepipe.h` (inbound vaddrs), `src/root/bytepipe_shm_map.c` (`root_map_bytepipe_shm2`), `src/root/main.c` (call it + `bytepipe2_ready` + phantom argv[4]), `include/orch/proto.h` (`bytepipe2_ready` field + `ORCH_OP_PHANTOM_INBOUND`), `src/orch/main.c` (globals + producer_init + `orch_bytepipe_drain_in_p2c` + `orch_inbound_push`), `src/net-phantom/main.c` (argv[4] + inbound producer_init + the inbound-doorbell echo branch), `src/sotnet/tcp.c`+`include/sotnet/tcp_conn.h` (`tcp_conn_by_id`), `src/sotnet/tcp_data.c` (the bridge push call), `src/orch/bootstrap.c` (LISTEN :80/:22), `justfile` (hostfwd :22).

---

## Task 1: Framing layer (`bytepipe_frame.h`) + host unit test

**Files:** Create `include/sotnet/bytepipe_frame.h`, `src/test/bytepipe_frame_unit/bytepipe_frame_unit.c`

- [ ] **Step 1: Write the framing header.** Create `include/sotnet/bytepipe_frame.h`:
```c
/* sotOs · N2-T · length-prefixed, conn-tagged frames over a bytepipe_ring_t.
 * A frame = [hdr (8B)][len payload bytes], pushed as ONE contiguous run so the
 * ring's release-published `w` only exposes complete frames. The consumer
 * deframes safely: it never advances its read cursor past a partial frame. */
#ifndef SOTNET_BYTEPIPE_FRAME_H
#define SOTNET_BYTEPIPE_FRAME_H
#include <sotnet/bytepipe.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint16_t conn_id;     /* accepted-conn id this frame belongs to (0 = invalid) */
    uint16_t local_port;  /* listen port the adversary hit (host order; for N2-R) */
    uint32_t len;         /* payload bytes following this header */
} bytepipe_frame_hdr_t;   /* 8 bytes */

#define BYTEPIPE_FRAME_HDR_SZ ((uint32_t)sizeof(bytepipe_frame_hdr_t))

/* Push one frame (header+payload) as a single ring push so `w` publishes the
 * whole frame atomically. Returns bytes pushed (0 if it would not fit). */
static inline uint32_t bytepipe_push_frame(bytepipe_ring_t *r, uint16_t conn_id,
                                           uint16_t local_port,
                                           const uint8_t *payload, uint32_t len)
{
    if (BYTEPIPE_FRAME_HDR_SZ + len > BYTEPIPE_DATA_BYTES) return 0; /* too big */
    static uint8_t stage[BYTEPIPE_DATA_BYTES];
    bytepipe_frame_hdr_t h = { conn_id, local_port, len };
    memcpy(stage, &h, BYTEPIPE_FRAME_HDR_SZ);
    if (len && payload) memcpy(stage + BYTEPIPE_FRAME_HDR_SZ, payload, len);
    return bytepipe_push(r, stage, BYTEPIPE_FRAME_HDR_SZ + len);
}

/* Pull one complete frame into out_hdr/out_buf. Returns 1 if a frame was
 * dequeued, 0 if none complete yet (cursor left untouched on a partial frame).
 * Single-consumer: *rd is the caller's private read cursor. */
static inline int bytepipe_pull_frame(bytepipe_ring_t *r, uint32_t *rd,
                                      bytepipe_frame_hdr_t *out_hdr,
                                      uint8_t *out_buf, uint32_t out_max)
{
    uint32_t w = __atomic_load_n(&r->w, __ATOMIC_ACQUIRE);
    uint32_t avail = w - *rd;                          /* unsigned wrap-safe */
    if (avail > BYTEPIPE_DATA_BYTES) {                 /* producer lapped us */
        *rd = w - BYTEPIPE_DATA_BYTES; avail = BYTEPIPE_DATA_BYTES;
    }
    if (avail < BYTEPIPE_FRAME_HDR_SZ) return 0;        /* no full header yet */
    bytepipe_frame_hdr_t h;
    for (uint32_t i = 0; i < BYTEPIPE_FRAME_HDR_SZ; ++i)
        ((uint8_t *)&h)[i] = r->data[(*rd + i) % BYTEPIPE_DATA_BYTES];
    if (h.len > BYTEPIPE_DATA_BYTES) return 0;          /* corrupt · skip (don't advance) */
    if (avail < BYTEPIPE_FRAME_HDR_SZ + h.len) return 0;/* payload incomplete · wait */
    if (h.len > out_max) return 0;                      /* caller buf too small · do NOT truncate+advance */
    for (uint32_t i = 0; i < h.len; ++i)
        out_buf[i] = r->data[(*rd + BYTEPIPE_FRAME_HDR_SZ + i) % BYTEPIPE_DATA_BYTES];
    *rd += BYTEPIPE_FRAME_HDR_SZ + h.len;               /* commit only when complete */
    if (out_hdr) *out_hdr = h;
    return 1;
}
#endif
```

- [ ] **Step 2: Write the failing host test.** Create `src/test/bytepipe_frame_unit/bytepipe_frame_unit.c`:
```c
/* Host test: cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf */
#include <sotnet/bytepipe_frame.h>
#include <stdio.h>
#include <assert.h>
int main(void) {
    static bytepipe_ring_t ring;
    bytepipe_producer_init(&ring);
    uint32_t rd = 0;
    bytepipe_frame_hdr_t h; uint8_t buf[256];
    /* interleave two conns */
    assert(bytepipe_push_frame(&ring, 7, 80, (const uint8_t*)"AAAA", 4) == 12);
    assert(bytepipe_push_frame(&ring, 9, 22, (const uint8_t*)"BBBBBB", 6) == 14);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 7 && h.local_port == 80 && h.len == 4 && memcmp(buf,"AAAA",4)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 9 && h.local_port == 22 && h.len == 6 && memcmp(buf,"BBBBBB",6)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* empty */
    /* partial frame: push a header's worth minus payload, expect 0 until complete */
    uint32_t w_save = ring.w;
    bytepipe_frame_hdr_t ph = { 5, 80, 100 };           /* claims 100 payload */
    bytepipe_push(&ring, (const uint8_t*)&ph, BYTEPIPE_FRAME_HDR_SZ);    /* header only */
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* incomplete */
    assert(rd == w_save);                               /* cursor NOT advanced */
    fprintf(stderr, "bytepipe_frame_unit OK\n");
    return 0;
}
```

- [ ] **Step 3: Run the test (fails: header missing).** `cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf` → FAIL (no `bytepipe_frame.h`) until Step 1 exists. With Step 1: `cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf; echo exit=$?` → `exit=0`, `bytepipe_frame_unit OK` on stderr.

- [ ] **Step 4: Build the image** (the header must compile in the cross build): `just build 2>&1 | tail -5` → success (header-only; no caller yet).

- [ ] **Step 5: Commit.**
```bash
git add include/sotnet/bytepipe_frame.h src/test/bytepipe_frame_unit/
git commit -m "feat(n2t): bytepipe framing layer (conn-tagged, partial-safe) + host test

Length-prefixed {conn_id,local_port,len} frames over bytepipe_ring_t. push_frame
stages header+payload + one ring push (w publishes whole frames). pull_frame
deframes safely — never advances the read cursor past a partial frame. Host test
covers interleaved multiplex + partial-frame hold.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: The inbound byte-pipe region (cross-vspace mapping — RISKIEST)

**Files:** `include/sotnet/bytepipe.h`, `src/root/bytepipe_shm_map.c`, `src/root/main.c`, `include/orch/proto.h`, `src/orch/main.c`, `src/net-phantom/main.c`

- [ ] **Step 1: Inbound vaddrs** (`include/sotnet/bytepipe.h`, after the C2P/P2C defines):
```c
#define BYTEPIPE_IN_C2P_VADDR  0xC00000000UL   /* orch writes (inbound request), phantom reads */
#define BYTEPIPE_IN_P2C_VADDR  0xD00000000UL   /* phantom writes (reply), orch reads */
```

- [ ] **Step 2: root frame arrays + `root_map_bytepipe_shm2`** (`src/root/bytepipe_shm_map.c`). After the existing `g_p2c_*` arrays add:
```c
static vka_object_t g_in_c2p_frames[BYTEPIPE_REGION_PAGES];
static seL4_CPtr    g_in_c2p_ro_caps[BYTEPIPE_REGION_PAGES];
static vka_object_t g_in_p2c_frames[BYTEPIPE_REGION_PAGES];
static seL4_CPtr    g_in_p2c_ro_caps[BYTEPIPE_REGION_PAGES];
```
After `root_map_bytepipe_shm` add a sibling that reuses `alloc_ring`/`map_ring` with the SAME direction (orch=in_c2p RW producer, phantom=in_p2c RW producer):
```c
int root_map_bytepipe_shm2(sotos_env_t *env,
                           sel4utils_process_t *orch,
                           sel4utils_process_t *responder)
{
    if (!env || !orch || !responder) return -1;
    if (alloc_ring(env, g_in_c2p_frames, g_in_c2p_ro_caps,
                   BYTEPIPE_REGION_PAGES, "in_c2p") != 0) return -2;
    if (alloc_ring(env, g_in_p2c_frames, g_in_p2c_ro_caps,
                   BYTEPIPE_REGION_PAGES, "in_p2c") != 0) return -3;
    /* in_c2p: RW -> orch (producer), RO -> responder. */
    if (map_ring(env, orch, NULL, g_in_c2p_frames, BYTEPIPE_IN_C2P_VADDR,
                 seL4_ReadWrite, BYTEPIPE_REGION_PAGES, "in_c2p->orch(rw)") != 0) return -4;
    if (map_ring(env, responder, g_in_c2p_ro_caps, NULL, BYTEPIPE_IN_C2P_VADDR,
                 seL4_CanRead, BYTEPIPE_REGION_PAGES, "in_c2p->resp(ro)") != 0) return -5;
    /* in_p2c: RW -> responder (producer), RO -> orch. */
    if (map_ring(env, responder, NULL, g_in_p2c_frames, BYTEPIPE_IN_P2C_VADDR,
                 seL4_ReadWrite, BYTEPIPE_REGION_PAGES, "in_p2c->resp(rw)") != 0) return -6;
    if (map_ring(env, orch, g_in_p2c_ro_caps, NULL, BYTEPIPE_IN_P2C_VADDR,
                 seL4_CanRead, BYTEPIPE_REGION_PAGES, "in_p2c->orch(ro)") != 0) return -7;
    printf("[root] inbound bytepipe SHM mapped · in_c2p@0x%lx in_p2c@0x%lx\n",
           (unsigned long)BYTEPIPE_IN_C2P_VADDR, (unsigned long)BYTEPIPE_IN_P2C_VADDR);
    return 0;
}
```
Declare `int root_map_bytepipe_shm2(sotos_env_t *, sel4utils_process_t *, sel4utils_process_t *);` in `src/root/bytepipe_shm_map.h` (lines 14-16, alongside the existing `root_map_bytepipe_shm` decl).

- [ ] **Step 3: root calls it + readiness flag** (`src/root/main.c`, right after the existing `root_map_bytepipe_shm` block ~line 466-479):
```c
    int bytepipe2_ready = 0;
    if (bytepipe_ready) {   /* only if the outbound pipe (and thus phantom+orch) is up */
        if (root_map_bytepipe_shm2(&env, &orch_proc, &phantom_proc) == 0)
            bytepipe2_ready = 1;
        else
            printf("[root] inbound bytepipe SHM map failed · inbound disabled\n");
    }
```

- [ ] **Step 4: propagate readiness + add the opcode.**
  - **Struct field (ABI word-order — REPURPOSE the existing placeholder):** `root` serializes `orch_bootstrap_info_t` word-by-word into MRs and orch deserializes by word index, so field ORDER is the ABI — inserting mid-struct shifts every later field's word index → BOOTSTRAP misparse. Verified: `bytepipe_ready` is at proto.h **:153** and an UNUSED `uint64_t bytepipe_ready_dummy_PLACEHOLDER;` sits at **:157** (struct closes :159). **Best fix: rename that placeholder to `uint64_t bytepipe2_ready;`** — zero layout/word-index change. (If the placeholder name differs, grep `orch_bootstrap_info_t`; repurpose an existing reserved/dummy field, or append as the LAST member before the closing brace — never insert ahead of the EP-slot fields.) Confirm root's serialize loop and orch's deserialize reference it at the SAME word index.
  - In `src/root/main.c` where `bs.bytepipe_ready = (uint64_t)bytepipe_ready;` is set (the real line is **486**) add immediately after: `bs.bytepipe2_ready = (uint64_t)bytepipe2_ready;`.
  - **Opcode (avoid collision):** opcodes 1–34 are ALL taken (a `PHANTOM`-only grep misses 16–34: DNS/sentinel/TPM/trace/etc). Verify with `grep -nE '#define ORCH_OP_' include/orch/proto.h | sort -t' ' -k3 -n` and add the next free value: `#define ORCH_OP_PHANTOM_INBOUND 35`.

- [ ] **Step 5: phantom argv[4].** In `src/root/main.c` phantom spawn (~line 730-743), `ph_ev_slot_str`/`ph_cb_slot_str`/`ph_bp_str` are ALREADY declared (lines 731-734) — do NOT re-declare them (that's a compile error). Add ONLY the new `ph_bp2_str`, extend the existing `phantom_argv[]` initializer, and change the argc arg `4`→`5`:
```c
            char ph_bp2_str[8];   /* NEW · the only new decl */
            snprintf(ph_bp2_str, sizeof(ph_bp2_str), "%d", bytepipe2_ready);
            char *phantom_argv[] = {              /* extend the existing array */
                "sotOs-net-phantom", ph_ev_slot_str, ph_cb_slot_str,
                ph_bp_str, ph_bp2_str, NULL };
            int ph_launch_err = sel4utils_spawn_process_v(
                &phantom_proc, &env.vka, &env.vspace, 5 /* was 4 */, phantom_argv, 1 /* resume */);
```

- [ ] **Step 6: orch producer_init** (`src/orch/main.c`). Add globals immediately after `static uint32_t g_p2c_rd = 0;` (the real line is **282**): `static int g_bytepipe2_ready = 0; static uint32_t g_in_p2c_rd = 0;` (orch is in_p2c consumer). At BOOTSTRAP (after the existing `g_bytepipe_ready` producer_init block, real lines **655-661**):
```c
                g_bytepipe2_ready = (int)bs.bytepipe2_ready;
                if (g_bytepipe2_ready) {
                    bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR);
                    printf("[orch] inbound bytepipe ready · in_c2p@0x%lx (producer) in_p2c@0x%lx (consumer)\n",
                           (unsigned long)BYTEPIPE_IN_C2P_VADDR, (unsigned long)BYTEPIPE_IN_P2C_VADDR);
                }
```

- [ ] **Step 7: phantom producer_init + liveness** (`src/net-phantom/main.c`, after the argv[3] block ~116-129). **Declare BOTH new state vars at FILE SCOPE** (top of main.c, next to the existing `g_bytepipe_ready`/`g_c2p_rd` file-scope statics) — NOT inside `main()` — because the responder `while(1)` loop's inbound branch (Task 5) reads them: `static int g_bytepipe2_ready = 0;` and `static uint32_t g_in_c2p_rd = 0;` (phantom is in_c2p consumer). Then in `main()`, after parsing argv[3]:
```c
    if (argc > 4 && argv[4]) g_bytepipe2_ready = (atol(argv[4]) != 0) ? 1 : 0;
    if (g_bytepipe2_ready) {
        bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR);
        bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
        uint32_t m = __atomic_load_n(&in_c2p->magic, __ATOMIC_ACQUIRE);
        printf("[phantom-srv] inbound bytepipe ready · in_c2p magic=0x%08x %s\n",
               m, (m == BYTEPIPE_MAGIC) ? "(live)" : "(NOT live!)");
    }
```
(Make `g_bytepipe2_ready` file-scope if the loop branch in T5 needs it.)

- [ ] **Step 8: Build + boot.** `just build 2>&1 | tail -5` → success. `just run-headless 240 /tmp/n2t-t2.log` →
```bash
LC_ALL=C grep -a 'inbound bytepipe SHM mapped\|inbound bytepipe ready\|inbound bytepipe ready · in_c2p magic' /tmp/n2t-t2.log
LC_ALL=C grep -a 'magic=0x50495045 (live)' /tmp/n2t-t2.log    # phantom sees orch's magic
LC_ALL=C grep -a POWEROFF /tmp/n2t-t2.log | tail -1; LC_ALL=C grep -ac 'panic\|assert' /tmp/n2t-t2.log
```
Expected: the inbound region maps in root, orch + phantom both init, phantom reads orch's magic as **live** (proves the cross-vspace mapping). 0 panics. **Regression: the outbound fake-C2/TLS path still works** (the inbound pipe is separate) — confirm the existing phantom/TLS gates still appear.

- [ ] **Step 9: Commit.**
```bash
git add include/sotnet/bytepipe.h src/root/bytepipe_shm_map.c src/root/main.c include/orch/proto.h src/orch/main.c src/net-phantom/main.c
git commit -m "feat(n2t): separate inbound byte-pipe region (0xC/0xD), root-mapped

A 2nd SPSC ring pair mapped by root (root_map_bytepipe_shm2) exactly like the
outbound pair, identical direction (orch writes in_c2p, phantom writes in_p2c).
bytepipe2_ready propagates via bs + phantom argv[4]; orch + phantom producer_init
their write rings; phantom verifies orch's magic is live cross-vspace. Outbound
pipe untouched (no regression).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: `tcp_conn_by_id` + inbound LISTEN at boot

**Files:** `src/sotnet/tcp.c`, `include/sotnet/tcp_conn.h`, `src/orch/bootstrap.c`

- [ ] **Step 1: `tcp_conn_by_id`** in `src/sotnet/tcp.c` (where `g_tcp_conns` is file-static). Add:
```c
struct tcp_conn *tcp_conn_by_id(uint16_t conn_id)
{
    if (conn_id == 0) return NULL;                 /* 0 = LISTEN / invalid */
    for (int i = 0; i < TCP_CONN_MAX; ++i)
        if (g_tcp_conns[i].in_use && g_tcp_conns[i].conn_id == conn_id)
            return &g_tcp_conns[i];
    return NULL;
}
```
Declare in `include/sotnet/tcp_conn.h`: `struct tcp_conn *tcp_conn_by_id(uint16_t conn_id);`

- [ ] **Step 2: LISTEN :80/:22 at boot** (`src/orch/bootstrap.c`). `sotnet_dhcp_acquire_or_fallback()` is at line **458**, followed by a 200-iteration poll loop (lines 459-462). Insert the LISTEN calls at **line 463** — immediately after that poll loop's closing brace, still INSIDE the `if (virtio_net_init_queues() == 0)` success block (so the network is up). Add near the other sotnet externs:
```c
    extern struct tcp_conn *tcp_passive_open(uint16_t local_port_be);
    (void)tcp_passive_open(__builtin_bswap16(80));   /* N2 honey HTTP */
    (void)tcp_passive_open(__builtin_bswap16(22));   /* N2 honey SSH  */
    printf("[orch] N2 inbound LISTEN · :80 :22\n");
```
(`__builtin_bswap16(80)` = port 80 in network byte order; confirm `tcp_passive_open` takes `local_port_be` by reading tcp_server.c.)

- [ ] **Step 3: Build + boot.** `just build 2>&1 | tail -5`; `just run-headless 240 /tmp/n2t-t3.log` → `LC_ALL=C grep -a 'N2 inbound LISTEN\|passive.open\|LISTEN' /tmp/n2t-t3.log`; POWEROFF; 0 panics. (No inbound conn yet — the LISTEN sits idle; no regression.)

- [ ] **Step 4: Commit.**
```bash
git add src/sotnet/tcp.c include/sotnet/tcp_conn.h src/orch/bootstrap.c
git commit -m "feat(n2t): tcp_conn_by_id + inbound LISTEN on :80/:22 at boot

tcp_conn_by_id walks g_tcp_conns for the reply-routing demux. orch opens passive
LISTEN sockets on :80 (HTTP) and :22 (SSH) after DHCP; the stack accepts inbound
SYNs (v1 server path), no guest sotbox.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: The conn→pipe bridge push (request → in_c2p + doorbell)

**Files:** `src/orch/main.c` (the `orch_inbound_push` bridge fn), `src/sotnet/tcp_data.c` (call it)

- [ ] **Step 1: `orch_inbound_push`** in `src/orch/main.c` (orch owns the in_c2p producer ring + the phantom event EP). Add:
```c
#include <sotnet/bytepipe_frame.h>   /* near the other includes */
/* N2-T · push one inbound request frame to in_c2p + ring the inbound doorbell.
 * Called from sotnet (tcp_data_on_segment) on the orch thread. No-op until ready. */
void orch_inbound_push(uint16_t conn_id, uint16_t local_port,
                       const uint8_t *data, uint32_t len)
{
    if (!g_bytepipe2_ready) return;
    bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
    if (bytepipe_push_frame(in_c2p, conn_id, local_port, data, len) == 0) return;
    extern seL4_CPtr orch_get_phantom_event_ep(void);
    seL4_CPtr ep = orch_get_phantom_event_ep();
    if (ep != 0)
        seL4_NBSend(ep, seL4_MessageInfo_new(ORCH_OP_PHANTOM_INBOUND, 0, 0, 0));
}
```
`orch_get_phantom_event_ep` has NO header declaration (only a definition in `src/orch/sotbox_table.c:89`) — the inline `extern seL4_CPtr orch_get_phantom_event_ep(void);` above is the correct mechanical workaround; do not look for a header for it. Declare the NEW `void orch_inbound_push(uint16_t, uint16_t, const uint8_t *, uint32_t);` in `include/orch/proto.h` (same file as `ORCH_OP_PHANTOM_INBOUND`); `src/sotnet/tcp_data.c` already uses the matching inline `extern` shown in Step 2.

- [ ] **Step 2: call it from the TCP ingest** (`src/sotnet/tcp_data.c`, in `tcp_data_on_segment`'s in-order branch, immediately after the v1 `sottrace_capture_append(conn->conn_id, payload, ...)` line ~145):
```c
            /* N2-T · if this is an inbound persona-port conn, bridge the request
             * to the net-phantom responder via in_c2p. local_port_be is the
             * LISTEN port (80/22); ephemeral-local outbound conns are skipped. */
            uint16_t lport = __builtin_bswap16(conn->local_port_be);
            if (lport == 80 || lport == 22) {
                extern void orch_inbound_push(uint16_t, uint16_t, const uint8_t *, uint32_t);
                orch_inbound_push(conn->conn_id, lport, payload, (uint32_t)copy_len);
            }
```
(Confirm the conn's local-port field name by reading `struct tcp_conn` — it is `local_port_be`; if different, use the real name. `payload`/`copy_len` are in scope per the v1 capture site.)

- [ ] **Step 3: Build + boot.** `just build`; `just run-headless 240 /tmp/n2t-t4.log` → POWEROFF, 0 panics (no inbound conn in the headless demo → the push never fires; build + no-regression gate).

- [ ] **Step 4: Commit.**
```bash
git add src/orch/main.c src/sotnet/tcp_data.c include/orch/proto.h
git commit -m "feat(n2t): conn->pipe bridge — push inbound request frame to in_c2p + doorbell

tcp_data_on_segment, for an accepted persona-port conn (local :80/:22), pushes a
{conn_id,local_port,request} frame to in_c2p and NBSends the ORCH_OP_PHANTOM_INBOUND
doorbell to net-phantom. orch_inbound_push owns the producer ring + the EP.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: net-phantom inbound-doorbell echo branch

**Files:** `src/net-phantom/main.c`

- [ ] **Step 1: the echo branch.** In the responder `while(1)` loop, add a plain `else if` for the new opcode (after the `ORCH_OP_PHANTOM_REDIRECT` branch, before the `ORCH_OP_PHANTOM_PLANT` branch). **It MUST fall through to the shared `seL4_Reply(...)` at the loop bottom — do NOT add an early `return`/`continue`** (every branch falls through to that one Reply; the doorbell arrives via orch's `seL4_NBSend`, and Reply-to-a-no-reply-cap is the established harmless pattern the REDIRECT/PLANT branches already use). Needs `g_bytepipe2_ready` + `g_in_c2p_rd` at file scope (T2 Step 7) and the framing header (`#include <sotnet/bytepipe_frame.h>`):
```c
        } else if (op == ORCH_OP_PHANTOM_INBOUND) {
            /* N2-T · drain inbound request frames from in_c2p and ECHO each back
             * on in_p2c, tagged with the same conn_id. (Throwaway — N2-R replaces
             * the echo with the persona engine.) orch drains in_p2c by poll, so no
             * callback NBSend is needed. */
            if (g_bytepipe2_ready) {
                bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
                bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;
                bytepipe_frame_hdr_t fh;
                static uint8_t fbuf[BYTEPIPE_DATA_BYTES];
                while (bytepipe_pull_frame(in_c2p, &g_in_c2p_rd, &fh, fbuf, sizeof fbuf)) {
                    bytepipe_push_frame(in_p2c, fh.conn_id, fh.local_port, fbuf, fh.len);
                    printf("[phantom-srv] inbound echo · conn=%u port=%u %u bytes\n",
                           fh.conn_id, fh.local_port, fh.len);
                }
            }
        }
```

- [ ] **Step 2: Build + boot.** `just build`; `just run-headless 240 /tmp/n2t-t5.log` → POWEROFF, 0 panics (dormant — no inbound conn yet).

- [ ] **Step 3: Commit.**
```bash
git add src/net-phantom/main.c
git commit -m "feat(n2t): net-phantom inbound-doorbell echo responder (throwaway)

On ORCH_OP_PHANTOM_INBOUND, drain all in_c2p frames and echo each back on in_p2c
with the same conn_id. Proves the multiplexed transport end-to-end; N2-R replaces
it with the persona engine.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: orch reply drain → `tcp_send_data` by conn_id

**Files:** `src/orch/main.c`

- [ ] **Step 1: `orch_bytepipe_drain_in_p2c`** (mirror `orch_bytepipe_drain_p2c` ~301-335). orch is the in_p2c consumer (`g_in_p2c_rd`). Add:
```c
static void orch_bytepipe_drain_in_p2c(void)
{
    if (!g_bytepipe2_ready) return;
    bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;
    if (__atomic_load_n(&in_p2c->w, __ATOMIC_ACQUIRE) == g_in_p2c_rd) return;
    bytepipe_frame_hdr_t fh;
    static uint8_t rbuf[BYTEPIPE_DATA_BYTES];
    while (bytepipe_pull_frame(in_p2c, &g_in_p2c_rd, &fh, rbuf, sizeof rbuf)) {
        struct tcp_conn *c = tcp_conn_by_id(fh.conn_id);
        if (!c) continue;                            /* conn closed · drop reply */
        (void)tcp_send_data(c, rbuf, (size_t)fh.len);
        printf("[orch] inbound reply · conn=%u %u bytes → tcp_send_data\n",
               fh.conn_id, fh.len);
    }
}
```
Add `#include <sotnet/tcp_conn.h>` to `src/orch/main.c` (it declares `tcp_send_data` as `int tcp_send_data(struct tcp_conn *, const uint8_t *, size_t)` and, after Task 3, `tcp_conn_by_id`) — do NOT use local externs with a mismatched `unsigned long` param (latent type bug). Match the canonical `size_t` signature.

- [ ] **Step 2: call it at the two drain sites.** In `src/orch/main.c`, immediately after each `orch_bytepipe_drain_p2c();` call — the main loop (~line 608) and the shell sub-loop (~line 1081) — add `orch_bytepipe_drain_in_p2c();`.

- [ ] **Step 3: Build + boot.** `just build`; `just run-headless 240 /tmp/n2t-t6.log` → POWEROFF, 0 panics (no inbound conn → dormant; no regression to the outbound p2c drain).

- [ ] **Step 4: Commit.**
```bash
git add src/orch/main.c
git commit -m "feat(n2t): orch drains in_p2c → tcp_send_data by conn_id

orch_bytepipe_drain_in_p2c (sibling of the outbound p2c drain, called at both
pre-Recv drain sites) deframes each reply, looks up the conn by conn_id, and
tcp_send_data's the bytes back to the adversary. Unknown conn_id (closed) → drop.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 7: hostfwd :22 + the concurrent-multiplex integration gate

**Files:** `justfile`

- [ ] **Step 1: hostfwd :22** (`justfile`, the `run-honeypot` `-netdev` line ~156-181): change
`-netdev user,id=net0,hostfwd=tcp::18080-:80` → `-netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22`.

- [ ] **Step 2: Build + the multiplex gate** (the headline). `just build`; then drive two concurrent inbound connections with distinct payloads and confirm each gets ITS OWN echo back:
```bash
just run-honeypot 150 /tmp/n2t-final.log &
QEMU=$!
for i in $(seq 1 60); do LC_ALL=C grep -aq 'N2 inbound LISTEN' /tmp/n2t-final.log && break; sleep 2; done
( printf 'AAAAAAAA' | ncat -w4 127.0.0.1 18080 > /tmp/n2t-echo-80.txt ) &
( printf 'BBBBBBBB' | ncat -w4 127.0.0.1 18022 > /tmp/n2t-echo-22.txt ) &
wait %2 %3 2>/dev/null
wait $QEMU 2>/dev/null
echo "=== :80 client got ==="; cat /tmp/n2t-echo-80.txt
echo "=== :22 client got ==="; cat /tmp/n2t-echo-22.txt
echo "=== phantom echo lines ==="; LC_ALL=C grep -a 'inbound echo · conn=' /tmp/n2t-final.log
echo "=== orch reply lines ==="; LC_ALL=C grep -a 'inbound reply · conn=' /tmp/n2t-final.log
echo "=== panics ==="; LC_ALL=C grep -ac 'panic\|assert' /tmp/n2t-final.log
```
Expected: `/tmp/n2t-echo-80.txt` contains **`AAAAAAAA`** and `/tmp/n2t-echo-22.txt` contains **`BBBBBBBB`** — each client received its OWN payload, proving conn_id demux (no byte-mixing). Two `inbound echo · conn=<distinct ids>` lines, two `inbound reply` lines. 0 panics. If host→guest `hostfwd` is environmentally flaky, retry once; the live path was proven in v1, so a flake is environmental — report DONE_WITH_CONCERNS with what fired.

- [ ] **Step 3: Regression — outbound untouched.** Confirm the existing outbound fake-C2/TLS persona path still works (separate pipe): in the same or a plain `just run-headless` boot, the existing phantom/TLS gates still appear (`LC_ALL=C grep -a 'phantom-srv\|TLS handshake complete\|SOTNET·bytepipe OK' /tmp/n2t-final.log`). Re-run the framing host test: `cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf` → OK.

- [ ] **Step 4: Commit.**
```bash
git add justfile
git commit -m "feat(n2t): hostfwd :22 + concurrent-multiplex integration gate

run-honeypot forwards :18022→:22 alongside :18080→:80. Two concurrent inbound
clients each receive their OWN echoed payload (conn_id demux · no byte-mixing) —
N2-T transport proven end-to-end. Outbound deception path untouched (separate pipe).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review checklist (run before handing off)
- **Spec coverage:** §1 separate region → T2; §2 framing → T1; §3 bridge → T4 (push) + T6 (reply); §4 LISTEN → T3; §5 echo → T5; §6 errors → T1 (partial) + T6 (unknown conn drop); §8 testing → T7. ✓
- **Type consistency:** `BYTEPIPE_IN_C2P_VADDR`/`BYTEPIPE_IN_P2C_VADDR`, `bytepipe_frame_hdr_t`/`bytepipe_push_frame`/`bytepipe_pull_frame`, `root_map_bytepipe_shm2`, `bytepipe2_ready`/`g_bytepipe2_ready`/`g_in_c2p_rd`/`g_in_p2c_rd`, `ORCH_OP_PHANTOM_INBOUND`, `orch_inbound_push`, `orch_bytepipe_drain_in_p2c`, `tcp_conn_by_id` — consistent across tasks. ✓
- **Adversarial review applied:** the 4-critic review ran and its fixes are folded in — `ORCH_OP_PHANTOM_INBOUND=35` (not a PHANTOM-only-grep pick); `bytepipe2_ready` repurposes the existing proto.h placeholder (no MR word-index churn); `orch_inbound_push` declared in proto.h, `orch_get_phantom_event_ep` via inline extern (it has no header); net-phantom `g_bytepipe2_ready`/`g_in_c2p_rd` at file scope; T6 uses `<sotnet/tcp_conn.h>` (size_t, no mismatched externs); the inbound branch falls through to the shared `seL4_Reply` (no ReplyRecv).
- **Line numbers are approximate — locate by symbol:** a transient tool outage left a few exact lines (root/main.c bs-set, phantom argv spawn, bootstrap dhcp) unverified this session. Each task pins the surrounding symbol/code; grep the symbol if the cited line has drifted.
- **Exec-time confirms (real, not placeholders):** the conn's local-port field name (`local_port_be` — T4 confirms by reading the struct); `tcp_passive_open` signature (T3 confirms).
- **Direction invariant:** in_c2p = orch→phantom (RW orch), in_p2c = phantom→orch (RW phantom) — stated in Conventions + T2; matches the outbound pair.
