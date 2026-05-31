# Real TLS over the wire (N1 RX fix + OpenSSL TLS client) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline) — Part 1 is an EMPIRICAL debug (instrument → diagnose → fix), so it must be driven inline (boot, read the log, adapt the fix). Steps use `- [ ]`.

**Goal:** sotOs makes a real TLS handshake over the wire — an OpenSSL TLS client (Tier-0e egress sotbox) connects to a real host:443, completes the handshake, and reads the response.

**Architecture:** Part 1 fixes virtio-net RX delivery so the guest can read multi-frame responses (QEMU caps delivery at 4 frames today). Empirical: instrument the avail/used rings + notify around the 5th-frame window, find why QEMU stops, then fix the used-ring consumer + recv-path poll/kick. Part 2 adds an OpenSSL `SSL_CTX` TLS client (builds on the shipped D3 OpenSSL stack + libssl.so.3) verified over the real wire to 1.1.1.1:443.

**Tech Stack:** C, seL4, the virtio-net legacy driver (`src/sotfs/storage_virtio_net.c`), LUCAS net handlers (`src/lucas/handlers_net.c`, `src/sotnet/`), the lazy-mmap OpenSSL stack (D3), Alpine OpenSSL 3.3.7 (libssl.so.3), QEMU `-netdev user` (real internet) + pcap.

## Verification reality

- QEMU boot-eyeball; `LC_ALL=C grep -a`; never `pkill` the operator's QEMU; `git add -f` `.bin`/`.so`; judge by regression-delta vs main (`60d82c1`, v0.58.0). Part 1 needs `just run-egress` (pcap). Part 1 is **inline + iterative** — expect several instrumented boots.

## Grounded facts (shipped state on main)

- `virtio_net_rx_poll` (`storage_virtio_net.c:484-549`) is the buffer-scan hack (scan ethertype @ off 22; re-publish via `g_rx_avail_publish` from 32; kick `vn_out16(0x10,0)` on delivery). Used ring at `g_vn_rx_queue_vaddr+8192` is reachable (3-page queue) but unread.
- `lucas_tcp_recv` (`handlers_net.c:510`) spins `for(i<20000){ sotnet_poll(); if((i&0xFFF)==0) tcp_timer_tick(); break on rx_len>0 or state≠EST/CLOSE_WAIT; }`.
- Earlier evidence: `used.idx` caps at 4; `avail.idx=35`; next descriptor valid. Disproved: used-ring read, recv patience, kick-every-poll (untested cleanly — probe ran early + sotcron intercepted), buffer count.
- `egress-probe` is a manual sotshell command (Tier-0e + trusted), fixture `src/test/sotOs-egress-probe/egress_probe.c` (connect 1.1.1.1:80, GET, read). NOT in `demo_commands[]`.

---

## PART 1 — N1 RX-delivery fix (empirical)

### Task 1: Instrument the RX rings + continuous poll/kick

**Files:** `src/sotfs/storage_virtio_net.c`, `src/lucas/handlers_net.c`, `src/sotshell/main.c`

- [ ] **Step 1: Add the avail/used observer + kick-while-waiting to `virtio_net_rx_poll`.** At the top of the function (after `vn_ensure_buf_ptrs();`), insert:

```c
    /* N1-DEBUG · observe the rings + kick the RX queue every poll.  The scan
     * below still drives delivery; this answers: does used.idx advance past 4
     * when the 5th frame arrives, and does kicking-while-waiting unstick QEMU? */
    {
        static long obs_calls = 0; static int obs_budget = 60; static uint16_t last_u = 0; static int first = 1;
        volatile uint16_t *a_idx = (volatile uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr + 4096 + 2);
        volatile uint16_t *u_idx = (volatile uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr + 8192 + 2);
        __asm__ volatile("" ::: "memory");
        uint16_t a = *a_idx, u = *u_idx; if (first){first=0;last_u=u;}
        vn_out16(0x10, 0);   /* kick RX queue every poll (test: does QEMU resume?) */
        obs_calls++;
        if ((u != last_u || (obs_calls % 100000)==0) && obs_budget>0) {
            volatile uint16_t *a_ring = (volatile uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr + 4096 + 4);
            volatile uint32_t *u_ring = (volatile uint32_t *)((uint8_t *)g_vn_rx_queue_vaddr + 8192 + 4);
            uint16_t nslot = (uint16_t)(u % g_vn_rx_qsz);
            uint16_t ndesc = a_ring[nslot];
            uint32_t uid = u_ring[((u-1)%g_vn_rx_qsz)*2], ulen = u_ring[((u-1)%g_vn_rx_qsz)*2+1];
            printf("[vnet-obs] avail.idx=%u used.idx=%u(prev=%u) head{id=%u len=%u} next_slot=%u->desc%u\n",
                   (unsigned)a,(unsigned)u,(unsigned)last_u,(unsigned)uid,(unsigned)ulen,(unsigned)nslot,(unsigned)ndesc);
            last_u=u; obs_budget--;
        }
    }
```

- [ ] **Step 2: Widen + tick + (already kicks via Step 1) the recv spin.** In `lucas_tcp_recv` (`handlers_net.c:521`), change `for (int i = 0; i < 20000; ++i)` to `for (long i = 0; i < 3000000L; ++i)` and `if ((i & 0xFFF) == 0)` to `if ((i & 0xFF) == 0)` (poll long enough + tick often to span the 301 + retransmits; rx_poll's per-call kick re-arms QEMU).

- [ ] **Step 3: Re-enable `egress-probe` in `demo_commands[]` (late, for the gate).** Add `"egress-probe",` to the array right after the existing `"hello-ssl",` entry.

- [ ] **Step 4: Build + boot with pcap.** `just build 2>&1 | LC_ALL=C grep -aiE error | head` then `just run-egress 200 /tmp/n1a.log`.

- [ ] **Step 5: Commit the instrumentation.** `git add -A && git commit -m "debug(n1): instrument virtio-net RX rings + kick-while-waiting + widen recv spin"`

### Task 2: Diagnose the root cause (investigative — read the instrumented log)

- [ ] **Step 1: Read the observer + the gate.** `LC_ALL=C grep -anE "vnet-obs|got [0-9]+ bytes from the wire|egress-probe\] http|read FAIL|GET sent" /tmp/n1a.log` and inspect `/tmp/egress.pcap` (`tcpdump -nr /tmp/egress.pcap | grep 1.1.1.1`).

- [ ] **Step 2: Decide the root cause from the data:**
  - **If `used.idx` now advances past 4** (kick-while-waiting unstuck QEMU) → root cause = the scan-hack never kicked while waiting (QEMU RX paused). The 301 should now be delivered/read. → go to Task 3 variant **K** (keep the kick-on-poll, make it clean) and likely Task 4 already passes.
  - **If `used.idx` STILL caps at 4** despite kicking + `avail.idx` high → QEMU isn't honoring the published buffers. Inspect `next_slot->descN`: if the desc index is wrong/stale → recycle-bookkeeping bug (variant **R**: rewrite to a proper used-ring consumer that recycles by the ACTUAL completed descriptor id). If the desc is correct but QEMU still won't fill → suspect avail-ring memory not seen by QEMU (variant **B**: re-check the avail ring vaddr/offset + a write barrier before the idx bump).
  - **If the recv loop didn't run** (no `vnet-obs` during the recv window) → the probe's read path didn't execute (control-flow) → fix the probe/recv invocation first.

- [ ] **Step 3: Record the finding** in a comment in the commit message of Task 3.

### Task 3: Implement the fix (leading candidate · refined by Task 2)

**Files:** `src/sotfs/storage_virtio_net.c` (+ `handlers_net.c` if needed)

- [ ] **Step 1: Leading-candidate fix (variant K + R combined) — proper used-ring RX with kick-while-waiting.** Replace the scan-hack body of `virtio_net_rx_poll` with a used-ring consumer:

```c
int virtio_net_rx_poll(uint8_t *out_buf, size_t buf_max, size_t *out_len)
{
    vn_ensure_buf_ptrs();
    static const int VNET_HDR_SIZE = 10;
    static uint16_t g_rx_last_used = 0;
    static uint16_t g_rx_avail_publish = VNET_NUM_RX_BUFS;

    volatile uint16_t *u_idx  = (volatile uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr + 8192 + 2);
    volatile uint32_t *u_ring = (volatile uint32_t *)((uint8_t *)g_vn_rx_queue_vaddr + 8192 + 4);
    uint16_t *rx_avail        = (uint16_t *)((uint8_t *)g_vn_rx_queue_vaddr + 4096);

    /* Re-arm QEMU: kick the RX queue so a paused backend resumes even when we
     * are only polling (the scan-hack only kicked on delivery → 5th frame stuck). */
    vn_out16(0x10, 0);
    __asm__ volatile("" ::: "memory");
    uint16_t cur = *u_idx;
    if (g_rx_last_used == cur) return -1;                 /* nothing new */

    uint16_t slot = (uint16_t)(g_rx_last_used % g_vn_rx_qsz);
    uint32_t id   = u_ring[(size_t)slot * 2];
    uint32_t wlen = u_ring[(size_t)slot * 2 + 1];
    g_rx_last_used++;                                     /* advance even if malformed */
    if (id >= VNET_NUM_RX_BUFS) return -1;

    const uint8_t *buf = (const uint8_t *)g_vn_rx_bufs_vaddr[id];
    if (!buf) return -1;
    size_t frame_len = (wlen > (uint32_t)VNET_HDR_SIZE) ? (size_t)(wlen - VNET_HDR_SIZE) : 0;
    size_t copy_len  = frame_len < buf_max ? frame_len : buf_max;
    memcpy(out_buf, buf + VNET_HDR_SIZE, copy_len);
    *out_len = copy_len;

    /* Recycle descriptor `id` onto the avail ring + kick. */
    rx_avail[2 + (g_rx_avail_publish % g_vn_rx_qsz)] = (uint16_t)id;
    __asm__ volatile("" ::: "memory");
    g_rx_avail_publish++;
    rx_avail[1] = g_rx_avail_publish;
    __asm__ volatile("" ::: "memory");
    vn_out16(0x10, 0);
    return 0;
}
```

Keep the `[vnet-obs]` block (budgeted) during bring-up. **If Task 2 pointed at a different variant** (e.g. used.idx advances with just the kick → the scan-hack + kick-on-poll already works, so prefer the minimal kick-on-poll fix over the rewrite; or a barrier/offset bug → adjust accordingly), implement THAT instead — this is the empirical step.

- [ ] **Step 2: Build + boot.** `just build` then `just run-egress 200 /tmp/n1b.log`.

- [ ] **Step 3: Iterate** on the observer output until `used.idx` advances + the guest reads the 301. Commit when it works: `git add -A && git commit -m "fix(n1): virtio-net RX <root-cause-from-Task-2> · guest reads multi-frame response"`.

### Task 4: Verify Part 1 gate

- [ ] **Step 1:** `LC_ALL=C grep -anE "egress-probe\] http OK|got [0-9]+ bytes from the wire|HTTP/1.1 301" /tmp/n1b.log` — expect the guest reads the 301.
- [ ] **Step 2:** `tcpdump -nr /tmp/egress.pcap | grep 1.1.1.1 | tail` — expect the retransmit storm STOPS (guest ACKed the 301).
- [ ] **Step 3:** Confirm clean POWEROFF + regression-delta 0 (DHCP/TLS/wayland/hello-ssl gates green).
- [ ] **Step 4: Reduce instrumentation** — lower the `[vnet-obs]` budget to ~8 or gate behind a flag (keep a little for forensics), and confirm the per-poll kick is intentional + commented (it's the load-bearing fix, not debug). Re-enable `egress-probe` decision: keep it in the demo (now that the read works) OR revert to manual. Commit.

---

## PART 2 — OpenSSL TLS client over the wire

### Task 5: Pack libssl.so.3 into the sysroot

**Files:** `src/test/sotOs-hello-ssl/fetch-openssl.sh` already vendors `libssl.so.3`; `src/CMakeLists.txt`.

- [ ] **Step 1:** Re-fetch if needed: `cd src/test/sotOs-hello-ssl && bash fetch-openssl.sh` (vendors libssl.so.3 + libcrypto.so.3). `git add -f src/test/sotOs-hello-ssl/libssl.so.3`.
- [ ] **Step 2:** In `src/CMakeLists.txt`, add `set(LUCAS_LIBSSL "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-ssl/libssl.so.3")` near `LUCAS_LIBCRYPTO`, and add `"${LUCAS_LIBSSL}"` to the sysroot-lib `copy` command (so it bakes to `/usr/lib/libssl.so.3`).
- [ ] **Step 3:** Build the image: `cd build && ninja sotfs-img 2>&1 | LC_ALL=C grep -aE "sysroot-pack|libssl|error"` — confirm libssl packed + the sysroot region (16 MiB) not overflowed (libcrypto 4.48 + libssl 0.8 → ~15.2 MiB of 16 · TIGHT, verify "used of 16384" < 16384).
- [ ] **Step 4: Commit.** `git add src/CMakeLists.txt && git add -f src/test/sotOs-hello-ssl/libssl.so.3 && git commit -m "feat(build): pack libssl.so.3 into the sysroot for the TLS client"`

### Task 6: The `tls_egress` fixture (OpenSSL TLS client)

**Files:** Create `src/test/sotOs-tls-egress/tls_egress.c`, `stub_ssl.c`, `Makefile.fixture`, `README.md`, build `tls_egress.bin`.

- [ ] **Step 1: Write `tls_egress.c`.**

```c
/* sotOs · real TLS handshake over the wire · OpenSSL TLS client (Tier-0e egress).
 * socket → connect host:443 → SSL_connect (handshake) → GET → SSL_read → gate. */
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
static void wl(const char *s){ write(1, s, strlen(s)); }
int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { wl("[tls-egress] socket FAIL\n"); _exit(1); }
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(443);
    sa.sin_addr.s_addr = inet_addr("1.1.1.1");
    wl("[tls-egress] connecting 1.1.1.1:443 ...\n");
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { wl("[tls-egress] connect FAIL\n"); _exit(1); }
    wl("[tls-egress] TCP connect OK · TLS handshake ...\n");

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { wl("[tls-egress] CTX FAIL\n"); _exit(1); }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);   /* no CA bundle · prove the handshake */
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) { wl("[tls-egress] handshake FAIL\n"); _exit(1); }
    char line[96]; const char *cipher = SSL_get_cipher(ssl);
    int n = 0; const char *p = "[tls-egress] handshake OK · "; memcpy(line, p, strlen(p)); n = strlen(p);
    for (const char *q = cipher; *q && n < 90; ++q) line[n++] = *q;
    line[n++] = '\n'; write(1, line, n);

    const char *req = "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";
    SSL_write(ssl, req, (int)strlen(req));
    char buf[256]; int r = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (r > 0) { wl("[tls-egress] read OK · "); write(1, buf, r > 40 ? 40 : r); wl("\n"); }
    else wl("[tls-egress] read (no app data · handshake still proven)\n");
    _exit(0);   /* skip OpenSSL atexit cleanup (cf. D3) */
}
```

- [ ] **Step 2: Write `stub_ssl.c`** (link-time stubs · the musl-cross `ld` can't read the real `.relr.dyn`; SONAMEs `libssl.so.3` + `libcrypto.so.3`):

```c
/* Link-time stubs · RUN against the real libssl/libcrypto (sysroot). */
void SSL_CTX_new(void){} void TLS_client_method(void){} void SSL_CTX_set_verify(void){}
void SSL_new(void){} void SSL_set_fd(void){} void SSL_connect(void){}
void SSL_get_cipher_name(void){} void SSL_write(void){} void SSL_read(void){}
/* libcrypto symbols pulled transitively are resolved at runtime via NEEDED. */
```

(Note: `SSL_get_cipher` is a macro → `SSL_CIPHER_get_name(SSL_get_current_cipher())`; if the stub misses a symbol the link error names it — add it. Two stub `.so`s: `libssl.so.3` exporting the SSL_* names, `libcrypto.so.3` exporting any libcrypto names referenced.)

- [ ] **Step 3: Write `Makefile.fixture`** (mirror hello-ssl's stub-link; build a libssl.so + libcrypto.so stub, link `tls_egress` with `-lssl -lcrypto -Wl,-rpath,/lib`, headers from `/tmp/openssl-dev/include`). Build: `make -f Makefile.fixture` → verify `readelf -d tls_egress.bin | grep -E "NEEDED|RUNPATH"` shows `libssl.so.3` + `libcrypto.so.3` + RUNPATH `/lib`.

- [ ] **Step 4: README** documenting the fixture (real TLS client · VERIFY_NONE · stub-link · _exit).

- [ ] **Step 5: Commit.** `git add src/test/sotOs-tls-egress/{tls_egress.c,stub_ssl.c,Makefile.fixture,README.md} && git add -f src/test/sotOs-tls-egress/tls_egress.bin && git commit -m "feat(test): tls_egress · OpenSSL TLS client fixture (handshake over the wire)"`

### Task 7: Pack + wire the `tls-egress` command

**Files:** `src/CMakeLists.txt`, `src/sotshell/main.c`

- [ ] **Step 1:** CMake: `set(LUCAS_TLS_EGRESS "${CMAKE_SOURCE_DIR}/src/test/sotOs-tls-egress/tls_egress.bin")` + append `"${LUCAS_TLS_EGRESS}"` to the binstore packer line (10th entry · MAX 16). Verify `ninja sotfs-img` packs it (offset < 60 MiB).
- [ ] **Step 2:** sotshell: add `cmd_tls_egress` (mirror `cmd_egress_probe` · binname `tls_egress.bin`, `initial_tier=3` Tier-0e, `trusted=1`, PLEDGE_ALL) + dispatch `"tls-egress"` + a `demo_commands[]` entry after `egress-probe`.
- [ ] **Step 3:** Build: `ninja sotOs-shell 2>&1 | LC_ALL=C grep -aiE "error|tls_egress"`.
- [ ] **Step 4: Commit.** `git add src/CMakeLists.txt src/sotshell/main.c && git commit -m "feat(sotshell): tls-egress command + pack tls_egress.bin"`

### Task 8: Integrated boot — the TLS-over-wire gate

- [ ] **Step 1:** `just build` then `just run-egress 240 /tmp/tls.log` (pcap on).
- [ ] **Step 2: Gate.** `LC_ALL=C grep -anE "tls-egress\]|handshake OK|handshake FAIL|UnknownSyscall" /tmp/tls.log` — expect `[tls-egress] TCP connect OK`, `[tls-egress] handshake OK · <cipher>` (e.g. `TLS_AES_256_GCM_SHA384`), ideally `[tls-egress] read OK · HTTP/1.1 ...`.
- [ ] **Step 3: pcap proof.** `tcpdump -nr /tmp/egress.pcap | grep -E "1.1.1.1.443" | head` — expect a real TLS exchange (ClientHello → ServerHello, port 443) with 1.1.1.1.
- [ ] **Step 4: Triage.** Handshake stalls mid-exchange → Part 1 RX not robust under the multi-frame cert chain (large records) → revisit the used-ring consumer (it must drain ALL pending used entries, possibly >1 per poll, and the recv spin must keep polling). `UnknownSyscall` from libssl → add the syscall (reactive). connect timeout → widen the Tier-0e connect spin.
- [ ] **Step 5:** Confirm clean POWEROFF + regression-delta 0. Final commit.

---

## Self-Review (against the spec)

**Spec coverage:** Part 1 (empirical RX fix · instrument→diagnose→fix→gate) → Tasks 1-4. Part 2 (OpenSSL TLS client · VERIFY_NONE · 1.1.1.1:443 · stub-link · pack libssl) → Tasks 5-8. Multi-frame stress (cert chain) → Task 8 Step 4. ✔

**Placeholder scan:** Task 2 (diagnose) and Task 3 Step 1's "if Task 2 pointed elsewhere, implement THAT" are INHERENT to an empirical debug (the operator chose instrument-first) — not placeholders; the leading-candidate fix is fully coded. Task 6 stub symbol list may need a symbol added per the link error (Step 2 notes this) — concrete + self-correcting.

**Type consistency:** `g_rx_last_used`/`g_rx_avail_publish`/`g_vn_rx_qsz`/`g_vn_rx_bufs_vaddr`/`VNET_HDR_SIZE` match the existing driver. `tls_egress` SSL_* calls match the stub + the real libssl. `_exit` (cf. D3) used to skip OpenSSL atexit. Stub-link + `/lib`→sysroot alias reused from D3.

**Carried risk:** Part 1's root cause is unconfirmed (empirical · the whole point of Task 2). Part 2 depends on Part 1 being robust under multi-frame TLS records — the real end-to-end test.
