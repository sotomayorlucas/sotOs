# sotNet γ-3-γ-2b · real client↔responder TLS handshake over the byte-pipe — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A real C TLS client (`sotOs-tls-probe`, BearSSL `br_ssl_client` on guest musl) running as a sandboxed Tier-2 sotbox completes a TLS 1.2 handshake against the responder's `br_ssl_server`, every byte crossing the cross-vspace byte-pipe.

**Architecture:** Four pieces, de-risk-ordered: (1) build BearSSL for the guest ABI + a pre-built guest fixture (host-built `.bin`, committed · the fixture also runs natively on the host for a build smoke); (2) connected-socket byte-pipe transport in lucas (store the `connect()` peer on the fd; connected `send()` pushes c2p keyed by that peer; `recvfrom` drains p2c as a stream); (3) the responder's per-connection `br_ssl_server` session table + engine pump replacing the persona one-shot (the echo-probe path is kept for the byte-pipe gate); (4) the fixture as a real BearSSL client → the handshake + gate.

**Tech Stack:** C, BearSSL 0.6, guest Alpine musl (`src/test/musl-x86_64`), seL4, the byte-pipe (`include/sotnet/bytepipe.h`), CMake + a host `Makefile.fixture`.

**Spec:** `docs/superpowers/specs/2026-05-30-sotnet-tls-bearssl-2b-design.md`

**Verification model:** sotOs has no host unit harness; the oracle is the boot serial. Each task: `just build` (clean) → fresh image → `just run-headless 160 <unique /tmp log>` → grep the gate → **regression-delta vs v0.52.0** (per the sandbox-smoke-baseline discipline) → no rootserver fault. **NEVER `pkill` the operator's QEMU.** Guest fixtures are raw-syscall x86_64 static ELFs → some smokes also run **natively on the host**. Controller eyeballs the TLS lines · neutral framing for any subagent.

**KEY DESIGN DECISION (resolved at planning · refines the spec's "recvfrom drains p2c directly"):**
The p2c ring is SPSC — one consumer. orch and lucas are the **same single-threaded process**, so `recvfrom` and orch's main-loop drain share **one** read cursor `g_p2c_rd`. Rule: orch's opportunistic drain (`orch_bytepipe_drain_p2c`) **yields** when a sotbox is parked on `recvfrom` for the p2c meta's pid (lets `recvfrom` consume the stream); otherwise it drains to the 256-byte queue (the synthetic pid=99 echo probe path · the `SOTNET·bytepipe` gate survives). The phantom keeps the `BYTEPIPE-PROBE` echo branch (→ orch-drain → gate) and routes all OTHER c2p bytes to the TLS engine.

---

## File Structure

**New:**
- `src/test/sotOs-tls-probe/` — the guest fixture: `tls_probe.c` (source), `Makefile.fixture` (host build recipe · compiles BearSSL-for-guest + the probe + guest musl → `tls_probe.bin`), `tls_probe.bin` (committed pre-built), `CMakeLists.txt` (CACHE FILEPATH marker), `README.md` (rebuild doc).
- `include/net-phantom/tls_session.h` (optional split) — the responder session-table API, if `main.c` grows unwieldy. Else inline in `main.c`.

**Modified:**
- `src/lucas/state.h:84` — `lucas_fd_t`: add `connect_peer_ip_be`, `connect_peer_port_be` (the recv stream uses the shared `g_p2c_rd`, so NO per-fd cursor).
- `src/lucas/handlers_net.c` — connect-peer storage (~329); connected-`send` c2p push (~484); `recvfrom` p2c stream drain (~694); zero-init fields (~108).
- `src/orch/main.c` — `orch_bytepipe_drain_p2c` yields to a parked recv-waiter.
- `src/net-phantom/main.c` — session table + engine pump (replace the persona block 132-172; keep the echo branch).
- `src/test/CMakeLists.txt`, `src/orch/CMakeLists.txt`, `src/root/CMakeLists.txt` — register `tls_probe.bin` in the CPIO.
- `src/sotshell/main.c` — `cmd_tls_probe` + `demo_commands[]`.
- `docs/.../2026-05-30-sotnet-tls-bearssl-2b-design.md` — mark SHIPPED (Task 5).

---

## Task 1: Guest BearSSL build + the fixture skeleton (the new-toolchain de-risk)

Build BearSSL for the guest ABI and stand up the `tls_probe` fixture as a **`br_sha256` smoke** first (no networking) — proving the guest BearSSL build + the fixture plumbing + that it runs both natively and as a sotbox.

**Files:**
- Create: `src/test/sotOs-tls-probe/tls_probe.c`, `Makefile.fixture`, `CMakeLists.txt`, `tls_probe.bin` (built), `README.md`
- Modify: `src/test/CMakeLists.txt`, `src/orch/CMakeLists.txt`, `src/root/CMakeLists.txt`, `src/sotshell/main.c`

- [ ] **Step 1: Write `src/test/sotOs-tls-probe/tls_probe.c` (sha256 smoke)**

```c
/* sotOs · guest fixture · sotOs-tls-probe (γ-3-γ-2b).
 * Stage 1 (this commit): a BearSSL build smoke — hash a known string and print
 * the digest, proving BearSSL links + runs in a guest. Stage 2 (Task 4) adds
 * the TLS client. Links BearSSL + the guest Alpine musl. */
#include <bearssl.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    br_sha256_context c;
    unsigned char out[32];
    br_sha256_init(&c);
    br_sha256_update(&c, "abc", 3);
    br_sha256_out(&c, out);
    /* SHA-256("abc") = ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad */
    printf("[tls-probe] bearssl sha256(abc)=");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
```

- [ ] **Step 2: Write `src/test/sotOs-tls-probe/Makefile.fixture` (host build of BearSSL-guest + the probe)**

```make
# sotOs · host build recipe for tls_probe.bin (γ-3-γ-2b · NOT invoked by CMake).
# Compiles BearSSL (portable paths) + tls_probe.c against the guest Alpine musl,
# producing a raw-syscall static x86_64 ELF. Run: make -f Makefile.fixture
REPO    := $(abspath $(CURDIR)/../../..)
BEAR    := $(REPO)/external/bearssl
MUSL    := $(REPO)/src/test/musl-x86_64
CC      := gcc
BRFLAGS := -DBR_AES_X86NI=0 -DBR_SSE2=0 -DBR_RDRAND=0 -DBR_POWER8=0
CFLAGS  := -Os -no-pie -nostdlib -static -ffreestanding -fno-stack-protector \
           -Wl,--build-id=none -nostdinc \
           -isystem $(MUSL)/include -isystem $(shell $(CC) -print-file-name=include) \
           -I$(BEAR)/inc -I$(BEAR)/src $(BRFLAGS)
BEAR_SRCS := $(shell find $(BEAR)/src -name '*.c' | sort)
CRT     := $(MUSL)/lib/crt1.o $(MUSL)/lib/crti.o
CRTN    := $(MUSL)/lib/crtn.o
LIBC    := $(MUSL)/lib/libc.a

tls_probe.bin: tls_probe.c $(BEAR_SRCS)
	$(CC) $(CFLAGS) -o $@ $(CRT) tls_probe.c $(BEAR_SRCS) $(LIBC) $(CRTN)
	strip $@
	@echo "built $@ ($$(stat -c%s $@) bytes)"
```

(Note: the link order — crt1/crti, objects, libc.a, crtn — matches the guest fixtures. `find … *.c` recompiles all BearSSL each build; acceptable for a one-time fixture build. If too slow, pre-archive `bearssl-guest.a` once and link that.)

- [ ] **Step 3: Build the fixture on the host + verify the digest natively**

Run:
```bash
cd /home/lkz/sotOs/src/test/sotOs-tls-probe
make -f Makefile.fixture
./tls_probe.bin
```
Expected: `[tls-probe] bearssl sha256(abc)=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`. This proves the **guest BearSSL build** works (the digest is correct → the crypto compiled + runs). If the link fails (missing symbol, musl edge), fix the Makefile flags here — this is the C1 de-risk, before any sotOs integration.

- [ ] **Step 4: Write `CMakeLists.txt` + `README.md` + register in the build**

`src/test/sotOs-tls-probe/CMakeLists.txt`:
```cmake
# sotOs · tls-probe guest fixture · pre-built .bin (see Makefile.fixture).
set(TLS_PROBE_BIN "${CMAKE_CURRENT_SOURCE_DIR}/tls_probe.bin"
    CACHE FILEPATH "Pre-built sotOs-tls-probe guest binary" FORCE)
if(NOT EXISTS "${TLS_PROBE_BIN}")
    message(WARNING "sotOs-tls-probe: ${TLS_PROBE_BIN} missing · run Makefile.fixture")
endif()
```
`README.md`: one paragraph — what it is + `make -f Makefile.fixture` to rebuild.

Add to `src/test/CMakeLists.txt` (after the last `add_subdirectory`): `add_subdirectory(sotOs-tls-probe)`.

In `src/orch/CMakeLists.txt`: add `"${TLS_PROBE_BIN}"` to the `ORCH_CHILD_BINS` list AND to the `MakeCPIO(... DEPENDS ...)` list (grep `ORCH_CHILD_BINS` + `MakeCPIO` for the exact lines).

(Check `src/root/CMakeLists.txt` — if it has its own `CHILD_BINS`/`children_archive`, add `"${TLS_PROBE_BIN}"` there too so a root-spawn path can find it; if only orch spawns fixtures, orch alone suffices.)

- [ ] **Step 5: Register `cmd_tls_probe` + auto-run in sotShell**

In `src/sotshell/main.c`: add `static int cmd_tls_probe(seL4_CPtr orch_ep);` (with the other decls ~160); a `cmd_tls_probe` body mirroring `cmd_procd_cond_test` (≈1690-1718) but `binname="tls_probe.bin"`, `argv[0]="tls_probe"`, `initial_tier=0`, `pledge=(uint64_t)-1`; a dispatch case in `run_command` (`if (strcmp(cmd,"tls-probe")==0) return cmd_tls_probe(orch_ep);`); and `"tls-probe",` in `demo_commands[]`.

- [ ] **Step 6: Build + fresh boot → fixture runs as a guest**

```bash
cd /home/lkz/sotOs && just build 2>&1 | tail -2
pgrep -af qemu | grep -v grep && echo "QEMU RUNNING — STOP" || true
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/tls2b-t1.log 2>&1 | tail -1
grep -aE "tls-probe\] bearssl sha256" /tmp/tls2b-t1.log
```
Expected: the same correct digest line, now printed by the fixture running as a sotbox. Confirms guest build + CPIO + spawn + auto-run. Regression-delta vs v0.52.0; no rootserver fault.

- [ ] **Step 7: Commit**

```bash
git add src/test/sotOs-tls-probe src/test/CMakeLists.txt src/orch/CMakeLists.txt src/root/CMakeLists.txt src/sotshell/main.c
git commit -m "feat(sotnet): guest BearSSL build + sotOs-tls-probe fixture (sha256 smoke) · γ-3-γ-2b task 1"
```

---

## Task 2: Connected-socket byte-pipe transport (lucas · boot-load-bearing)

Make a connected stream socket flow over the byte-pipe: store the `connect()` peer on the fd; connected `send()` pushes c2p keyed by that peer; `recvfrom` drains p2c as a stream (shared cursor). Verify with a plaintext round-trip against the responder's echo branch.

**Files:**
- Modify: `src/lucas/state.h`, `src/lucas/handlers_net.c`, `src/orch/main.c`, `src/net-phantom/main.c` (extend the echo marker), `src/test/sotOs-tls-probe/tls_probe.c` (plaintext round-trip)

- [ ] **Step 1: Add connect-peer fields to `lucas_fd_t`**

In `src/lucas/state.h`, after the `phantom_recv_consumed` field (~line 83):
```c
    uint32_t connect_peer_ip_be;   /* γ-3-γ-2b · connected-socket peer (NBO)   */
    uint32_t connect_peer_port_be; /* γ-3-γ-2b · (port in low 16 bits, NBO)    */
```
(Recv uses the shared `g_p2c_rd` cursor, NOT a per-fd cursor — single-consumer.)

- [ ] **Step 2: Zero-init in `alloc_sotnet_fd`**

In `src/lucas/handlers_net.c` `alloc_sotnet_fd` (~108-120), after the fd fields are set:
```c
            st->fds[i].connect_peer_ip_be   = 0;
            st->fds[i].connect_peer_port_be = 0;
```

- [ ] **Step 3: Store the peer in `lucas_sys_connect`**

In `lucas_sys_connect`, right after the auto-promote block (~line 329, where `sa.addr_be`/`sa.port_be` are parsed and is_shadow is set):
```c
    /* γ-3-γ-2b · cache the connect peer so a connected send()/recv() (no
     * per-call address) can route over the byte-pipe. */
    st->fds[fd].connect_peer_ip_be   = sa.addr_be;
    st->fds[fd].connect_peer_port_be = sa.port_be;
```

- [ ] **Step 4: Connected `send()` (dest=NULL) uses the stored peer**

In `lucas_sys_sendto`, the `is_shadow` redirect branch reads the dest from the sockaddr. Make `dest_vaddr==0` (connected send) use the fd's peer instead of dropping. At the top of the is_shadow branch, before parsing the dest sockaddr, resolve `(dst_ip_be,dst_port_be)`:
```c
    if (st->functor && st->functor->is_shadow) {
        uint32_t dst_ip_be   = 0;
        uint16_t dst_port_be = 0;
        if (dest_vaddr == 0) {
            /* connected send · use the connect() peer */
            dst_ip_be   = st->fds[fd].connect_peer_ip_be;
            dst_port_be = (uint16_t)st->fds[fd].connect_peer_port_be;
            if (dst_ip_be == 0) return -(int64_t)LX_ENOTCONN;
        } else {
            struct sockaddr_in_min { uint16_t family, port_be; uint32_t addr_be; }
                __attribute__((packed)) sa;
            memset(&sa, 0, sizeof(sa));
            if (lucas_copy_from_client(st, (uintptr_t)dest_vaddr, &sa, sizeof(sa)) == 0) {
                dst_ip_be = sa.addr_be; dst_port_be = sa.port_be;
            }
        }
        /* ... existing dst_port_h DNS check + c2p push + redirect, unchanged,
         *     now also reached by the connected-send path ... */
```
(Reuse the existing c2p-push + `phantom_record_redirect` body below this. The payload copy must use `udp_payload`/`lucas_copy_from_client(buf_vaddr, …)` as the byte-pipe c2p push already does. Verify `LX_ENOTCONN` exists in the errno set; if not, return `-(int64_t)107`.)

- [ ] **Step 5: `recvfrom` drains p2c as a stream (shared cursor)**

In `lucas_sys_recvfrom`, in the `is_phantom_redirected` block (~694), BEFORE the static-stub / 256-queue path, drain p2c directly via the shared `g_p2c_rd` (exposed by orch):
```c
        /* γ-3-γ-2b · stream recv from the p2c ring (multi-KB · partial reads).
         * Uses the SHARED orch cursor (orch+lucas are one thread; orch's
         * opportunistic drain yields when a waiter is parked · see orch_main). */
        if (orch_bytepipe_ready()) {
            extern uint32_t orch_bytepipe_p2c_pull(uint8_t *dst, uint32_t max);
            static uint8_t rbuf[8192];
            uint32_t cap = buf_size < sizeof(rbuf) ? (uint32_t)buf_size : sizeof(rbuf);
            uint32_t got = orch_bytepipe_p2c_pull(rbuf, cap);
            if (got > 0) {
                if (buf_vaddr && lucas_copy_to_client(st, (uintptr_t)buf_vaddr, rbuf, got) != 0)
                    return -(int64_t)LX_EFAULT;
                printf("[tls-net] pid=%d recv fd=%lu · %u B from p2c (stream)\n",
                       st->fake_pid, (unsigned long)fd, got);
                return (int64_t)got;
            }
            /* p2c empty → fall through to park (BG2) unless MSG_DONTWAIT */
        }
```
Add the accessor in `src/orch/main.c` (next to `orch_bytepipe_ready`):
```c
/* γ-3-γ-2b · pull up to max bytes from p2c using the shared read cursor. */
uint32_t orch_bytepipe_p2c_pull(uint8_t *dst, uint32_t max) {
    if (!g_bytepipe_ready) return 0;
    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
    return bytepipe_pull(p2c, &g_p2c_rd, dst, max);
}
```

- [ ] **Step 6: orch's opportunistic drain yields to a parked recv-waiter**

In `src/orch/main.c` `orch_bytepipe_drain_p2c`, after confirming new data, peek the meta pid and skip if a sotbox is parked on recv for it (recvfrom will pull):
```c
    /* γ-3-γ-2b · if a sotbox is parked on recvfrom for this reply's pid, yield:
     * recvfrom drains the stream directly (shared cursor). Only the synthetic
     * pid=99 probe (no waiter) is delivered via the queue here. */
    uint32_t peek_pid = p2c->meta_pid;
    extern int lucas_recv_waiter_present(uint32_t pid);
    if (lucas_recv_waiter_present(peek_pid)) {
        return;  /* leave bytes + cursor for recvfrom */
    }
```
Add `lucas_recv_waiter_present` in `handlers_net.c` (scan `sotbox_get_slot` for `SOTBOX_STATE_WAITING_FOR_RECV && fake_pid==pid`, mirroring `lucas_recv_wake_waiter`).

- [ ] **Step 7: Plaintext round-trip — extend the fixture + the echo marker**

Temporarily make `tls_probe.c` (still Stage-1) do: `socket(AF_INET,SOCK_STREAM)` → `connect("10.0.2.9":4433)` → `send("TLSPROBE-PING-"+200B)` → `recv(buf)` → verify the echoed bytes match. Rebuild `tls_probe.bin` (Makefile.fixture). In `src/net-phantom/main.c`, extend the echo marker check to also echo bytes starting with `"TLSPROBE-PING-"` (alongside `BYTEPIPE-PROBE-`). Build + boot:
```bash
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/tls2b-t2.log 2>&1 | tail -1
grep -aE "TLSPROBE-PING|tls-net\] pid=.* from p2c|c2p rx|tls-probe\] echo (ok|OK)" /tmp/tls2b-t2.log
```
Expected: the fixture sends 200+ bytes (c2p), the responder echoes, `recvfrom` streams them back from p2c, the fixture verifies the echo. Proves the connected-socket transport + multi-KB stream delivery over the byte-pipe, **before TLS**. Regression-delta; no rootserver fault.

- [ ] **Step 8: Commit**

```bash
git add src/lucas/state.h src/lucas/handlers_net.c src/orch/main.c src/net-phantom/main.c src/test/sotOs-tls-probe
git commit -m "feat(sotnet): connected-socket byte-pipe transport (connect-peer + stream recv from p2c) · γ-3-γ-2b task 2"
```

---

## Task 3: Responder TLS server — session table + engine pump

Replace the persona one-shot with a per-connection `br_ssl_server` state machine; keep the echo branch (probe + the Task-2 plaintext marker stay working).

**Files:**
- Modify: `src/net-phantom/main.c`

- [ ] **Step 1: Session table (after `g_c2p_rd`, ~line 43)**

```c
/* γ-3-γ-2b · per-connection TLS server sessions, keyed by (pid,dst). */
#include "tls_rng.h"
#include <net-phantom/tls_cert.h>
#define TLS_SESS_MAX 4
typedef struct {
    int used; uint32_t pid, dst_ip_be; uint16_t dst_port_be; uint32_t last_seen;
    br_ssl_server_context sc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
    int announced;  /* logged "handshake complete" once */
} tls_sess_t;
static tls_sess_t g_tls_sess[TLS_SESS_MAX];
static uint32_t g_tls_clock;  /* monotonic LRU tick */
```

- [ ] **Step 2: Session lookup/alloc + init helper**

```c
static tls_sess_t *tls_sess_get(uint32_t pid, uint32_t ip_be, uint16_t port_be) {
    g_tls_clock++;
    tls_sess_t *lru = &g_tls_sess[0];
    for (int i = 0; i < TLS_SESS_MAX; i++) {
        tls_sess_t *s = &g_tls_sess[i];
        if (s->used && s->pid==pid && s->dst_ip_be==ip_be && s->dst_port_be==port_be) {
            s->last_seen = g_tls_clock; return s;
        }
        if (!s->used) lru = s;
        else if (s->last_seen < lru->last_seen) lru = s;
    }
    /* miss → (re)init the LRU/free slot as a fresh server session */
    tls_sess_t *s = lru;
    s->used=1; s->pid=pid; s->dst_ip_be=ip_be; s->dst_port_be=port_be;
    s->last_seen=g_tls_clock; s->announced=0;
    br_ssl_server_init_minr2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
    br_ssl_engine_set_buffer(&s->sc.eng, s->iobuf, sizeof s->iobuf, 1);
    uint8_t seed[32]; tls_rng_fill(seed, sizeof seed);
    br_ssl_engine_inject_entropy(&s->sc.eng, seed, sizeof seed);  /* BEFORE reset */
    br_ssl_server_reset(&s->sc);
    return s;
}
```

- [ ] **Step 3: Replace the persona block with the TLS pump**

In the `ORCH_OP_PHANTOM_REDIRECT` handler, after the c2p drain (`c2p_rx`/`got`) and the echo-marker branch (kept), replace the persona block with:
```c
            else if (g_bytepipe_ready && got > 0 && g_orch_callback_ep != 0) {
                tls_sess_t *s = tls_sess_get(pid, dst_ip_be, dst_port_be);
                br_ssl_engine_context *eng = &s->sc.eng;
                /* feed the client's flight into the engine */
                uint32_t fed = 0;
                while (fed < got) {
                    size_t rlen = 0;
                    unsigned char *rbuf = br_ssl_engine_recvrec_buf(eng, &rlen);
                    if (rlen == 0) break;            /* engine has output to flush first */
                    size_t n = (got-fed < rlen) ? (got-fed) : rlen;
                    memcpy(rbuf, c2p_rx+fed, n);
                    br_ssl_engine_recvrec_ack(eng, n); fed += n;
                }
                /* drain engine output (ServerHello+Cert+… / Finished) into p2c */
                bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                bytepipe_set_meta(p2c, pid, dst_ip_be, dst_port_be);
                uint32_t pushed = 0;
                for (;;) {
                    size_t slen = 0;
                    unsigned char *sbuf = br_ssl_engine_sendrec_buf(eng, &slen);
                    if (slen == 0) break;
                    uint32_t w = bytepipe_push(p2c, sbuf, (uint32_t)slen);
                    br_ssl_engine_sendrec_ack(eng, w); pushed += w;
                    if (w < slen) break;             /* ring full · backpressure */
                }
                if (pushed) seL4_NBSend(g_orch_callback_ep,
                        seL4_MessageInfo_new(ORCH_OP_PHANTOM_RESPONSE, 0, 0, 0));
                unsigned st_flags = br_ssl_engine_current_state(eng);
                if (!s->announced && (st_flags & BR_SSL_SENDAPP) &&
                    br_ssl_engine_last_error(eng) == 0) {
                    br_ssl_session_parameters sp;
                    br_ssl_engine_get_session_parameters(eng, &sp);
                    printf("[phantom-srv] TLS handshake complete · pid=%u suite=0x%04x\n",
                           pid, (unsigned)sp.cipher_suite);
                    s->announced = 1;
                }
                if (br_ssl_engine_last_error(eng) != 0) {
                    printf("[phantom-srv] TLS error · pid=%u err=%d\n",
                           pid, br_ssl_engine_last_error(eng));
                    s->used = 0;  /* drop the slot */
                }
            }
```
Keep the existing `BYTEPIPE-PROBE`/`TLSPROBE-PING` echo branch ahead of this `else if` and the MR fallback after.

- [ ] **Step 4: Build + boot (no client yet → just confirms it compiles + boots clean)**

```bash
just build 2>&1 | tail -2
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/tls2b-t3.log 2>&1 | tail -1
grep -aE "self-handshake OK|TLS error|phantom-srv\] spawned" /tmp/tls2b-t3.log
```
Expected: clean compile; the 2a `BEARSSL·self-handshake OK` still fires; no new fault. (The session pump isn't exercised until the client fixture in Task 4.) Regression-delta vs v0.52.0.

- [ ] **Step 5: Commit**

```bash
git add src/net-phantom/main.c
git commit -m "feat(sotnet): responder per-connection TLS session table + engine pump · γ-3-γ-2b task 3"
```

---

## Task 4: The fixture as a real BearSSL client → the handshake + gate

Upgrade `tls_probe.c` to a `br_ssl_client` doing a real TLS 1.2 handshake against the responder over the byte-pipe.

**Files:**
- Modify: `src/test/sotOs-tls-probe/tls_probe.c` (+ rebuild `tls_probe.bin`)

- [ ] **Step 1: Rewrite `tls_probe.c` as a BearSSL client**

```c
/* sotOs · guest fixture · sotOs-tls-probe · BearSSL TLS 1.2 client (γ-3-γ-2b). */
#include <bearssl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include "probe_ta.h"   /* the responder's pinned trust anchor (TAS/TAS_LEN) */

static int g_fd;
static int sock_read(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx; for (;;) { int r = (int)recv(g_fd, buf, len, 0);
        if (r <= 0) return -1; return r; } }
static int sock_write(void *ctx, const unsigned char *buf, size_t len) {
    (void)ctx; int w = (int)send(g_fd, buf, len, 0); return w <= 0 ? -1 : w; }

int main(void) {
    g_fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; memset(&sa,0,sizeof sa);
    sa.sin_family = AF_INET; sa.sin_port = htons(4433);
    sa.sin_addr.s_addr = htonl(0x0A000209); /* 10.0.2.9 · non-local → Tier-2 redirect */
    if (connect(g_fd, (struct sockaddr*)&sa, sizeof sa) != 0) {
        printf("[tls-probe] connect failed\n"); return 1; }

    br_ssl_client_context cc; br_x509_minimal_context xc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
    br_ssl_client_init_full(&cc, &xc, TAS, TAS_LEN);
    br_x509_minimal_set_time(&xc, 740163u, 0u);   /* no RTC · in cert window */
    br_ssl_engine_set_buffer(&cc.eng, iobuf, sizeof iobuf, 1);
    unsigned char seed[32];
    /* guest entropy: rdtsc (same honeypot rationale) */
    { unsigned lo,hi; __asm__ __volatile__("rdtsc":"=a"(lo),"=d"(hi));
      for (int i=0;i<32;i++) seed[i]=(unsigned char)((lo>>(i&7))^(hi>>(i&7))^i); }
    br_ssl_engine_inject_entropy(&cc.eng, seed, sizeof seed);
    br_ssl_client_reset(&cc, "sotos-phantom", 0);

    br_sslio_context io;
    br_sslio_init(&io, &cc.eng, sock_read, NULL, sock_write, NULL);
    /* Drive the handshake to completion (flush forces it). */
    if (br_sslio_flush(&io) != 0 || br_ssl_engine_last_error(&cc.eng) != 0) {
        printf("[tls-probe] handshake FAILED · err=%d\n",
               br_ssl_engine_last_error(&cc.eng)); return 1;
    }
    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(&cc.eng, &sp);
    printf("[tls-probe] handshake OK · suite=0x%04x\n", (unsigned)sp.cipher_suite);
    return 0;
}
```
Create `src/test/sotOs-tls-probe/probe_ta.h` from the responder cert's trust anchor: `external/bearssl/build/brssl ta /tmp/bearssl-fetch/crt.pem` → wrap as `TAS`/`TAS_LEN` (same as `include/net-phantom/tls_cert.h`'s TA section · the SAME cert the responder serves). Add `probe_ta.h` to the Makefile.fixture include path.

- [ ] **Step 2: Rebuild the fixture + (optional) host smoke**

```bash
cd /home/lkz/sotOs/src/test/sotOs-tls-probe && make -f Makefile.fixture && ls -l tls_probe.bin
```
(The handshake can't run natively — no responder — but the link must succeed: BearSSL client + sockets + guest musl.)

- [ ] **Step 3: Build + fresh boot → the real handshake + gate**

```bash
cd /home/lkz/sotOs
rm -f build/images/sotfs.img && just build 2>&1 | tail -1
just run-headless 160 /tmp/tls2b-t4.log 2>&1 | tail -1
grep -aE "tls-probe\] handshake OK|phantom-srv\] TLS handshake complete|tls-probe\] handshake FAILED|TLS error" /tmp/tls2b-t4.log
```
Expected (gate `PHANTOM·tls-handshake`):
- `[tls-probe] handshake OK · suite=0x009c`
- `[phantom-srv] TLS handshake complete · pid=… suite=0x009c`

Both sides agree the handshake completed over the byte-pipe. Verify no rootserver fault, clean poweroff, **regression-delta vs v0.52.0** (the 2a `BEARSSL·self-handshake` + the byte-pipe gate + demo self-tests still fire). **Controller eyeballs the full log.** If the handshake stalls/fails, inspect the BearSSL error codes on both sides (recall the 2a edges: entropy-before-reset, x509 time) and the flight delivery (c2p/p2c byte counts per round).

- [ ] **Step 4: Commit**

```bash
git add src/test/sotOs-tls-probe
git commit -m "feat(sotnet): sotOs-tls-probe BearSSL client · real TLS 1.2 handshake over the byte-pipe · gate PHANTOM·tls-handshake · γ-3-γ-2b task 4"
```

---

## Task 5: Docs + super-PR + tag

- [ ] **Step 1:** Mark 2b SHIPPED in `docs/.../2026-05-30-sotnet-tls-bearssl-2b-design.md` (the real handshake completes · suite 0x009c · regression-delta 0 · 2c unblocked). Commit.
- [ ] **Step 2:** Hand to the controller for `superpowers:finishing-a-development-branch`: super-PR squash → main, tag `v0.53.0-sotnet-tls-handshake`, push, prune. Update `project_sotnet_phantom.md` memory (2b shipped · the p2c single-consumer/yield rule · connect-peer transport · guest fixture build) + `MEMORY.md`.

---

## Self-Review

**Spec coverage:** C1 guest-musl build → Task 1; C2 connect-peer + connected-send + multi-KB recv → Task 2; C3 session table + pump → Task 3; C4 client fixture + handshake + gate → Task 4; docs/release → Task 5. ✓ The spec's "recvfrom drains p2c directly" is refined to the shared-cursor/yield model (documented in the header) — resolves the SPSC dual-consumer hazard the spec didn't address. ✓

**Placeholder scan:** no TBD/TODO; code shown for every step. The one host-generated artifact is `probe_ta.h` (brssl ta output · Task 4 Step 1, exact command given) + `tls_probe.bin` (Makefile.fixture · committed). ✓

**Type/name consistency:** `tls_sess_t`, `tls_sess_get`, `g_tls_sess`, `orch_bytepipe_p2c_pull`, `lucas_recv_waiter_present`, `connect_peer_ip_be/port_be`, `g_p2c_rd` (shared), gate strings `[tls-probe] handshake OK · suite=0x%04x` + `[phantom-srv] TLS handshake complete` — consistent across tasks. BearSSL API (`br_ssl_server_init_minr2g`, `br_ssl_client_init_full`, `br_ssl_engine_recvrec_buf/_ack`, `br_ssl_engine_sendrec_buf/_ack`, `br_sslio_init/_flush`, `br_x509_minimal_set_time`, `BR_SSL_SENDAPP`, `BR_SSL_BUFSIZE_BIDI`) matches 2a's proven usage.

**Riskiest steps (front-loaded):** Task 1 Step 3 (guest BearSSL build · host-verifiable), Task 2 (the recv hot-path + the orch-drain yield · boot-load-bearing), Task 3-4 (the engine pump across doorbells · the genuinely novel bit · verified by the real handshake). Each ends with a boot + regression-delta.
