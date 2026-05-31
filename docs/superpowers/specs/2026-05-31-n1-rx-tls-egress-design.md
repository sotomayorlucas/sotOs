# Real TLS handshake over the wire (N1 RX-delivery fix + OpenSSL TLS client) · design

> **Status**: design (operator-approved, 2026-05-31 · step 2 of the 3-step plan). Decisions:
> **one combined spec** (N1 RX fix + TLS client) · the RX bug cracked **empirically, instrument-first**
> (not shipped-on-theory). Builds on the shipped D3 OpenSSL stack (`v0.58.0-n3-dynamic-linker`) +
> the egress arc (Tier-0e carve-out, reaches real internet). Branch: fresh off main.

## Goal

sotOs performs a **real TLS handshake over the wire**: a dynamically-linked OpenSSL client (Tier-0e
egress sotbox) TCP-connects to a real host, completes a TLS handshake, and reads the response —
proving sotOs can run the dynamically-linked-OpenSSL network tools real adversaries use, end-to-end
on the real internet. This needs two things: (1) the guest must be able to READ multi-frame
responses (the N1 virtio-net RX-delivery bug, currently blocking), and (2) an OpenSSL TLS client.

## Part 1 — N1 RX-delivery fix (the prerequisite · hard, empirical)

**The bug (diagnosed, not yet cracked):** `virtio_net_rx_poll` surfaces exactly **4 RX frames**;
`used.idx` caps at 4 even though the driver publishes 32 buffers (`avail.idx=35`, and the next
descriptor QEMU would consume is valid: `addr/len=1536/flags=WRITE`). The HTTP 301 (pcap-proven on
the wire, retransmitted for minutes) is never delivered to the guest. Earlier work **disproved**:
the used-ring read itself, recv-loop impatience, kick-every-poll, and buffer-count — and got tangled
in the egress probe's read-path control flow (sotcron intercept when the probe ran early).

**Approach — empirical, instrument-first** (the operator's choice; the earlier adversarial pass
killed a theory-only used-ring patch):
1. **Clean instrumentation**: with the egress probe in its normal (late) demo position so its recv
   loop actually runs, add a continuous-poll RX-drain that, around the 5th-frame window, logs per
   poll: `avail.idx`, `used.idx`, `last_used`, the avail-ring slot QEMU would consume next + its
   descriptor, and whether a kick was issued. Spin long enough (seconds) to span the 301 + its
   retransmits.
2. **Find the root cause**: determine *why* QEMU stops at 4 with buffers available. Leading
   candidates to confirm/refute empirically: (a) QEMU RX paused (can_receive=false) and not resumed
   — needs a guest RX-queue notify (kick) issued *while waiting*, not only on delivery; (b) the
   avail-ring entries QEMU reads past index 4 are stale/mis-ordered (our recycle bookkeeping); (c)
   our `last_used`/consumption tracking is wrong so we never surface a delivered frame; (d) the recv
   path isn't actually polling at the moment of arrival.
3. **Fix** (shape determined by the finding · most-likely): a correct used-ring RX consumer — read
   `used->idx` through a volatile pointer with a barrier, consume each new entry by `{id,len}` (id =
   buffer index, len includes the 10-byte virtio_net_hdr), copy `len-10` bytes, recycle the
   descriptor onto the avail ring with a correct monotonic `avail.idx`, and **kick the RX queue**
   (issue the notify on the waiting poll, not just on delivery). Ensure the recv path
   (`lucas_tcp_recv`) polls + ticks + kicks continuously for the egress budget.
4. **Gate (Part 1):** the guest reads the full response — `[egress-probe] http OK · HTTP/1.1 301`
   on the serial, the pcap shows the guest ACKing the 301 (retransmit storm STOPS), clean POWEROFF,
   regression-delta 0.

This is high-variance (the QEMU-side root cause is unconfirmed). The instrument-first loop keeps
each finding attributable and avoids re-shipping the reverted used-ring patch on theory.

## Part 2 — OpenSSL TLS client over the wire

A Tier-0e egress fixture `tls_egress` (dynamically linked against the shipped D3 OpenSSL +
**libssl.so.3**) does: socket → TCP connect to a real host:443 → `SSL_CTX_new(TLS_client_method())`
→ `SSL_set_fd` → `SSL_connect` (the handshake · multi-round-trip, multi-frame cert chain) → write a
minimal `GET / HTTP/1.0` → `SSL_read` the response → print a gate line. `SSL_CTX_set_verify(...,
SSL_VERIFY_NONE)` (sotOs has no CA bundle; we prove the handshake completes, not chain trust — and
real implants commonly skip verification). Pack `libssl.so.3` into the sysroot (alongside the
shipped libcrypto.so.3) and link the fixture via the stub-link technique (a `libssl` + `libcrypto`
stub for the musl-cross `ld`).

- **Target host**: a real TLS server. `1.1.1.1:443` (Cloudflare · always-on TLS 1.3) is the natural
  choice (already used for the egress HTTP probe). Decide at impl whether to also offer the in-OS
  phantom responder as a fallback.
- **Multi-frame stress**: a real TLS handshake exchanges large records (the server cert chain is
  several KB → multiple RX frames), so it exercises Part 1's RX fix hard — a good end-to-end proof.
- **Gate (Part 2):** `[tls-egress] handshake OK · <cipher>` (SSL_connect returned 1 over the real
  wire) + ideally the first line of the decrypted HTTP response. pcap shows a real TLS
  ClientHello/ServerHello exchange with the host.

## Components / files (high level · plan will detail)

- `src/sotfs/storage_virtio_net.c` — the RX-delivery fix (used-ring consumer + recycle + kick).
- `src/lucas/handlers_net.c` — `lucas_tcp_recv` continuous poll/kick for the egress budget.
- `src/sotnet/` — any tcp_data/recv-path adjustments surfaced by the fix.
- `src/test/sotOs-tls-egress/` — the `tls_egress` fixture (C + stub-link + fetch reuse) + libssl.so.3.
- `src/CMakeLists.txt` — pack libssl.so.3 + tls_egress.bin.
- `src/sotshell/main.c` — `tls-egress` command (+ keep `egress-probe` for the Part-1 gate).
- Re-enable `egress-probe` in the demo only transiently for the Part-1 gate (or keep manual + a
  dedicated run).

## Risks / open items

- **Part 1 root cause is unconfirmed** — empirical; budget for several instrumented boots. If the
  cause is genuinely QEMU-internal (RX flow-control not resumable from the guest as expected), the
  fix may need a different RX strategy (e.g. always-kick-on-poll, or a 2nd RX virtqueue config).
- **Cert verification disabled** (SSL_VERIFY_NONE) — acceptable for a handshake-completes proof;
  note it (a real C2 would pin/skip too).
- **TLS needs time?** OpenSSL may consult the clock for session/cert times; with VERIFY_NONE the
  cert-time check is skipped, but confirm `clock_gettime` is serviced.
- **Multi-frame robustness** — the handshake's large records are the real test of Part 1; if RX
  delivers but drops/coalesces under burst, the handshake stalls.
- **sysroot space** — libssl.so.3 (802 KB) on top of libcrypto (14.4→15.2 MiB of 16); fits, tight.
- **Boot budget** — the egress connect + TLS handshake at real-internet RTT need a wide spin; bound
  it so a failure can't hang the headless boot.

## Non-goals

- No cert-chain verification / CA bundle (VERIFY_NONE).
- No TLS server (client only).
- No fixing the broader virtio-net RX for arbitrary high-throughput (just enough for a TLS
  handshake + a short HTTP response).
