# sotNet egress · N1 — real outbound to the internet · design

> **Status**: designed, ready to plan (corrected: N1a folds in **δ-2**, the
> connected-TCP data path — the handshake works but app-data send/recv was never
> wired to the fd; primitives exist in `tcp_data.c`). Branch `sotnet-egress-n1`
> off main @ `v0.57.0`.
> **Scope**: N1 of the "sotOs on the internet" epic. A designated **Tier-0e**
> sandbox makes a REAL outbound connection that leaves the VM — resolves a real
> domain (real DNS), completes a validated BearSSL-client TLS 1.2 handshake against
> a real https host (full Mozilla CA bundle), does a GET, and prints the response.
> A pcap proves wire egress. N2 (inbound honeypot exposure) and N3 (ABI breadth)
> are separate epics. This is **egress only**.

## What already exists vs what N1 must build (corrected after the path investigation)

**Works today (the TCP handshake + addressing + routing):** `lucas_sys_connect`'s
non-phantom branch calls `tcp_active_open()` → `tcp_send_segment()` →
`virtio_net_tx()` (a real SYN on the wire), `sotnet_poll()` pumps
`virtio_net_rx_poll()` and feeds the SYN-ACK to the TCP state machine →
`ESTABLISHED`. Addressing works (DHCP→10.0.2.15 or hardcoded fallback). Routing
works (default route 0.0.0.0/0 → gw 10.0.2.2, hardcoded gw MAC
`52:55:0a:00:02:02`; passive ARP learn).

**Real TCP *data* primitives exist but are NOT wired to the fd (the δ-2 gap):**
`src/sotnet/tcp_data.c` has `tcp_send_data(conn, buf, len)` (ACK|PSH segment →
`virtio_net_tx`) and `tcp_data_on_segment(conn, frame, len)` (inbound payload →
`conn->rx_buf` + ACK). BUT `lucas_sys_connect` does **not** store the
`tcp_conn*` on the fd — the comment at `handlers_net.c:302` says *"The fd↔conn
linkage is δ-2 work"*. Consequence: on a connected TCP socket, a non-shadow
`send()`/`sendto()` (no dest) falls through to `handlers_net.c:638
"no dest addr · drop"` (the GET is dropped), and `recv()` has no `conn->rx_buf`
to drain. So the handshake reaches `ESTABLISHED` but application data cannot flow.
The δ memory's "0 wire bytes" is real at the **data layer** — N1 closes it.

**Therefore N1 is two things, not one:** (1) complete **δ-2** — link the
`tcp_conn` to the fd at connect and wire `write/read` (and `send/recv`) on a
connected TCP socket to the existing `tcp_send_data` / `conn->rx_buf` primitives;
(2) the **Tier-0e carve-out** that exempts a designated sandbox from the deception
interception so its δ-2 traffic targets the real wire. This is *wiring existing
primitives + a functor carve-out* — NOT writing a new TCP stack — but it is more
than "a flag." The deception interception is gated on `is_shadow`/Tier-2 at four
points (plus DNS honey-synthesis); the carve-out makes those `is_egress`-aware.

## Decisions

1. **Carve-out model = a new functor tier "Tier-0e"** (operator-chosen). Add
   `LUCAS_F_0E` (`is_egress=1`, `is_shadow=0`, `is_ghost=0`) to the functor table
   with a new tier id mapped in `lucas_functor_for_tier`. A predicate
   `lucas_is_egress(st)` (`st->functor && st->functor->is_egress`) is checked at
   the interception points. Default behavior is unchanged for every existing
   sotbox (carve-out is opt-in via spawn `initial_tier`). Rejected: a bare
   `egress` flag (operator preferred staying inside the tier/functor abstraction);
   reusing `trusted` (conflates JIT/run-trust with internet permission).
2. **Proof target = real DNS + validated TLS GET** (operator-chosen, the fuller
   bar). Resolve a real domain via QEMU's real DNS (10.0.2.3), then a BearSSL
   *client* TLS 1.2 handshake against the real https host, then a GET.
3. **Cert validation = full Mozilla CA bundle** (operator-chosen). Vendor the
   Mozilla root bundle converted to `br_x509_trust_anchor[]` and validate with
   `br_x509_minimal` against all anchors, so arbitrary real hosts validate (not a
   single pinned host).
4. **Clock = build-time epoch** (the `pin-x509-time` gotcha). LUCAS's
   `gettimeofday`/`clock_gettime` return a FIXED fake time
   (`lucas_fake_seconds = 1716253200` = 2024-05-21, anti-fingerprint, no RTC), and
   the prior TLS work pinned the x509 validation time by hand
   (`br_x509_minimal_set_time(&xc, 740163, 0)` = 2026-07-01). With a full bundle
   validating arbitrary real hosts, a *static* pinned date falls outside almost
   any real cert's validity window. So: generate `egress_build_epoch.h` at build
   (the build date in days-since-year-0) and feed it to
   `br_x509_minimal_set_time`. Works while the image runs within the target cert's
   validity window (weeks/months post-build). A real **CMOS RTC** (ports
   0x70/0x71) is the correctness follow-on. Note: the *guest's* clock stays the
   fake anti-fingerprint value — this build-epoch is only the egress sandbox's
   OS-internal x509 validation time, not exposed to deception guests.
5. **Verification = QEMU pcap + serial.** Run the egress boot with
   `-object filter-dump,id=f0,netdev=net0,file=/tmp/egress.pcap`; the pcap shows
   the real DNS query + SYN + ClientHello + app data egressing to the gateway MAC,
   and the serial shows the real https response. Closes the δ "0 wire bytes" gap.

## Architecture

```
sotOs-egress-probe  (guest · musl + BearSSL client · spawned Tier-0e + trusted)
  ├─ resolve <host>  → UDP:53 to 10.0.2.3 (real DNS · carve-out)
  ├─ connect <ip>:443 → tcp_active_open → virtio_net_tx (real SYN · carve-out)
  ├─ BearSSL client handshake → validate vs Mozilla bundle @ build-epoch time
  ├─ write "GET / HTTP/1.0\r\nHost: <host>\r\n\r\n"  (encrypted)
  └─ read + print response status line / first N bytes

LUCAS · δ-2 connected-TCP data path (the missing wiring):
  connect  : on ESTABLISHED, store the tcp_conn* on the fd (new lucas_fd_t field)
  write/send: connected TCP socket → tcp_send_data(conn,...) + spin sotnet_poll for ACK
  read/recv : drain conn->rx_buf (drive sotnet_poll to receive data segments)

LUCAS · Tier-0e carve-out (lucas_is_egress(st)):
  connect  : skip auto-promote-to-Tier-2  → real tcp_active_open (+ δ-2 linkage)
  sendto   : skip phantom redirect          → real sotnet_send_udp / DNS:53 real
  sentinel : NET_PRECOMMIT returns COMMIT (still logs for audit)

sotNet: tcp_active_open / sotnet_send_udp / route(0.0.0.0/0 → 10.0.2.2) / virtio_net_tx
QEMU  : -netdev user (SLIRP NAT: DHCP 10.0.2.2, DNS 10.0.2.3, NAT → host internet)
        + -object filter-dump (pcap proof)
```

## Components / files

**δ-2 · real connected-TCP data path (the foundation):**
- **`src/lucas/state.h`** — `lucas_fd_t` gains a `struct tcp_conn *tcp_conn`
  (NULL unless a real TCP connect succeeded); zeroed at fd alloc + close.
- **`src/lucas/handlers_net.c` (`lucas_sys_connect`)** — on `ESTABLISHED`, store
  the `tcp_conn*` on the fd (replaces the `:302` "δ-2 work" TODO).
- **`src/lucas/handlers_fs.c` / `handlers_net.c`** — `write()`/`read()` on a
  connected-TCP socket fd route to `tcp_send_data(conn,…)` (then spin
  `sotnet_poll` for the ACK) and to a `conn->rx_buf` drain (drive `sotnet_poll`
  to receive data segments via `tcp_data_on_segment`). This is distinct from the
  L12 wayland `LUCAS_FD_SOCKET` case (which checks `wayland_connected`); the TCP
  case checks `tcp_conn != NULL`. `tcp_send_data`/`tcp_data_on_segment` already
  exist in `src/sotnet/tcp_data.c` — this only wires them to the fd.

**Tier-0e carve-out + egress fixture:**
- **`src/lucas/functor.c` / `functor.h`** — add `LUCAS_F_0E` (`is_egress=1`); add
  a tier id (e.g. `LUCAS_TIER_EGRESS`) and map it in `lucas_functor_for_tier`; add
  the `is_egress` field to `lucas_functor_t`. (`sotbox_init` sets the initial
  functor directly via `lucas_functor_for_tier(initial_tier)`, so `initial_tier=3`
  yields F_0E even when `trusted=1` — the `lucas_set_tier` trusted-pin only blocks
  later promotion, which is what we want.)
- **`src/lucas/handlers_net.c`** — make the four interception points
  `lucas_is_egress`-aware: connect auto-promote (`:399`), phantom fast-path
  (`:418`, naturally skipped since not shadow — assert), sendto phantom redirect
  (`:552/583`), DNS honey-synthesis (`:682-699`). Add the `lucas_is_egress` helper.
- **`src/sotnet/sotnet.c`** — the `SENTINEL_EV_NET_PRECOMMIT` gate (`:322`) returns
  COMMIT when the caller is an egress sotbox (still emits the audit log).
- **`src/test/sotOs-egress-probe/`** — new musl-linked fixture: DNS resolve +
  TCP:443 + BearSSL client handshake (validate vs the bundle, pinned build-epoch
  time) + GET + print. Plus its build glue (mirror `sotOs-tls-probe`).
- **`external/` or `src/` CA bundle** — vendored Mozilla bundle → generated
  `trust_anchors.h` (via `brssl ta`), linked into the egress fixture.
- **Build** — generate `egress_build_epoch.h` (build date → days-since-year-0).
- **`src/sotshell/main.c`** — `cmd_egress_probe` spawning the fixture with
  `initial_tier = LUCAS_TIER_EGRESS`, `trusted = 1`; a `egress-probe` dispatch.
- **`justfile`** — a `run-egress` recipe (or a documented flag) adding
  `-object filter-dump,...` for the pcap-capturing boot.

## Staging (incremental gates inside N1)

- **N1a · δ-2 + carve-out + cable proof.** Complete the connected-TCP data path
  (fd↔conn linkage + `write/read` → `tcp_send_data`/`conn->rx_buf`) AND the Tier-0e
  functor + carve-out points. The `sotOs-egress-probe` fixture, in its **first
  form** (plain TCP + `GET / HTTP/1.0` to a **literal public IP:80**, no DNS/TLS
  yet), connects, **sends the GET, reads the response** (which exercises δ-2), and
  prints the status line. (N1b/N1c grow the SAME fixture to add DNS then TLS.)
  Gate: pcap shows the real SYN + the GET payload + the response ACKs to/from the
  gateway MAC; serial shows the real HTTP status line. *Proves δ-2 + the carve-out
  + the wire end-to-end with zero DNS/TLS variables.* This is the bulk of N1.
- **N1b · real DNS.** DNS carve-out so the egress sotbox resolves a real domain via
  10.0.2.3. Gate: `[egress-probe] dns OK <ip>` + the pcap shows the real DNS query/reply.
- **N1c · validated TLS GET.** BearSSL client + Mozilla bundle + build-epoch →
  TLS 1.2 handshake to the real host:443, validated, then the GET. Gate:
  `[egress-probe] tls OK <suite>` + `[egress-probe] http OK <status>` + the pcap
  shows a real ClientHello/ServerHello.

## Error handling

- Non-egress sotbox: every path is byte-for-byte unchanged (carve-out is gated on
  `lucas_is_egress`, default false) — deception stays intact.
- DNS resolve fail (no reply within budget) → `[egress-probe] dns FAIL`, exit nonzero.
- TCP connect refused/timeout → the existing `-ECONNREFUSED`/`-ETIMEDOUT` from the
  real path; fixture prints `[egress-probe] connect FAIL`.
- TLS handshake / cert validation failure (BR_ERR_X509_EXPIRED, bad chain, etc.) →
  fixture prints `[egress-probe] tls FAIL err=<code>`; this is the most likely real
  failure (clock window, missing anchor) — surface the BearSSL error code.
- δ-2: `write`/`read` on a socket fd whose `tcp_conn` is NULL or not ESTABLISHED →
  `-ENOTCONN`; a connected-TCP `read` with no buffered data, driven `sotnet_poll`
  budget exhausted → return 0 (the peer closed / no data) rather than spin forever.

## Verification

Fresh-image boot + the pcap-capturing run; regression-delta vs the v0.57.0 parent.
Require:
- N1a: pcap contains a real TCP SYN + HTTP GET to a non-local IP via gw MAC
  `52:55:0a:00:02:02`; serial `[egress-probe] http OK <status>`.
- N1b: `[egress-probe] dns OK <ip>`; pcap shows the real DNS query to 10.0.2.3.
- N1c: `[egress-probe] tls OK <suite>` + `http OK`; pcap shows a real TLS ClientHello.
- No regression: the phantom/sentinel deception still intercepts a NON-egress
  Tier-2 sotbox (the existing `tls-probe`/phantom gate still synthesizes); wayland
  + procd gates intact; narrow root-fault gate 0; clean POWEROFF.
- Eyeball the serial with `LC_ALL=C grep -a` (UTF-8 locale grep gotcha).

## Non-goals

- No inbound exposure / listening honeypot service (that is N2).
- No ABI breadth / dynamic linker / OpenSSL-for-guests (that is N3).
- No fix of the DHCP-OFFER parse (the hardcoded-fallback IP is sufficient for N1;
  separate concern).
- No real CMOS RTC in N1 (build-epoch is enough; RTC is the follow-on).
- The carve-out must remain **default-off**: only an explicitly Tier-0e sandbox
  reaches the wire. The review must confirm no deception sotbox can leak real egress.
