# sotNet-γ-3-γ · real TLS at the phantom (BearSSL) · design

> **Status**: γ-3-γ-1 (byte-pipe) **SHIPPED · v0.51.0-sotnet-bytepipe** · γ-3-γ-2
> (BearSSL TLS) DESIGNED + now unblocked (operator greenlit BearSSL vendoring).
> The boot-load-bearing cross-vspace SHM byte-channel (risk #2) is built and
> verified; the remaining risk is #1 (vendoring + cross-compiling BearSSL for
> the seL4/musl target), which γ-3-γ-2 takes on next.
> **Scope**: Spec 2 of 3 in "finish sotNet" (sibling 1 γ-3-ε SHIPPED · v0.50.0;
> sibling 3 δ rollback separate). This is the largest of the three.

## Goal

A Tier-2 sotbox that initiates a **real TLS 1.2 handshake** to a redirected
destination completes the handshake against the internal phantom (BearSSL
server, self-signed cert) and proceeds into an encrypted session — believing it
reached its real endpoint. Today the phantom serves only canned plaintext
banners; there is no TLS.

## Why this is large (verified findings)

1. **No TLS library is vendored.** `external/` has only kernel, musllibc,
   python, seL4_libs, sel4runtime, seL4_tools, util_libs. BearSSL must be added
   to the cross-compiled (seL4 / musl / custom toolchain) build — a real,
   decision-heavy build-system task.
2. **The current phantom path carries no payload bytes + is too small + lossy.**
   `sendto()` forwards only `(dst_ip, dst_port, len)` to the phantom
   (`src/sotnet/phantom.c`), NOT the sent bytes — so the phantom never sees a
   ClientHello. The response path (`sotnet_recv_enqueue` → `recvfrom`) is capped
   at `SOTNET_RECV_BODY_MAX` and the Phase-3-C MR packing caps the body at **64
   bytes**; a TLS ServerHello+Certificate is kilobytes. And the redirect is
   `seL4_NBSend` (fire-and-forget · lossy when the phantom is busy · see
   [[project_sotnet_phantom]]). A real handshake needs reliable, multi-KB,
   multi-round, bidirectional byte transport.

A TLS handshake is therefore impossible on the current metadata-only transport;
the foundational work is a real byte-pipe.

## Decomposition (two sub-arcs · build in order)

### γ-3-γ-1 · Reliable bidirectional byte-pipe sotbox↔phantom (no external dep)

> **SHIPPED · v0.51.0-sotnet-bytepipe.** Real bytes now flow both ways over two
> SPSC cross-vspace rings (`c2p` orch→responder, `p2c` responder→orch · 16 KiB
> each · `include/sotnet/bytepipe.h` + `src/root/bytepipe_shm_map.c`, reusing the
> procd v0.47 recipe). The producer publishes a release-ordered write cursor in
> the ring header (the source of truth · robust to the lossy NBSend wake); each
> consumer keeps a private read cursor. orch drains `p2c` cursor-first from both
> its main loop and the shell-session loop, so a dropped wake just defers the
> drain. The 64-byte message-register response cap is removed (v1 delivery rides
> the 256-byte `pending_recv` queue · still ≫64). A redirected `recvfrom` now
> prefers the ring-fed reply over the static stub. Gate `SOTNET·bytepipe` = the
> 200-byte boot probe round-tripping orch→responder→orch **byte-identical**
> (`c2p tx 200` → `c2p rx 200` → `p2c tx 200 · SOTNET·bytepipe OK` →
> `bytepipe p2c rx 200` → `queued recv body_len=200`). Regression-delta 0 ·
> zero rootserver fault. **γ-3-γ-2 (BearSSL TLS) is now unblocked.** Remaining
> γ-3-γ-2 dependency: multi-KB delivery (widen the recv path beyond the 256-byte
> queue to carry full TLS records · the rings already carry 16 KiB).

The foundation. Make the actual bytes flow both ways, reliably, in volume.

**Architecture** — reuse the proven procd cross-vspace SHM recipe (v0.47):
root allocates a per-redirected-connection SHM region (e.g. 2× 16 KiB rings:
c2p = client→phantom, p2c = phantom→client) as explicit frames via
`vka_alloc_frame` and maps it RW into orch (where lucas runs) and RW into the
phantom via `sel4utils_map_page` on the child PD caps at fixed high vaddrs
(NOT `vspace_share_mem` / the `vspace_t` abstraction — both fault the leaky root
vspace · see [[project_procd_writer_gate_blocker]]). A small ring header
(head/tail seqlock-free SPSC indices · single producer/consumer per ring) makes
it a lock-free byte pipe.

**Data flow**:
- `sendto()` (Tier-2, redirected): lucas copies the sent bytes into the c2p
  ring + signals the phantom NTF (reliable · replaces the lossy len-only NBSend).
- phantom: drains c2p, feeds the bytes to its responder (γ-3-γ-2: BearSSL),
  writes response bytes into the p2c ring + signals orch.
- `recvfrom()`: lucas drains the p2c ring into the sotbox's buffer (extends the
  existing `sotnet_recv_dequeue` path to read the ring instead of the 64-byte
  queue entry).
- Multi-round: each send/recv pair advances the rings; the handshake is N rounds.

**Scope note**: this is boot-load-bearing (root bootstrap + a new per-connection
SHM + the net hot path). It is a procd-SHM-scale arc on its own. Ship + verify
it BEFORE γ-3-γ-2 (a plaintext echo over the pipe is the γ-3-γ-1 exit test:
the phantom receives the exact sent bytes and echoes a multi-KB response that
`recvfrom` delivers intact — proving real bytes flow both ways).

### γ-3-γ-2 · BearSSL TLS server in the phantom + cert + client fixture (needs vendoring)

**Vendoring**: add BearSSL (single-file-amalgamation or the upstream tree) under
`external/bearssl/` with a CMake static-lib target cross-compiled for the seL4
target (no libc deps beyond what musl provides · BearSSL is freestanding-friendly,
which is why it's chosen over OpenSSL/mbedTLS). A baked-in self-signed
cert+key (generated at build time or vendored as a `.h`).

**Phantom TLS loop**: when a redirected connection's c2p ring carries TLS records,
the phantom drives a `br_ssl_server_context` (minimal cipher suite · e.g.
ECDHE/AES-GCM or the simplest RSA suite), reading from c2p / writing to p2c via
BearSSL's `br_sslio` bidirectional callbacks bound to the rings. The handshake
completes; post-handshake, decrypted app-data is logged + a scripted persona
response is encrypted back.

**Client fixture**: a small C sotbox (`sotOs-tls-probe`) using BearSSL's *client*
context (or a minimal raw client) that does a TLS ClientHello to a redirected IP
and verifies the handshake completes (cipher negotiated · the planted persona's
encrypted response decrypts). This is the deterministic boot proof — the Python
malware lacks `_ssl`, so a dedicated C TLS client is the controllable client.

## Data flow (end-to-end, post both sub-arcs)

`sotOs-tls-probe` connect→ Tier-2 redirect → ClientHello bytes into c2p ring →
phantom BearSSL ServerHello+Cert+Done into p2c → probe ClientKeyExchange+Finished
into c2p → phantom Finished into p2c → handshake done → encrypted persona
exchange → serial proof: `[phantom-srv] TLS handshake complete · dst=… cipher=…`
+ `[tls-probe] handshake OK · served persona decrypted`, zero wire egress.

## Error handling

- BearSSL handshake failure (bad record, unsupported suite) → phantom logs +
  resets the connection rings; the probe reports failure (no hang · bounded).
- Ring full / overrun → backpressure (producer waits on NTF) or drop-with-log
  for the (rare) overflow; the handshake is small enough to fit 16 KiB rings.
- SHM map failure at boot → fall back to the existing 64-byte plaintext path
  (no TLS · boot stays safe · matches the procd `NTF-only fallback` discipline).

## Testing

- **γ-3-γ-1 exit**: boot + a plaintext echo over the pipe — the phantom receives
  the EXACT bytes a redirected `sendto` sent, and a >64-byte response is
  delivered intact to `recvfrom` (gate `SOTNET·bytepipe`). Regression-delta vs
  baseline; clean poweroff; no rootserver fault (boot-load-bearing).
- **γ-3-γ-2 exit**: boot + `sotOs-tls-probe` → `[phantom-srv] TLS handshake
  complete` + `[tls-probe] handshake OK` (gate `PHANTOM·tls`). The Python demo
  path is unchanged (it sends plaintext · still served by the persona path).

## Risks (why execution is gated)

- **External-dependency build risk (HIGH):** vendoring + cross-compiling BearSSL
  for seL4/musl is the single biggest unknown. A failed integration can break
  the whole build. This decision (which BearSSL, how to integrate) should be the
  operator's. → γ-3-γ-2 starts only after the operator greenlights vendoring.
- **Boot-load-bearing SHM (MODERATE):** the byte-pipe is a procd-SHM-scale
  change to root bootstrap + the net hot path; a wrong vaddr/cap faults the
  rootserver. Mitigated by reusing the verified procd recipe + the RAM/64-byte
  fallback + per-task boot-eyeball.
- **Scope (HIGH):** this is realistically several dedicated sessions
  (γ-3-γ-1 alone is procd-SHM-scale). Not a single-sitting arc.

## Non-goals

- TLS 1.3 (1.2 is sufficient for the deception); client-cert auth; full cipher
  coverage (one working suite). Upgrading the Python malware with `_ssl`
  (separate, large · the C probe is the TLS client instead).

## BearSSL vendoring feasibility (assessed from the actual build · 2026-05-30)

**Verdict: FEASIBLE · low-moderate integration risk** (lower than first flagged).
The build integrates a static C lib via the standard CMake pattern already used
throughout: `find_package(musllibc)` + `musllibc_set_environment_flags()` (sets
the seL4/musl freestanding cross-compile flags · `tools/cmake-tool/base.cmake`)
+ `add_library(bearssl STATIC <srcs>)` + `target_link_libraries(sotOs-net-phantom
bearssl)`. BearSSL is purpose-built for freestanding/embedded targets (no OS/libc
deps beyond `memcpy`-class · it ships in bootloaders) → it should cross-compile
against this toolchain with no patching. The work is authoring a CMakeLists that
lists BearSSL's `src/**/*.c` + include dir under `external/bearssl/` (or
`src/bearssl/`), plus a baked-in self-signed cert/key `.h`. **The real risk in
γ-3-γ is the byte-pipe (γ-3-γ-1 · boot-load-bearing cross-vspace SHM), NOT the
BearSSL lib.** So a greenlight to "vendor BearSSL" is the lower-risk half; the
SHM byte-pipe is the part that needs the careful procd-style execution.

## Operator greenlight checklist (when you're back)

1. OK to vendor BearSSL under `external/bearssl/`? (vs deferring TLS entirely
   and shipping only γ-3-γ-1 byte-pipe as the "TLS-ready transport".)
2. OK that γ-3-γ-1 is a boot-load-bearing cross-vspace SHM arc (procd-scale)?
3. Order confirm: γ-3-γ-1 (byte-pipe · executable now) → γ-3-γ-2 (BearSSL ·
   post-greenlight) → δ rollback → L12/L13/L14.
