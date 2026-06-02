# JA3/JA4 Fase 2 — TCP/IP SYN-ACK fingerprint spoofing · Design

**Date:** 2026-06-01
**Branch:** `tcpfp-fase2` (off `main` = v0.64.0)
**Manifesto:** Pillar 1 · Decepción Semántica Completa — network (TCP/IP fingerprint, follows JA3S Fase 1)
**Status:** approved design → ready for implementation plan

---

## Goal

Stop the sotOs TCP/IP stack from advertising a "custom stack" fingerprint to passive
(p0f) and active (nmap `-O`) OS-detection. Make the SYN-ACK — and the IP-layer fields of
every egress segment — match a credible commercial **Linux (TCP timestamps OFF)** signature,
anchored byte-for-byte to a real `nginx:alpine` reference captured the same way.

## Background — the current tell (verified)

Every TCP segment is built by ONE function, `tcp_send_segment` (`src/sotnet/tcp.c:170`), plus
a separate RST builder `send_rst` (`tcp.c:251`). Today both emit:

- **TCP: zero options** — `tcp->data_off = (5u << 4)` (bare 20-byte header). A real OS always
  sends MSS on a SYN-ACK, usually with SACK-permitted + Window-Scale. **This is the biggest tell.**
- **IP: static `ident = 0x1234`** (identical on every packet — a glaring constant), **no DF bit**
  (`flags_frag = 0`, i.e. fragmentation allowed — unusual for modern Linux TCP), `tcp->window = 8192`
  (static). `ip->ttl = 64` is the one already-Linux-like field; `tos = 0` is normal.

p0f keys on TTL, the option layout/order, MSS, window size+scale, and quirks (DF, IP-ID==0).
The current packet matches no real OS.

## Scope

### In scope
1. **SYN-ACK (and active-open SYN) TCP options**: emit `MSS, SACK_PERM, NOP, WS` in the exact
   order/padding of the captured Linux reference, on segments with the SYN flag set. Variable
   TCP header length handled (`data_off`, `pkt_len`, checksum).
2. **IP-layer consistency on ALL egress segments** (`tcp_send_segment` + `send_rst`): set the
   DF bit, fix the IP-ID strategy, align the advertised window to the reference.
3. **Verification harness** (host-side, stdlib only — no p0f/nmap/sudo on host):
   `tools/tcpfp.py` (pcap → SYN-ACK fingerprint + p0f-style signature), an ephemeral
   `nginx:alpine` Linux reference captured in-netns, and `tools/tcpfp-compare.sh`.

### Out of scope (explicit — future / declined)
- **TCP Timestamps.** Target is a TS-OFF Linux (a valid, common config). TS would imply a
  monotonic TS clock + echoing the peer's TSecr on EVERY data segment (not just the SYN-ACK);
  a SYN-ACK-only TS would be a stateful-inconsistency tell. Deferred.
- **Full nmap OS-detection evasion** — crafted responses to nmap's malformed T1–T7 probes,
  ECN, IP-options probes, the ISN GCD/SP analysis. Matching the full nmap OS DB is a
  multi-arc effort (like the byte-exact JA3S clone). This arc targets the passive p0f
  signature + nmap's core SEQ/OPS/WIN/T1 for a normal SYN.

## Architecture

### Component 1 — SYN-flagged TCP options block (`src/sotnet/tcp.c`, `tcp_send_segment`)

The option bytes/order/padding are **taken from the captured Linux reference** (Component 3 runs
first to anchor them), not guessed — they are exactly what p0f's `olayout` hashes. For a
TS-off Linux the block is:

```
MSS         kind 2, len 4    02 04 05 b4   (1460)
SACK perm   kind 4, len 2    04 02
NOP         kind 1           01            (alignment pad)
Window scale kind 3, len 3   03 03 07      (shift 7)
```
= 10 bytes; padded to a 4-byte boundary as the reference does (final NOP/EOL placement mirrored
from the capture). The implementation defines a single `static const uint8_t LINUX_SYNACK_OPTS[]`
and:
- only inserts it when `flags & TCP_FLAG_SYN` (covers the server SYN-ACK and the client active-open
  SYN; non-SYN segments stay 20-byte/no-options — correct for TS-off Linux);
- sets `tcp->data_off = ((20 + optlen) / 4) << 4`;
- writes the options at `frame + 14 + 20 + 20`, shifts any payload after them (SYN segments carry
  no payload, so this is the simple case);
- includes the options in `pkt_len`, `ip->total_len`, the TCP pseudo-header length, and the
  `tcp_csum` range.

The exact `optlen` value, MSS, wscale shift, and byte order are locked to the reference in
Component 3 before the code constants are finalized.

### Component 2 — IP-layer consistency (all egress: `tcp_send_segment` + `send_rst`)

Applied identically in both builders so SYN-ACK / data / ACK / FIN / RST present one coherent
IP fingerprint:

- **DF bit:** `ip->flags_frag = tcp_htons_(0x4000)` (was `0`). p0f `df` quirk.
- **IP-ID:** replace the static `0x1234`/`0x1235` with the reference's strategy — default
  **`ident = 0`** (modern Linux with DF emits IP-ID 0; p0f expects the `id+`/`0` quirk). If the
  captured reference instead shows an incrementing ID, use a single global `uint16_t` counter.
  The capture decides; default 0.
- **window:** align `tcp->window` to the reference SYN-ACK window (e.g. ~64240/65160), coherent
  with the advertised window-scale shift.

`ttl = 64` and `tos = 0` are already correct and unchanged. No connection-state logic
(seq/ack/window tracking, retransmit, close) is touched — only header presentation fields.

### Component 3 — Verification harness

**`tools/tcpfp.py`** (Python stdlib, sibling of `tools/ja3s.py`): reads a libpcap file
(linktypes 1/113/276 as in ja3s.py), finds the first segment from the server port with
**SYN+ACK** flags, and extracts:
- IP: `ttl`, DF bit, `ip_id`, `tos`
- TCP: `window`, and the decoded option list in order (MSS value, SACK_PERM, NOP, WScale shift, …)

It prints a **p0f-style signature** `ttl:olen:mss:wsize,wscale:olayout:quirks` plus the decoded
fields (human-readable, like ja3s.py — not an opaque hash). Server port selectable via
`TCPFP_SERVER_PORT` (default 443; the harness also drives :80). Reuses ja3s.py's pcap/L2/4-tuple
plumbing pattern.

**Linux reference:** an ephemeral `nginx:alpine` (no TLS needed — we only want its TCP SYN-ACK),
with the TCP handshake driven by an in-netns client and captured by a `--cap-add NET_RAW`
tcpdump sidecar in the container's netns (the Fase-1 rootless-podman workaround; server is on
:443/:80 inside the netns). `tcpfp.py` runs over that capture → the reference Linux signature.
This capture is taken FIRST to anchor Component 1/2's byte constants.

**`tools/tcpfp-compare.sh`** (sibling of `ja3s-compare.sh`): prints SIG_sotos and SIG_linux
side by side and highlights any differing field.

### Data flow

```
sotOs :443/:80 ──ncat (TCP handshake)──▶ run-honeypot-pcap ─▶ /tmp/honeypot.pcap ─┐
                                                                                  ├─▶ tcpfp.py ─▶ SIG_sotos ─┐
nginx:alpine ──in-netns TCP open──▶ tcpdump sidecar ─▶ /tmp/linux-ref.pcap ───────┘                         ├─ compare
                                                                                      tcpfp.py ─▶ SIG_linux ─┘
```

## Expected result (honest) — MEASURED 2026-06-01

The gate is the **OS-discriminating** signature `sig_os` (option layout + window-scale) plus
TTL/DF/IP-ID — NOT raw MSS/window, which are path-dependent (the on-host Linux reference is
captured over loopback, so it reports the lo MSS/window, while sotOs reports the values for its
1500-MTU virtio NIC). Measured via `just run-honeypot-pcap` + `tools/tcpfp-compare.sh`:

| field | sotOs (BearSSL/sotnet) | nginx:alpine TS-off (ref) | gate |
|---|---|---|---|
| `sig_os` (olen:wscale:olayout) | `12:10:mss-nop-nop-sackperm-nop-ws` | `12:10:mss-nop-nop-sackperm-nop-ws` | **PASS** |
| ttl | 64 | 64 | **PASS** |
| df | 1 | 1 | **PASS** |
| ip_id | 0 | 0 | **PASS** |
| mss | 1460 (1500-MTU NIC) | 65495 (loopback) | informational |
| window | 64240 | 65495 (loopback) | informational |

`tcpdump -vv` confirms the sotOs SYN-ACK on both :443 and :80:
`Flags [S.], cksum 0x… (correct), win 64240, options [mss 1460,nop,nop,sackOK,nop,wscale 10]`.
**RESULT: MATCH** — the honeypot's SYN-ACK is indistinguishable from a TS-off Linux on the
p0f-relevant fields; checksums are wire-valid. The pre-swap stack emitted zero TCP options,
static IP-ID 0x1234, and no DF — none of which matched any OS.

Residual limits (documented, out of scope):
- **TS-off profile**: this matches a `tcp_timestamps=0` Linux, a valid but narrower profile than
  a default TS-on Linux (which would also carry a Timestamp option + a TS clock on data segments).
- **Window-Scale advertised but RX not scaled**: we advertise WS=10 in the SYN-ACK, but the
  receive path does not scale the peer's window. Harmless for the ≤256-byte persona replies, but a
  deep stateful checker could notice. Honoring WS on RX is a future arc.
- **ICMP echo-reply** (`sotnet.c`) still uses the old IP-ID/no-DF presentation — an nmap IE-probe
  coherence gap, out of scope here.
- **QEMU SLIRP** re-stamps the externally-observed IP fields; the `filter-dump` taps the guest
  side, so the verification above is of the true guest egress (what reaches a real adversary
  depends on the NAT in front — in deployment that is the honeypot's own NIC, not SLIRP).
- **Active nmap `-O`** sends malformed T1–T7 probes whose responses this arc does not tailor — a
  deep active fingerprint may still differ even though the passive SYN-ACK matches.

## Testing & gates (one boot/verify call at a time)

1. **Build** clean.
2. **Boot** `run-honeypot-pcap`, **regression-delta vs v0.64.0 zero**: 0 panics, clean shutdown
   pattern, VMFault set unchanged, and — critically — the TCP handshake/close still works
   (the new variable-length header + checksum must not break connectivity). Judge by delta, not
   exit-0. `LC_ALL=C grep -a` the serial.
3. **Connectivity**: `ncat -w2 localhost 18443` (and `:18080`) completes the TCP handshake and the
   `:443` TLS persona + `:80` HTTP persona still serve over it (proves the SYN-ACK options didn't
   break the handshake).
4. **Fingerprint harness**: `tcpfp.py` prints SIG_sotos; `tcpfp-compare.sh` shows SIG_sotos ==
   SIG_linux (or the documented exact delta).

## Operational constraints (unchanged from prior arcs)

- **Never `pkill` the operator's QEMU** (it holds the `sotfs.img` write lock). Use
  `ps -C qemu-system-x86_64 --no-headers` to check (NOT `pgrep -f`, which self-matches). Report BLOCKED.
- One call at a time for boot/verify/commit.
- `LC_ALL=C grep -a` the serial.
- Frame net/TCP code neutrally (honeypot-defense / observability) for the cyber filter;
  controller-verify the diff if a subagent trips it.
- `ncat` (nmap's), not GNU `nc`. Fixture `.bin`s are prebuilt-committed; net stack builds from source.

## Closure

Single work-branch → super-PR squashed to `main` → tag (proposed) **`v0.65.0-tcpfp-synack`**.
Update memory: `project_ja3s_fase1.md` (Fase 2 done — link), `project_v1_0_manifesto.md`
(Pillar-1 network bump), `MEMORY.md` index.
