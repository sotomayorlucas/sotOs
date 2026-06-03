# Arc β · TCP/IP fingerprint coherence — IP-ID/DF unification + WS-on-RX + nmap probe-response correctness · Design

**Date:** 2026-06-02
**Branch:** `pbeta-tcpip-fpcoherence` (off `main` = v0.72.0, fccb5e9)
**Program:** second arc of the P1/P3 fidelity-residuals program (α✓→**β**→γ→δ→ε→ζ). Hardens the
Pillar-1 network deception against *active* stack-fingerprinting (nmap -O / p0f stateful checks),
building on the JA3S Fase 1+2 passive SYN-ACK work ([[project_ja3s_fase1]]).
**Status:** design → implementation plan → 5-critic adversarial review → subagent execution → super-PR
**Effort:** ultracode (exhaustive, adversarially verified). Auto-advanced per the operator's standing
program authorization ("Quiero todos … dejar completo todo para luego realizar P4").

---

## Goal

Make the sotOs TCP/IP stack present a **single, coherent OS fingerprint across all protocols and probe
types** — closing the residuals JA3S Fase 2 explicitly deferred:

1. **IP-ID / DF coherence** — TCP already emits IP-ID=0 + DF=1 + TTL=64 (Fase 2). ICMP echo-reply
   currently *echoes the prober's IP-ID* (it `memcpy`s the whole incoming frame) and never sets DF;
   UDP uses IP-ID=`0x1234` (byte-swapped) + no DF. An nmap IP-ID sequence-class test (TI/CI/II) reads
   three *different* IP-ID policies and flags the host as incoherent/synthetic. Unify all three to the
   modern-Linux atomic-datagram profile (IP-ID=0, DF=1, TTL=64) behind one helper.
2. **Window-scale on RX** — the SYN-ACK advertises WS=10, but the stack never *parses* the peer's WS
   option, never stores it, and never applies it when interpreting the peer's advertised window. A
   stateful checker that opens with a non-default WS and small windows sees flow-control arithmetic that
   doesn't match a real Linux. Parse + store + apply peer WS.
3. **nmap probe-response correctness** — the dispatcher answers *every* unsolicited non-RST packet with
   `RST|ACK, seq=0, ack=in.seq+1` and ignores ECN. Real Linux: (a) echoes **ECE** in the SYN-ACK for an
   ECN-setup SYN; (b) generates RSTs per RFC 793 (ACK-triggered RST → `seq=in.ack`, flags=`RST` *no
   ACK*; non-ACK-triggered → `seq=0, ack=in.seq+seglen`, flags=`RST|ACK`); (c) **drops** NULL/FIN/Xmas
   probes to an *open* (listening) port (the nmap "open|filtered" silence) while RST-ing them to a
   closed port.

---

## The verification constraint that shapes the architecture (verified)

QEMU's user-mode network (`-netdev user`, SLIRP) is a **userspace TCP/IP translator**, not a tap/bridge.
It terminates and re-originates TCP: a host-side connect to a `hostfwd` port makes SLIRP open its *own*
well-formed TCP connection to the guest. **Malformed active probes (NULL, Xmas, bare ACK, ECN-SYN) sent
from the host never reach the guest** — SLIRP only ever delivers clean SYN/data/FIN as part of its own
state machine. The host has no raw sockets (AF_PACKET/IPPROTO_ICMP → EACCES, no sudo), no scapy, no nmap
binary. So a *live* nmap -O run against the guest is structurally impossible here.

**Consequence:** the fingerprint *logic* must be extracted into **pure, host-testable functions** and
verified by a host unit test (the primary gate), with the live boot used only for the probes SLIRP
*can* deliver (a real SYN → SYN-ACK, and a real SYN to a closed port → RST) plus regression. This also
matches the project's hard-won rule: *capture the real layout, don't guess* — a podman/tcpdump
reference capture confirms the Linux targets.

---

## Architecture — a pure fingerprint-logic module

New module **`src/sotnet/tcp_fp.c`** + **`include/sotnet/tcp_fp.h`**: leaf, dependency-free, pure
functions (no I/O, no globals, no seL4). The existing builders (`tcp_send_segment`, `send_rst`,
`handle_icmp`, `sotnet_send_udp`) are refactored to *call* these. The unit test links only `tcp_fp.c`
+ a tiny IP-header struct — zero link surface, exhaustively testable.

```c
/* include/sotnet/tcp_fp.h */
#include <stdint.h>
#include <stddef.h>

/* The single OS IP-layer fingerprint profile (modern TS-off Linux, atomic datagrams). */
#define SOTFP_TTL      64
#define SOTFP_IP_ID    0
/* DF bit (0x4000) in network byte order, endian-correct on the wire. */
uint16_t sotfp_df_be(void);
/* Stamp ident=0, flags_frag=DF, ttl=64 on an IPv4 header (raw 20B at p). Recompute csum is caller's. */
void     sotfp_ip_apply(void *ipv4_hdr20);

/* Parse a TCP option block; return the window-scale shift (0..14), or 0 if absent/oversized. */
uint8_t  sotfp_parse_wscale(const uint8_t *opts, size_t opt_len);

/* RST generation per RFC 793 §3.4. in_* are host-order. seg_len = payload + (SYN?1:0)+(FIN?1:0).
 * Outputs host-order seq/ack and the TCP flag byte. */
typedef struct { uint32_t seq; uint32_t ack; uint8_t flags; } sotfp_rst_t;
sotfp_rst_t sotfp_rst_fields(uint8_t in_flags, uint32_t in_seq, uint32_t in_ack, uint32_t seg_len);

/* SYN-ACK flag byte: SYN|ACK, plus ECE iff the inbound SYN requested ECN (ECE && CWR). */
uint8_t  sotfp_synack_flags(uint8_t in_syn_flags);

/* Routing for a packet with NO matching conn. */
typedef enum { SOTFP_ACT_SYN_ACCEPT, SOTFP_ACT_RST, SOTFP_ACT_DROP } sotfp_action_t;
sotfp_action_t sotfp_unsolicited_action(uint8_t in_flags, int has_listener);
```

### Decision tables (the Linux targets — to be confirmed by the reference capture, not shipped on faith)

`sotfp_unsolicited_action(flags, has_listener)`:

| incoming | has_listener | action | rationale (Linux) |
|---|---|---|---|
| pure SYN (SYN, !ACK, !RST) | yes | `SYN_ACCEPT` | 3WHS |
| pure SYN | no | `RST` | closed port → RST (nmap T5) |
| RST (any) | — | `DROP` | never answer a RST |
| no SYN, no ACK (NULL / FIN / Xmas) | yes (open) | `DROP` | open port silently drops (nmap T2/T7-open → open\|filtered) |
| no SYN, no ACK | no (closed) | `RST` | closed port → RST (nmap T7-closed) |
| has ACK, no SYN (bare ACK / ACK+data) | yes or no | `RST` | unmatched ACK → RST (nmap T4/T6) |

`sotfp_rst_fields(in_flags, in_seq, in_ack, seg_len)`:
- if `in_flags & ACK`: `{seq = in_ack, ack = 0, flags = RST}` (no ACK bit) — Linux RST-to-ACK.
- else: `{seq = 0, ack = in_seq + seg_len, flags = RST|ACK}` — Linux RST-to-non-ACK.
  (For a SYN, `seg_len`=1 → `ack=in_seq+1`, identical to today's behavior, so the *live* closed-port
  RST gate stays green; the ACK-triggered variant is new and unit-only.)

---

## Components

### Component 1 — IP-ID/DF coherence (the clear win)
- `tcp_fp.c`: `sotfp_ip_apply()` sets `ident=0; flags_frag=sotfp_df_be(); ttl=64`. `sotfp_df_be()` returns
  `0x4000` in network byte order (endian-correct).
- `src/sotnet/sotnet.c handle_icmp` (≈206-226): after the `memcpy(reply, frame, len)`, call
  `sotfp_ip_apply(rep_ip)` **before** recomputing `hdr_csum`. Stops echoing the prober's IP-ID, adds DF.
  (TTL already 64; now also IP-ID=0 + DF.)
- `src/sotnet/sotnet.c sotnet_send_udp` (≈291-301): replace `ident=htons_(0x1234); flags_frag=0` with
  `sotfp_ip_apply(ip)` before `hdr_csum`. Fixes the byte-order bug + adds DF + IP-ID=0.
- `src/sotnet/tcp.c tcp_send_segment` (218-220) and `send_rst` (295-297): switch the inline
  `ident=0/flags_frag=DF/ttl=64` to `sotfp_ip_apply()` — single source of truth (no behavior change;
  TCP already emits this profile, so the α SYN-ACK gate is unaffected).

### Component 2 — window-scale on RX
- `include/sotnet/tcp_conn.h struct tcp_conn`: add `uint8_t peer_wscale;` and `uint32_t snd_wnd;`
  (after the seq cursors). `tcp_conn_alloc` already memsets → default 0.
- `tcp_fp.c`: `sotfp_parse_wscale()` walks the option block (EOL=0 stop, NOP=1 skip-1, else
  `kind,len` TLV; on kind==3/len==3 return `opts[i+2]`, clamp ≤14; bounds-checked, never reads past
  `opt_len`).
- `src/sotnet/tcp_server.c tcp_server_on_syn` (≈68-119): after allocating the conn, parse the inbound
  SYN's options (offset `14+ihl+20 .. 14+ihl+(data_off*4)`) → `conn->peer_wscale`.
- `src/sotnet/tcp_client.c tcp_client_on_synack` (≈87-138): same, from the SYN-ACK options.
- `src/sotnet/tcp_data.c tcp_data_on_segment` (≈101-180): on each segment, store
  `conn->snd_wnd = (uint32_t)ntohs(tcp->window) << conn->peer_wscale;` (the peer's *scaled* offered
  window). This makes the conn state coherent with a real Linux receiver. **Honest scope:** replies are
  ≤256 B (`TCP_TX_BUF_SIZE`), so flow-control is never *functionally* exercised — the value is fingerprint
  coherence (the stack now *understands* scaled windows) + unit-proven parsing. Dynamic rx-window-shrink
  (advertising a shrinking window as `rx_buf` fills) is **scope-out** (YAGNI for a 256 B buffer; a fresh
  Linux conn advertises a constant window anyway).

### Component 3 — nmap probe-response correctness
- `include/sotnet/tcp.h`: add `#define TCP_FLAG_ECE 0x40` and `#define TCP_FLAG_CWR 0x80`.
- **ECN echo:** `tcp_fp.c sotfp_synack_flags(in_flags)` returns `SYN|ACK`, OR-ing `ECE` iff
  `(in_flags & ECE) && (in_flags & CWR)`. `tcp_server_on_syn` passes the inbound SYN's flags through it
  and hands the result to `tcp_send_segment` (which already writes `tcp->flags = flags` verbatim; ECE on
  a SYN-ACK does not change `data_off`/options, so the α fingerprint is untouched when the client did not
  request ECN — the normal case).
- **RST quirks:** rewrite `send_rst` (tcp.c:272-320) to compute `seg_len = payload + (SYN?1:0)+(FIN?1:0)`
  and call `sotfp_rst_fields()` for seq/ack/flags (replacing the hardcoded `seq=0, ack=in.seq+1,
  RST|ACK`). Window stays 0. IP via `sotfp_ip_apply`.
- **NULL/Xmas-to-open silence + routing:** rewrite the `!conn` branch of `tcp_handle_packet`
  (tcp.c:341-362) to call `sotfp_unsolicited_action(flags, tcp_conn_find_listen(dst_port) != NULL)`:
  `SYN_ACCEPT` → `tcp_server_on_syn`; `RST` → `send_rst`; `DROP` → return silently. (Today's
  "pure-SYN+listener / pure-SYN-no-listener / other-non-RST→RST" collapses into this one table.)

---

## Verification — the gate

### (1) Primary: host unit test `src/test/sotnet_fp_unit/` (links ONLY `tcp_fp.c`)
Exhaustive over the pure functions — the real proof of the fingerprint logic, SLIRP-independent.
Compiled + run host-side (the `sottrace_capture_unit` precedent; **not** part of `just build`):
- `sotfp_ip_apply`: ident==0, flags_frag==DF-be, ttl==64.
- `sotfp_parse_wscale`: the real `LINUX_SYNACK_OPTS` block → 10; a TS+WS block → correct; absent → 0;
  truncated/oversized → 0 (no OOB read); EOL/NOP handling.
- `sotfp_rst_fields`: SYN-trigger → `{0, seq+1, RST|ACK}`; bare-ACK-trigger → `{ack, 0, RST}`;
  FIN+data-trigger → `{0, seq+len+1, RST|ACK}`.
- `sotfp_synack_flags`: plain SYN → `SYN|ACK`; SYN+ECE+CWR → `SYN|ACK|ECE`; SYN+ECE only → `SYN|ACK`.
- `sotfp_unsolicited_action`: the full T2-T7 + SYN table above (12 cases incl. RST→DROP).
- Prints `[sotnet_fp] <N> cases OK`; non-zero exit on any mismatch.

### (2) Reference rigor (don't-guess): `tools/ipfp-compare.sh` + `tools/ipfp.py`
Reuse the α podman netns + `tcpdump` sidecar pattern (`tcpfp-compare.sh`). In an ephemeral
`nginx:alpine` netns: `ping -c1` it (capture the **ICMP echo-reply**) and `ncat`-connect a **closed
port** (capture the **RST**). `tools/ipfp.py` (stdlib, mirrors `tcpfp.py`) parses ICMP-reply + RST
frames from a pcap → `{ip_id, df, ttl, icmp_type}` / `{flags, seq, ack, window, ip_id, df}`. Confirm the
Linux targets (expect IP-ID=0, DF=1, TTL=64; RST flags/quirks) and **document the measured values** in
this spec's results section. Best-effort (podman/netns availability); not a hard gate, but the source of
truth for the targets.

### (3) Live boot gate (controller, regression-delta vs v0.72.0)
- `justfile`: `run-honeypot-pcap` adds a `hostfwd tcp::18099-:99` to an **unlistened** guest port.
  The gate `ncat 127.0.0.1 18099` → SLIRP sends a clean SYN to guest:99 → no listener →
  `sotfp_unsolicited_action` returns `RST` → guest emits RST → captured in `/tmp/honeypot.pcap`.
  `tools/ipfp.py` (or `tcpfp.py` extended) parses the guest RST → assert **IP-ID=0, DF=1,
  flags=RST|ACK, window=0** (SLIRP's SYN is non-ACK → `RST|ACK, ack=seq+1`, matching the table).
- Existing **SYN-ACK fingerprint** on :80 still matches the α `sig_os` (no regression — ECE absent when
  the client doesn't request ECN; `sotfp_ip_apply` emits the same bytes TCP already did).
- Personas still serve (:80 HTTP, :443 TLS), regression markers green
  (`0xc02f`, `0x3c44f3e1`, `0xbfc495ff`, `[p2b] fork-bomb frozen`, churn `250/250`, `invisible=YES`),
  root-fault 0, clean boot.
- ICMP live-through-SLIRP is uncertain (SLIRP intercepts ICMP) → ICMP is **unit + reference** verified,
  not a hard live assertion.

---

## Risks (for the 5-critic adversarial review)
1. **Host-link surface of the unit test.** Mitigated by the pure-function module: the test links ONLY
   `tcp_fp.c`. Critics must confirm `tcp_fp.c` pulls in *nothing* (no sotnet headers beyond stdint, no
   htons from tcp.c — `sotfp_df_be` is self-contained). If `sotfp_ip_apply` needs the `ipv4_hdr` layout,
   pass a raw `void*`+offsets, not the struct, to keep the TU leaf.
2. **Endianness of `sotfp_df_be`.** Must produce wire-correct DF (bytes `{0x40,0x00}`) on the LE target;
   verify against the existing `IP_FLAGS_DF tcp_htons_(0x4000)`.
3. **`sotfp_unsolicited_action` table correctness vs real Linux.** Especially: bare-ACK-to-open → RST
   (not DROP); NULL-to-open → DROP; SYN+other-flags (T3 Xmas-with-SYN) still → SYN_ACCEPT (the SYN bit
   wins). The reference capture is the arbiter; critics check the table against nmap's documented T2-T7
   expectations.
4. **RST `seg_len` accounting.** SYN and FIN each consume 1 seq; data adds its length. An off-by-one in
   `ack` would mismatch Linux. Unit-test all three.
5. **ECN must not perturb the α SYN-ACK fingerprint.** ECE is added *only* when the client sent ECE+CWR;
   a normal connect must yield byte-identical SYN-ACK. Critics verify the no-ECN path is unchanged.
6. **WS-RX is functionally inert** (≤256 B replies). Risk = over-claiming. The spec already demotes it to
   coherence + parsing; critics ensure the gate doesn't assert a behavior the stack can't exhibit.
7. **The new `hostfwd :18099` + drop routing must not break existing inbound** (:80/:22/:443 personas).
8. **Refactoring `send_rst`/`tcp_send_segment` to `sotfp_ip_apply` is behavior-preserving for TCP** — the
   α gate (and the existing TLS/persona boots) must stay green; this is pure de-duplication.

## Scope (out)
- Full nmap -O OS-DB match / live active-probe delivery (SLIRP-blocked; unit-verified instead).
- TCP timestamps (TS option / TS-echo) — a separate, larger fidelity item.
- Dynamic rx-window-shrink as `rx_buf` fills (YAGNI for 256 B).
- ICMP destination/port-unreachable for closed UDP ports (could be a γ/later residual).
- IP-options echo, multi-Linux-profile matrix.

## Closure
Super-PR → `v0.73.0-tcpip-fpcoherence` + tag (divergence guard: reset local main to origin/main after
squash, recreate the tag on the merge commit, force-push). Memory: [[project_ja3s_fase1]] (Fase 3-lite:
IP-ID/DF coherence + WS-RX + nmap probe responses), [[project_v1_0_manifesto]] (Pillar 1 network → up).
