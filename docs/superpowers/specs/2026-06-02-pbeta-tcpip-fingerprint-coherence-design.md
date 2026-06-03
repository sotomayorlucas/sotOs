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

1. **IP-ID / DF coherence** — match the **measured** real-Linux per-path IP-ID/DF model (captured, not
   guessed — see "Measured Linux reference" below). ICMP echo-reply currently *echoes the prober's IP-ID*
   (it `memcpy`s the whole incoming frame, so IP-ID tracks the *input* — the egregious tell) and never
   sets a coherent DF; UDP uses IP-ID=`0x1234` (byte-swapped) + no DF. The fix is **not** a single
   "unify to 0+DF" (that would be wrong for ICMP) but the per-path Linux profile: SYN-ACK + RST →
   IP-ID 0, DF set; established-conn TCP segments + ICMP echo-reply + UDP → a **global incrementing**
   IP-ID (nmap class "I"); DF set on TCP, **clear on ICMP/UDP**; TTL 64 everywhere.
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

## Measured Linux reference (captured 2026-06-02 — don't-guess)

Real `alpine:3.19` egress, captured guest-side via a podman netns + `tcpdump` sidecar (the α
`tcpfp-compare.sh` pattern), parsed for IP-ID/DF/TTL. Pcap archived at
`docs/superpowers/specs/2026-06-02-pbeta-linux-ipid-reference.pcap`:

| egress packet | IP-ID | DF | TTL |
|---|---|---|---|
| ICMP echo-reply #1 | 29579 | **0** | 64 |
| ICMP echo-reply #2 | 30480 (**+901, incrementing**) | **0** | 64 |
| TCP SYN-ACK (listener) | **0** | **1** | 64 |
| TCP data ACK (established) | 20976 (**incrementing**) | **1** | 64 |
| TCP FIN-ACK | 20977 (**+1**) | **1** | 64 |
| TCP RST (closed port) | **0** | **1** | 64 |

**The model this dictates** (and corrects the first-draft "unify to 0+DF", which was wrong for ICMP):
- **IP-ID = 0** for the socketless control segments: TCP **SYN-ACK** (listener path) and **RST**.
- **IP-ID = global incrementing counter** (nmap class "I") for: TCP **established-conn** segments
  (data/ACK/FIN), **ICMP** echo-reply, **UDP**.
- **DF set** on all TCP; **DF clear (0)** on ICMP and UDP.
- **TTL = 64** everywhere.

This keeps the α-proven SYN-ACK fingerprint (IP-ID 0 + DF) intact while fixing the real tells: ICMP no
longer echoes the prober's IP-ID (now its own incrementing, DF-clear stream) and TCP data segments
increment like a real socket. A single global `g_ip_id` source yields nmap TI=Z (SYN-ACK/RST all-zero —
matches the measured 0s) and II=I (ICMP incrementing — matches), i.e. a *coherent* Linux class across
probe families.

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

#define SOTFP_TTL  64

/* Stamp the IP-layer fingerprint onto a raw 20-byte IPv4 header: ident = ip_id_host
 * (written network-order), DF bit per df_set, TTL=64. Caller recomputes csum after.
 * Pure (operates on raw bytes; no globals). */
void sotfp_ip_set(void *ipv4_hdr20, uint16_t ip_id_host, int df_set);

/* Global incrementing IP-ID source (nmap class "I"). Returns the next id and advances.
 * Used for ICMP / UDP / established-conn TCP segments; SYN-ACK and RST pass 0 instead. */
uint16_t sotfp_next_ip_id(void);
/* Seed the counter once at boot (e.g. low bits of rdtsc) so the start isn't predictable;
 * optional — unseeded it is deterministic, which the host unit test relies on. */
void     sotfp_ip_id_seed(uint16_t seed);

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

### Component 1 — IP-ID/DF coherence (per the measured model)
- `tcp_fp.c`: `sotfp_ip_set(ip, id, df)` writes `ident` (network order), the DF bit (0x4000 big-endian
  iff `df`), and `ttl=64` onto the raw 20-byte header. `sotfp_next_ip_id()` returns `++g_ip_id`
  (module-global; seeded by `sotfp_ip_id_seed` at sotnet init from low rdtsc bits).
- `src/sotnet/sotnet.c handle_icmp` (≈206-226): after the IP-address swap, replace the `ttl=64`-only with
  `sotfp_ip_set(rep_ip, sotfp_next_ip_id(), 0)` **before** recomputing `hdr_csum`. This stops echoing the
  prober's IP-ID (the real tell) and matches the measured ICMP profile: **incrementing IP-ID, DF clear**.
- `src/sotnet/sotnet.c sotnet_send_udp` (≈291-301): replace `ident=htons_(0x1234); flags_frag=0; ttl=64`
  with `sotfp_ip_set(ip, sotfp_next_ip_id(), 0)` before `hdr_csum`. Fixes the byte-order bug; matches
  UDP: **incrementing IP-ID, DF clear**.
- `src/sotnet/tcp.c tcp_send_segment` (218-220): replace the inline `ident=0/DF/ttl` with
  `sotfp_ip_set(ip, (flags & TCP_FLAG_SYN) ? 0 : sotfp_next_ip_id(), 1)` — **SYN-ACK → IP-ID 0**
  (matches measured + keeps the α gate), **established data/ACK/FIN → incrementing** (matches the
  measured data-segment increment, was wrongly 0), **DF set** always.
- `src/sotnet/tcp.c send_rst` (295-297): `sotfp_ip_set(ip, 0, 1)` — **RST → IP-ID 0, DF set** (matches
  measured). (`IP_FLAGS_DF` macro then has no remaining users — assert and remove/document.)

### Component 2 — window-scale on RX (parse-only / forward-compat)
**Framing (per the 5-critic adjudication):** this is **RX-parse correctness + forward-compat for >256 B
replies**, *not* a fingerprint-coherence claim. `snd_wnd` is parsed and stored but **not read by send
logic** (replies are ≤256 B, so flow-control is never exercised, and no nmap/p0f probe reads back our
window arithmetic). It closes the "stack understands WScale on RX" residual the manifesto names for β and
is proven by the unit test; it is honestly *not* observable externally. Kept (not cut) because the parser
is small, well-tested, and the right home for future large-reply support.
- `include/sotnet/tcp_conn.h struct tcp_conn`: add `uint8_t peer_wscale;` and `uint32_t snd_wnd;`
  (after the seq cursors), each commented `/* β · parse-only, not used in send logic */`.
  `tcp_conn_alloc` already memsets → default 0.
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
The β IP-ID change IS live-observable (the QEMU `filter-dump` taps the **guest side**, pre-SLIRP-rewrite,
so the guest's true IP-IDs are in the pcap). The gate drives a real HTTP persona conn and asserts the
*per-path* model:
- **SYN-ACK on :80 → IP-ID 0, DF 1** (α regression: unchanged; β: SYN path still 0).
- **HTTP-response data segments on :80 → IP-ID nonzero AND incrementing across segments** — this is the
  β delta (data segments were IP-ID 0, now `g_ip_id++`). The real β proof SLIRP *can* deliver.
- `justfile`: `run-honeypot-pcap` adds `hostfwd tcp::18099-:99` (unlistened). `ncat 127.0.0.1 18099` →
  clean SYN → no listener → RST → captured → **IP-ID 0, DF 1, flags RST|ACK, window 0**. (Documents the
  control-path; same as α for a SYN-trigger, so it is a regression check, not a β-distinguishing one.)
- **Pre-gate α baseline:** also confirm an *unchanged* baseline RST shows IP-ID 0 / DF 1 (i.e. the :99
  RST is the *guest's*, not a SLIRP RST — if it shows IP-ID≠0/DF=0 the RST is SLIRP's and that assertion
  is demoted to documentation).
- Existing **SYN-ACK `sig_os`** matches α (`tcpfp.py`); ECE absent for non-ECN clients (byte-identical).
- Personas serve (:80 HTTP, :443 TLS), regression markers green
  (`0xc02f`, `0x3c44f3e1`, `0xbfc495ff`, `[p2b] fork-bomb frozen`, churn `250/250`, `invisible=YES`),
  root-fault 0, clean boot.
- **Unit-test-only** (SLIRP can't deliver them): the RST seq/ack/flags quirks (ACK-triggered → bare RST),
  the ECN echo, and the 11 non-SYN dispatcher cases (NULL/Xmas/ACK to open/closed). ICMP IP-ID/DF is
  **unit + reference** verified (SLIRP intercepts ICMP). These are exhaustively covered by
  `sotnet_fp_unit` + the measured reference pcap.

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
8. **`tcp_send_segment`'s IP-ID now branches on the SYN flag** (SYN→0, else→counter). The α gate
   (SYN-ACK IP-ID 0) and the TLS/persona boots must stay green; data-segment IP-ID becoming nonzero is
   the intended β change, not a regression.
9. **Open-port = LISTEN only** (`tcp_conn_lookup` excludes LISTEN; there is no `tcp_conn_find_established`).
   A port with only an ESTABLISHED conn (no LISTEN socket) is treated as *closed* for NULL/Xmas routing —
   a documented scope limit, **low-risk** because sotOS only listens on :80/:22/:443 and only initiates
   egress conns; no nmap probe in scope hits an established-but-unlistened port. Not fixing for β.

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
