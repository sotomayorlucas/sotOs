# Arc β · TCP/IP Fingerprint Coherence — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the sotOs TCP/IP stack present one coherent OS fingerprint across protocols/probes — IP-ID=0+DF unified over TCP/ICMP/UDP, window-scale parsed on RX, and nmap T2-T7 + ECN probe responses matching real Linux.

**Architecture:** Extract the fingerprint *logic* into a leaf module `src/sotnet/tcp_fp.c` (functions: `sotfp_ip_set`, `sotfp_next_ip_id`/`sotfp_ip_id_seed`, `sotfp_parse_wscale`, `sotfp_rst_fields`, `sotfp_synack_flags`, `sotfp_unsolicited_action`). The existing builders (`handle_icmp`, `sotnet_send_udp`, `tcp_send_segment`, `send_rst`, `tcp_handle_packet`, `tcp_server_on_syn`, `tcp_client_on_synack`, `tcp_data_on_segment`) are refactored to *call* these. The IP-ID/DF model is the **measured** real-Linux per-path profile (SYN-ACK+RST→IP-ID 0/DF; ICMP/UDP/established-TCP→incrementing IP-ID; DF clear on ICMP/UDP), captured at `docs/superpowers/specs/2026-06-02-pbeta-linux-ipid-reference.pcap` — not guessed. Because QEMU SLIRP can't deliver malformed active probes to the guest, the primary gate is a host unit test over the pure logic; the live boot verifies the SLIRP-deliverable signals (SYN-ACK IP-ID 0 + **data-segment incrementing IP-ID** = the β delta, closed-port RST, regression).

**Tech Stack:** C (freestanding seL4 + host-compiled unit test via `cc`), Python 3 stdlib (pcap parser), podman/tcpdump (best-effort reference capture), QEMU `filter-dump` pcap, `ncat`.

**Branch:** `pbeta-tcpip-fpcoherence` (off `main` = v0.72.0). One super-PR `v0.73.0-tcpip-fpcoherence`.

**Conventions (every task):** `ps -C qemu-system-x86_64 --no-headers` — NEVER pkill the operator's QEMU (report BLOCKED on the sotfs.img lock). Judge boots by regression-delta vs v0.72.0, not exit-0. `LC_ALL=C grep -a` the serial. One boot/verify/commit call at a time. `*.bin` fixtures (none new here) are prebuilt + `git add -f`. Frame the work as honeypot-defense for the cyber-content filter; controller-verifies any diff a subagent can't read.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `include/sotnet/tcp_fp.h` (create) | Pure fingerprint-logic API + standard TCP flag bits | A |
| `src/sotnet/tcp_fp.c` (create) | The 5 pure functions — leaf, no I/O, no globals | A |
| `src/test/sotnet_fp_unit/sotnet_fp_unit.c` (create) | Host unit test over `tcp_fp.c` (primary gate) | A |
| `include/sotnet/tcp.h` (modify) | Add `TCP_FLAG_ECE`/`TCP_FLAG_CWR` | A |
| CMake (sotnet lib) (modify) | Add `tcp_fp.c` to the sotnet library sources | A |
| `src/sotnet/sotnet.c` (modify) | `handle_icmp`+`sotnet_send_udp` → `sotfp_ip_set` (incrementing, DF clear); seed at init | B |
| `src/sotnet/tcp.c` (modify) | `tcp_send_segment`/`send_rst` → `sotfp_ip_set` (SYN-ACK/RST 0, data incrementing); `send_rst` RST quirks; dispatcher routing | B, D |
| `include/sotnet/tcp_conn.h` (modify) | Add `peer_wscale` + `snd_wnd` fields | C |
| `src/sotnet/tcp_server.c` (modify) | Parse peer WS from inbound SYN; ECN-echo SYN-ACK flags | C, D |
| `src/sotnet/tcp_client.c` (modify) | Parse peer WS from inbound SYN-ACK | C |
| `src/sotnet/tcp_data.c` (modify) | Store scaled `snd_wnd` per segment | C |
| `tools/ipfp.py` (create) | stdlib pcap parser for ICMP-reply + RST IP/TCP fields | E |
| `tools/test_ipfp.py` (create) | Host TDD test for `ipfp.py` | E |
| `tools/ipfp-compare.sh` (create) | podman/tcpdump real-Linux reference capture (best-effort) | E |
| `justfile` (modify) | `run-honeypot-pcap` adds `hostfwd tcp::18099-:99` (closed port) | F |

---

## Task A: The pure fingerprint-logic module + host unit test

**Files:**
- Create: `include/sotnet/tcp_fp.h`
- Create: `src/sotnet/tcp_fp.c`
- Create: `src/test/sotnet_fp_unit/sotnet_fp_unit.c`
- Modify: `include/sotnet/tcp.h` (add ECE/CWR)
- Modify: the sotnet library `CMakeLists.txt` (add `tcp_fp.c`)

- [ ] **Step 1: Verify the existing TCP flag bit values** (so the module's local bits match)

Run: `grep -nE 'TCP_FLAG_(FIN|SYN|RST|PSH|ACK)' include/sotnet/tcp.h`
Expected: standard bits `FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10` (or `1,2,4,8,16`). If they differ, STOP and report — the module assumes standard RFC 9293 bits.

- [ ] **Step 2: Add ECE/CWR to `include/sotnet/tcp.h`**

After the existing `#define TCP_FLAG_ACK ...` line, add:
```c
#define TCP_FLAG_URG 0x20
#define TCP_FLAG_ECE 0x40
#define TCP_FLAG_CWR 0x80
```
(Only add the ones not already present — check first with the grep above. `URG` may already exist.)

- [ ] **Step 3: Create `include/sotnet/tcp_fp.h`**

```c
/*
 * sotOs · sotNet · TCP/IP fingerprint logic (arc β).
 *
 * Pure, leaf, dependency-free functions that decide the OS-fingerprint-relevant
 * fields/behaviors. The packet builders (tcp.c / sotnet.c) call these so the
 * fingerprint lives in ONE place and is exhaustively host-testable (SLIRP can't
 * deliver malformed active probes to the guest, so this is the primary gate).
 */
#ifndef SOTNET_TCP_FP_H
#define SOTNET_TCP_FP_H

#include <stdint.h>
#include <stddef.h>

/* Standard TCP control bits (RFC 9293) — local copy keeps this module leaf and
 * matches include/sotnet/tcp.h's TCP_FLAG_* values exactly. */
#define SOTFP_F_FIN 0x01u
#define SOTFP_F_SYN 0x02u
#define SOTFP_F_RST 0x04u
#define SOTFP_F_PSH 0x08u
#define SOTFP_F_ACK 0x10u
#define SOTFP_F_URG 0x20u
#define SOTFP_F_ECE 0x40u
#define SOTFP_F_CWR 0x80u

/* OS IP-layer fingerprint TTL (modern Linux). */
#define SOTFP_TTL   64u

/* Stamp the IP fingerprint onto a 20-byte IPv4 header: ident = ip_id_host (written
 * network/big-endian), DF bit set iff df_set, ttl=64. Raw-byte offsets (RFC 791) to
 * stay leaf — caller recomputes the header checksum AFTER this. Per the MEASURED
 * real-Linux model (see spec): SYN-ACK + RST pass ip_id=0,df=1; ICMP/UDP pass
 * next-counter,df=0; established TCP segments pass next-counter,df=1. */
void sotfp_ip_set(void *ipv4_hdr20, uint16_t ip_id_host, int df_set);

/* Global incrementing IP-ID source (nmap class "I"). Returns the next id, advances. */
uint16_t sotfp_next_ip_id(void);
/* Seed the counter once at sotnet init (derive from g_our_ip) so the start isn't a
 * fixed 1; optional — unseeded it is deterministic, which the host unit test uses. */
void     sotfp_ip_id_seed(uint16_t seed);

/* Parse a TCP option block; return the window-scale shift (0..14), 0 if absent.
 * Bounds-checked: never reads past opt_len. */
uint8_t sotfp_parse_wscale(const uint8_t *opts, size_t opt_len);

/* RST generation per RFC 9293 §3.5.2. in_* are HOST order.
 * seg_len = payload_bytes + (SYN?1:0) + (FIN?1:0). Outputs host-order seq/ack. */
typedef struct { uint32_t seq; uint32_t ack; uint8_t flags; } sotfp_rst_t;
sotfp_rst_t sotfp_rst_fields(uint8_t in_flags, uint32_t in_seq,
                             uint32_t in_ack, uint32_t seg_len);

/* SYN-ACK flag byte: SYN|ACK, plus ECE iff the inbound SYN requested ECN. */
uint8_t sotfp_synack_flags(uint8_t in_syn_flags);

/* Routing for a packet with NO matching connection. */
typedef enum {
    SOTFP_ACT_SYN_ACCEPT,
    SOTFP_ACT_RST,
    SOTFP_ACT_DROP
} sotfp_action_t;
sotfp_action_t sotfp_unsolicited_action(uint8_t in_flags, int has_listener);

#endif /* SOTNET_TCP_FP_H */
```

- [ ] **Step 4: Create `src/sotnet/tcp_fp.c`**

```c
/* sotOs · sotNet · arc β · TCP/IP fingerprint logic. See tcp_fp.h. */
#include <sotnet/tcp_fp.h>

/* Global incrementing IP-ID source. Module-global mutable state (still leaf at LINK
 * time — no external symbols). Starts at 0 -> first sotfp_next_ip_id() returns 1. */
static uint16_t g_ip_id = 0;

uint16_t sotfp_next_ip_id(void) { return ++g_ip_id; }
void     sotfp_ip_id_seed(uint16_t seed) { g_ip_id = seed; }

void sotfp_ip_set(void *ipv4_hdr20, uint16_t ip_id_host, int df_set)
{
    uint8_t *p = (uint8_t *)ipv4_hdr20;
    p[4] = (uint8_t)(ip_id_host >> 8);     /* ident hi (network/big-endian) */
    p[5] = (uint8_t)(ip_id_host & 0xFFu);  /* ident lo */
    p[6] = df_set ? 0x40 : 0x00;           /* flags hi: DF=0x4000 -> 0x40; frag-off bits 0 */
    p[7] = 0x00;                           /* frag-offset lo = 0 (unfragmented) */
    p[8] = (uint8_t)SOTFP_TTL;             /* ttl = 64 */
}

uint8_t sotfp_parse_wscale(const uint8_t *opts, size_t opt_len)
{
    size_t i = 0;
    while (i < opt_len) {
        uint8_t kind = opts[i];
        if (kind == 0) break;                 /* EOL */
        if (kind == 1) { i++; continue; }     /* NOP */
        if (i + 1 >= opt_len) break;          /* need a length byte */
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > opt_len) break;   /* malformed/oversized */
        if (kind == 3 && olen == 3) {                /* Window Scale */
            uint8_t ws = opts[i + 2];
            return ws > 14 ? 14 : ws;                /* RFC 7323 caps at 14 */
        }
        i += olen;
    }
    return 0;
}

sotfp_rst_t sotfp_rst_fields(uint8_t in_flags, uint32_t in_seq,
                             uint32_t in_ack, uint32_t seg_len)
{
    sotfp_rst_t r;
    if (in_flags & SOTFP_F_ACK) {
        r.seq = in_ack; r.ack = 0; r.flags = (uint8_t)SOTFP_F_RST;
    } else {
        r.seq = 0; r.ack = in_seq + seg_len;
        r.flags = (uint8_t)(SOTFP_F_RST | SOTFP_F_ACK);
    }
    return r;
}

uint8_t sotfp_synack_flags(uint8_t in_syn_flags)
{
    uint8_t f = (uint8_t)(SOTFP_F_SYN | SOTFP_F_ACK);
    if ((in_syn_flags & SOTFP_F_ECE) && (in_syn_flags & SOTFP_F_CWR))
        f |= (uint8_t)SOTFP_F_ECE;
    return f;
}

sotfp_action_t sotfp_unsolicited_action(uint8_t in_flags, int has_listener)
{
    int syn = (in_flags & SOTFP_F_SYN) != 0;
    int ack = (in_flags & SOTFP_F_ACK) != 0;
    int rst = (in_flags & SOTFP_F_RST) != 0;

    if (rst) return SOTFP_ACT_DROP;                 /* never answer a RST */
    if (syn && !ack)                                 /* pure SYN (T3 Xmas-with-SYN too) */
        return has_listener ? SOTFP_ACT_SYN_ACCEPT : SOTFP_ACT_RST;
    if (!ack)                                         /* NULL / FIN / Xmas (no ACK) */
        return has_listener ? SOTFP_ACT_DROP : SOTFP_ACT_RST;
    return SOTFP_ACT_RST;                             /* unmatched ACK / SYN+ACK -> RST */
}
```

- [ ] **Step 5: Write the failing host unit test `src/test/sotnet_fp_unit/sotnet_fp_unit.c`**

```c
/* Host unit test for src/sotnet/tcp_fp.c (arc β primary gate).
 * Build+run on the host (NOT part of `just build`):
 *   cc -I include src/test/sotnet_fp_unit/sotnet_fp_unit.c src/sotnet/tcp_fp.c \
 *      -o /tmp/sotnet_fp_unit && /tmp/sotnet_fp_unit
 */
#include <sotnet/tcp_fp.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL: %s (line %d)\n", #c, __LINE__); fails++; } } while (0)

int main(void)
{
    /* --- sotfp_ip_set: SYN-ACK/RST profile (id 0, DF set) --- */
    uint8_t ip[20]; memset(ip, 0xAB, sizeof ip);
    sotfp_ip_set(ip, 0, 1);
    CHECK(ip[4] == 0x00 && ip[5] == 0x00);      /* IP-ID 0 */
    CHECK(ip[6] == 0x40 && ip[7] == 0x00);      /* DF set, big-endian 0x4000 */
    CHECK(ip[8] == 64);                          /* TTL */
    /* --- sotfp_ip_set: ICMP/UDP profile (counter id, DF clear) --- */
    memset(ip, 0xAB, sizeof ip);
    sotfp_ip_set(ip, 0x1234, 0);
    CHECK(ip[4] == 0x12 && ip[5] == 0x34);      /* IP-ID written network/big-endian */
    CHECK(ip[6] == 0x00 && ip[7] == 0x00);      /* DF CLEAR (ICMP/UDP) */
    CHECK(ip[8] == 64);

    /* --- sotfp_next_ip_id increments; seed resets (nmap class "I") --- */
    sotfp_ip_id_seed(100);
    CHECK(sotfp_next_ip_id() == 101);
    CHECK(sotfp_next_ip_id() == 102);
    sotfp_ip_id_seed(0);
    CHECK(sotfp_next_ip_id() == 1);             /* unseeded base -> first id nonzero */

    /* --- sotfp_parse_wscale --- */
    /* The real Linux SYN-ACK option block: MSS,NOP,NOP,SACKperm,NOP,WS=10 */
    const uint8_t opts_ws10[] = {0x02,0x04,0x05,0xb4, 0x01,0x01, 0x04,0x02, 0x01, 0x03,0x03,0x0a};
    CHECK(sotfp_parse_wscale(opts_ws10, sizeof opts_ws10) == 10);
    const uint8_t opts_ws7[] = {0x03,0x03,0x07};
    CHECK(sotfp_parse_wscale(opts_ws7, sizeof opts_ws7) == 7);
    const uint8_t opts_none[] = {0x02,0x04,0x05,0xb4, 0x01,0x01, 0x04,0x02};
    CHECK(sotfp_parse_wscale(opts_none, sizeof opts_none) == 0);
    /* Truncated WS option (claims len 3 but only 2 bytes left) -> 0, no OOB. */
    const uint8_t opts_trunc[] = {0x03,0x03};
    CHECK(sotfp_parse_wscale(opts_trunc, sizeof opts_trunc) == 0);
    CHECK(sotfp_parse_wscale(opts_ws10, 0) == 0);
    /* Over-cap WS clamps to 14. */
    const uint8_t opts_big[] = {0x03,0x03,0x20};
    CHECK(sotfp_parse_wscale(opts_big, sizeof opts_big) == 14);

    /* --- sotfp_rst_fields --- */
    /* RST to a SYN (no ACK): seq=0, ack=in_seq+1, RST|ACK. */
    sotfp_rst_t r = sotfp_rst_fields(SOTFP_F_SYN, 1000, 0, 1);
    CHECK(r.seq == 0 && r.ack == 1001 && r.flags == (SOTFP_F_RST | SOTFP_F_ACK));
    /* RST to a bare ACK: seq=in_ack, ack=0, RST (no ACK bit). */
    r = sotfp_rst_fields(SOTFP_F_ACK, 5000, 7777, 0);
    CHECK(r.seq == 7777 && r.ack == 0 && r.flags == SOTFP_F_RST);
    /* RST to FIN+2 bytes data: seg_len = 2 + 1(FIN) = 3. */
    r = sotfp_rst_fields(SOTFP_F_FIN, 200, 0, 3);
    CHECK(r.seq == 0 && r.ack == 203 && r.flags == (SOTFP_F_RST | SOTFP_F_ACK));

    /* --- sotfp_synack_flags --- */
    CHECK(sotfp_synack_flags(SOTFP_F_SYN) == (SOTFP_F_SYN | SOTFP_F_ACK));
    CHECK(sotfp_synack_flags(SOTFP_F_SYN | SOTFP_F_ECE | SOTFP_F_CWR)
          == (SOTFP_F_SYN | SOTFP_F_ACK | SOTFP_F_ECE));
    CHECK(sotfp_synack_flags(SOTFP_F_SYN | SOTFP_F_ECE)   /* ECE without CWR -> no echo */
          == (SOTFP_F_SYN | SOTFP_F_ACK));
    CHECK(sotfp_synack_flags(SOTFP_F_SYN | SOTFP_F_CWR)   /* CWR without ECE -> no echo */
          == (SOTFP_F_SYN | SOTFP_F_ACK));

    /* --- sotfp_unsolicited_action (the T2-T7 table) --- */
    CHECK(sotfp_unsolicited_action(SOTFP_F_SYN, 1) == SOTFP_ACT_SYN_ACCEPT);  /* SYN -> open */
    CHECK(sotfp_unsolicited_action(SOTFP_F_SYN, 0) == SOTFP_ACT_RST);          /* T5 SYN->closed */
    CHECK(sotfp_unsolicited_action(0x00, 1) == SOTFP_ACT_DROP);                /* T2 NULL->open */
    CHECK(sotfp_unsolicited_action(0x00, 0) == SOTFP_ACT_RST);                 /* NULL->closed */
    CHECK(sotfp_unsolicited_action(SOTFP_F_FIN|SOTFP_F_PSH|SOTFP_F_URG, 1) == SOTFP_ACT_DROP); /* T7 Xmas->open */
    CHECK(sotfp_unsolicited_action(SOTFP_F_FIN|SOTFP_F_PSH|SOTFP_F_URG, 0) == SOTFP_ACT_RST);  /* T7 Xmas->closed */
    CHECK(sotfp_unsolicited_action(SOTFP_F_ACK, 1) == SOTFP_ACT_RST);          /* T4 ACK->open */
    CHECK(sotfp_unsolicited_action(SOTFP_F_ACK, 0) == SOTFP_ACT_RST);          /* T6 ACK->closed */
    CHECK(sotfp_unsolicited_action(SOTFP_F_RST, 1) == SOTFP_ACT_DROP);         /* never answer RST */
    CHECK(sotfp_unsolicited_action(SOTFP_F_RST, 0) == SOTFP_ACT_DROP);
    CHECK(sotfp_unsolicited_action(SOTFP_F_SYN|SOTFP_F_FIN, 1) == SOTFP_ACT_SYN_ACCEPT); /* T3 SYN wins */
    CHECK(sotfp_unsolicited_action(SOTFP_F_SYN|SOTFP_F_ACK, 0) == SOTFP_ACT_RST);        /* stray SYN+ACK -> closed */
    CHECK(sotfp_unsolicited_action(SOTFP_F_SYN|SOTFP_F_ACK, 1) == SOTFP_ACT_RST);        /* stray SYN+ACK -> open */
    /* adversarial WScale parse: olen=0 must not hang/OOB */
    { const uint8_t bad[] = {0x03,0x00,0x0a}; CHECK(sotfp_parse_wscale(bad, sizeof bad) == 0); }

    if (fails == 0) printf("[sotnet_fp] all cases OK\n");
    else            printf("[sotnet_fp] %d FAIL\n", fails);
    return fails ? 1 : 0;
}
```

- [ ] **Step 6: Run the test — expect a compile failure first (module not yet on include path / typo), then PASS**

Run:
```bash
cc -I include src/test/sotnet_fp_unit/sotnet_fp_unit.c src/sotnet/tcp_fp.c -o /tmp/sotnet_fp_unit && /tmp/sotnet_fp_unit
```
Expected (after Steps 3-4 are correct): `[sotnet_fp] all cases OK`, exit 0. If any FAIL prints, fix `tcp_fp.c` until green. (This is the TDD loop: the test encodes the spec's decision tables.)

- [ ] **Step 7: Add `tcp_fp.c` to the sotnet library build**

Find the sotnet library CMake (the one listing `tcp.c`, `tcp_server.c`, `sotnet.c`):
```bash
grep -rln 'tcp_server.c' --include=CMakeLists.txt .
```
Add `tcp_fp.c` to the same `add_library`/sources list as `tcp.c` (alphabetical/adjacent to the other `tcp_*.c`). Keep the existing formatting.

- [ ] **Step 7b: Add a `justfile` recipe so the primary gate is runnable/automatic**

In `justfile`, add a recipe near the other test/tool recipes:
```make
# arc β · host unit test for the pure TCP/IP fingerprint logic (the primary β gate).
test-sotnet-fp-unit:
    cc -I include src/test/sotnet_fp_unit/sotnet_fp_unit.c src/sotnet/tcp_fp.c -o /tmp/sotnet_fp_unit
    /tmp/sotnet_fp_unit
```
(Match the justfile's existing recipe indentation/style — it uses 4-space or tab bodies; copy a neighbor.)
Run it: `just test-sotnet-fp-unit` → `[sotnet_fp] all cases OK`.

- [ ] **Step 8: Build the full image to confirm `tcp_fp.c` compiles in the seL4 toolchain**

Run: `just build`
Expected: exit 0, image built, no warnings on `tcp_fp.c`. (No behavior change yet — nothing calls it.)

- [ ] **Step 9: Commit**

```bash
git add include/sotnet/tcp_fp.h src/sotnet/tcp_fp.c src/test/sotnet_fp_unit/sotnet_fp_unit.c include/sotnet/tcp.h justfile
git add $(grep -rln 'tcp_server.c' --include=CMakeLists.txt .)
git commit -m "feat(pbeta): pure TCP/IP fingerprint-logic module tcp_fp + host unit test

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task B: Component 1 — IP-ID/DF coherence (the MEASURED per-path Linux model)

**The per-path model (measured real `alpine:3.19`, see spec):** SYN-ACK + RST → IP-ID **0**, DF **1**;
established-conn TCP segments + ICMP echo-reply + UDP → **incrementing** IP-ID (`sotfp_next_ip_id()`);
DF **1** on TCP, **0** on ICMP/UDP; TTL **64** everywhere.

**Files:**
- Modify: `src/sotnet/sotnet.c` (`handle_icmp` ≈206-226, `sotnet_send_udp` ≈291-301, sotnet init for the seed)
- Modify: `src/sotnet/tcp.c` (`tcp_send_segment` 218-220, `send_rst` 295-297)

- [ ] **Step 1: Add the include to both files**

In `src/sotnet/sotnet.c` and `src/sotnet/tcp.c`, add near the other `#include <sotnet/...>` lines:
```c
#include <sotnet/tcp_fp.h>
```

- [ ] **Step 2: `handle_icmp` — own incrementing IP-ID + DF clear (matches measured ICMP)**

In `src/sotnet/sotnet.c`, in `handle_icmp`, the current block (≈220-226):
```c
    /* Swap IP addresses. */
    uint32_t tmp_ip   = rep_ip->src;
    rep_ip->src       = rep_ip->dst;
    rep_ip->dst       = tmp_ip;
    rep_ip->ttl       = 64;
    rep_ip->hdr_csum  = 0;
    rep_ip->hdr_csum  = inet_csum(rep_ip, (size_t)ihl);
```
becomes:
```c
    /* Swap IP addresses. */
    uint32_t tmp_ip   = rep_ip->src;
    rep_ip->src       = rep_ip->dst;
    rep_ip->dst       = tmp_ip;
    /* β · ICMP echo-reply IP fingerprint (MEASURED real Linux): own INCREMENTING
     * IP-ID + DF CLEAR + TTL 64. Was echoing the prober's IP-ID (via the memcpy
     * above) with no DF — the egregious tell. ihl==20 for a normal echo. */
    sotfp_ip_set(rep_ip, sotfp_next_ip_id(), 0);
    rep_ip->hdr_csum  = 0;
    rep_ip->hdr_csum  = inet_csum(rep_ip, (size_t)ihl);
```
(`sotfp_ip_set` writes the first 20 bytes; for IPv4 with options `ihl>20` the option bytes after offset
20 are untouched, which is correct — a normal echo request has `ihl==20`.)

- [ ] **Step 3: `sotnet_send_udp` — incrementing IP-ID + DF clear (fixes the byte-order bug)**

In `src/sotnet/sotnet.c`, in `sotnet_send_udp`, the current block (≈291-301):
```c
    ip->ihl_ver    = (4u << 4) | 5u;
    ip->tos        = 0;
    ip->total_len  = htons_((uint16_t)(20 + 8 + data_len));
    ip->ident      = htons_(0x1234);
    ip->flags_frag = 0;
    ip->ttl        = 64;
    ip->proto      = 17;   /* UDP */
    ip->hdr_csum   = 0;
    ip->src        = g_our_ip;
    ip->dst        = dst_ip_be;
    ip->hdr_csum   = inet_csum(ip, 20);
```
becomes (drop the `ident`/`flags_frag`/`ttl` lines; `sotfp_ip_set` sets all three):
```c
    ip->ihl_ver    = (4u << 4) | 5u;
    ip->tos        = 0;
    ip->total_len  = htons_((uint16_t)(20 + 8 + data_len));
    ip->proto      = 17;   /* UDP */
    ip->src        = g_our_ip;
    ip->dst        = dst_ip_be;
    sotfp_ip_set(ip, sotfp_next_ip_id(), 0);   /* β · incrementing IP-ID + DF clear (was 0x1234 swapped) */
    ip->hdr_csum   = 0;
    ip->hdr_csum   = inet_csum(ip, 20);
```

- [ ] **Step 4: `tcp_send_segment` — SYN-ACK IP-ID 0, established segments incrementing, DF set**

In `src/sotnet/tcp.c`, `tcp_send_segment`, the block (218-220):
```c
    ip->ident      = 0;                       /* modern Linux w/ DF: IP-ID 0 */
    ip->flags_frag = IP_FLAGS_DF;             /* Don't Fragment (was 0) */
    ip->ttl        = 64;
```
becomes:
```c
    /* β · MEASURED Linux: SYN-ACK -> IP-ID 0 (keeps the α gate); established data/
     * ACK/FIN -> incrementing per-socket IP-ID (was wrongly 0); DF set always. */
    sotfp_ip_set(ip, (flags & TCP_FLAG_SYN) ? 0 : sotfp_next_ip_id(), 1);
```

- [ ] **Step 5: `send_rst` — IP-ID 0 + DF set (matches measured RST)**

In `src/sotnet/tcp.c`, `send_rst`, the block (295-297):
```c
    ip->ident      = 0;                /* was tcp_htons_(0x1235) */
    ip->flags_frag = IP_FLAGS_DF;      /* add this line — was left 0 by memset */
    ip->ttl        = 64;
```
becomes:
```c
    sotfp_ip_set(ip, 0, 1);    /* β · RST: IP-ID 0 + DF set + TTL 64 (measured) */
```

- [ ] **Step 6: Seed the IP-ID counter once at sotnet init (avoid a fixed start; not dead code)**

Find sotnet's init function in `src/sotnet/sotnet.c` (where `g_our_ip` / `g_our_mac` are set — grep
`g_our_ip =`). After `g_our_ip` is assigned, add:
```c
    /* β · seed the egress IP-ID counter from our IP so the sequence start isn't a fixed 1. */
    sotfp_ip_id_seed((uint16_t)(g_our_ip ^ (g_our_ip >> 16)));
```

- [ ] **Step 7: Macro hygiene — assert no inline DF/IP-ID profile remains**

Run: `grep -n 'IP_FLAGS_DF' src/sotnet/tcp.c`
Expected: ONLY the `#define IP_FLAGS_DF ...` line (no remaining *uses* — Steps 4-5 routed both through
`sotfp_ip_set`). If any use remains, route it through `sotfp_ip_set`. Then either delete the now-unused
`#define IP_FLAGS_DF` or leave it with a comment `/* β: superseded by sotfp_ip_set; kept for reference */`.
Likewise confirm no other `ip->ident =` / `flags_frag =` literal remains in tcp.c/sotnet.c egress paths
(`grep -nE 'ip->ident|flags_frag' src/sotnet/tcp.c src/sotnet/sotnet.c` — every hit should be inside
`sotfp_ip_set` callers or an INBOUND parse, not an outbound literal).

- [ ] **Step 8: Build**

Run: `just build`
Expected: exit 0, no warnings.

- [ ] **Step 9: Re-run the host unit test (still green — module unchanged)**

Run: `just test-sotnet-fp-unit`
Expected: `[sotnet_fp] all cases OK`.

- [ ] **Step 10: Commit**

```bash
git add src/sotnet/sotnet.c src/sotnet/tcp.c
git commit -m "feat(pbeta): IP-ID/DF coherence — measured per-path Linux model

ICMP echo-reply stops echoing the prober's IP-ID (now own incrementing IP-ID +
DF clear); UDP byte-order bug fixed (incrementing + DF clear); TCP SYN-ACK/RST
keep IP-ID 0 + DF, established segments now increment per-socket. Matches the
captured alpine:3.19 reference.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: Component 2 — window-scale on RX (parse + store + apply)

**Files:**
- Modify: `include/sotnet/tcp_conn.h` (struct fields)
- Modify: `src/sotnet/tcp_server.c` (`tcp_server_on_syn`)
- Modify: `src/sotnet/tcp_client.c` (`tcp_client_on_synack`)
- Modify: `src/sotnet/tcp_data.c` (`tcp_data_on_segment`)

- [ ] **Step 1: Add the connection fields**

In `include/sotnet/tcp_conn.h`, in `struct tcp_conn`, after the `rcv_nxt` line (≈49):
```c
    /* Expected next inbound seq (host order). */
    uint32_t     rcv_nxt;

    /* β · peer's window-scale shift (0..14) parsed from its SYN/SYN-ACK; and the
     * peer's most-recently-advertised window, already scaled. PARSE-ONLY — NOT
     * read by send logic (replies are <=256B; forward-compat for >256B replies). */
    uint8_t      peer_wscale;
    uint32_t     snd_wnd;
```

- [ ] **Step 2: Add a small option-extent helper note + parse in `tcp_server_on_syn`**

In `src/sotnet/tcp_server.c`, add `#include <sotnet/tcp_fp.h>` near the other includes. Inside `tcp_server_on_syn`, AFTER the new conn is allocated and its 4-tuple is filled, parse the inbound SYN's TCP options into `conn->peer_wscale`. **VERIFIED names (tcp_server.c:73-75):** the function declares `ihl` and the inbound TCP header as `tcp` (NOT `in_tcp`). Add:
```c
    /* β · parse the peer's window-scale option (RX-parse correctness). */
    {
        uint8_t  doff = (uint8_t)((tcp->data_off >> 4) * 4u);   /* TCP header len */
        if (doff > 20 && (size_t)(14 + ihl + doff) <= len) {
            const uint8_t *opts = frame + 14 + ihl + 20;
            conn->peer_wscale = sotfp_parse_wscale(opts, (size_t)(doff - 20));
        }
    }
```
(`ihl` is computed at tcp_server.c:73, `tcp` at :75 — confirmed in scope. If a future refactor renames them, match the local names.)

- [ ] **Step 3: Parse in `tcp_client_on_synack` (egress active-open path)**

In `src/sotnet/tcp_client.c`, add `#include <sotnet/tcp_fp.h>`. In `tcp_client_on_synack`, after the SYN-ACK is validated, parse its options the same way:
```c
    /* β · parse the peer's window-scale from the SYN-ACK. */
    {
        const struct ipv4_hdr *ip = (const struct ipv4_hdr *)(frame + 14);
        uint8_t  ihl  = (uint8_t)((ip->ihl_ver & 0x0Fu) * 4u);
        const struct tcp_hdr *th = (const struct tcp_hdr *)(frame + 14 + ihl);
        uint8_t  doff = (uint8_t)((th->data_off >> 4) * 4u);
        if (doff > 20 && (size_t)(14 + ihl + doff) <= len) {
            const uint8_t *opts = frame + 14 + ihl + 20;
            conn->peer_wscale = sotfp_parse_wscale(opts, (size_t)(doff - 20));
        }
    }
```
(Match the struct names used in this file — `struct ipv4_hdr`/`struct tcp_hdr` per sotnet.h.)

- [ ] **Step 4: Store the scaled peer window in `tcp_data_on_segment`**

In `src/sotnet/tcp_data.c`, in `tcp_data_on_segment`, where the inbound `tcp` header is already located, add (after the header is parsed, anywhere it has `tcp` + `conn`):
```c
    /* β · track the peer's scaled advertised window (parse-only; replies <=256B). */
    conn->snd_wnd = (uint32_t)t3_ntohs_(tcp->window) << conn->peer_wscale;
```
**VERIFIED:** the file's host-order-16 helper is `t3_ntohs_` (tcp_data.c:36), NOT `ntohs_`. Use `t3_ntohs_`.

- [ ] **Step 5: Build**

Run: `just build`
Expected: exit 0, no warnings. (`snd_wnd` is written but not yet read for send decisions — that's intentional; a `-Wunused` won't fire on a struct field. If `peer_wscale`/`snd_wnd` trigger any warning, it's a real bug — investigate.)

- [ ] **Step 6: Commit**

```bash
git add include/sotnet/tcp_conn.h src/sotnet/tcp_server.c src/sotnet/tcp_client.c src/sotnet/tcp_data.c
git commit -m "feat(pbeta): window-scale on RX — parse+store peer WS, track scaled snd_wnd

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task D: Component 3 — nmap probe-response correctness (ECN echo + RST quirks + dispatcher routing)

**Files:**
- Modify: `src/sotnet/tcp.c` (`send_rst` 272-320, `tcp_handle_packet` 341-362)
- Modify: `src/sotnet/tcp_server.c` (`tcp_server_on_syn` SYN-ACK flags)

- [ ] **Step 1: ECN echo — pass the inbound SYN flags through `sotfp_synack_flags`**

In `src/sotnet/tcp_server.c`, find where `tcp_server_on_syn` calls `tcp_send_segment(conn, TCP_FLAG_SYN | TCP_FLAG_ACK, ...)` (≈line 112). Replace the literal flag with the computed one (**VERIFIED:** the inbound TCP header is `tcp`, not `in_tcp`):
```c
    uint8_t synack_flags = sotfp_synack_flags(tcp->flags);   /* β · echo ECE iff ECN-setup SYN */
    tcp_send_segment(conn, synack_flags, NULL, 0);
```
(The flags byte feeds straight into `tcp->flags` in `tcp_send_segment`, which still adds the Linux SYN
options because the SYN bit is set — correct. Requires `TCP_FLAG_ECE`/`TCP_FLAG_CWR` from Task A Step 2,
but note `sotfp_synack_flags` checks the bits internally via `SOTFP_F_*`, so this call site only needs
`tcp->flags` raw.)

- [ ] **Step 2: Rewrite `send_rst` to use RFC-correct seq/ack/flags**

In `src/sotnet/tcp.c`, `send_rst`, replace the hardcoded fields (305-308):
```c
    tcp->seq      = 0;
    tcp->ack      = tcp_htonl_(tcp_ntohl_(in_tcp->seq) + 1u);
    tcp->data_off = (5u << 4);
    tcp->flags    = TCP_FLAG_RST | TCP_FLAG_ACK;
```
with:
```c
    /* β · RFC 9293 reset: ACK-triggered -> seq=in.ack, flags=RST (no ACK);
     * otherwise seq=0, ack=in.seq+seglen, flags=RST|ACK. */
    uint8_t  in_doff   = (uint8_t)((in_tcp->data_off >> 4) * 4u);
    uint32_t payload   = 0;
    {
        size_t hdrs = (size_t)(14 + ihl + in_doff);
        if (in_len > hdrs) payload = (uint32_t)(in_len - hdrs);
    }
    uint32_t seg_len = payload
                     + ((in_tcp->flags & TCP_FLAG_SYN) ? 1u : 0u)
                     + ((in_tcp->flags & TCP_FLAG_FIN) ? 1u : 0u);
    sotfp_rst_t rf = sotfp_rst_fields(in_tcp->flags,
                                      tcp_ntohl_(in_tcp->seq),
                                      tcp_ntohl_(in_tcp->ack),
                                      seg_len);
    tcp->seq      = tcp_htonl_(rf.seq);
    tcp->ack      = tcp_htonl_(rf.ack);
    tcp->data_off = (5u << 4);
    tcp->flags    = rf.flags;
```
(`ihl` is already computed in `send_rst` at the top — line 277. Window stays 0 from the memset; correct.)

- [ ] **Step 3: Rewrite the `!conn` dispatcher branch to the routing table**

In `src/sotnet/tcp.c`, `tcp_handle_packet`, replace the whole `if (!conn) { ... }` block (341-362):
```c
    if (!conn) {
        if ((flags & TCP_FLAG_SYN) && !(flags & TCP_FLAG_ACK) && !(flags & TCP_FLAG_RST)) {
            if (tcp_conn_find_listen(tcp->dst_port) != NULL) {
                tcp_server_on_syn(frame, len);
                return;
            }
            const uint8_t *sip = (const uint8_t *)&ip->src;
            printf("[tcp] SYN from %u.%u.%u.%u:%u -> dport=%u · no listener · RST\n",
                   sip[0], sip[1], sip[2], sip[3],
                   tcp_ntohs_(tcp->src_port), tcp_ntohs_(tcp->dst_port));
            send_rst(frame, len);
            return;
        }
        if (!(flags & TCP_FLAG_RST)) {
            send_rst(frame, len);
        }
        return;
    }
```
with:
```c
    if (!conn) {
        int has_listener = (tcp_conn_find_listen(tcp->dst_port) != NULL);
        switch (sotfp_unsolicited_action(flags, has_listener)) {
        case SOTFP_ACT_SYN_ACCEPT:
            tcp_server_on_syn(frame, len);
            return;
        case SOTFP_ACT_RST: {
            const uint8_t *sip = (const uint8_t *)&ip->src;
            printf("[tcp] unsolicited flags=0x%02x from %u.%u.%u.%u:%u -> dport=%u · RST\n",
                   flags, sip[0], sip[1], sip[2], sip[3],
                   tcp_ntohs_(tcp->src_port), tcp_ntohs_(tcp->dst_port));
            send_rst(frame, len);
            return;
        }
        case SOTFP_ACT_DROP:
        default:
            return;   /* β · open-port NULL/FIN/Xmas silence; never answer a RST */
        }
    }
```

- [ ] **Step 4: Build**

Run: `just build`
Expected: exit 0, no warnings.

- [ ] **Step 5: Re-run the host unit test (module unchanged — still green)**

Run: `just test-sotnet-fp-unit`
Expected: `[sotnet_fp] all cases OK`.

- [ ] **Step 6: Commit**

```bash
git add src/sotnet/tcp.c src/sotnet/tcp_server.c
git commit -m "feat(pbeta): nmap probe-response correctness — ECN echo + RFC RST + open-port silence

SYN-ACK echoes ECE for ECN-setup SYNs; RST uses RFC-9293 seq/ack/flags by
trigger type; NULL/FIN/Xmas to an open port is now silently dropped (matching a
real Linux open|filtered), RST only to closed ports.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task E: Reference rigor — `tools/ipfp.py` parser + TDD + `ipfp-compare.sh`

**Files:**
- Create: `tools/ipfp.py`
- Create: `tools/test_ipfp.py`
- Create: `tools/ipfp-compare.sh`

- [ ] **Step 1: Write the failing parser test `tools/test_ipfp.py`**

```python
#!/usr/bin/env python3
"""Host TDD for tools/ipfp.py — synthetic frames, no pcap needed."""
import struct, ipfp

def _ip(proto, ident, flags_frag, ttl, payload):
    vihl = 0x45
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", vihl, 0, total, ident, flags_frag, ttl,
                      proto, 0, b"\x0a\x00\x02\x02", b"\x0a\x00\x02\x0f")
    return hdr + payload

def _eth(ip):
    return b"\x52"*6 + b"\x52"*6 + b"\x08\x00" + ip

def test_icmp_reply():
    icmp = struct.pack("!BBHHH", 0, 0, 0, 1, 1)   # type 0 (reply), code 0
    frame = _eth(_ip(1, 0, 0x4000, 64, icmp))
    r = ipfp.parse_icmp(frame)
    assert r == {"ip_id": 0, "df": 1, "ttl": 64, "icmp_type": 0}, r

def test_rst():
    # RST|ACK from source port 99 (closed guest port), seq=0, ack=1001, window=0
    tcp = struct.pack("!HHIIBBHHH", 99, 40000, 0, 1001, (5<<4), 0x14, 0, 0, 0)
    frame = _eth(_ip(6, 0, 0x4000, 64, tcp))
    r = ipfp.parse_rst(frame)
    assert r == {"ip_id": 0, "df": 1, "ttl": 64, "flags": 0x14,
                 "seq": 0, "ack": 1001, "window": 0}, r

def test_tcp_synack_and_data():
    # SYN-ACK from :80, ip_id 0 (atomic); then a data/PSH-ACK seg, ip_id incrementing.
    sa = struct.pack("!HHIIBBHHH", 80, 5000, 99, 1, (5<<4), 0x12, 64240, 0, 0)
    fr_sa = _eth(_ip(6, 0, 0x4000, 64, sa))
    t = ipfp.parse_tcp(fr_sa)
    assert t["src_port"] == 80 and t["ip_id"] == 0 and t["flags"] == 0x12 and t["df"] == 1, t
    data = struct.pack("!HHIIBBHHH", 80, 5000, 100, 1, (5<<4), 0x18, 64240, 0, 0) + b"hello"
    fr_d = _eth(_ip(6, 7777, 0x4000, 64, data))
    t = ipfp.parse_tcp(fr_d)
    assert t["src_port"] == 80 and t["ip_id"] == 7777 and t["df"] == 1, t

if __name__ == "__main__":
    test_icmp_reply(); test_rst(); test_tcp_synack_and_data()
    print("[test_ipfp] OK")
```

- [ ] **Step 2: Run it — expect ImportError/AttributeError (no ipfp.py yet)**

Run: `cd tools && python3 test_ipfp.py`
Expected: `ModuleNotFoundError: No module named 'ipfp'` (or AttributeError once the file exists but funcs don't).

- [ ] **Step 3: Implement `tools/ipfp.py`**

```python
#!/usr/bin/env python3
"""ipfp — stdlib pcap parser for ICMP-echo-reply + TCP IP/TCP fingerprint fields
(arc β). Mirrors tools/tcpfp.py's libpcap handling: no scapy/tshark.
parse_icmp/parse_rst/parse_tcp take a single Ethernet frame (bytes).
Usage:
  ipfp.py <pcap>                  -> first ICMP-reply + first RST
  ipfp.py <pcap> --rst-sport N    -> first RST whose SOURCE port == N (the closed guest port)
  ipfp.py <pcap> --tcp-ipids N    -> the IP-ID + flags of every TCP segment with SOURCE port N
                                     (the guest's :80 egress: SYN-ACK ip_id 0, data segs incrementing)
"""
import struct, sys

def _l2_strip(linktype, data):
    # EN10MB=1 (14B eth). LINUX_SLL=113 (16B). LINUX_SLL2=276 (20B). Mirror tcpfp.py.
    if linktype == 1:   return data[14:], data[12:14]
    if linktype == 113: return data[16:], data[14:16]
    if linktype == 276: return data[20:], data[0:2]
    return data[14:], data[12:14]

def _ip_fields(ipdata):
    ihl = (ipdata[0] & 0x0F) * 4
    ident = struct.unpack("!H", ipdata[4:6])[0]
    flags_frag = struct.unpack("!H", ipdata[6:8])[0]
    df = 1 if (flags_frag & 0x4000) else 0
    ttl = ipdata[8]
    proto = ipdata[9]
    return ihl, ident, df, ttl, proto, ipdata[ihl:]

def parse_icmp(frame, linktype=1):
    ipdata, _et = _l2_strip(linktype, frame)
    ihl, ident, df, ttl, proto, payload = _ip_fields(ipdata)
    if proto != 1 or len(payload) < 1:
        return None
    return {"ip_id": ident, "df": df, "ttl": ttl, "icmp_type": payload[0]}

def parse_tcp(frame, linktype=1):
    """Any TCP segment -> IP/TCP fingerprint fields (or None)."""
    ipdata, _et = _l2_strip(linktype, frame)
    ihl, ident, df, ttl, proto, payload = _ip_fields(ipdata)
    if proto != 6 or len(payload) < 20:
        return None
    sport, dport = struct.unpack("!HH", payload[0:4])
    seq, ack = struct.unpack("!II", payload[4:12])
    flags = payload[13]
    window = struct.unpack("!H", payload[14:16])[0]
    return {"ip_id": ident, "df": df, "ttl": ttl, "flags": flags,
            "src_port": sport, "dst_port": dport,
            "seq": seq, "ack": ack, "window": window}

def parse_rst(frame, linktype=1):
    t = parse_tcp(frame, linktype)
    if not t or not (t["flags"] & 0x04):   # RST bit
        return None
    return {"ip_id": t["ip_id"], "df": t["df"], "ttl": t["ttl"],
            "flags": t["flags"], "seq": t["seq"], "ack": t["ack"],
            "window": t["window"]}

def _frames(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24: return
        magic = struct.unpack("<I", gh[:4])[0]
        le = magic in (0xa1b2c3d4, 0xa1b23c4d)
        endi = "<" if le else ">"
        linktype = struct.unpack(endi + "I", gh[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            _ts, _us, caplen, _orig = struct.unpack(endi + "IIII", ph)
            data = f.read(caplen)
            if len(data) < caplen: break
            yield linktype, data

def main(argv):
    if len(argv) < 2:
        print("usage: ipfp.py <pcap> [--rst-sport N | --tcp-ipids N]", file=sys.stderr); return 2
    path = argv[1]
    # --tcp-ipids N : list every guest-egress TCP segment from source port N
    if len(argv) >= 4 and argv[2] == "--tcp-ipids":
        sport = int(argv[3]); rows = []
        for lt, d in _frames(path):
            t = parse_tcp(d, lt)
            if t and t["src_port"] == sport:
                rows.append(t)
        for t in rows:
            print("[ipfp] tcp src=%d flags=0x%02x ip_id=%d df=%d ttl=%d"
                  % (t["src_port"], t["flags"], t["ip_id"], t["df"], t["ttl"]))
        ids = [t["ip_id"] for t in rows]
        print("[ipfp] tcp_ipids src=%d -> %s" % (sport, ids))
        return 0
    # --rst-sport N : the RST whose SOURCE port is N (the closed guest port)
    rst_sport = None
    if len(argv) >= 4 and argv[2] == "--rst-sport":
        rst_sport = int(argv[3])
    icmp = rst = None
    for lt, d in _frames(path):
        if icmp is None:
            r = parse_icmp(d, lt)
            if r and r["icmp_type"] == 0: icmp = r   # echo reply
        if rst is None:
            t = parse_tcp(d, lt)
            if t and (t["flags"] & 0x04) and (rst_sport is None or t["src_port"] == rst_sport):
                rst = parse_rst(d, lt)
    print("[ipfp] icmp_reply:", icmp)
    print("[ipfp] rst:", rst)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
```

- [ ] **Step 4: Run the test — expect PASS**

Run: `cd tools && python3 test_ipfp.py`
Expected: `[test_ipfp] OK`.

- [ ] **Step 5: Create `tools/ipfp-compare.sh` (best-effort real-Linux reference)**

```bash
#!/usr/bin/env bash
# arc β · capture a REAL Linux's ICMP echo-reply + closed-port RST IP/TCP fields
# as the fingerprint target (don't-guess). Best-effort: needs rootless podman.
# Mirrors tools/tcpfp-compare.sh's netns + tcpdump-sidecar pattern.
set -u
REF=/tmp/linux-ipfp.pcap
NET=ipfpref
podman rm -f ipfp-srv ipfp-cap >/dev/null 2>&1
podman network rm "$NET" >/dev/null 2>&1
podman network create "$NET" >/dev/null 2>&1 || { echo "[ipfp-compare] no podman netns — SKIP"; exit 0; }
# Reference host: alpine (modern musl/kernel, matches the α nginx:alpine profile).
podman run -d --name ipfp-srv --network "$NET" alpine:3.19 sleep 60 >/dev/null 2>&1 \
    || { echo "[ipfp-compare] no alpine image — SKIP"; exit 0; }
SRVIP=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ipfp-srv)
# tcpdump sidecar sharing the server's netns (CAP_NET_RAW).
podman run -d --name ipfp-cap --network "container:ipfp-srv" --cap-add NET_RAW \
    alpine:3.19 sh -c "apk add -q tcpdump >/dev/null 2>&1; tcpdump -i any -w /cap.pcap -c 20 2>/dev/null" >/dev/null 2>&1
sleep 2
# Drive: ping (ICMP echo) + a connect to a CLOSED port (RST) from a client in the same net.
podman run --rm --network "$NET" alpine:3.19 sh -c "ping -c2 $SRVIP >/dev/null 2>&1; (echo | nc -w1 $SRVIP 9 >/dev/null 2>&1 || true)" >/dev/null 2>&1
sleep 2
podman cp ipfp-cap:/cap.pcap "$REF" 2>/dev/null || { echo "[ipfp-compare] capture copy failed — SKIP"; podman rm -f ipfp-srv ipfp-cap >/dev/null 2>&1; exit 0; }
podman rm -f ipfp-srv ipfp-cap >/dev/null 2>&1
podman network rm "$NET" >/dev/null 2>&1
echo "[ipfp-compare] reference capture: $REF"
python3 tools/ipfp.py "$REF"
```

- [ ] **Step 6: Run it best-effort (don't fail the task if podman is unavailable)**

Run: `bash tools/ipfp-compare.sh`
Expected: either `[ipfp] icmp_reply: {... 'ip_id': N, 'df': D, 'ttl': 64 ...}` + `[ipfp] rst: {...}` (record these as the measured Linux target in a comment in the spec's results), OR a `SKIP` line if podman/alpine isn't available. Either way the task proceeds — the unit test is the hard gate; this is corroboration.

- [ ] **Step 7: Commit**

```bash
git add tools/ipfp.py tools/test_ipfp.py tools/ipfp-compare.sh
git commit -m "feat(pbeta): tools/ipfp.py + reference-capture — ICMP-reply/RST fingerprint parser

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task F: Live boot gate (CONTROLLER-RUN — not a subagent; no implementer commit)

**Files:**
- Modify: `justfile` (`run-honeypot-pcap` adds a closed-port hostfwd)

> This task is executed by the controller (boots), per prior arcs. A subagent makes the justfile edit + commits it; the controller runs the boot + verification.

- [ ] **Step 1 (subagent): add the closed-port hostfwd to `run-honeypot-pcap`**

In `justfile`, in the `run-honeypot-pcap` recipe, in the QEMU `-netdev user,...,hostfwd=...` argument that already lists `hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443`, append `,hostfwd=tcp::18099-:99` (guest does NOT listen on :99 → a connect elicits the guest RST for the gate). Keep the existing `-object filter-dump,...,file=/tmp/honeypot.pcap`.

- [ ] **Step 2 (subagent): commit the justfile change**

```bash
git add justfile
git commit -m "test(pbeta): run-honeypot-pcap forwards a closed guest port (:18099-:99) for the RST gate

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 3 (CONTROLLER): boot + drive + capture** (ONE call; `ps -C` first; never pkill operator QEMU)

```bash
cd /home/lkz/sotOs
ps -C qemu-system-x86_64 --no-headers && { echo "QEMU RUNNING — BLOCKED"; exit 1; } || true
rm -f /tmp/honeypot.pcap
just run-honeypot-pcap 220 /tmp/pbeta.log >/dev/null 2>&1 &
for i in $(seq 1 100); do LC_ALL=C grep -aqiE "ESTABLISHED|ACCEPT from|PHASE 1|listening" /tmp/pbeta.log 2>/dev/null && break; sleep 1; done
sleep 1
# T1: normal SYN-ACK on :80 (fingerprint regression). T5-equiv: SYN to closed :99 -> guest RST.
printf 'GET / HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 4 ncat 127.0.0.1 18080 2>/dev/null | head -1
timeout 4 ncat 127.0.0.1 18099 2>/dev/null; echo "ncat99 rc=$?"
wait 2>/dev/null
```

- [ ] **Step 4 (CONTROLLER): verify** (after the boot completes)

```bash
cd /home/lkz/sotOs
echo "=== β-DISTINGUISHING: guest :80 egress TCP IP-IDs (SYN-ACK 0, data incrementing) ==="
python3 tools/ipfp.py /tmp/honeypot.pcap --tcp-ipids 80
echo "=== closed-port RST on :99 (control path; regression, not β-distinguishing) ==="
python3 tools/ipfp.py /tmp/honeypot.pcap --rst-sport 99
echo "=== SYN-ACK fingerprint (α regression) ==="; python3 tools/tcpfp.py /tmp/honeypot.pcap 2>/dev/null | head
echo "=== regression markers ==="; LC_ALL=C grep -aoE "0x3c44f3e1|0xbfc495ff|suite=0xc02f|\[p2b\] fork-bomb frozen|250/250 spawn OK|invisible=YES" /tmp/pbeta.log | sort -u
echo "=== unsolicited RST log (new routing exercised) ==="; LC_ALL=C grep -aE "unsolicited flags=" /tmp/pbeta.log | head -3
echo "=== abort ==="; LC_ALL=C grep -aiE "root server abort|rootserver.*fault|Unhandled" /tmp/pbeta.log | grep -aviE "guest|VMFault|sotbox|honey" | head
```
**Expected — HARD gate (the β-distinguishing assertions, which CANNOT pass with α code):**
- `--tcp-ipids 80`: the SYN-ACK segment (`flags=0x12`) has `ip_id=0`; the HTTP-response **data
  segments** (`flags` with PSH/0x18 or ACK/0x10 carrying bytes) have **nonzero, incrementing** `ip_id`.
  Under α all guest TCP IP-IDs were 0 → the nonzero data-segment IDs prove the β change live.
- `tcpfp.py` SYN-ACK still matches the α `sig_os` (`12:10:...ws`, TTL=64, DF=1, **IP-ID=0**) — α
  regression intact (SYN path still 0).
- regression markers all present; `unsolicited flags=` appears (new dispatcher routing ran); no root abort.

**Regression (not β-distinguishing):** `--rst-sport 99` shows `ip_id=0, df=1, flags=0x14, window=0`. This
is identical to α for a SYN-trigger (so it does NOT prove the β RST logic — that is unit-tested). **If it
shows `ip_id≠0` or `df=0`, the RST is SLIRP's, not the guest's** → demote this line to documentation and
rely on the unit test for RST fields. The RST seq/ack-by-trigger quirks, ECN echo, and the 11 non-SYN
dispatcher cases are **unit-test-only** (SLIRP can't deliver malformed probes) — confirm
`just test-sotnet-fp-unit` is green as part of this gate.

(ICMP IP-ID/DF is unit + `ipfp-compare.sh` reference verified — SLIRP intercepts inbound ICMP, so it is
not a live assertion.)

---

## Task G: Super-PR closure (CONTROLLER)

- [ ] **Step 1: Final whole-branch review** (dispatch a `feature-dev:code-reviewer` subagent over `git diff main...HEAD`; fix any merge-blocker; re-verify the unit test).

- [ ] **Step 2: Push + open the super-PR**

```bash
git push -u origin pbeta-tcpip-fpcoherence
gh pr create --base main --head pbeta-tcpip-fpcoherence \
  --title "feat(pillar-1 net): TCP/IP fingerprint coherence — IP-ID/DF + WS-RX + nmap probe responses · v0.73.0-tcpip-fpcoherence" \
  --body "<arc β summary: components, the SLIRP-dictated unit-test gate, gate results, review verdict>"
```

- [ ] **Step 3: Squash-merge + divergence guard + tag** (the P2b/P3 lesson)

```bash
gh pr merge <N> --squash --delete-branch
git checkout main && git fetch origin --quiet && git reset --hard origin/main
git tag -a v0.73.0-tcpip-fpcoherence -m "<summary>" $(git rev-parse HEAD)
git push origin v0.73.0-tcpip-fpcoherence
git rev-parse --short v0.73.0-tcpip-fpcoherence^{commit}   # confirm == the merge commit
```

- [ ] **Step 4: Memory** — update `project_ja3s_fase1` (Fase 3-lite: IP-ID/DF coherence + WS-RX + nmap probe responses; the SLIRP unit-gate lesson), `project_v1_0_manifesto` (Pillar 1 network ↑), and the MEMORY.md index lines.

---

## Self-Review

**1. Spec coverage:**
- Component 1 (IP-ID/DF, measured per-path model) → Task B (ICMP/UDP/TCP via `sotfp_ip_set` + counter). ✓
- Component 2 (WS-RX, parse-only) → Task C (fields + parse server/client + apply data). ✓
- Component 3 (ECN + RST quirks + open-port silence) → Task D. ✓
- Pure module + primary unit gate + justfile recipe → Task A. ✓
- Reference rigor (ipfp.py + compare) → Task E. ✓
- Live boot gate (data-segment incrementing IP-ID = β delta + closed-port RST + SYN-ACK regression) → Task F. ✓
- Closure (super-PR + tag + memory) → Task G. ✓
- "verify TCP flag bits" → Task A Step 1; flag-add → Step 2. SLIRP constraint → Task F scope. ✓

**2. Placeholder scan:** No TBD/TODO. All code blocks complete. Task F/G bodies are controller actions with concrete commands (the PR/tag summary text is intentionally author-at-time, not a code placeholder).

**3. Type consistency:** `sotfp_*` names + `sotfp_rst_t`/`sotfp_action_t` match between tcp_fp.h (Task A), tcp_fp.c (Task A), and the call sites (B/C/D). `peer_wscale`/`snd_wnd` consistent C↔struct. `SOTFP_F_*` flag bits == standard TCP bits == tcp.h `TCP_FLAG_*` (Task A Step 1 verifies). `parse_icmp`/`parse_rst`/`parse_tcp` consistent between ipfp.py and test_ipfp.py.

**4. Post-5-critic revision (FIX_THEN_SHIP — all blockers applied):**
- **B1 (IP-ID target):** the first-draft "unify to 0+DF" was empirically WRONG. **Measured** real
  `alpine:3.19` (artifact pcap in specs/) → per-path model: SYN-ACK+RST = IP-ID 0/DF; ICMP/UDP/established-TCP
  = incrementing IP-ID, DF clear on ICMP/UDP. Module now `sotfp_ip_set(ip,id,df)` + `sotfp_next_ip_id()`.
- **B2 (compile names — VERIFIED against source):** tcp_server.c uses `tcp` (not `in_tcp`); tcp_data.c
  helper is `t3_ntohs_` (not `ntohs_`); `send_rst`'s `in_tcp`/`ihl`/`in_len` ARE in scope (kept). tcp.h
  flags URG/ECE/CWR added in Task A Step 2.
- **B3 (false-green live gate):** the closed-port RST is identical old-vs-new for a SYN-trigger, so it's
  reframed as regression-only; the **β-distinguishing** live assertion is the guest's :80 data-segment
  IP-IDs being nonzero/incrementing (`ipfp.py --tcp-ipids 80`) — impossible under α (all-0). RST quirks +
  ECN + 11 dispatcher cases are unit-only (SLIRP can't deliver them) and exhaustively covered.
- **Should-fixes folded in:** unit-test negatives (ECE-alone, CWR-alone, SYN+ACK→open, olen=0);
  `just test-sotnet-fp-unit` recipe; macro-hygiene step (Task B Step 7); WS-RX relabeled parse-only;
  ipfp.py `--rst-sport`/`--tcp-ipids` filters; open-port=LISTEN-only documented in spec Risk 9.
- **Adjudications:** WS-RX KEPT (small, tested, forward-compat) but honestly relabeled; the regression
  critic's two DROP-breaks-TIME_WAIT "blockers" REFUTED (TIME_WAIT keeps `in_use=1`, retransmits match
  `tcp_conn_lookup` and never hit the `!conn` dispatcher).
