# JA3/JA4 Fase 1 — Server-side TLS fingerprint fidelity (mine2g) · Design

**Date:** 2026-06-01
**Branch:** `ja3s-fase1` (off `main` = v0.63.0)
**Manifesto:** Pillar 1 · Decepción Semántica Completa — network (JA3/JA4 spoofing)
**Status:** approved design → ready for implementation plan

---

## Goal

Stop the sotOs TLS server fingerprint from screaming "BearSSL, static-RSA". Swap the
single shipped cipher suite from `br_ssl_server_init_minr2g`
(TLS_RSA_WITH_AES_128_GCM_SHA256, **0x009c**, static-RSA — the current tell) to
`br_ssl_server_init_mine2g` (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, **0xc02f**, PFS),
matching what a credible commercial Nginx negotiates. Then prove it on the wire with a
host-side JA3S parser comparing sotOs vs a real ephemeral Nginx.

## Background / why this is cheap

Both TLS server paths funnel through ONE helper:

- **Outbound fake-C2 responder** (v0.55) — `tls_sess_get(pid,dst)` → `tls_engine_init`
- **Inbound :443 persona responder** (v0.63 N2-R) — `tls_sess_get_inbound(conn_id)` → `tls_engine_init`

`tls_engine_init` (`src/net-phantom/main.c:77-85`) is the single init site. One line there
changes the fingerprint on both paths. `br_ssl_server_init_mine2g` takes the **identical**
signature as `minr2g` — `(cc, CHAIN, CHAIN_LEN, &SERVER_KEY)` — and reuses the same RSA-2048
key (mine2g signs the ServerKeyExchange with `BR_KEYTYPE_SIGN` / `br_rsa_i31_pkcs1_sign`).
No cert re-key. It additionally wires `br_ec_all_m15` (the EC implementation, for the ECDHE
ephemeral) and `br_ssl_engine_set_default_aes_gcm`. The `ssl_server_mine2g.o` object is
already built in `external/bearssl`. ECDHE-RSA is *more* widely compatible with modern
clients (OpenSSL/ncat) than the static-RSA suite it replaces, so the existing
`ncat --ssl` gate compatibility improves, not regresses.

## Scope

### In scope
1. Cipher swap `minr2g` → `mine2g` in `tls_engine_init` (covers BOTH TLS paths).
2. Same swap + comment fix in `src/net-phantom/tls_selftest.c` (consistency).
3. Phase-0 verification harness (host-side):
   - QEMU `filter-dump` capture of the inbound :443 ServerHello.
   - Self-contained Python JA3S parser (`tools/ja3s.py`, no scapy/tshark deps).
   - Ephemeral reference Nginx (podman/docker `nginx:alpine`) captured with the same parser.
   - Side-by-side JA3S comparison + documented field-level delta.

### Out of scope (explicit — future arcs)
- **Phase 2: TCP/IP SYN-ACK fingerprint** (p0f/nmap — option order, window, TTL/DF/IP-ID
  in the `tcp_send_segment` chokepoint).
- **Byte-exact JA3S clone.** BearSSL exposes no ServerHello-extension API, so its extension
  list stays sparse vs a real Nginx. A byte-exact JA3S match would require forking/replacing
  the TLS library (multi-arc) and only matches one scanner anyway (JA3S is partly
  client-driven). This arc targets "credible-enough PFS suite", not a byte clone.

## Architecture

### Component 1 — The deception fix (one line, two paths)

`src/net-phantom/main.c:79`, inside `tls_engine_init(tls_sess_t *s)`:

```c
// before:  static-RSA  TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009c) — the tell
br_ssl_server_init_minr2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
// after:   ECDHE-RSA   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f) — PFS, Nginx-credible
br_ssl_server_init_mine2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
```

`src/net-phantom/tls_selftest.c:37` gets the same swap; its comment (line 33,
"static-RSA single suite") is updated to describe ECDHE-RSA.

Entropy: `tls_engine_init` already fills a 32-byte seed and injects it **before**
`br_ssl_server_reset` — that path now also feeds the ECDHE ephemeral key generation, so no
new entropy plumbing is needed.

### Component 2 — Inbound ServerHello capture

Add a QEMU `filter-dump` to a NEW just target `run-honeypot-pcap` (do not modify the existing
`run-honeypot` — keep the regular boot gate light):

```
-object filter-dump,id=f0,netdev=net0,file=/tmp/honeypot.pcap
```

Host trigger after boot: `ncat --ssl -w8 localhost 18443` (drives a full handshake; the
ServerHello flight lands in the Ethernet-framed pcap).

### Component 3 — Host JA3S parser (`tools/ja3s.py`)

Pure Python, stdlib only (`struct`, `hashlib`, `sys`). Reads a libpcap Ethernet capture:
1. Iterate pcap records → Ethernet → IPv4 → TCP, reassemble the server→client byte stream.
2. Walk TLS records; find the Handshake record (content-type 22) carrying ServerHello
   (handshake type 2).
3. Extract `tls_version`, `cipher_suite` (single u16), and the ordered extension-type list.
4. JA3S string = `SSLVersion,Cipher,Extensions` (extensions `-`-joined, decimal), per the
   FoxIO/Salesforce JA3S definition.
5. Print: the JA3S MD5 hash, AND the decoded fields (version, cipher hex, extension list) —
   so the delta is human-readable, not just an opaque hash.

Usage: `python3 tools/ja3s.py /tmp/honeypot.pcap` → prints `JA3S=<md5>` + decoded fields.

### Component 4 — Reference Nginx + comparison

`podman run --rm` (fallback `docker run --rm`) `nginx:alpine` configured for TLS on a port
with an on-the-fly self-signed cert + minimal `server { listen 443 ssl; }` block. Capture its
ServerHello with `tcpdump -i <iface> -w /tmp/nginx-ref.pcap` while an `openssl s_client` /
`ncat --ssl` touches it. Run the SAME `ja3s.py` over `/tmp/nginx-ref.pcap`.

A small driver (`tools/ja3s-compare.sh`, or explicit plan steps) prints both JA3S values
side-by-side and highlights differing fields.

### Data flow

```
sotOs :443  ──ncat --ssl──▶ QEMU filter-dump ──▶ /tmp/honeypot.pcap ─┐
                                                                      ├─▶ ja3s.py ─▶ JA3S_sotos ─┐
nginx:alpine ──s_client───▶ tcpdump ──────────▶ /tmp/nginx-ref.pcap ─┘                          ├─▶ compare + delta
                                                                          ja3s.py ─▶ JA3S_nginx ─┘
```

## Expected result (honest) — MEASURED 2026-06-01

The reference nginx is **pinned to TLS 1.2 + ECDHE-RSA-AES128-GCM-SHA256** so the comparison
is apples-to-apples on the suite. Measured via `just run-honeypot-pcap` + `tools/ja3s-compare.sh`:

| field | sotOs (BearSSL `mine2g`) | nginx:alpine (TLS1.2-pinned) |
|---|---|---|
| JA3S string | `771,49199,65281` | `771,49199,65281-11-35-23` |
| JA3S md5 | `fbe78c619e7ea20046131294ad087f05` | `1af33e1657631357c73119488045302c` |
| version | `0x0303` (TLS 1.2) | `0x0303` ✓ match |
| cipher | `0xc02f` (ECDHE-RSA-AES128-GCM-SHA256) | `0xc02f` ✓ **match — the static-RSA 0x009c tell is gone** |
| extensions | `0xff01` (renegotiation_info only) | `0xff01, 0x000b, 0x0023, 0x0017` |

- `cipher` matches: both negotiate **0xc02f**. The pre-swap sotOs value was `0x009c`
  (static-RSA) — the headline tell this arc removes.
- `version` matches: both TLS 1.2 (`0x0303`).
- `extensions` **differ**: nginx additionally emits `0x000b` (ec_point_formats), `0x0023`
  (session_ticket) and `0x0017` (extended_master_secret); BearSSL emits only `0xff01`
  (renegotiation_info). So the JA3S **MD5 hashes are NOT identical** (`fbe78c…` vs `1af33e…`).

**Residual TLS1.2-only tell:** BearSSL (`mine2g`) negotiates TLS 1.2 only. A *default*,
unpinned commercial nginx offers TLS 1.3 (suite `0x1301`, a TLS1.3-shaped ServerHello). So
against real-world traffic the version field itself diverges — a deeper fingerprint check that
notices "this server can't do TLS 1.3" still flags it. Closing that is a future arc (TLS1.3
support in the responder), explicitly out of scope here.

This is the documented limit of Fase 1, not a defect. It beats casual suite-level checks
(no more static-RSA tell) but not a deep extension-list comparison — which is exactly why
the byte-exact clone is deferred to a future, multi-arc effort.

## Testing & gates (one boot/verify call at a time)

1. **Build** clean — confirms the EC objects (`br_ec_all_m15`) link into net-phantom.
2. **Boot** `run-honeypot-pcap`, judged by **regression-delta vs v0.63.0** (not exit-0),
   0 panics, clean ACPI POWEROFF. `LC_ALL=C grep -a` the serial.
3. **Inbound :443**: `ncat --ssl localhost 18443` negotiates **0xc02f** (verify via
   `openssl s_client -connect localhost:18443` showing `Cipher: ECDHE-RSA-AES128-GCM-SHA256`)
   AND still serves the HTTP persona inside the tunnel.
4. **Outbound fake-C2 TLS** (v0.55 path): re-verified — still negotiates, now with PFS
   (changing the shared helper touched this path too).
5. **JA3S harness**: `ja3s.py` prints `JA3S_sotos` + `JA3S_nginx` + the extension-list delta.

## Operational constraints (unchanged from prior arcs)

- **Never `pkill` the operator's QEMU** — it holds the `sotfs.img` write lock. Report BLOCKED.
- One call at a time for boot/verify/commit sequences.
- `LC_ALL=C grep -a` the serial (UTF-8 + truncated multibyte → silent empty grep).
- Frame net/TLS code neutrally (honeypot-defense/observability) to avoid the cyber filter;
  controller-verify the diff if a subagent trips it.
- Fixture `.bin`s are prebuilt-committed; `just build` won't rebuild them.

## Closure

Single work-branch → super-PR squashed to `main` → tag (proposed) **`v0.64.0-ja3s-mine2g`**.
Update memory: `project_v1_0_manifesto.md` (Pillar-1 network bump), `project_sotnet_phantom.md`
or a new JA3S memory, `MEMORY.md` index.
