# JA3/JA4 Fase 1 (mine2g) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Swap the sotOs TLS server cipher from static-RSA (0x009c, the fingerprint tell) to ECDHE-RSA-AES128-GCM (0xc02f, PFS) on both TLS paths, then prove the wire fingerprint changed with a host-side JA3S parser comparing sotOs vs a real Nginx.

**Architecture:** Both TLS server paths (outbound fake-C2 v0.55 + inbound :443 persona v0.63) funnel through one init helper `tls_engine_init` — a single-line swap covers both. Verification is host-side: a QEMU `filter-dump` pcap of the inbound :443 handshake, a self-contained Python JA3S parser (stdlib only), an ephemeral `nginx:alpine` reference captured by the same parser, and a documented field-level delta.

**Tech Stack:** C (BearSSL on seL4 net-phantom), QEMU `filter-dump` pcap, Python 3 stdlib (`struct`/`hashlib`), `openssl s_client` + `ncat --ssl`, `tcpdump`, `podman`/`docker` (`nginx:alpine`), `just`.

**Branch:** `ja3s-fase1` (already created off `main` = v0.63.0; the spec is already committed on it).

---

## Operational constraints (apply to EVERY task — do not violate)

- **Never `pkill` the operator's QEMU.** It holds the `sotfs.img` write lock. If a boot fails because the image is locked, or a QEMU is already running, report **BLOCKED** — do not kill it. `run-honeypot-pcap` (Task B2) must NOT contain a `pkill` line (unlike `run-egress`).
- **Judge boots by regression-delta vs the v0.63.0 parent, not by exit code.** A clean run ends in `POWEROFF`. Capture the parent's serial markers once and compare.
- **`LC_ALL=C grep -a` the serial log** — a UTF-8 locale + a truncated multibyte char makes plain `grep` silently return empty.
- **One call at a time** for boot/verify/commit sequences. Never batch a gate-boot with its analysis + commit + next dispatch.
- **`ncat` (nmap), not GNU `nc`.** Use `ncat --ssl -w N`.
- **Fixture `.bin`s are prebuilt-committed**; `just build` won't rebuild them (not relevant here, but don't be surprised).
- Frame net/TLS code neutrally (honeypot-defense / observability) if a subagent trips the cyber-content filter; controller-verify the diff in that case.

---

## File Structure

| File | Responsibility | Task |
|------|----------------|------|
| `src/net-phantom/main.c` (line 79, `tls_engine_init`) | Modify: the shared TLS-server init — the one-line cipher swap covering both paths | A1 |
| `src/net-phantom/tls_selftest.c` (lines 33, 37) | Modify: in-guest self-handshake — swap server init + comment | A1 |
| `justfile` (after `run-honeypot`) | Create target `run-honeypot-pcap` — boot + hostfwd + `filter-dump` pcap, NO pkill | B2 |
| `tools/ja3s.py` | Create: self-contained pcap → ServerHello → JA3S md5 parser (stdlib only) | B1 |
| `tools/test_ja3s.py` | Create: host unit test for the parser (synthetic ServerHello pcap) | B1 |
| `tools/ja3s-compare.sh` | Create: driver that runs `ja3s.py` over both pcaps + prints the delta | B4 |
| `docs/superpowers/specs/...mine2g-design.md` (Closure / result section) | Modify: record the measured JA3S values + extension delta | B4 |

---

## Phase A — The cipher swap (the deception fix)

### Task A1: Swap `minr2g` → `mine2g` on both TLS paths

**Files:**
- Modify: `src/net-phantom/main.c:79`
- Modify: `src/net-phantom/tls_selftest.c:33,37`

This is the entire deception change. `br_ssl_server_init_mine2g` has the identical signature as `minr2g` — `(cc, CHAIN, CHAIN_LEN, &SERVER_KEY)` — reuses the same RSA-2048 key (mine2g signs the ServerKeyExchange with it) and additionally wires `br_ec_all_m15` + AES-GCM. The `ssl_server_mine2g.o` object already exists in `external/bearssl/build/obj/`.

- [ ] **Step 1: Swap the shared inbound+outbound init in `main.c`**

In `src/net-phantom/main.c`, function `tls_engine_init` (around line 74-85), change the init call and its comment:

```c
/* N2-R · the shared TLS-server engine init (mine2g · ECDHE-RSA PFS · cert ·
 * entropy injected BEFORE reset — the seed also feeds the ECDHE ephemeral key).
 * Used by both the outbound (pid,dst) session and the inbound (conn_id) session
 * so the cert/seed/suite logic lives in one place. JA3S Fase 1: ECDHE-RSA
 * (0xc02f) replaces the static-RSA 0x009c tell to match a credible Nginx. */
static void tls_engine_init(tls_sess_t *s) {
    s->announced = 0; s->app_replied = 0;
    br_ssl_server_init_mine2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
    br_ssl_engine_set_buffer(&s->sc.eng, s->iobuf, sizeof s->iobuf, 1);
    uint8_t seed[32];
    tls_rng_fill(seed, sizeof seed);
    br_ssl_engine_inject_entropy(&s->sc.eng, seed, sizeof seed);  /* before reset */
    br_ssl_server_reset(&s->sc);
}
```

(Only the comment block and the `br_ssl_server_init_minr2g` → `br_ssl_server_init_mine2g` line change; the rest of the body is byte-identical to what is already there.)

Also fix the stale `minr2g` mention in the nearby `tls_sess_get` docstring at **`src/net-phantom/main.c:88`** (it says "minr2g · cert · entropy injected BEFORE reset · the 2a edges") — change `minr2g` → `mine2g` there so no stale suite name survives. Grep to confirm no other `minr2g` references remain in `src/`:

Run: `LC_ALL=C grep -rn "minr2g" src/` → expected: zero hits after this task.

- [ ] **Step 2: Swap the in-guest self-test server in `tls_selftest.c`**

In `src/net-phantom/tls_selftest.c`, update the comment at line 33 and the init at line 37. The full client (`br_ssl_client_init_full`, line 48) already supports ECDHE-RSA suites, so the self-handshake still completes — the printed suite flips from `0x009c` to `0xc02f`.

```c
    /* Server: ECDHE-RSA single suite (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
     * 0xc02f · PFS · JA3S Fase 1). BearSSL's engine owns its HMAC-DRBG; there is
     * no OS seeder on this freestanding target, so inject entropy BEFORE reset
     * (reset generates the handshake random + the ECDHE ephemeral immediately and
     * would otherwise fail with NO_RANDOM). */
    br_ssl_server_init_mine2g(&sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
```

- [ ] **Step 3: Build**

Run: `just build`
Expected: build succeeds. This is the proof that the EC objects (`br_ec_all_m15`, pulled in by `mine2g`) link into net-phantom. If the link fails with undefined `br_ec_*` symbols, the bearssl static lib needs those objects — report the exact missing symbol (do not guess).

- [ ] **Step 4: Commit**

```bash
git add src/net-phantom/main.c src/net-phantom/tls_selftest.c
git commit -m "feat(ja3s): swap TLS server suite static-RSA 0x009c -> ECDHE-RSA 0xc02f (mine2g)

Both TLS paths funnel through tls_engine_init; one swap covers the inbound
:443 persona responder and the outbound fake-C2 responder. Same RSA cert/key
(mine2g RSA-signs the ServerKeyExchange). PFS suite matches a credible Nginx
and removes the static-RSA fingerprint tell.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task A2: Boot gate — verify 0xc02f on the wire + regression-delta (NO new commit)

**Files:** none modified — this is a verification task.

This task is the "test" for the TDD-by-boot swap. Run it as **separate, sequential calls** — one boot, then analyze, then the openssl probe.

- [ ] **Step 1: Confirm no operator QEMU is running, then capture the parent baseline (once)**

Run: `pgrep -a qemu-system-x86_64 || echo "no qemu running"`
If a QEMU is running, **STOP and report BLOCKED** (it may be the operator's, holding the image lock). Do not kill it.

Then operationalize the regression baseline — boot the **parent** (v0.63.0) once and save its marker set so the post-swap boot has something concrete to diff against:

```bash
git stash -u 2>/dev/null; git checkout v0.63.0-n2r-inbound-personas 2>/dev/null || git checkout main
just build >/dev/null 2>&1
just run-honeypot 150 /tmp/ja3s-parent.log >/dev/null 2>&1 || true
LC_ALL=C grep -aE "self-handshake|VMFault|Fatal|panic|PANIC|cap fault|unhandled|POWEROFF" /tmp/ja3s-parent.log | sort | uniq -c > /tmp/ja3s-parent-markers.txt
git checkout ja3s-fase1; git stash pop 2>/dev/null; just build >/dev/null 2>&1
cat /tmp/ja3s-parent-markers.txt
```
Expected: the parent marker set shows `self-handshake OK · suite=0x009c` and a clean `POWEROFF`, zero panics. The post-swap boot (Step 2-4) is judged as **delta vs `/tmp/ja3s-parent-markers.txt`** — only the suite line should change (0x009c → 0xc02f); panics/POWEROFF must be identical.

- [ ] **Step 2: Boot the honeypot and let it run the in-guest self-test + park on :443**

Run: `just run-honeypot 150 /tmp/ja3s-a2.log`
Expected: boot reaches the demo steps and ends in `POWEROFF` (or hits the timeout cleanly). Judge by regression-delta vs v0.63.0, not exit code.

- [ ] **Step 3: Verify the in-guest self-handshake now reports the PFS suite**

Run: `LC_ALL=C grep -a "self-handshake" /tmp/ja3s-a2.log`
Expected: `[bearssl] self-handshake OK · suite=0xc02f` (was `0x009c` on the parent). If it says `FAILED`, read the `srv_err`/`cli_err` line and report — do not proceed.

- [ ] **Step 4: Verify no new panics vs the parent**

Run: `LC_ALL=C grep -aE "VMFault|Fatal|panic|PANIC|cap fault|unhandled" /tmp/ja3s-a2.log | head`
Expected: nothing new vs the v0.63.0 baseline (regression-delta zero). Note any line and compare against a parent boot before calling it a regression.

- [ ] **Step 5: Live :443 negotiation probe — confirm ECDHE-RSA on the wire (separate boot)**

The honeypot must be booting with the :443 hostfwd while you probe. In one call, boot in the background and probe:

Run:
```bash
just run-honeypot 60 /tmp/ja3s-a2-live.log >/dev/null 2>&1 &
sleep 25   # let the guest reach the :443 LISTEN
echo | timeout 12 openssl s_client -connect localhost:18443 -servername sotos-phantom 2>/dev/null | grep -iE "Cipher\s*:|Protocol\s*:|New, "
wait
```
Expected: a line containing `ECDHE-RSA-AES128-GCM-SHA256` (and `TLSv1.2`). If openssl prints `Cipher : 0000` / handshake failure, fall back to `ncat --ssl --ssl-ciphers ECDHE-RSA-AES128-GCM-SHA256 -w8 localhost 18443` and inspect, and report the failure mode (do not silently pass).

- [ ] **Step 6: Verify the inbound HTTP persona still serves inside the new tunnel**

Run (while a `run-honeypot` is up, same pattern as Step 5):
```bash
just run-honeypot 60 /tmp/ja3s-a2-http.log >/dev/null 2>&1 &
sleep 25
printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 12 ncat --ssl -w8 localhost 18443 | head -5
wait
```
Expected: an HTTP/1.1 response with the Nginx persona body (the same `http_route` output shipped in v0.63), now delivered over the ECDHE-RSA tunnel.

- [ ] **Step 7: Note outbound fake-C2 re-verification**

The outbound fake-C2 TLS path (v0.55) shares `tls_engine_init`, so it now uses mine2g too. If the build has a `run-egress` / fake-C2 demo that exercises it, confirm it still negotiates (look for the fake-C2 TLS handshake/app-data markers in that log). If no automated outbound trigger exists in this build, record that the path is covered by the shared-helper argument + the self-test (which is a full client⇄server ECDHE-RSA handshake) and move on. Do not block the arc on a missing outbound harness.

There is no commit in Task A2 — it is purely the gate for A1.

---

## Phase B — Host JA3S verification harness

### Task B1: The JA3S parser + host unit test (TDD)

**Files:**
- Create: `tools/ja3s.py`
- Create: `tools/test_ja3s.py`

The parser is pure Python stdlib (no scapy/tshark — both absent on this host). It reads a libpcap file, reassembles the server→client TCP byte stream, finds the TLS ServerHello, and emits the JA3S string + MD5. JA3S string format (FoxIO/Salesforce): `SSLVersion,Cipher,Extensions` where `SSLVersion` is the ServerHello `legacy_version` (decimal, e.g. `771` for TLS 1.2), `Cipher` is the single selected suite (decimal), and `Extensions` is the `-`-joined decimal list of ServerHello extension types in order.

- [ ] **Step 1: Write the failing test**

Create `tools/test_ja3s.py`. It builds synthetic pcaps in memory and asserts the parser extracts the right fields + a stable JA3S md5. Three cases: (1) single Ethernet ServerHello; (2) **two `:443` server connections in one pcap with distinct random ISNs** — locks the 4-tuple reassembly (regression guard for B3); (3) **an SLL2 (linktype 276) capture** — locks the `tcpdump -i any` support (regression guard for B1).

```python
import os, struct, tempfile, hashlib, subprocess, sys, json

TLS12 = 0x0303
CIPHER = 0xc02f
EXTS = [0xff01, 0x0000]  # renegotiation_info, server_name
EXPECT_STRING = "771,49199,65281-0"
EXPECT_MD5 = hashlib.md5(EXPECT_STRING.encode()).hexdigest()
HERE = os.path.dirname(os.path.abspath(__file__))

def _server_hello_body():
    b = struct.pack(">H", TLS12) + b"\x11" * 32 + b"\x00"   # version, random, sid len 0
    b += struct.pack(">H", CIPHER) + b"\x00"                # cipher, compression null
    ext = b"".join(struct.pack(">HH", et, 0) for et in EXTS)
    return b + struct.pack(">H", len(ext)) + ext

def _handshake_record():
    body = _server_hello_body()
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body   # type=2 + 3-byte len
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs # content=22, ver, len

def _ip_tcp(payload, src_port, dst_port, seq):
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, seq, 0, 0x50, 0x18, 0xffff, 0, 0)
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                     bytes([10,0,2,15]), bytes([10,0,2,2]))
    return ip + tcp + payload

def _eth(payload):    # linktype 1
    return b"\x52\x54\x00\x12\x34\x56\x52\x54\x00\x00\x00\x02\x08\x00" + payload

def _sll2(payload):   # linktype 276: 2B proto, 2B rsvd, 4B ifindex, 2B arphrd, 1B pkttype, 1B addrlen, 8B addr
    return b"\x08\x00" + b"\x00\x00" + b"\x00\x00\x00\x01" + b"\x00\x00" + b"\x00" + b"\x06" + b"\x00"*8 + payload

def _write_pcap(path, frames, linktype=1):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)

def _run(frames, linktype=1):
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as t:
        path = t.name
    _write_pcap(path, frames, linktype)
    out = subprocess.check_output([sys.executable, os.path.join(HERE, "ja3s.py"), "--json", path])
    os.unlink(path)
    return json.loads(out)

def _assert_expected(res):
    assert res["version"] == 771, res
    assert res["cipher"] == 0xc02f, res
    assert res["extensions"] == [0xff01, 0x0000], res
    assert res["ja3s_string"] == EXPECT_STRING, res
    assert res["ja3s"] == EXPECT_MD5, res

def test_single():
    _assert_expected(_run([_eth(_ip_tcp(_handshake_record(), 443, 50000, 1000))]))
    print("test_single OK")

def test_two_connections():
    # Two server flows to :443 from distinct client ports, with very different
    # random ISNs. A seq-only reassembler would interleave them and corrupt the
    # ServerHello; the 4-tuple grouping must keep each flow intact.
    f1 = _eth(_ip_tcp(_handshake_record(), 443, 50001, 0xF0000000))
    f2 = _eth(_ip_tcp(_handshake_record(), 443, 50002, 0x00000010))
    _assert_expected(_run([f1, f2]))   # both flows are identical ServerHellos → same result
    _assert_expected(_run([f2, f1]))   # order-independent / deterministic
    print("test_two_connections OK")

def test_sll2():
    _assert_expected(_run([_sll2(_ip_tcp(_handshake_record(), 443, 50000, 1000))], linktype=276))
    print("test_sll2 OK")

if __name__ == "__main__":
    test_single()
    test_two_connections()
    test_sll2()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 tools/test_ja3s.py`
Expected: FAIL — `tools/ja3s.py` does not exist yet (`No such file or directory` / non-zero exit from the subprocess call). (After Step 3, all three cases must pass — a seq-only or SLL2-blind parser would fail `test_two_connections` / `test_sll2`.)

- [ ] **Step 3: Implement the parser**

Create `tools/ja3s.py`. Stdlib only. Supports pcap linktypes 1 (Ethernet), 113 (Linux SLL), and **276 (Linux SLL2, what `tcpdump -i any` emits on libpcap ≥ 1.10)**, little- and big-endian pcap magic. The server side is selected by source port (default 443, overridable via `JA3S_SERVER_PORT`). Crucially, segments are grouped **per TCP connection (4-tuple)** so a capture containing more than one `:443` flow cannot corrupt the reassembled ServerHello.

```python
#!/usr/bin/env python3
"""JA3S parser — extract the server-side TLS fingerprint from a pcap.

JA3S = md5("SSLVersion,Cipher,Extensions") where the fields come from the
ServerHello: legacy_version (decimal), the single selected cipher suite
(decimal), and the '-'-joined decimal list of extension types in order.
Stdlib only (struct/hashlib) — no scapy/tshark dependency.
"""
import os, struct, hashlib, sys, json

def _l2_strip(frame, linktype):
    """Return the IPv4 payload of an Ethernet/SLL/SLL2 frame, or None."""
    if linktype == 1:           # EN10MB
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":
            return None
        return frame[14:]
    if linktype == 113:         # LINUX_SLL (tcpdump -i any, libpcap < 1.10)
        if len(frame) < 16 or frame[14:16] != b"\x08\x00":
            return None
        return frame[16:]
    if linktype == 276:         # LINUX_SLL2 (tcpdump -i any, libpcap >= 1.10)
        # SLL2: 2B protocol type, 2B reserved, 4B ifindex, 2B ARPHRD,
        # 1B pkt type, 1B addr len, 8B addr = 20B header; protocol at offset 0.
        if len(frame) < 20 or frame[0:2] != b"\x08\x00":
            return None
        return frame[20:]
    return None

def _server_streams(data):
    """Reassemble the byte stream from the server (src port == JA3S_SERVER_PORT),
    grouped per TCP connection (4-tuple), returned in first-seen order so a pcap
    with multiple server flows stays deterministic and never cross-corrupts."""
    server_port = int(os.environ.get("JA3S_SERVER_PORT", "443"))
    magic = data[:4]
    le = magic == b"\xd4\xc3\xb2\xa1"
    if not le and magic != b"\xa1\xb2\xc3\xd4":
        raise ValueError("not a libpcap file (bad magic %r)" % magic)
    end = "<" if le else ">"
    linktype = struct.unpack(end + "I", data[20:24])[0]
    conns = {}        # 4-tuple -> {seq: payload}
    order = []        # 4-tuples in first-seen order
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _orig = struct.unpack(end + "IIII", data[off:off+16])
        off += 16
        frame = data[off:off+incl]
        off += incl
        ip = _l2_strip(frame, linktype)
        if not ip or len(ip) < 20 or (ip[0] >> 4) != 4:
            continue
        ihl = (ip[0] & 0x0f) * 4
        if ip[9] != 6:                      # not TCP
            continue
        src_ip, dst_ip = ip[12:16], ip[16:20]
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        src_port = struct.unpack(">H", tcp[0:2])[0]
        dst_port = struct.unpack(">H", tcp[2:4])[0]
        if src_port != server_port:
            continue
        key = (src_ip, src_port, dst_ip, dst_port)
        seq = struct.unpack(">I", tcp[4:8])[0]
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        if not payload:
            continue
        if key not in conns:
            conns[key] = {}
            order.append(key)
        conns[key].setdefault(seq, payload)
    streams = []
    for key in order:
        segs = conns[key]
        out = bytearray()
        for seq in sorted(segs):
            out += segs[seq]
        streams.append(bytes(out))
    return streams

def _parse_server_hello(stream):
    """Walk TLS records; return (version, cipher, [ext_types]) of the ServerHello."""
    i = 0
    while i + 5 <= len(stream):
        ctype = stream[i]
        rec_len = struct.unpack(">H", stream[i+3:i+5])[0]
        body = stream[i+5:i+5+rec_len]
        i += 5 + rec_len
        if ctype != 22:                     # handshake
            continue
        j = 0
        while j + 4 <= len(body):
            hs_type = body[j]
            hs_len = struct.unpack(">I", b"\x00" + body[j+1:j+4])[0]
            hs = body[j+4:j+4+hs_len]
            j += 4 + hs_len
            if hs_type != 2:                # ServerHello
                continue
            version = struct.unpack(">H", hs[0:2])[0]
            k = 2 + 32                       # version + random
            sid_len = hs[k]; k += 1 + sid_len
            cipher = struct.unpack(">H", hs[k:k+2])[0]; k += 2
            k += 1                           # compression method
            exts = []
            if k + 2 <= len(hs):
                ext_total = struct.unpack(">H", hs[k:k+2])[0]; k += 2
                stop = k + ext_total
                while k + 4 <= min(stop, len(hs)):
                    et = struct.unpack(">H", hs[k:k+2])[0]
                    el = struct.unpack(">H", hs[k+2:k+4])[0]
                    exts.append(et)
                    k += 4 + el
            return version, cipher, exts
    return None   # no ServerHello in this stream

def ja3s(path):
    with open(path, "rb") as f:
        data = f.read()
    for stream in _server_streams(data):
        parsed = _parse_server_hello(stream)
        if parsed is None:
            continue
        version, cipher, exts = parsed
        s = "%d,%d,%s" % (version, cipher, "-".join(str(e) for e in exts))
        return {
            "version": version,
            "cipher": cipher,
            "extensions": exts,
            "ja3s_string": s,
            "ja3s": hashlib.md5(s.encode()).hexdigest(),
        }
    raise ValueError("no ServerHello found in any server stream")

def main(argv):
    as_json = "--json" in argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print("usage: ja3s.py [--json] <capture.pcap>", file=sys.stderr)
        return 2
    res = ja3s(args[0])
    if as_json:
        print(json.dumps(res))
    else:
        print("JA3S       = %s" % res["ja3s"])
        print("JA3S string= %s" % res["ja3s_string"])
        print("version    = 0x%04x (%d)" % (res["version"], res["version"]))
        print("cipher     = 0x%04x" % res["cipher"])
        print("extensions = %s" % " ".join("0x%04x" % e for e in res["extensions"]))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 tools/test_ja3s.py`
Expected: all three tests print OK (exit 0). For the single-connection case: cipher 0xc02f = 49199 decimal, exts 0xff01=65281 / 0x0000=0, so the JA3S string is `771,49199,65281-0`. The two-connection and SLL2 cases (added in Step 1) also pass.

- [ ] **Step 5: Commit**

```bash
git add tools/ja3s.py tools/test_ja3s.py
git commit -m "feat(ja3s): host-side JA3S parser + unit test (stdlib pcap->ServerHello->md5)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task B2: `run-honeypot-pcap` just target

**Files:**
- Modify: `justfile` (add a new target immediately after `run-honeypot`, before `run-egress`)

Clone `run-honeypot` exactly (same hostfwd, **NO `pkill`** — the operator's-QEMU rule), adding only the `filter-dump` line that `run-egress` uses, writing to `/tmp/honeypot.pcap`.

- [ ] **Step 1: Add the target**

Insert after the `run-honeypot` recipe (around line 182):

```makefile
# Usage: just run-honeypot-pcap [timeout_s] [log_path]
# Same as run-honeypot (hostfwd :80/:22/:443, NO pkill — the operator's QEMU
# holds the sotfs.img write lock) PLUS a filter-dump pcap of net0 to
# /tmp/honeypot.pcap, so the inbound :443 ServerHello can be parsed by
# tools/ja3s.py.  If the image lock is held the boot just fails; report BLOCKED.
run-honeypot-pcap timeout="150" log="/tmp/sottrace-honeypot-pcap.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd :80/:22/:443 · pcap → /tmp/honeypot.pcap · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/honeypot.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "honey-svc\]|\[accept\] pid|INBOUND_ACCEPT|CONN_CLOSE|POWEROFF" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "pcap: /tmp/honeypot.pcap · Full log: {{log}} ($(wc -l < {{log}}) lines)"
```

- [ ] **Step 2: Verify the recipe parses**

Run: `just --list | grep run-honeypot-pcap`
Expected: the target appears in the list (confirms the justfile still parses).

- [ ] **Step 3: Confirm the target has NO pkill line**

Run: `LC_ALL=C grep -n "pkill" justfile`
Expected: any `pkill` hits are ONLY inside `run-egress` / `smoke` — NOT inside `run-honeypot-pcap`. If `run-honeypot-pcap` contains `pkill`, remove it.

- [ ] **Step 4: Commit**

```bash
git add justfile
git commit -m "feat(ja3s): run-honeypot-pcap target — filter-dump the inbound :443 handshake

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task B3: Capture the sotOs ServerHello + compute JA3S_sotos (verify, NO commit)

**Files:** none — verification task.

- [ ] **Step 1: Confirm no operator QEMU, then boot with pcap + drive a handshake**

Run: `pgrep -a qemu-system-x86_64 || echo "no qemu running"` — if a QEMU is up, **BLOCKED** (do not kill).

Then, in one call:
```bash
rm -f /tmp/honeypot.pcap
just run-honeypot-pcap 75 /tmp/ja3s-b3.log >/dev/null 2>&1 &
sleep 25
printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 12 ncat --ssl -w8 localhost 18443 >/tmp/ja3s-b3-http.out 2>&1 || true
echo | timeout 12 openssl s_client -connect localhost:18443 -servername sotos-phantom >/tmp/ja3s-b3-ossl.out 2>&1 || true
wait
ls -l /tmp/honeypot.pcap
```
Expected: `/tmp/honeypot.pcap` exists and is non-empty (the handshake bytes were captured). Both the ncat and the openssl probe open a `:443` connection into the same pcap — that is safe now because the parser groups segments per TCP 4-tuple and both flows carry the identical ServerHello, so it deterministically returns the right fingerprint (locked by `test_two_connections`).

- [ ] **Step 2: Compute JA3S_sotos from the captured pcap**

Run: `python3 tools/ja3s.py /tmp/honeypot.pcap`
Expected: prints `JA3S = <md5>`, `cipher = 0xc02f`, a `version` of `0x0303`, and an `extensions` list. Record the JA3S string + hash + the extension list verbatim for Task B4. If the parser raises `no ServerHello found`, the capture missed the handshake (increase the `sleep`, or confirm `:443` reached LISTEN in `/tmp/ja3s-b3.log`) — diagnose, do not fake a value.

- [ ] **Step 3: Sanity-check the live negotiation output**

Run: `grep -iE "Cipher\s*:|Protocol\s*:" /tmp/ja3s-b3-ossl.out`
Expected: `ECDHE-RSA-AES128-GCM-SHA256` + `TLSv1.2` — corroborates the parser's `cipher = 0xc02f`.

No commit — this task produces the measured JA3S_sotos used by B4.

---

### Task B4: Ephemeral Nginx reference + comparison + documented delta

**Files:**
- Create: `tools/ja3s-compare.sh`
- Modify: `docs/superpowers/specs/2026-06-01-ja3s-fase1-mine2g-design.md` (fill the "Expected result" with the MEASURED values)

- [ ] **Step 1: Write the compare driver**

Create `tools/ja3s-compare.sh`. It spins up an ephemeral `nginx:alpine` (self-signed cert, **pinned to TLS 1.2 + the ECDHE-RSA-AES128-GCM-SHA256 suite** so the negotiated cipher is directly comparable to BearSSL), captures its ServerHello with a tcpdump **sidecar sharing the nginx network namespace** (`--cap-add NET_RAW` — no host sudo, no `-i any` privilege problem), then runs `ja3s.py` on both that and the sotOs pcap. Uses `podman`, falling back to `docker`.

Why the netns sidecar (not host `tcpdump -i any`): on this host `tcpdump` has no file capability and there is no passwordless sudo, so a host capture cannot get `CAP_NET_RAW` unattended. Capturing inside the container's netns gets the cap from the container runtime, and — because inside the netns the server speaks on `:443` — keeps `JA3S_SERVER_PORT=443` correct for both captures.

```bash
#!/usr/bin/env bash
# JA3S compare — sotOs vs an ephemeral real Nginx (pinned to TLS1.2/ECDHE-RSA).
# Requires: a sotOs capture already at /tmp/honeypot.pcap (just run-honeypot-pcap +
# a ncat --ssl handshake), podman|docker, openssl, python3. No host tcpdump/sudo.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SOTOS_PCAP="${1:-/tmp/honeypot.pcap}"
NGINX_PCAP="/tmp/nginx-ref.pcap"
WORK="$(mktemp -d)"
ENGINE="$(command -v podman || command -v docker)"
PORT=8443
NAME="ja3s-nginx-ref"
SNIFF="ja3s-sniffer"

cleanup() {
    "$ENGINE" rm -f "$NAME" "$SNIFF" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

# 1. self-signed cert + a TLS1.2-pinned, ECDHE-RSA-only server block
openssl req -x509 -nodes -newkey rsa:2048 -keyout "$WORK/k.pem" -out "$WORK/c.pem" \
    -days 1 -subj "/CN=nginx-ref" >/dev/null 2>&1
cat > "$WORK/nginx.conf" <<'EOF'
events {}
http {
    server {
        listen 443 ssl;
        ssl_protocols TLSv1.2;                          # pin so the suite is comparable to BearSSL
        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;        # same suite sotOs now serves (0xc02f)
        ssl_certificate     /etc/nginx/c.pem;
        ssl_certificate_key /etc/nginx/k.pem;
        location / { return 200 "ref\n"; }
    }
}
EOF

# 2. start nginx (published on host ${PORT} -> container 443)
"$ENGINE" run -d --name "$NAME" -p ${PORT}:443 \
    -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro,Z" \
    -v "$WORK/c.pem:/etc/nginx/c.pem:ro,Z" \
    -v "$WORK/k.pem:/etc/nginx/k.pem:ro,Z" \
    nginx:alpine >/dev/null
sleep 3

# 3. capture INSIDE the nginx netns (CAP_NET_RAW from the runtime, server on :443)
"$ENGINE" run -d --name "$SNIFF" --net "container:$NAME" --cap-add NET_RAW \
    -v "$WORK:/cap:Z" alpine:latest \
    sh -c "apk add -q --no-cache tcpdump && tcpdump -i any -s0 -U -w /cap/nginx-ref.pcap 'tcp port 443'" >/dev/null
sleep 5   # let apk add tcpdump + the capture come up
echo | openssl s_client -connect localhost:${PORT} -tls1_2 >/dev/null 2>&1 || true
sleep 1
"$ENGINE" stop -t1 "$SNIFF" >/dev/null 2>&1
cp "$WORK/nginx-ref.pcap" "$NGINX_PCAP" 2>/dev/null || true

# 4. parse both with the SAME parser; the server is :443 in BOTH captures.
echo "=== sotOs ==="
JA3S_SERVER_PORT=443 python3 "$HERE/ja3s.py" "$SOTOS_PCAP"
echo "=== nginx (ref · TLS1.2) ==="
JA3S_SERVER_PORT=443 python3 "$HERE/ja3s.py" "$NGINX_PCAP"
```

- [ ] **Step 2: Confirm the parser's server-port override works**

The parser already reads `JA3S_SERVER_PORT` (built into `_server_streams` in Task B1 Step 3; default 443). Confirm the default path is unchanged and the override is honored:

Run: `python3 tools/test_ja3s.py && JA3S_SERVER_PORT=443 python3 tools/ja3s.py /tmp/honeypot.pcap >/dev/null && echo "override OK"`
Expected: the three unit tests print OK, then `override OK` (no behavior change at the default). No code edit needed in this step — it is a guard that B1 already wired the override.

Run: `python3 tools/test_ja3s.py`
Expected: `test_ja3s_parse OK` (the synthetic frame uses src port 443, so the default still matches).

- [ ] **Step 3: Run the comparison**

Run: `chmod +x tools/ja3s-compare.sh && tools/ja3s-compare.sh /tmp/honeypot.pcap`
Expected: two JA3S blocks. **sotOs and nginx both show `cipher = 0xc02f`** (the tell is gone), **both `version = 0x0303`**, and the **`extensions` lists differ** — BearSSL's is sparse vs nginx's richer set, so the two `JA3S` md5 hashes are **not** identical.

Both negotiate 0xc02f because the nginx ref is pinned to `ssl_protocols TLSv1.2` + `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256`. (Note for the spec: a *default* nginx would offer TLS 1.3 / 0x1301 — so BearSSL being TLS1.2-only is itself a residual fingerprint tell, called out in B4 Step 4.)

Notes / fallbacks:
- The capture runs inside the nginx container's netns via the `--cap-add NET_RAW` sidecar, so no host `tcpdump`/`sudo` is needed and `-i any` privileges are not a problem. The sidecar's `tcpdump -i any` may write linktype 113 or 276 — the parser handles 1/113/276.
- If `nginx:alpine` (or the `alpine` sniffer image) cannot be pulled (no network), record JA3S_sotos alone and cite a published Nginx JA3S string from the spec's references instead of a live ref — but prefer the live ref.
- If the sidecar's `apk add tcpdump` fails (no network inside the container), fall back to `nicolaka/netshoot` (ships tcpdump) as the sniffer image, same `--net container:` + `--cap-add NET_RAW`.

- [ ] **Step 4: Record the measured values in the spec**

Edit `docs/superpowers/specs/2026-06-01-ja3s-fase1-mine2g-design.md`, "Expected result (honest)" section: replace the prose with the ACTUAL measured `JA3S_sotos` string+hash, `JA3S_nginx` string+hash (nginx pinned to TLS1.2/ECDHE-RSA), and the concrete extension-list difference (which extension type numbers nginx emits that BearSSL does not). Keep the conclusion: suite/version match (against a TLS1.2-pinned nginx), extension list differs → hashes differ → that is the documented limit of Fase 1. Also record the **TLS1.2-only residual tell**: BearSSL negotiates TLS 1.2 only, so against a *default* (TLS1.3-capable) nginx the version field itself diverges (0x0303 vs a TLS1.3 ServerHello) — a future arc would need TLS1.3 to close it.

- [ ] **Step 5: Commit**

```bash
git add tools/ja3s.py tools/ja3s-compare.sh docs/superpowers/specs/2026-06-01-ja3s-fase1-mine2g-design.md
git commit -m "feat(ja3s): nginx-ref compare driver + measured JA3S delta documented

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Final review

After all tasks: dispatch a final code reviewer over the whole branch diff (`git diff main...ja3s-fase1`), focusing on: the swap touches only the two init sites; the parser has no scapy/tshark import; `run-honeypot-pcap` has no `pkill`; the spec's "Expected result" holds real measured values, not placeholders.

## Closure (super-PR + tag — needs explicit operator go-ahead)

Per the stacked-PR / super-PR workflow: single work-branch `ja3s-fase1` → `release/v0.64.0-ja3s-mine2g` off `origin/main` → `git checkout ja3s-fase1 -- .` → squash → `gh pr create --base main` → `gh pr merge --squash --delete-branch` → annotated tag **`v0.64.0-ja3s-mine2g`** → prune. Then update memory: `project_v1_0_manifesto.md` (Pillar-1 network bump), `project_sotnet_phantom.md` (or a new JA3S memory), `MEMORY.md` index. **Do not merge to main or tag without the operator's explicit go-ahead.**

---

## Self-review (against the spec)

**Spec coverage:**
- Cipher swap both paths → Task A1 (single `tls_engine_init` site covers both) + A2 gate. ✓
- `tls_selftest.c` swap + comment → Task A1 Step 2. ✓
- `run-honeypot-pcap` filter-dump → Task B2. ✓
- Self-contained Python JA3S parser (no scapy/tshark) → Task B1. ✓
- Ephemeral nginx reference (podman/docker) → Task B4. ✓
- Side-by-side compare + documented delta → Task B4 Steps 3-4. ✓
- Out of scope (SYN-ACK fingerprint, byte-exact clone) → not present in any task. ✓
- Gates: build/EC-link, regression-delta, 0xc02f on :443, outbound re-verify, JA3S harness → A1 S3, A2, B3, B4. ✓

**Placeholder scan:** No TBD/TODO; all code blocks complete; the only "fill in" is B4 Step 4 which is intentional (record measured runtime values into the spec). ✓

**Type/name consistency:** `tls_engine_init`, `br_ssl_server_init_mine2g(cc, CHAIN, CHAIN_LEN, &SERVER_KEY)`, `/tmp/honeypot.pcap`, `JA3S_SERVER_PORT`, `tools/ja3s.py`/`test_ja3s.py`/`ja3s-compare.sh`, suite `0xc02f` (=49199 decimal) used consistently across A1, B1, B3, B4. ✓
