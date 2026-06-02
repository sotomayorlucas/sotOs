# JA3/JA4 Fase 2 — TCP/IP SYN-ACK Fingerprint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the honeypot's SYN-ACK (and every egress segment's IP fields) match a credible TS-off Linux TCP/IP fingerprint, and prove the OS-discriminating fields match a real Linux SYN-ACK with a host-side parser.

**Architecture:** One chokepoint, `tcp_send_segment` (`src/sotnet/tcp.c:170`), gains a Linux TCP-options block on SYN-flagged segments and fixed IP-layer fields (DF, IP-ID, window) applied consistently there and in the `send_rst` builder. A stdlib Python harness (`tcpfp.py`) parses the SYN-ACK from a `run-honeypot-pcap` capture and compares its `sig_os` to a TS-off Linux reference.

**Tech Stack:** C (sotnet TCP/IP on seL4), QEMU `filter-dump` pcap, Python 3 stdlib, `ncat`, `tcpdump`, `podman`/`docker` (`nginx:alpine`), `just`.

**Branch:** `tcpfp-fase2` (already created off `main` = v0.64.0; the spec is committed on it).

> **Adversarial-review note (baked in):** the option layout/wscale below was captured empirically from a real `nginx:alpine` TS-off SYN-ACK — order **MSS, NOP, NOP, SACK_PERM, NOP, WS**, **wscale 10**, **no EOL**. The earlier guessed layout (`MSS,SACK_PERM,NOP,WS=7,EOL`) was wrong and is corrected throughout. The harness uses port **80** (stock nginx only listens :80) via the proven Fase-1 in-netns loopback recipe (rootless-podman pasta drops the published-port path). The gate is `sig_os` (option layout + wscale + DF/TTL/IP-ID), NOT raw MSS/window (path-dependent).

---

## Operational constraints (apply to EVERY task)

- **Never `pkill` the operator's QEMU** (it holds the `sotfs.img` write lock). Check with
  `ps -C qemu-system-x86_64 --no-headers` (NOT `pgrep -f`, which self-matches). If a QEMU is
  running, report **BLOCKED**. **Do NOT use `just run-egress` in any gate — it `pkill`s QEMU.**
- **Judge boots by regression-delta vs the v0.64.0 parent, not exit code.** This arc changes the
  TCP header — connectivity (handshake/close) MUST still work.
- **`LC_ALL=C grep -a`** the serial. **One call at a time** for boot/verify/commit.
- **`ncat`** (nmap's), not GNU `nc`. Host has NO p0f/nmap/hping3, NO passwordless sudo,
  HAS tcpdump + python3 + podman. `--sysctl net.ipv4.tcp_timestamps=0` works in rootless podman
  (namespaced, no NET_ADMIN — verified by the review).
- Fixture `.bin`s are prebuilt-committed; the net stack builds from source.
- Frame net/TCP code neutrally (honeypot-defense/observability); controller-verify if a subagent trips the filter.

---

## File Structure

| File | Responsibility | Task |
|------|----------------|------|
| `tools/tcpfp.py` | Create: pcap → SYN-ACK fingerprint; reports `sig` (full) + `sig_os` (gate: olen:wscale:olayout) | A1 |
| `tools/test_tcpfp.py` | Create: host unit test (synthetic SYN-ACK, real Linux layout) | A1 |
| `tools/tcpfp-compare.sh` | Create: sotOs-vs-Linux compare on :80, in-netns; `sig_os` PASS/FAIL + exit code | B1 |
| `src/sotnet/tcp.c` (`tcp_send_segment` ~170, `send_rst` ~251) | Modify: SYN-options block + IP-field consistency + send_rst csum fix | C1 |
| `docs/.../2026-06-01-ja3s-fase2-synack-fingerprint-design.md` | Modify: record measured signatures + residual limits | C3 |

---

## Task A1: `tools/tcpfp.py` parser + unit test (TDD)

**Files:** Create `tools/tcpfp.py`, `tools/test_tcpfp.py`.

Stdlib-only, reuses the pcap/L2 plumbing from `tools/ja3s.py` (linktypes 1/113/276). Finds the
first segment from the server port with **SYN+ACK** and extracts the fingerprint. It reports two
signatures: **`sig`** (full, incl. MSS/window — informational) and **`sig_os`** (`olen:wscale:olayout`
— the kernel-determined, path-independent fields used for the equality gate).

- [ ] **Step 1: Write the failing test** — `tools/test_tcpfp.py`

```python
import os, struct, tempfile, subprocess, sys, json

HERE = os.path.dirname(os.path.abspath(__file__))

# Real Linux TS-off SYN-ACK option block (captured from nginx:alpine, tcp_timestamps=0):
# MSS=1460, NOP, NOP, SACK_PERM, NOP, WS=10  → 12 bytes, no EOL.
OPTS = bytes([0x02,0x04,0x05,0xb4, 0x01,0x01, 0x04,0x02, 0x01, 0x03,0x03,0x0a])
assert len(OPTS) % 4 == 0
EXPECT_SIG_OS = "12:10:mss-nop-nop-sackperm-nop-ws"

def _synack_frame(ttl=64, df=True, ipid=0, window=64240, opts=OPTS,
                  src_port=443, dst_port=50000):
    tcp_hdr_len = 20 + len(opts)
    data_off = (tcp_hdr_len // 4) << 4
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, 1000, 2001,
                      data_off, 0x12, window, 0, 0) + opts   # 0x12 = SYN|ACK
    flags_frag = 0x4000 if df else 0x0000
    total = 20 + tcp_hdr_len
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, ipid, flags_frag, ttl, 6, 0,
                     bytes([10,0,2,15]), bytes([10,0,2,2]))
    eth = b"\x52\x54\x00\x12\x34\x56\x52\x54\x00\x00\x00\x02\x08\x00"
    return eth + ip + tcp

def _write_pcap(path, frames, linktype=1):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)

def _run(frames, linktype=1):
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as t:
        path = t.name
    _write_pcap(path, frames, linktype)
    out = subprocess.check_output([sys.executable, os.path.join(HERE,"tcpfp.py"),"--json",path])
    os.unlink(path)
    return json.loads(out)

def test_synack_fields():
    r = _run([_synack_frame()])
    assert r["ttl"] == 64, r
    assert r["df"] == 1, r
    assert r["ip_id"] == 0, r
    assert r["window"] == 64240, r
    assert r["mss"] == 1460, r
    assert r["wscale"] == 10, r
    assert r["olayout"] == ["mss","nop","nop","sackperm","nop","ws"], r
    assert r["sig_os"] == EXPECT_SIG_OS, r
    assert r["sig"] == "64:12:1460:64240,10:mss-nop-nop-sackperm-nop-ws:df", r
    print("test_synack_fields OK")

def test_ignores_non_synack():
    syn = _synack_frame()
    tcp = struct.pack(">HHIIBBHHH", 443, 50000, 5, 6, (5<<4), 0x10, 8192, 0, 0)  # ACK only
    ip = struct.pack(">BBHHHBBH4s4s", 0x45,0,40,9,0x4000,64,6,0,bytes([10,0,2,15]),bytes([10,0,2,2]))
    ack = b"\x52\x54\x00\x12\x34\x56\x52\x54\x00\x00\x00\x02\x08\x00" + ip + tcp
    r = _run([ack, syn])    # ACK first; parser must skip to the SYN-ACK
    assert r["sig_os"] == EXPECT_SIG_OS, r
    print("test_ignores_non_synack OK")

def test_sll2():
    f = _synack_frame()
    sll2 = b"\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x06"+b"\x00"*8+f[14:]
    r = _run([sll2], linktype=276)
    assert r["sig_os"] == EXPECT_SIG_OS and r["ttl"] == 64, r
    print("test_sll2 OK")

if __name__ == "__main__":
    test_synack_fields(); test_ignores_non_synack(); test_sll2()
```

- [ ] **Step 2: Run, confirm it FAILS**

Run: `python3 tools/test_tcpfp.py` → FAIL (`tools/tcpfp.py` missing).

- [ ] **Step 3: Implement `tools/tcpfp.py`**

```python
#!/usr/bin/env python3
"""TCP/IP SYN-ACK fingerprint parser — extract the server's passive (p0f-style)
signature from a pcap. Finds the first SYN+ACK from the server port and reports
the IP/TCP fingerprint fields, a full `sig`, and the OS-discriminating `sig_os`
(option layout + wscale; MSS/window excluded — they are path-dependent).
Stdlib only (struct) — no scapy/tshark.
"""
import os, struct, sys, json

def _l2_strip(frame, linktype):
    if linktype == 1:                       # EN10MB
        if len(frame) < 14 or frame[12:14] != b"\x08\x00": return None
        return frame[14:]
    if linktype == 113:                     # LINUX_SLL
        if len(frame) < 16 or frame[14:16] != b"\x08\x00": return None
        return frame[16:]
    if linktype == 276:                     # LINUX_SLL2
        if len(frame) < 20 or frame[0:2] != b"\x08\x00": return None
        return frame[20:]
    return None

def _decode_opts(opts):
    layout = []; mss = None; wscale = None
    i = 0
    while i < len(opts):
        k = opts[i]
        if k == 0: layout.append("eol"); break
        if k == 1: layout.append("nop"); i += 1; continue
        if i + 1 >= len(opts): break
        ln = opts[i+1]
        if ln < 2 or i + ln > len(opts): break
        body = opts[i+2:i+ln]
        if k == 2 and ln == 4: mss = struct.unpack(">H", body[:2])[0]; layout.append("mss")
        elif k == 3 and ln == 3: wscale = body[0]; layout.append("ws")
        elif k == 4 and ln == 2: layout.append("sackperm")
        elif k == 8: layout.append("ts")
        else: layout.append("kind%d" % k)
        i += ln
    return layout, mss, wscale

def synack_fp(path):
    with open(path, "rb") as f:
        data = f.read()
    server_port = int(os.environ.get("TCPFP_SERVER_PORT", "443"))
    magic = data[:4]
    le = magic == b"\xd4\xc3\xb2\xa1"
    if not le and magic != b"\xa1\xb2\xc3\xd4":
        raise ValueError("not a libpcap file (bad magic %r)" % magic)
    end = "<" if le else ">"
    linktype = struct.unpack(end + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _o = struct.unpack(end + "IIII", data[off:off+16])
        off += 16
        frame = data[off:off+incl]; off += incl
        ip = _l2_strip(frame, linktype)
        if not ip or len(ip) < 20 or (ip[0] >> 4) != 4: continue
        ihl = (ip[0] & 0x0f) * 4
        if ip[9] != 6: continue
        tos = ip[1]
        ip_id = struct.unpack(">H", ip[4:6])[0]
        flags_frag = struct.unpack(">H", ip[6:8])[0]
        df = 1 if (flags_frag & 0x4000) else 0
        ttl = ip[8]
        tcp = ip[ihl:]
        if len(tcp) < 20: continue
        src_port = struct.unpack(">H", tcp[0:2])[0]
        flags = tcp[13]
        if src_port != server_port or (flags & 0x12) != 0x12: continue   # need SYN+ACK
        window = struct.unpack(">H", tcp[14:16])[0]
        doff = (tcp[12] >> 4) * 4
        if doff < 20 or doff > len(tcp): continue   # malformed/truncated header
        opts = tcp[20:doff]
        layout, mss, wscale = _decode_opts(opts)
        quirks = []
        if df: quirks.append("df")
        if ip_id != 0: quirks.append("id+")
        ws_s = ("%d" % wscale) if wscale is not None else "*"
        mss_s = ("%d" % mss) if mss is not None else "*"
        sig = "%d:%d:%s:%d,%s:%s:%s" % (ttl, len(opts), mss_s, window, ws_s,
                                        "-".join(layout), ",".join(quirks) or "none")
        # sig_os: kernel-determined, path-independent (NO mss, NO raw window).
        sig_os = "%d:%s:%s" % (len(opts), ws_s, "-".join(layout))
        return {"ttl": ttl, "df": df, "ip_id": ip_id, "tos": tos, "window": window,
                "olen": len(opts), "mss": mss, "wscale": wscale, "olayout": layout,
                "quirks": quirks, "sig": sig, "sig_os": sig_os}
    raise ValueError("no SYN+ACK from server port %d found" % server_port)

def main(argv):
    as_json = "--json" in argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print("usage: tcpfp.py [--json] <capture.pcap>", file=sys.stderr); return 2
    r = synack_fp(args[0])
    if as_json:
        print(json.dumps(r))
    else:
        print("sig_os   = %s   <-- OS-discriminating (the gate)" % r["sig_os"])
        print("sig      = %s" % r["sig"])
        print("ttl=%d df=%d ip_id=%d tos=%d window=%d mss=%s wscale=%s"
              % (r["ttl"], r["df"], r["ip_id"], r["tos"], r["window"], r["mss"], r["wscale"]))
        print("olayout  = %s" % " ".join(r["olayout"]))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
```

`chmod +x tools/tcpfp.py`

- [ ] **Step 4: Run, confirm PASS**

Run: `python3 tools/test_tcpfp.py` → `test_synack_fields OK`, `test_ignores_non_synack OK`,
`test_sll2 OK`, exit 0.

- [ ] **Step 5: Commit**

```bash
git add tools/tcpfp.py tools/test_tcpfp.py
git commit -m "feat(tcpfp): SYN-ACK fingerprint parser + unit test (sig_os gate, stdlib)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task A2: Capture the TS-off Linux reference (controller, informational, NO commit)

**Files:** none. Confirms our canonical `olayout`+`wscale` match a REAL Linux SYN-ACK on this host.

Stock `nginx:alpine` listens only on **:80**; the rootless-podman published-port path drops
packets (pasta), so use the proven Fase-1 **in-netns loopback** recipe on :80.

- [ ] **Step 1: Capture nginx's TS-off SYN-ACK in-netns**

```bash
ENGINE=$(command -v podman || command -v docker)
WORK=$(mktemp -d)
$ENGINE rm -f tcpfp-ref tcpfp-sniff >/dev/null 2>&1
$ENGINE run -d --replace --name tcpfp-ref --sysctl net.ipv4.tcp_timestamps=0 nginx:alpine >/dev/null
sleep 3
$ENGINE run -d --replace --name tcpfp-sniff --net container:tcpfp-ref --cap-add NET_RAW \
    -v "$WORK:/cap:Z" alpine:latest \
    sh -c "apk add -q --no-cache tcpdump && tcpdump -i any -s0 -U -w /cap/linux-ref.pcap 'tcp port 80'" >/dev/null
sleep 5
# in-netns client to 127.0.0.1:80 (no host port-forward; just need the SYN-ACK)
$ENGINE run --rm --net container:tcpfp-ref alpine:latest \
    sh -c "apk add -q --no-cache curl >/dev/null 2>&1; curl -s -m3 http://127.0.0.1/ >/dev/null 2>&1 || true"
sleep 1
$ENGINE stop -t1 tcpfp-sniff >/dev/null 2>&1
cp "$WORK/linux-ref.pcap" /tmp/linux-ref.pcap
$ENGINE rm -f tcpfp-sniff tcpfp-ref >/dev/null 2>&1; rm -rf "$WORK"
echo "=== Linux reference SYN-ACK (TS-off) ==="
TCPFP_SERVER_PORT=80 python3 tools/tcpfp.py /tmp/linux-ref.pcap
```
Expected: `olayout = mss nop nop sackperm nop ws`, `wscale=10`, NO `ts`. This confirms the
canonical `sig_os` `12:10:mss-nop-nop-sackperm-nop-ws` used in A1/C1 matches a real Linux. The
`mss`/`window` here are LOOPBACK values (≈65495) — path-dependent, informational only; sotOs will
use 1460/64240 for its 1500-MTU NIC. If `olayout`/`wscale` differ from A1's constant, update A1's
test + C1's `LINUX_SYNACK_OPTS` to match this capture and re-run A1's test before C1.

No commit — A2 validates the canonical constants and produces `/tmp/linux-ref.pcap` (the B1/C3 reference).

---

## Task B1: `tools/tcpfp-compare.sh` driver (gate with exit code)

**Files:** Create `tools/tcpfp-compare.sh`.

- [ ] **Step 1: Create the script**

```bash
#!/usr/bin/env bash
# TCP/IP SYN-ACK fingerprint gate — sotOs vs a TS-off Linux (nginx:alpine, :80, in-netns).
# Gates on sig_os (option layout + wscale) + TTL/DF/IP-ID; MSS/window are path-dependent
# (informational). Exit 0 = match, 1 = mismatch. Requires podman|docker, python3.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SOTOS_PCAP="${1:-/tmp/honeypot.pcap}"
LINUX_PCAP="/tmp/linux-ref.pcap"
WORK="$(mktemp -d)"
ENGINE="$(command -v podman || command -v docker)"
[ -n "$ENGINE" ] || { echo "error: neither podman nor docker found on PATH" >&2; exit 2; }
NAME="tcpfp-ref"; SNIFF="tcpfp-sniff"

cleanup() {
    "$ENGINE" rm -f "$SNIFF" >/dev/null 2>&1
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

# 1. TS-off nginx (listens :80), capture its SYN-ACK in-netns via a loopback client.
"$ENGINE" run -d --replace --name "$NAME" --sysctl net.ipv4.tcp_timestamps=0 nginx:alpine >/dev/null
sleep 3
"$ENGINE" run -d --replace --name "$SNIFF" --net "container:$NAME" --cap-add NET_RAW \
    -v "$WORK:/cap:Z" alpine:latest \
    sh -c "apk add -q --no-cache tcpdump && tcpdump -i any -s0 -U -w /cap/linux-ref.pcap 'tcp port 80'" >/dev/null
sleep 5
"$ENGINE" run --rm --net "container:$NAME" alpine:latest \
    sh -c "apk add -q --no-cache curl >/dev/null 2>&1; curl -s -m3 http://127.0.0.1/ >/dev/null 2>&1 || true"
sleep 1
"$ENGINE" stop -t1 "$SNIFF" >/dev/null 2>&1
cp "$WORK/linux-ref.pcap" "$LINUX_PCAP" 2>/dev/null || true

echo "=== sotOs (:443) ==="
TCPFP_SERVER_PORT=443 python3 "$HERE/tcpfp.py" "$SOTOS_PCAP"
echo "=== linux ref (:80, TS-off, loopback) ==="
TCPFP_SERVER_PORT=80 python3 "$HERE/tcpfp.py" "$LINUX_PCAP"

echo "=== gate: sig_os + TTL/DF/IP-ID ==="
python3 - "$SOTOS_PCAP" "$LINUX_PCAP" <<'PY'
import os, sys, json, subprocess
HERE = os.path.dirname(os.path.abspath(sys.argv[0])) if False else os.path.dirname(os.path.abspath(__file__))
def fp(path, port):
    env = dict(os.environ, TCPFP_SERVER_PORT=str(port))
    here = os.path.dirname(os.path.abspath(__file__))
    out = subprocess.check_output([sys.executable, os.path.join(here,"tcpfp.py"),"--json",path], env=env)
    return json.loads(out)
s = fp(sys.argv[1], 443); l = fp(sys.argv[2], 80)
ok = True
def check(name, got, want):
    global ok
    res = "PASS" if got == want else "FAIL"
    if got != want: ok = False
    print("  %-22s sotos=%-40s want=%-40s %s" % (name, got, want, res))
check("sig_os (layout+ws)", s["sig_os"], l["sig_os"])   # kernel-determined, path-independent
check("ttl", s["ttl"], 64)
check("df", s["df"], 1)
check("ip_id", s["ip_id"], 0)
print("  (informational: sotos mss=%s window=%s · linux-ref is loopback mss=%s window=%s)"
      % (s["mss"], s["window"], l["mss"], l["window"]))
print("RESULT:", "MATCH" if ok else "MISMATCH")
sys.exit(0 if ok else 1)
PY
```

`chmod +x tools/tcpfp-compare.sh`

- [ ] **Step 2: Syntax check (do NOT run — sotOs side needs C1 first)**

Run: `bash -n tools/tcpfp-compare.sh && echo "syntax OK"` → `syntax OK`.

- [ ] **Step 3: Commit**

```bash
git add tools/tcpfp-compare.sh
git commit -m "feat(tcpfp): SYN-ACK compare gate (sig_os + TTL/DF/IP-ID, exit code)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C1: Implement the SYN-ACK options + IP-field consistency (`src/sotnet/tcp.c`)

**Files:** Modify `src/sotnet/tcp.c` — `tcp_send_segment` (~170) and `send_rst` (~251).

- [ ] **Step 1: Add the option block + constants near the top of `tcp.c`** (after `tcp_ntohl_`, ~line 43)

```c
/* JA3S Fase 2 · TCP/IP SYN-ACK fingerprint.
 * Real TS-off Linux SYN-ACK option layout (captured from nginx:alpine,
 * net.ipv4.tcp_timestamps=0): MSS=1460, NOP, NOP, SACK-permitted, NOP,
 * Window-Scale=10 — 12 bytes, no EOL. Emitted ONLY on SYN-flagged segments
 * (server SYN-ACK + client active-open SYN); non-SYN segments stay optionless
 * (correct for a TS-off Linux). */
static const uint8_t LINUX_SYNACK_OPTS[] = {
    0x02, 0x04, 0x05, 0xb4,   /* MSS = 1460                          */
    0x01, 0x01,               /* NOP, NOP                            */
    0x04, 0x02,               /* SACK permitted                      */
    0x01,                     /* NOP                                 */
    0x03, 0x03, 0x0a,         /* Window scale = 10                   */
};  /* sizeof == 12, a multiple of 4 */
#define LINUX_SYNACK_WINDOW 64240u
#define IP_FLAGS_DF tcp_htons_(0x4000)   /* Don't Fragment */
```

(If Task A2's captured reference showed a different `olayout`/`wscale`, use those bytes here and
update A1's test; `sizeof LINUX_SYNACK_OPTS` MUST stay a multiple of 4.)

- [ ] **Step 2: Emit options on SYN-flagged segments in `tcp_send_segment`**

Current lines ~174-222 build a fixed 20-byte TCP header. Change to insert the option block when
SYN is set, with all lengths/offsets/checksum accounting for it. Replace:

```c
    if (data_len > TCP_TX_BUF_SIZE) return -1;

    size_t pkt_len = 14 + 20 + 20 + data_len;
    if (pkt_len > 1500) return -1;
```
with:
```c
    /* JA3S Fase 2 · Linux TCP options only on SYN-flagged segments. */
    size_t opt_len = (flags & TCP_FLAG_SYN) ? sizeof(LINUX_SYNACK_OPTS) : 0;
    if (opt_len + data_len > TCP_TX_BUF_SIZE) return -1;   /* frame buffer bound */

    size_t pkt_len = 14 + 20 + 20 + opt_len + data_len;
    if (pkt_len > 1500) return -1;
```

Then in the IPv4 block change these three fields:
```c
    ip->total_len  = tcp_htons_((uint16_t)(20 + 20 + opt_len + data_len));
    ip->ident      = 0;                       /* modern Linux w/ DF: IP-ID 0 */
    ip->flags_frag = IP_FLAGS_DF;             /* Don't Fragment (was 0) */
```
(`ttl = 64`, `tos = 0` unchanged.)

In the TCP block change `data_off` and `window`:
```c
    tcp->data_off  = (uint8_t)(((20 + opt_len) / 4) << 4);
    tcp->window    = tcp_htons_(LINUX_SYNACK_WINDOW);
```

Replace the old payload copy:
```c
    if (data && data_len > 0) {
        memcpy(frame + 14 + 20 + 20, data, data_len);
    }
```
with options-then-payload:
```c
    if (opt_len > 0) {
        memcpy(frame + 14 + 20 + 20, LINUX_SYNACK_OPTS, opt_len);
    }
    if (data && data_len > 0) {
        memcpy(frame + 14 + 20 + 20 + opt_len, data, data_len);
    }
```

Fix the checksum length (pseudo-header + segment) from `20 + data_len` to `20 + opt_len + data_len`:
```c
    uint16_t tcp_len_be = tcp_htons_((uint16_t)(20 + opt_len + data_len));
    memcpy(pseudo + 10, &tcp_len_be, 2);

    tcp->csum = tcp_csum(pseudo, sizeof(pseudo),
                         (const uint8_t *)tcp, 20 + opt_len + data_len);
```

`virtio_net_tx(frame, pkt_len)` and the retx cache are unchanged (`pkt_len` now includes `opt_len`).
The data-segment path (no SYN) is byte-identical except the three IP fields. NOTE: a SYN-ACK is
never retransmitted here (passive open leaves `snd_una == snd_nxt`, and `tcp_timer.c` only retx
when `snd_una < snd_nxt`), so no retx-options concern — do NOT claim SYN-ACK retx coverage.

- [ ] **Step 3: Fix `send_rst` — IP-field consistency AND the pre-existing checksum bug**

In `send_rst` (~272-294): the RST carries no options but its IP fields must match, and the pseudo
header has a latent bug — `pseudo[8]` (the zero byte before the protocol) is never set, so the RST
checksum is computed over a garbage byte (a real Linux never emits a bad checksum — itself a tell).

Change the IP fields:
```c
    ip->ident      = 0;                /* was tcp_htons_(0x1235) */
    ip->flags_frag = IP_FLAGS_DF;      /* add — was left 0 by memset */
```
And in the pseudo-header build (after `memcpy(pseudo + 4, &ip->dst, 4);`), add the missing zero:
```c
    pseudo[8] = 0;
    pseudo[9] = 6;
```
(Currently only `pseudo[9] = 6` is set; add `pseudo[8] = 0`.)

- [ ] **Step 4: Build** — `just build`. Expected: clean. Report any `data_off`/cast warning (the
`(uint8_t)` cast handles truncation) or other error.

- [ ] **Step 5: Commit**

```bash
git add src/sotnet/tcp.c
git commit -m "feat(tcpfp): Linux SYN-ACK TCP options + IP fingerprint (DF, IP-ID 0, window); fix RST csum

tcp_send_segment emits the real TS-off Linux option block (MSS,NOP,NOP,SACK_PERM,
NOP,WS=10) on SYN-flagged segments + DF/IP-ID 0/Linux window on all egress;
send_rst matches the IP presentation and gets a long-standing pseudo[8]=0 csum fix.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C2: Connectivity smoke + regression baseline (controller, NO commit)

**Files:** none. This is a SMOKE (a lenient peer completes a handshake even with subtly-wrong
bytes) — the byte-correct assertion is the C3 hard gate.

- [ ] **Step 0: Capture the v0.64.0 parent baseline (once)**

```bash
ps -C qemu-system-x86_64 --no-headers && { echo "QEMU RUNNING — BLOCKED"; exit 1; } || echo "no qemu"
git stash -u 2>/dev/null; git checkout v0.64.0-ja3s-mine2g 2>/dev/null || git checkout main
just build >/dev/null 2>&1
just run-honeypot 150 /tmp/tcpfp-parent.log >/dev/null 2>&1 || true
LC_ALL=C grep -aE "FAULT VMFault|Fatal|panic|PANIC|cap fault|unhandled|POWEROFF|INBOUND_ACCEPT|persona" /tmp/tcpfp-parent.log | sed 's/[0-9][0-9]*//g' | sort | uniq -c > /tmp/tcpfp-parent-markers.txt
git checkout tcpfp-fase2; git stash pop 2>/dev/null; just build >/dev/null 2>&1
echo "=== parent baseline markers ==="; cat /tmp/tcpfp-parent-markers.txt
echo "VMFault count:"; LC_ALL=C grep -ac "FAULT VMFault" /tmp/tcpfp-parent.log
```
(Records the parent's routine marker set + VMFault count to diff against.)

- [ ] **Step 1: Boot the swap + drive handshakes**

```bash
ps -C qemu-system-x86_64 --no-headers && { echo BLOCKED; exit 1; } || true
rm -f /tmp/honeypot.pcap
just run-honeypot-pcap 75 /tmp/tcpfp-c2.log >/dev/null 2>&1 &
sleep 30
printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 12 ncat --ssl -w8 localhost 18443 2>/dev/null | head -3 || echo "(443 empty)"
printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 12 ncat -w6 localhost 18080 2>/dev/null | head -3 || echo "(80 empty)"
wait
ls -l /tmp/honeypot.pcap
```
Expected: `:443` → `HTTP/1.1 200 OK` (TLS persona) and `:80` → an HTTP response — the new
SYN-ACK didn't break the handshake. `/tmp/honeypot.pcap` non-empty.

- [ ] **Step 2: Regression-delta vs the baseline**

```bash
echo "new panics:"; LC_ALL=C grep -aE "Fatal|panic|PANIC|cap fault|unhandled" /tmp/tcpfp-c2.log | grep -avE "FAULT VMFault" | head || echo none
echo "VMFault count (vs parent):"; LC_ALL=C grep -ac "FAULT VMFault" /tmp/tcpfp-c2.log
LC_ALL=C grep -aE "FAULT VMFault|Fatal|panic|PANIC|cap fault|unhandled|POWEROFF|INBOUND_ACCEPT|persona" /tmp/tcpfp-c2.log | sed 's/[0-9][0-9]*//g' | sort | uniq -c > /tmp/tcpfp-c2-markers.txt
echo "=== marker delta (parent vs swap) ==="; diff /tmp/tcpfp-parent-markers.txt /tmp/tcpfp-c2-markers.txt && echo "IDENTICAL marker set" || echo "(review the delta above)"
```
Expected: no new panic classes; VMFault count matches the parent; marker delta empty or only the
expected inbound/persona lines from the probes. Judge by delta, not exit-0.

No commit — C2 is the smoke gate for C1.

---

## Task C3: Fingerprint hard gate + document (controller, commits the doc)

**Files:** Modify `docs/superpowers/specs/2026-06-01-ja3s-fase2-synack-fingerprint-design.md`.

- [ ] **Step 1: Checksum sanity on the captured SYN-ACK**

`tcpfp.py` does not validate checksums; a csum-length off-by-one would parse fine but be wire-invalid.
```bash
tcpdump -vv -nr /tmp/honeypot.pcap 'tcp[13] & 0x12 == 0x12' 2>/dev/null | grep -iE "cksum|incorrect" | head
```
Expected: the SYN-ACK line shows `cksum 0x.... (correct)` — NO `incorrect`. If `incorrect`, the
C1 checksum-length math is wrong — fix before proceeding.

- [ ] **Step 2: Run the hard gate (sig_os + TTL/DF/IP-ID)**

```bash
echo "=== sotOs SYN-ACK ==="; python3 tools/tcpfp.py /tmp/honeypot.pcap
tools/tcpfp-compare.sh /tmp/honeypot.pcap 2>&1 | grep -vE "^(Resolved|Trying|Getting|Copying|Writing|fetch )"
echo "gate exit: ${PIPESTATUS[0]}"
```
Expected: the gate block prints `sig_os ... PASS`, `ttl PASS`, `df PASS`, `ip_id PASS`,
`RESULT: MATCH`, exit 0. `mss`/`window` are reported informational (sotOs 1460/64240 vs the
loopback ref's ≈65495 — path-dependent, NOT gated). If `sig_os`/`wscale`/layout mismatch, fix
`LINUX_SYNACK_OPTS` in C1 and re-gate.

- [ ] **Step 3: Record measured signatures + residual limits in the spec**

Edit the design doc "Expected result" section: insert the measured `sig_os`/`sig` for sotOs and the
Linux reference, the gate result, and note MSS/window are path-normalized (informational). Add/confirm
the **Residual limits** section: (a) we advertise Window-Scale but the RX path does not scale the
peer's window — harmless for ≤256B persona replies, but a deep stateful checker could notice; (b) the
ICMP echo-reply builder (`sotnet.c`) still uses the old IP-ID/no-DF presentation — out of scope, an
nmap IE-probe coherence gap; (c) QEMU SLIRP re-stamps the externally-observed IP fields — the
filter-dump taps the guest side, so the verification is of the true guest egress.

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/specs/2026-06-01-ja3s-fase2-synack-fingerprint-design.md
git commit -m "docs(tcpfp): record measured SYN-ACK sig_os match + residual limits

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Final review

Dispatch a final code reviewer over `git diff main...tcpfp-fase2`: the `tcp_send_segment`
length/offset/checksum arithmetic (off-by-one corrupts every SYN-ACK), `sizeof LINUX_SYNACK_OPTS`
multiple of 4, non-SYN/data path unchanged, `send_rst` IP fields + `pseudo[8]=0`, `tcpfp.py` no
scapy/tshark + `doff` guard, compare driver cleanup order + exit code.

## Closure (super-PR + tag — needs explicit operator go-ahead)

`tcpfp-fase2` → `release/v0.65.0-tcpfp-synack` off `origin/main` → `git checkout tcpfp-fase2 -- .`
→ squash → `gh pr create --base main` → `gh pr merge --squash --delete-branch` → tag
**`v0.65.0-tcpfp-synack`** → prune. Update memory: `project_ja3s_fase1.md` (Fase 2 done),
`project_v1_0_manifesto.md`, `MEMORY.md`. **Do not merge/tag without the operator's go-ahead.**

---

## Self-review (against the spec + adversarial fixes)

- SYN-ACK options, correct empirical layout (MSS,NOP,NOP,SACK_PERM,NOP,WS=10) → A1/C1. ✓ (B1 fix)
- TDD test asserts the REAL layout, not a guess; A2 confirms vs live Linux → A1/A2. ✓ (B2 fix)
- Harness on :80, in-netns loopback, sig_os gate w/ exit code → A2/B1. ✓ (B3/B4 fix)
- IP consistency (DF, IP-ID 0, window) on all egress + send_rst → C1. ✓
- `send_rst` `pseudo[8]=0` csum fix → C1 Step 3. ✓ (S1)
- Frame-buffer overflow guard → C1 Step 2. ✓ (S2)
- C2 = smoke + parent baseline Step 0; C3 = hard gate + tcpdump cksum check → C2/C3. ✓ (S3/S4)
- No `run-egress` in gates (pkill) → constraints. ✓
- Out of scope (TS clock, full nmap evasion, WS-RX-scaling, ICMP IP-ID) → noted, not implemented. ✓
- Names: `LINUX_SYNACK_OPTS`/`LINUX_SYNACK_WINDOW`/`IP_FLAGS_DF`/`opt_len`/`sig_os`/`TCPFP_SERVER_PORT`
  consistent across tasks; flag `0x12`=SYN+ACK; `data_off` high-nibble words per the struct. ✓
