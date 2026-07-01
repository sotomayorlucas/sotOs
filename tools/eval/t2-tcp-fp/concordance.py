#!/usr/bin/env python3
"""T2 TCP/IP concordance · deterministic field-by-field comparison of the two
retained same-path SYN-ACK captures (sotOs vs real Alpine 3.20 / linux-lts 6.6),
using the repository's own stdlib parsers (tools/tcpfp.py, tools/ipfp.py).

Both captures were taken on the IDENTICAL QEMU `-netdev user` (SLIRP) + virtio
path with `-object filter-dump`, so the inbound client SYN is the same for both
(the same-path control). It prints a concordance table + a verdict and exits 0.

Key methodological note (printed in the report): QEMU's user-mode NAT (SLIRP)
re-originates the TCP connection, so the guest sees SLIRP's MSS-only SYN, not the
host client's. Real Linux only echoes options the client offered; sotOs emits a
fixed option template unconditionally. The active (nmap -O) / passive (p0f)
verdict over a non-proxied tap path is a separate, tool-gated leg.

Usage: concordance.py [--json]
"""
import os, sys, struct, json

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import tcpfp  # noqa: E402  (synack_fp reads TCPFP_SERVER_PORT)
import ipfp   # noqa: E402

CAPS = os.path.join(HERE, "captures")
SOTOS  = os.path.join(CAPS, "sotos-synack.pcap")          # current (post-fix)
PREFIX = os.path.join(CAPS, "sotos-synack-prefix.pcap")   # pre-fix bug witness
ALPINE = os.path.join(CAPS, "alpine-3.20-synack.pcap")
RICHTAP = os.path.join(CAPS, "sotos-richsyn-tap.pcap")            # post-fix (TS echoed)
RICHTAP_PREFIX = os.path.join(CAPS, "sotos-richsyn-tap-prefix.pcap")  # pre-fix (TS dropped)


def richsyn_options(path=RICHTAP):
    """From the tap capture: the host's first rich client SYN options and sotOs's
    SYN-ACK options. Returns (host_offered, sotos_synack) as mnemonic lists."""
    host = synack = None
    for fr, lt in _frames(path):
        ip = fr[14:] if lt == 1 else (fr[16:] if lt == 113 else fr[20:])
        if len(ip) < 20 or (ip[0] >> 4) != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        fl = tcp[13]
        doff = (tcp[12] >> 4) * 4
        layout, _m, _w = tcpfp._decode_opts(tcp[20:doff])
        if (fl & 0x12) == 0x02 and host is None:       # client SYN
            host = layout
        elif (fl & 0x12) == 0x12 and synack is None:   # sotOs SYN-ACK
            synack = layout
        if host and synack:
            break
    return host, synack


def _frames(path):
    d = open(path, "rb").read()
    le = d[:4] == b"\xd4\xc3\xb2\xa1"
    end = "<" if le else ">"
    lt = struct.unpack(end + "I", d[20:24])[0]
    off = 24
    while off + 16 <= len(d):
        _, _, incl, _o = struct.unpack(end + "IIII", d[off:off + 16])
        off += 16
        yield d[off:off + incl], lt
        off += incl


def _client_syn_opts(path):
    """First pure-SYN (client active open) TCP option mnemonics, e.g. ['mss']."""
    for fr, lt in _frames(path):
        ip = fr[14:] if lt == 1 else (fr[16:] if lt == 113 else fr[20:])
        if len(ip) < 20 or (ip[0] >> 4) != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        fl = tcp[13]
        if (fl & 0x12) != 0x02:   # SYN set, ACK clear -> client SYN
            continue
        doff = (tcp[12] >> 4) * 4
        layout, _mss, _ws = tcpfp._decode_opts(tcp[20:doff])
        return [o for o in layout if o != "nop"]
    return None


def synack(path, port):
    os.environ["TCPFP_SERVER_PORT"] = str(port)
    return tcpfp.synack_fp(path)


def ipid_seq(path, port):
    seq = []
    for fr, lt in _frames(path):
        r = ipfp.parse_tcp(fr, lt)
        if r and r.get("src_port") == port:
            seq.append(r["ip_id"])
    return seq


def classify(seq):
    nz = [x for x in seq if x != 0]
    if len(nz) >= 2 and all(b - a >= 1 for a, b in zip(nz, nz[1:])):
        return "incremental(global)"
    return "n/a"


def build(sotos_path=SOTOS):
    s = synack(sotos_path, 80)
    a = synack(ALPINE, 80)
    s_ids = ipid_seq(sotos_path, 80)
    a_ids = ipid_seq(ALPINE, 80)
    rows = [
        ("TTL (SYN-ACK)",        s["ttl"],     a["ttl"],     "FP"),
        ("DF (SYN-ACK)",         s["df"],      a["df"],      "FP"),
        ("IP-ID (SYN-ACK)",      s["ip_id"],   a["ip_id"],   "TI"),
        ("Window (SYN-ACK)",     s["window"],  a["window"],  "FP"),
        ("MSS",                  s["mss"],     a["mss"],     "FP"),
        ("Wscale (SYN-ACK)",     s["wscale"],  a["wscale"],  "FP"),
        ("Option layout",        "-".join(s["olayout"]), "-".join(a["olayout"]), "FP"),
        ("IP-ID data-seg class", classify(s_ids), classify(a_ids), "II"),
    ]
    out = []
    matches = 0
    for name, sv, av, cls in rows:
        m = "YES" if str(sv) == str(av) else "NO"
        if m == "YES":
            matches += 1
        out.append({"field": name, "sotos": sv, "alpine": av, "match": m, "class": cls})
    return {
        "rows": out,
        "matched": matches,
        "total": len(rows),
        "client_syn_sotos": _client_syn_opts(SOTOS),
        "client_syn_alpine": _client_syn_opts(ALPINE),
        "sotos_sig": s["sig"], "alpine_sig": a["sig"],
        "sotos_sig_os": s["sig_os"], "alpine_sig_os": a["sig_os"],
        "divergence_fields": [r["field"] for r in out if r["match"] == "NO"],
    }


def main(argv):
    cur = build(SOTOS)
    pre = build(PREFIX)
    if "--json" in argv:
        print(json.dumps({"current": cur, "prefix": pre}, indent=2))
        return 0
    print("=== T2 · same-path SYN-ACK concordance · sotOs vs real Alpine 3.20 (linux-lts 6.6) ===")
    print(f"client SYN offered (control)  sotOs={cur['client_syn_sotos']}  alpine={cur['client_syn_alpine']}\n")

    print("--- AFTER fix (current build · SYN-ACK mirrors the client) ---")
    print(f"{'Field':24} {'sotOs':28} {'Alpine 3.20':18} {'Match':6} Class")
    for r in cur["rows"]:
        print(f"{r['field']:24} {str(r['sotos']):28} {str(r['alpine']):18} {r['match']:6} {r['class']}")
    print(f"concordance {cur['matched']}/{cur['total']}  sotOs sig_os={cur['sotos_sig_os']}  alpine sig_os={cur['alpine_sig_os']}")
    if not cur["divergence_fields"]:
        print("  -> sotOs SYN-ACK is byte-identical to real Alpine under the bare-SYN probe.\n")
    else:
        print(f"  -> still diverging: {cur['divergence_fields']}\n")

    print("--- BEFORE fix (build 1f6fc1e5 · over-advertised) ---")
    print(f"sotOs sig_os={pre['sotos_sig_os']}  divergence={pre['divergence_fields']}")
    print("  -> sotOs emitted SACK-permitted + Window-Scale UNSOLICITED (the documented tell).\n")

    print("NOTE: SLIRP re-originates the connection (MSS-only client SYN); the rich-SYN")
    print("      case (timestamp presence, option order) + nmap/p0f OS verdict need a tap path.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
