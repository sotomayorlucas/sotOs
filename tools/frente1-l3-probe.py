#!/usr/bin/env python3
# Frente-1 · LIVE L3 TCP option-reflection sweep — zero-dependency (stdlib raw
# sockets, no scapy/hping3).  Sends crafted SYNs with controlled TCP options at the
# guest's REAL stack over the tap, parses the SYN-ACK, and asserts the Linux
# reflection rule across the full 2^3 (SACK/WS/TS) matrix + RST-to-closed behaviour.
#
# This is the LIVE counterpart to the host-unit matrix (`just test-sotnet-fp-unit`),
# which the design uses as the primary gate because SLIRP cannot deliver active
# probes — over a tap, the guest's own sotnet stack answers, so this exercises it
# for real.
#
# Needs root (raw sockets).  Driven by tools/frente1-l3-sweep.sh (brings up the tap +
# QEMU), or standalone against a running guest:
#   sudo SRC_IP=10.7.0.1 DST_IP=10.7.0.50 OPEN_PORT=22 python3 tools/frente1-l3-probe.py
#   python3 tools/frente1-l3-probe.py --selftest      # build/parse roundtrip, no root
import socket, struct, sys, time, os, random

SRC_IP      = os.environ.get("SRC_IP", "10.7.0.1")
DST_IP      = os.environ.get("DST_IP", "10.7.0.50")
OPEN_PORT   = int(os.environ.get("OPEN_PORT", "22"))
CLOSED_PORT = int(os.environ.get("CLOSED_PORT", "33333"))

SACK, WS, TS = 1, 2, 4
NAMES = {0: "bare(MSS)", SACK: "SACK", WS: "WS", TS: "TS",
         SACK | WS: "SACK+WS", SACK | TS: "SACK+TS", WS | TS: "WS+TS",
         SACK | WS | TS: "SACK+WS+TS"}


def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def build_opts(mask):
    """A real-client SYN option block for `mask` (MSS always present)."""
    o = b"\x02\x04\x05\xb4"                       # MSS 1460
    if mask & SACK:
        o += b"\x04\x02"                          # SACK permitted
    if mask & TS:
        o += b"\x08\x0a" + struct.pack("!II", 0xDEADBEEF, 0)   # TS val,ecr=0
    if mask & WS:
        o += b"\x03\x03\x07"                      # window scale shift 7
    while len(o) % 4:
        o += b"\x01"                              # NOP pad to 4-byte word
    return o


def parse_opts(opts):
    """Parse a TCP option block -> (set of {'MSS','SACK','TS','WS'}, ws_shift)."""
    have, ws, i = set(), None, 0
    while i < len(opts):
        k = opts[i]
        if k == 0:          # EOL
            break
        if k == 1:          # NOP
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if ln < 2 or i + ln > len(opts):
            break           # bounds: never read past the block
        if k == 2:
            have.add("MSS")
        elif k == 4:
            have.add("SACK")
        elif k == 8:
            have.add("TS")
        elif k == 3:
            have.add("WS")
            ws = opts[i + 2]
        i += ln
    return have, ws


def build_syn(sport, dport, opts):
    seq = random.randint(0, 0xffffffff)
    off = (5 + len(opts) // 4) << 4
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, off, 0x02, 65535, 0, 0) + opts
    ph = struct.pack("!4s4sBBH", socket.inet_aton(SRC_IP), socket.inet_aton(DST_IP),
                     0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", _csum(ph + tcp)) + tcp[18:]
    tot = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, random.randint(0, 0xffff),
                     0x4000, 64, 6, 0, socket.inet_aton(SRC_IP), socket.inet_aton(DST_IP))
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    return ip + tcp


def parse_reply(pkt, want_sport, want_dport):
    ihl = (pkt[0] & 0x0f) * 4
    if len(pkt) < ihl + 20:
        return None
    if socket.inet_ntoa(pkt[12:16]) != DST_IP:
        return None
    tcp = pkt[ihl:]
    sport, dport = struct.unpack("!HH", tcp[0:4])
    if sport != want_dport or dport != want_sport:
        return None
    flags = tcp[13]
    off = (tcp[12] >> 4) * 4
    have, ws = parse_opts(tcp[20:off])
    return {"flags": flags, "ttl": pkt[8], "have": have, "ws": ws}


def probe(mask, dport):
    sport = random.randint(20000, 60000)
    syn = build_syn(sport, dport, build_opts(mask))
    tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    tx.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    rx.settimeout(0.4)
    tx.sendto(syn, (DST_IP, 0))
    deadline, got, rst = time.time() + 3, None, False
    while time.time() < deadline:
        try:
            pkt, _ = rx.recvfrom(65535)
        except socket.timeout:
            continue
        r = parse_reply(pkt, sport, dport)
        if r is None:
            continue
        if r["flags"] & 0x04:          # RST
            rst = True
            break
        if (r["flags"] & 0x12) == 0x12:  # SYN|ACK
            got = r
            break
    tx.close()
    rx.close()
    return got, rst


def run():
    print("[l3-sweep] %s -> %s  open=%d closed=%d" % (SRC_IP, DST_IP, OPEN_PORT, CLOSED_PORT))
    print("=== option-reflection matrix (Linux reflects an option iff the SYN offered it) ===")
    fails = 0
    for mask in (0, SACK, WS, TS, SACK | WS, SACK | TS, WS | TS, SACK | WS | TS):
        got, rst = probe(mask, OPEN_PORT)
        if not got:
            print("  FAIL · %-11s · no SYN-ACK (rst=%s)" % (NAMES[mask], rst))
            fails += 1
            continue
        ok = (("SACK" in got["have"]) == bool(mask & SACK) and
              ("WS"   in got["have"]) == bool(mask & WS) and
              ("TS"   in got["have"]) == bool(mask & TS) and
              "MSS" in got["have"] and got["ttl"] == 64)
        fails += 0 if ok else 1
        print("  %s · %-11s · synack=%-22s ws=%s ttl=%d"
              % ("PASS" if ok else "FAIL", NAMES[mask],
                 "+".join(sorted(got["have"])), got["ws"], got["ttl"]))
    got, rst = probe(SACK | WS | TS, CLOSED_PORT)
    if rst and not got:
        print("  PASS · SYN->closed:%d · RST (correct)" % CLOSED_PORT)
    elif got:
        print("  FAIL · SYN->closed:%d · got SYN-ACK (unexpected listener?)" % CLOSED_PORT)
        fails += 1
    else:
        print("  WARN · SYN->closed:%d · no reply (silent-drop; acceptable)" % CLOSED_PORT)
    print("FRENTE1 L3 SWEEP: " + ("PASS" if fails == 0 else "FAIL (%d)" % fails))
    return fails


def selftest():
    """No-root build/parse roundtrip: build_opts(mask) must parse back to mask."""
    fails = 0
    for mask in range(8):
        have, ws = parse_opts(build_opts(mask))
        exp = {"MSS"}
        if mask & SACK: exp.add("SACK")
        if mask & WS:   exp.add("WS")
        if mask & TS:   exp.add("TS")
        ok = (have == exp) and ((ws == 7) == bool(mask & WS))
        fails += 0 if ok else 1
        print("  %s · mask=%d build->parse=%s ws=%s"
              % ("OK" if ok else "FAIL", mask, "+".join(sorted(have)), ws))
    # bounds: a truncated option must not throw / over-read
    parse_opts(b"\x02\x04\x05\xb4\x08\x0a\x11")
    print("SELFTEST: " + ("OK" if fails == 0 else "FAIL (%d)" % fails))
    return fails


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(1 if selftest() else 0)
    if os.geteuid() != 0:
        print("needs root (raw sockets) — run via: sudo bash tools/frente1-l3-sweep.sh")
        sys.exit(2)
    sys.exit(1 if run() else 0)
