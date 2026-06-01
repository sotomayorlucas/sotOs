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
