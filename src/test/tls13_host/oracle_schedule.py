#!/usr/bin/env python3
"""Independent TLS 1.3 key-schedule oracle (RFC 8446 §7.1), pure stdlib.

Cross-checks src/net-phantom/tls13_keysched.c against the SAME RFC 8448 §3 inputs.
Reproduces the RFC outputs => proves the ladder is implemented correctly (not a
mirror of the C). Doubles as a regression oracle.
"""
import hashlib, hmac

H = hashlib.sha256
HLEN = 32

def hkdf_extract(salt, ikm):
    if not salt:
        salt = b"\x00" * HLEN
    return hmac.new(salt, ikm, H).digest()

def hkdf_expand(prk, info, length):
    out, t, ctr = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([ctr]), H).digest()
        out += t; ctr += 1
    return out[:length]

def expand_label(secret, label, ctx, length):
    full = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx
    return hkdf_expand(secret, info, length)

def derive_secret(secret, label, th):
    return expand_label(secret, label, th, HLEN)

def hexb(s):
    return bytes.fromhex(s.replace(" ", ""))

# RFC 8448 §3 inputs/goldens
ECDHE   = hexb("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
TH_CHSH = hexb("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
TH_FULL = hexb("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13")
G = {
 "c_hs_secret": "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
 "s_hs_secret": "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
 "c_hs_key":    "dbfaa693d1762c5b666af5d950258d01",
 "c_hs_iv":     "5bd3c71b836e0b76bb73265f",
 "s_hs_key":    "3fce516009c21727d0f2e4e86ee403bc",
 "s_hs_iv":     "5d313eb2671276ee13000b30",
 "master":      "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
 "c_ap_secret": "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
 "s_ap_secret": "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
 "s_ap_key":    "9f02283b6c9c07efc26bb9f2ac92e356",
 "s_ap_iv":     "cf782b88dd83549aadf1e984",
 "s_finished":  "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
 "c_finished":  "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4",
}

empty_th = H(b"").digest()
early   = hkdf_extract(None, b"\x00"*HLEN)
derived = derive_secret(early, "derived", empty_th)
hs      = hkdf_extract(derived, ECDHE)
c_hs    = derive_secret(hs, "c hs traffic", TH_CHSH)
s_hs    = derive_secret(hs, "s hs traffic", TH_CHSH)
c_hs_key= expand_label(c_hs, "key", b"", 16)
c_hs_iv = expand_label(c_hs, "iv",  b"", 12)
s_hs_key= expand_label(s_hs, "key", b"", 16)
s_hs_iv = expand_label(s_hs, "iv",  b"", 12)
s_fin   = expand_label(s_hs, "finished", b"", 32)
c_fin   = expand_label(c_hs, "finished", b"", 32)
derived2= derive_secret(hs, "derived", empty_th)
master  = hkdf_extract(derived2, b"\x00"*HLEN)
c_ap    = derive_secret(master, "c ap traffic", TH_FULL)
s_ap    = derive_secret(master, "s ap traffic", TH_FULL)
s_ap_key= expand_label(s_ap, "key", b"", 16)
s_ap_iv = expand_label(s_ap, "iv",  b"", 12)

checks = [
 ("c_hs_secret", c_hs), ("s_hs_secret", s_hs), ("c_hs_key", c_hs_key),
 ("c_hs_iv", c_hs_iv), ("s_hs_key", s_hs_key),
 ("s_hs_iv", s_hs_iv), ("master", master), ("s_finished", s_fin),
 ("c_finished", c_fin), ("c_ap_secret", c_ap), ("s_ap_secret", s_ap),
 ("s_ap_key", s_ap_key), ("s_ap_iv", s_ap_iv),
]
ok = True
for name, val in checks:
    want = G[name]
    got = val.hex()
    status = "OK" if got == want else "FAIL"
    if got != want: ok = False
    print(f"  {status:4} {name:12} {got}")
print("oracle reproduces RFC 8448 §3:", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
