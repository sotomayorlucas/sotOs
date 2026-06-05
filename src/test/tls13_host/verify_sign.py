#!/usr/bin/env python3
# verify_sign.py — INDEPENDENT RSA-PSS-SHA256 (sLen=32) verify of the C signer's
# CertificateVerify signature. Reads "N", "E", "CONTENT", "SIG" hex lines from
# stdin. The authority: if cryptography rejects, the C EMSA-PSS encoding is wrong.
import sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

vals = {}
for line in sys.stdin:
    parts = line.split()
    if len(parts) == 2 and parts[0] in ("N", "E", "CONTENT", "SIG", "SIGBAD"):
        vals[parts[0]] = bytes.fromhex(parts[1])

for k in ("N", "E", "CONTENT", "SIG", "SIGBAD"):
    if k not in vals:
        print("MISSING %s" % k); sys.exit(1)

N = int.from_bytes(vals["N"], "big")
E = int.from_bytes(vals["E"], "big")
pub = rsa.RSAPublicNumbers(E, N).public_key()

try:
    pub.verify(vals["SIG"], vals["CONTENT"],
               padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
               hashes.SHA256())
except InvalidSignature:
    print("PSS VERIFY REJECTED"); sys.exit(1)

print("PSS VERIFY OK")

# Tamper-rejection check: the SIGBAD (last byte XOR 0xff) MUST be rejected.
try:
    pub.verify(vals["SIGBAD"], vals["CONTENT"],
               padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
               hashes.SHA256())
    print("TAMPER NOT REJECTED"); sys.exit(1)
except InvalidSignature:
    print("PSS TAMPER REJECTED OK")
