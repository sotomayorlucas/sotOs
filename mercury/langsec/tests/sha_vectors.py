#!/usr/bin/env python3
"""Vectores para tests/sha_driver.rs: "<hex mensaje> <hex digest>" por linea, digest de hashlib (OpenSSL).
Trae los vectores de un y dos bloques del apendice de FIPS 180-4 ("abc" y el de 448 bits), el mensaje vacio,
y un mensaje determinista de cada largo de 0 a 300 bytes (todos los bordes de relleno: 55, 56, 63, 64, 119,
120, 128...), mas 1000, 4096 y 13376 bytes (el contenedor CVM1 mas grande posible).
No son los archivos de NIST CAVP: desde este entorno no se pudieron bajar. Con --check, compara ademas
hashlib con el programa sha256sum en los largos de borde, para no depender de una sola referencia."""
import hashlib, subprocess, sys

FIPS = [(b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]


def msg(n):
    return bytes((i * 31 + n * 7 + 3) & 0xFF for i in range(n))


def main():
    for m, d in FIPS:
        assert hashlib.sha256(m).hexdigest() == d
        print(m.hex() or "-", d)
    for n in list(range(301)) + [1000, 4096, 13376]:
        print(msg(n).hex() or "-", hashlib.sha256(msg(n)).hexdigest())
    if "--check" in sys.argv:
        for n in (0, 55, 56, 63, 64, 119, 120, 128, 4096):
            o = subprocess.run(["sha256sum"], input=msg(n), capture_output=True).stdout.split()[0].decode()
            assert o == hashlib.sha256(msg(n)).hexdigest(), n
        print("hashlib y sha256sum coinciden en 9 largos", file=sys.stderr)


main()
