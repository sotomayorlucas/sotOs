#!/usr/bin/env python3
"""daVE · las funciones de RUTA del ntdll nativo contra las TABLAS de `path.c` de la suite de Wine, en el host y en un segundo.

Las tablas se leen de external/wine-tests/dlls/ntdll/tests/path.c (sin copiarlas: tools/dave_wine_tables.py), el codigo es ntdll_native.c compilado para el host, y el directorio actual es `C:\\windows\\`
como en la prueba.  Cada fila que no coincide es UN hallazgo del oraculo, igual que en la VM; el numero de aca y el de la VM tienen que coincidir salvo lo que la VM agrega (archivos que existen).

Usage:  tools/dave-path-oracle.py [--max N] [--verbose]       sale 1 si hay mas hallazgos que --max (por omision 0: el ratchet)
"""
import argparse, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import dave_wine_tables as W

SRC = os.path.join(ROOT, "external/wine-tests/dlls/ntdll/tests/path.c")
EXE = "/tmp/dave_path_driver"


def build():
    subprocess.run(["cc", "-std=gnu11", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", os.path.join(ROOT, "dave/nt/native/ntdll_native.c"), "-o", "/tmp/ntdll_native_host.o"], check=True)
    subprocess.run(["cc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-fno-builtin", "-o", EXE, os.path.join(ROOT, "src/test/dave_path_driver/dave_path_driver.c"), "/tmp/ntdll_native_host.o"], check=True)


def hx(s):
    return "-" if s is None else "".join("%04x" % ord(c) for c in s + "\0")[:-4] if s == "" else "".join("%04x" % ord(c) for c in s + "\0")


def unhx(h):
    if h == "-":
        return ""
    return "".join(chr(int(h[i:i + 4], 16)) for i in range(0, len(h), 4))


class Driver:
    def __init__(self):
        self.p = subprocess.Popen([EXE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def ask(self, line):
        self.p.stdin.write(line + "\n"); self.p.stdin.flush()
        return self.p.stdout.readline().rstrip("\n").split(" ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    build()
    src = W.load(SRC)
    d = Driver()
    bad = []
    total = 0

    def fail(group, what):
        bad.append((group, what))
        if a.verbose:
            print(f"HALLAZGO · {group} · {what}")

    # ── RtlDetermineDosPathNameType_U ──
    for row in W.table_after(src, "test_RtlDetermineDosPathNameType_U", r"tests\[\]\s*="):
        if row[0] is None: continue
        path, want = row[0], row[1]
        total += 1
        got = int(d.ask("T " + hx(path))[1])
        if got != want: fail("DetermineDosPathNameType", f"{path!r}: {got}/{want}")

    # ── RtlIsDosDeviceName_U · MAKELONG(len, pos) ──
    for row in W.table_after(src, "test_RtlIsDosDeviceName_U", r"tests\[\]\s*="):
        if row[0] is None: continue
        path, pos, ln = row[0], row[1], row[2]
        broken_ok = len(row) > 3 and row[3] is True
        total += 1
        got = int(d.ask("V " + hx(path))[1])
        want = (pos << 16) | ln
        if got != want and not (broken_ok and got == 0): fail("IsDosDeviceName", f"{path[:30]!r}: ({got >> 16},{got & 0xffff})/({pos},{ln})")

    # ── RtlIsNameLegalDOS8Dot3 ──
    for row in W.table_after(src, "test_RtlIsNameLegalDOS8Dot3", r"tests\[\]\s*="):
        if row[0] is None: continue
        path, res, spaces = row[0], int(bool(row[1])), int(row[2])
        total += 1
        r = d.ask("E " + path)
        got_res, got_sp, got_oem = int(r[1]), int(r[2]), " ".join(r[3:])
        if got_res != res: fail("IsNameLegalDOS8Dot3", f"{path!r}: resultado {got_res}/{res}")
        if got_sp != spaces: fail("IsNameLegalDOS8Dot3", f"{path!r}: spaces {got_sp}/{spaces}")
        if len(path) <= 12 and got_oem != path.upper(): fail("IsNameLegalDOS8Dot3", f"{path!r}: oem {got_oem!r}/{path.upper()!r}")

    # ── RtlGetFullPathName_U ──
    for row in W.table_after(src, "test_RtlGetFullPathName_U", r"tests\[\]\s*="):
        if not row or row[0] is None or row[0] == 0: continue
        path, rname, rfile = row[0], row[1], row[2]
        alt_rname = row[3] if len(row) > 3 else None
        alt_rfile = row[4] if len(row) > 4 else None
        total += 1
        r = d.ask("F " + hx(path))
        ret, name, fp = int(r[1]), unhx(r[2]), int(r[3])
        names = {rname} | ({alt_rname} if alt_rname else set())
        if not (name in names and (ret == len(rname) * 2 or (alt_rname and ret == len(alt_rname) * 2))):
            fail("GetFullPathName_U", f"{path!r}: {name!r}/{rname!r} (ret {ret})")
            continue
        got_file = None if fp < 0 else name[fp:]
        files = {rfile, alt_rfile}
        if got_file is None:
            if rfile is not None and not (alt_rfile is None and False): fail("GetFullPathName_U", f"{path!r}: sin file_part, esperaba {rfile!r}")
        elif got_file not in files:
            fail("GetFullPathName_U", f"{path!r}: file_part {got_file!r}/{rfile!r}")

    # ── RtlDosPathNameToNtPathName_U ──
    for p in (None, "", " ", "C:\\nonexistent\\nul"):
        total += 1
        r = d.ask("N " + hx(p))
        if int(r[1]) != 0: fail("DosPathNameToNtPathName_U", f"error path {p!r}: devolvio {r[1]}")
        total += 1
        st = int(d.ask("S " + hx(p))[1], 16)
        if st != 0xC0000033: fail("DosPathNameToNtPathName_U", f"error path {p!r}: status {st:08x} (esperado c0000033)")
    for row in W.table_after(src, "test_RtlDosPathNameToNtPathName_U", r"tests\[\]\s*=\s*"):
        if len(row) < 3: continue
        dos, nt, off = row[0], row[1], row[2]
        alt = row[3] if len(row) > 3 else None
        may_fail = len(row) > 4 and row[4] is True
        total += 1
        r = d.ask("N " + hx(dos))
        ok, name, fp = int(r[1]), unhx(r[2]), int(r[3])
        if not ok:
            if not may_fail: fail("DosPathNameToNtPathName_U", f"{dos!r}: devolvio FALSE")
            continue
        if name != nt and name != alt:
            fail("DosPathNameToNtPathName_U", f"{dos!r}: {name!r}/{nt!r}")
        elif name == nt:
            if off > 0 and fp != off: fail("DosPathNameToNtPathName_U", f"{dos!r}: file_part {fp}/{off}")
            if off <= 0 and fp != -1: fail("DosPathNameToNtPathName_U", f"{dos!r}: esperaba file_part NULL, got {fp}")

    by = {}
    for g, _ in bad:
        by[g] = by.get(g, 0) + 1
    print(f"dave-path-oracle · {total} casos · {len(bad)} hallazgos · {dict(sorted(by.items()))}")
    if bad and not a.verbose:
        print("(--verbose para el detalle)")
    return 1 if len(bad) > a.max else 0


if __name__ == "__main__":
    sys.exit(main())
