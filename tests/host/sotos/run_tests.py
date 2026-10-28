#!/usr/bin/env python3
"""H4 · src/sotos/arc4random.c en el host, con sus mutantes.

Cada propiedad (ver arc4random_test.c) tiene que valer en el codigo real y
caerse en el mutante que la rompe: un test que no atrapa su mutante no prueba
nada.  Compila con ASan/UBSan, como tests/host/orch.
"""
import os
import shlex
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

CASES = ["guard", "fke", "reseed", "repro"]
# mutante -> el caso que tiene que fallar con el
MUTANTS = {"MUT_NO_INIT_GUARD": "guard", "MUT_NO_FKE": "fke", "MUT_NO_RESEED": "reseed"}


def build(out, defines=()):
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(cc + ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                         "-Wno-unused-function",
                         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                         "-I" + str(ROOT / "include"), "-I" + str(ROOT / "src/sotos")]
                   + ["-D" + d for d in defines]
                   + [str(HERE / "arc4random_test.c"), str(ROOT / "src/sotos/chacha.c"),
                      "-o", str(out)], check=True)


def holds(binary, case):
    """True si la propiedad vale.  En `guard` valer es morir por la trampa."""
    r = subprocess.run([str(binary), case], capture_output=True, text=True, timeout=60)
    if case == "guard":
        return r.returncode in (-signal.SIGILL, -signal.SIGTRAP)
    return r.returncode == 0


def main():
    bad = 0
    with tempfile.TemporaryDirectory(prefix="sotos-arc4-") as tmp:
        real = Path(tmp) / "real"
        build(real)
        for case in CASES:
            ok = holds(real, case)
            print("%s · %-6s · %s" % ("PASS" if ok else "FAIL", case,
                                      "vale en el codigo real" if ok else "NO vale en el codigo real"))
            bad += not ok
        for mut, case in MUTANTS.items():
            b = Path(tmp) / mut
            build(b, [mut])
            caught = not holds(b, case)
            print("%s · %-6s · mutante %s %s" % ("PASS" if caught else "FAIL", case, mut,
                                                 "atrapado" if caught else "NO atrapado"))
            bad += not caught
    print("=== ARC4RANDOM: %s ===" % ("PASS" if not bad else "FAIL"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
