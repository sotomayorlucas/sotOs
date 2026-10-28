#!/usr/bin/env python3
"""H5 · la regla de rafagas de sotGuard (src/sotguard) en el host, con sus mutantes.

Mismo esquema que tests/host/sotos: cada propiedad de burst_test.c tiene que
valer en el codigo real y caerse en el mutante que la rompe.
"""
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

CASES = ["slow", "burst", "replay", "noclock", "lap"]
# mutante -> el caso que tiene que fallar con el
MUTANTS = {
    "MUT_PRODUCER_TS": "slow",   # el bus no sella: queda el contador del productor
    "MUT_NO_WINDOW": "slow",     # el motor cuenta escrituras sin mirar el reloj
    "MUT_NO_CURSOR": "replay",   # el pump relee la cola: no termina nunca o reevalua
}


def build(out, defines=()):
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(cc + ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                         "-I" + str(ROOT / "include")]
                   + ["-D" + d for d in defines]
                   + [str(HERE / "burst_test.c"), str(ROOT / "src/sotguard/event_bus.c"),
                      str(ROOT / "src/sotguard/policy_engine.c"), "-o", str(out)], check=True)


def holds(binary, case):
    """Un caso que no termina en 10 s no vale (un pump sin cursor drena para siempre)."""
    try:
        r = subprocess.run([str(binary), case], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        return False, "no termina en 10 s"
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def main():
    bad = 0
    with tempfile.TemporaryDirectory(prefix="sotguard-burst-") as tmp:
        real = Path(tmp) / "real"
        build(real)
        for case in CASES:
            ok, out = holds(real, case)
            print("%s · %-7s · %s" % ("PASS" if ok else "FAIL", case,
                                      "vale en el codigo real" if ok else out))
            bad += not ok
        for mut, case in MUTANTS.items():
            b = Path(tmp) / mut
            build(b, [mut])
            ok, out = holds(b, case)
            print("%s · %-7s · mutante %s %s" % ("PASS" if not ok else "FAIL", case, mut,
                                                 "atrapado (%s)" % out.splitlines()[0].split(" · ")[-1]
                                                 if not ok else "NO atrapado"))
            bad += ok
    print("=== SOTGUARD-BURST: %s ===" % ("PASS" if not bad else "FAIL"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
