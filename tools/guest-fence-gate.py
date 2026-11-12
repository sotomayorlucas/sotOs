#!/usr/bin/env python3
"""guest-fence · al salir de un invitado, lo que entreno en el predictor de saltos no llega al que corre despues (K5).

  tools/guest-fence-gate.py [--cost]

K5 de docs/hardening.md (solo sotKernel).  Cada syscall del atacante es un cruce invitado -> orch (otro espacio de
direcciones).  La politica: IBPB (si la CPU lo tiene) y relleno de RSB en cada cambio de espacio que deja a un invitado,
y eIBRS prendido en cada CPU que lo ofrece (el kernel queda a salvo del entrenamiento desde ring 3).  El gate:

  1. la sesion del atacante corre src/test/spcost (getpid en bucle);
  2. el serial tiene que decir «spec: first switch away from a guest fenced» con IBPB emitido si la CPU lo ofrece;
  3. ningun fallo del host.

Con --cost arranca una segunda vez con `ibpb=0` en la linea de comandos del kernel y compara ticks por syscall: el
costo de la politica, medido (no es parte del PASS).  Mutante: kernel con -DMUT_NO_GUEST_FENCE (FAIL: no aparece la linea).
"""
import argparse
import functools
import http.server
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
os.environ.setdefault("SOTOS_DEMO_EGRESS", "on")
from demo import script as S  # noqa: E402
from demo.stage import Stage  # noqa: E402

PROBE_DIR = ROOT / "src" / "test" / "spcost"
PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
FENCE = re.compile(rb"spec: first switch away from a guest fenced \(IBPB ([^,]+), RSB stuffed, eIBRS ([^)]+)\)")
VM_MIB, MARGIN_MIB = 4096, 1536


def meminfo_mib(key):
    for line in open("/proc/meminfo"):
        if line.startswith(key + ":"):
            return int(line.split()[1]) // 1024
    return 0


def run(port, label, extra):
    os.environ["SOTOS_DEMO_QEMU_EXTRA"] = extra
    work = Path("/tmp/sotfence-%s-%d" % (label, time.time()))
    st = Stage(ROOT, work, display="none")
    st.start()
    try:
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return None, b"", "no arranco"
        st.ensure_view("attacker", S.VIEW_MARKERS["attacker"])
        r = st.wait(S.BOOT_READY, 5)
        if r is None or st.wait(PROMPT, 60, start=r) is None:
            return None, b"", "sin prompt del atacante"
        b = st.offset()
        st.type_line("wget -q -O /tmp/sp http://10.0.2.2:%d/spcost.bin && chmod +x /tmp/sp; echo BAJADO-$?" % port)
        if st.wait(r"BAJADO-0", 120, start=b) is None:
            return None, b"", "la sonda no se pudo bajar"
        vals = []
        for _ in range(3):
            b = st.offset()
            st.type_line("/tmp/sp")
            if st.wait(r"\[spcost\][^\r\n]*DONE", 120, start=b) is None:
                return None, st.serial_bytes(), "spcost no termino"
            m = re.search(rb"ticks/call=(\d+)", st.serial_bytes()[b:])
            vals.append(int(m.group(1)))
        return min(vals), st.serial_bytes(), None
    finally:
        st.stop()
        subprocess.run(["rm", "-rf", str(work)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cost", action="store_true")
    args = ap.parse_args()
    if meminfo_mib("MemAvailable") < VM_MIB + MARGIN_MIB:
        print("SKIP · no hay memoria para la VM")
        return 0
    subprocess.run(["make", "-s", "-f", "Makefile.fixture"], cwd=PROBE_DIR, check=True)
    h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(PROBE_DIR))
    h.log_message = lambda *a, **k: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    fails = []
    try:
        cost, data, err = run(srv.server_address[1], "on", "")
        if err:
            print("FAIL · " + err)
            return 2
        m = FENCE.search(data)
        cpu_ibpb = b"ibpb" in open("/proc/cpuinfo", "rb").read()
        print("info · %d ticks por getpid · %s" % (cost, m.group(0).decode() if m else "(sin linea spec)"))
        if not m:
            fails.append("ningun cambio de espacio desde un invitado fue cercado")
        elif cpu_ibpb and m.group(1) != b"issued":
            fails.append("la CPU tiene IBPB y el kernel no lo emitio")
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
        if host:
            fails.append("fallo del host: %s" % host)
        if args.cost:
            off, data0, err = run(srv.server_address[1], "off", "-append ibpb=0")
            if err:
                print("info · la corrida con ibpb=0 fallo: %s" % err)
            else:
                print("info · costo de la politica: %d ticks con la cerca, %d sin (%+.1f%%)%s"
                      % (cost, off, 100.0 * (cost - off) / off,
                         "" if not FENCE.search(data0) else " · OJO: con ibpb=0 igual cerco"))
        for f in fails:
            print("FAIL · " + f)
        if not fails:
            print("PASS · salir de un invitado cerca el predictor de saltos (IBPB + RSB), eIBRS donde hay")
        print("=== GUEST-FENCE: %s ===" % ("PASS" if not fails else "FAIL"))
        return 0 if not fails else 1
    finally:
        srv.shutdown()


if __name__ == "__main__":
    sys.exit(main())
