#!/usr/bin/env python3
"""sotguard-burst · la regla de rafagas de sotGuard mide tiempo, desde la sesion del atacante.

  tools/sotguard-burst-gate.py [--res WxH]

Punto H5 de docs/hardening.md.  src/test/sgburst escribe a un archivo (fd >= 3,
lo que src/lucas/anomaly.c cuenta) desde la shell del atacante:

  1. `sgburst fast 40`: 40 write() seguidos.  Tiene que salir UN veredicto
     `[sotguard] verdict: rule=2 ... burst-writes` por ventana de 100 ms, si la
     rafaga cupo en la ventana: el gate lo calcula con los ticks que mide la
     sonda y el TSC que imprime orch;
  2. `sgburst slow 20 50`: 20 write() separados 50 ms, ritmo humano.  Ningun
     veredicto: antes del arreglo los productores sellaban con un contador, asi
     que once escrituras en toda la vida de un proceso ya eran una rafaga;
  3. ningun fallo del host, y la shell contesta al final.

Mutantes: el codigo de antes (el pump no corria durante la sesion: FAIL en 1)
y -DMUT_PRODUCER_TS en src/sotguard/event_bus.c (FAIL en 2).
Como ksurface, la sonda no va en la imagen: la sesion la baja por la red.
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
os.environ.setdefault("SOTOS_DEMO_EGRESS", "on")   # la sesion baja la sonda por la red
from demo import script as S  # noqa: E402
from demo.stage import Stage  # noqa: E402

PROBE_DIR = ROOT / "src" / "test" / "sgburst"
ATTACKER_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
VERDICT = rb"\[sotguard\] verdict: rule=2 pid=(\d+) target_tier=\d+ burst-writes"
VM_MIB = 4096
MARGIN_MIB = 1536
FAST_N = 40
SLOW_N, SLOW_MS = 20, 50
WINDOW_MS = 100          # SG_BURST_WINDOW_MS en src/sotguard/policy_engine.c


def meminfo_mib(key):
    for line in open("/proc/meminfo"):
        if line.startswith(key + ":"):
            return int(line.split()[1]) // 1024
    return 0


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--res", default="1280x800")
    args = ap.parse_args()

    avail = meminfo_mib("MemAvailable")
    if avail < VM_MIB + MARGIN_MIB:
        print("SKIP · hacen falta %d MiB libres y hay %d" % (VM_MIB + MARGIN_MIB, avail))
        return 0
    subprocess.run(["make", "-s", "-f", "Makefile.fixture"], cwd=PROBE_DIR, check=True)
    httpd = serve(PROBE_DIR)
    port = httpd.server_address[1]
    work = Path("/tmp/sotsgburst-%d" % int(time.time()))
    stage = Stage(ROOT, work, display="none", res=args.res)
    stage.start()
    fails = []
    try:
        if stage.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            print("FAIL · no arranco")
            return 2
        if not stage.ensure_view("attacker", S.VIEW_MARKERS["attacker"]):
            print("FAIL · no se llego a la vista del atacante")
            return 2
        ready = stage.wait(S.BOOT_READY, 5)
        if ready is None or stage.wait(ATTACKER_PROMPT, 60, start=ready) is None:
            print("FAIL · la shell del atacante no mostro el prompt")
            return 2
        start = stage.offset()
        stage.type_line("wget -q -O /tmp/sgb http://10.0.2.2:%d/sgburst.bin && chmod +x /tmp/sgb; echo BAJADO-$?" % port)
        if stage.wait(r"BAJADO-0", 120, start=start) is None:
            print("FAIL · la sonda no se pudo bajar")
            return 2
        m = re.search(rb"\[orch\] clock: TSC (\d+)\.(\d{3}) GHz", stage.serial_bytes())
        tsc_per_ms = (int(m.group(1)) * 1000 + int(m.group(2))) * 1000 if m else 0

        def run(cmd):
            b = stage.offset()
            stage.type_line(cmd)
            done = stage.wait(r"\[sgburst\] \w+ pid=\d+ writes=\d+ tsc=\d+ DONE", 120, start=b)
            data = stage.serial_bytes()[b:]
            host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
            if host:
                fails.append("fallo del host con `%s`: %s" % (cmd, host))
            if done is None:
                fails.append("`%s` no termino" % cmd)
                return None, data
            t = re.search(rb"\[sgburst\] \w+ pid=\d+ writes=\d+ tsc=(\d+) DONE", data)
            return int(t.group(1)), data

        tsc, data = run("/tmp/sgb fast %d" % FAST_N)
        if tsc is not None:
            v = re.findall(VERDICT, data)
            ms = tsc / tsc_per_ms if tsc_per_ms else 0
            per_window = FAST_N * WINDOW_MS / ms if ms else 0
            print("info · fast: %d escrituras en %.1f ms (%.0f por ventana de %d ms) · %d veredicto(s)"
                  % (FAST_N, ms, per_window, WINDOW_MS, len(v)))
            if not tsc_per_ms:
                fails.append("orch no imprimio la frecuencia del TSC")
            elif per_window <= 11:
                fails.append("la rafaga no cabe en la ventana (%.0f escrituras por %d ms): "
                             "el gate no prueba nada" % (per_window, WINDOW_MS))
            elif len(v) == 0:
                fails.append("rafaga de %d escrituras sin veredicto burst-writes" % FAST_N)
            elif len(v) > int(ms // WINDOW_MS) + 1:
                fails.append("%d veredictos en %.0f ms: la regla no dispara una vez por ventana"
                             % (len(v), ms))

        tsc, data = run("/tmp/sgb slow %d %d" % (SLOW_N, SLOW_MS))
        if tsc is not None:
            v = re.findall(VERDICT, data)
            print("info · slow: %d escrituras cada %d ms en %.0f ms · %d veredicto(s)"
                  % (SLOW_N, SLOW_MS, tsc / tsc_per_ms if tsc_per_ms else -1, len(v)))
            if v:
                fails.append("%d escrituras separadas %d ms dieron burst-writes: la regla cuenta eventos"
                             % (SLOW_N, SLOW_MS))

        b = stage.offset()
        stage.type_line("echo vivo-$((6*7))")
        if stage.wait(r"vivo-42", 60, start=b) is None:
            fails.append("la shell del atacante no contesta al final")

        for f in fails:
            print("FAIL · " + f)
        if not fails:
            print("PASS · la rafaga da un veredicto y la escritura lenta ninguno")
        print("=== SOTGUARD-BURST: %s ===" % ("PASS" if not fails else "FAIL"))
        return 0 if not fails else 1
    finally:
        stage.stop()
        httpd.shutdown()
        print("serial: %s" % (work / "serial.log"))


if __name__ == "__main__":
    sys.exit(main())
