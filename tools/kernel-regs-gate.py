#!/usr/bin/env python3
"""kernel-regs · los registros que elige el invitado no tiran al kernel.

  tools/kernel-regs-gate.py [--res WxH]

Punto H3 de docs/hardening.md.  src/test/kregs prueba cada camino por el que un
proceso Linux elige un registro que orch escribe en su TCB: arch_prctl
(SET_FS/SET_GS) y rt_sigreturn con un marco armado a mano (rip, rsp, rflags y
segmentos no canonicos, de la mitad del kernel o de ring 0).  Cada caso corre en
un hijo; que el hijo muera es la contencion.  El gate exige:

  1. el caso de control (sigreturn a un rip valido) sale con 42: si no, el
     camino de rt_sigreturn no respeta el marco y lo demas no probo nada;
  2. arch_prctl con una base no canonica o del kernel da EPERM, como Linux;
  3. cada caso termina (wait4 vuelve) y no hay fallo del host en el serial;
  4. la shell del atacante contesta al terminar.

Mutante: sacar el parche 0006 Y la guarda de orch (LX_TASK_SIZE_MAX en
handlers_proc.c): SET_FS no canonico tiene que tirar al kernel y este gate dar FAIL.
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

PROBE_DIR = ROOT / "src" / "test" / "kregs"
ATTACKER_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
VM_MIB = 4096
MARGIN_MIB = 1536

EPERM_STATUS = 0x100      # exit(1): el hijo sale con -r & 0x7f, y EPERM = 1
EXIT42 = 0x2a00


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
    work = Path("/tmp/sotkregs-%d" % int(time.time()))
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
        stage.type_line("wget -q -O /tmp/kr http://10.0.2.2:%d/kregs.bin && chmod +x /tmp/kr; echo BAJADO-$?" % port)
        if stage.wait(r"BAJADO-0", 120, start=start) is None:
            print("FAIL · la sonda no se pudo bajar")
            return 2

        b = stage.offset()
        stage.type_line("/tmp/kr lucas")   # el marco de lucAs: el de Linux ni lo mira (SIGSEGV)
        done = stage.wait(r"\[kregs\] DONE", 180, start=b)
        data = stage.serial_bytes()[b:]
        names = dict((int(i, 16), n.decode("utf-8", "replace"))
                     for i, n in re.findall(rb"\[kregs\] caso=0x([0-9a-f]+) ([^\r\n]*?) \.\.\.", data))
        status = dict((int(i, 16), int(v, 16))
                      for i, v in re.findall(rb"\[kregs\] caso=0x([0-9a-f]+) status=0x([0-9a-f]+)", data))
        for i in sorted(names):
            st = status.get(i)
            print("info · caso %2d %-48s status=%s" % (i, names[i], "-" if st is None else hex(st)))
            if st is None:
                fails.append("el caso %d (%s) no termino" % (i, names[i]))
            elif i == 0 and st != EXIT42:
                fails.append("control: sigreturn no llego a exit42 (status %#x): la sonda no prueba nada" % st)
            elif names[i].startswith("arch_prctl") and st != EPERM_STATUS:
                fails.append("%s: se esperaba EPERM, status %#x" % (names[i], st))
        if not names:
            fails.append("kregs no imprimio ningun caso")
        if re.search(rb"wait4-FALLO", data):
            fails.append("wait4 fallo en algun caso")
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
        if host:
            fails.append("fallo del host: %s" % host)
        if done is None:
            fails.append("kregs no termino (maquina parada o shell muda)")

        b = stage.offset()
        stage.type_line("echo vivo-$((6*7))")
        if stage.wait(r"vivo-42", 60, start=b) is None:
            fails.append("la shell del atacante no contesta al final")

        for f in fails:
            print("FAIL · " + f)
        if not fails:
            print("PASS · ningun registro elegido por el invitado tira al kernel; arch_prctl da EPERM como Linux")
        print("=== KERNEL-REGS: %s ===" % ("PASS" if not fails else "FAIL"))
        return 0 if not fails else 1
    finally:
        stage.stop()
        httpd.shutdown()
        print("serial: %s" % (work / "serial.log"))


if __name__ == "__main__":
    sys.exit(main())
