#!/usr/bin/env python3
"""kernel-surface · un proceso Linux del invitado no alcanza ninguna syscall del kernel.

  tools/kernel-surface-gate.py [--res WxH]

Punto H2 de docs/hardening.md.  Un hilo de lucAs lleva seL4_TCBFlag_linuxABI
(parche 0002): todas sus syscalls tienen que llegar a orch como fault.  El
kernel elige la syscall por rdx, que en la ABI de Linux es el tercer argumento
de cualquier syscall, asi que el invitado elige el selector.  src/test/ksurface
hace getpid con rdx = cada selector del kernel (-1..-40) y, para un kernel que
elige por rax (sotKernel), cada numero propio del kernel (1..14) como syscall
Linux con argumentos inofensivos.  El gate exige:

  1. cada getpid devuelve el pid: lo atendio orch, no el kernel;
  2. el marcador que ksurface manda por DebugPutChar (-9) NO aparece en el serial;
  3. ningun fallo del host, y la maquina sigue viva despues de -14 (NameThread
     con una cap que no es TCB) y de -11 (DebugHalt), que se prueban al final
     y por separado porque son los que la paran;
  4. la shell del atacante contesta al terminar.

El mutante es el kernel sin el arreglo: este gate tiene que dar FAIL sobre el.
Como sysfuzz, la sonda no va en la imagen: la sesion la baja por la red.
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

PROBE_DIR = ROOT / "src" / "test" / "ksurface"
ATTACKER_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
MARK = b"KSURF-INJ!"     # ksurface lo manda por DebugPutChar; nunca lo imprime el mismo
VM_MIB = 4096
MARGIN_MIB = 1536

# Van solos los que, en un kernel sin el arreglo, se cortan a si mismos: -9 vuelve
# al invitado sin pasar por el fault, con la RSP de usuario sin restaurar, y el
# proceso muere en la instruccion siguiente; -14 y -11 paran la maquina, por eso
# al final.  Una tanda que falla no corta las siguientes mientras la shell conteste.
SOLOS = [-9, -14, -11]
TANDAS = [[s for s in range(-1, -41, -1) if s not in SOLOS]] + [[s] for s in SOLOS]
# Un kernel que elige la syscall por rax (sotKernel): sus numeros propios, 1..14,
# tienen que llegar a orch como syscalls Linux.  En seL4 son syscalls Linux comunes
# con argumentos inofensivos, asi que el mismo gate sirve para los dos backends.
RAX = list(range(1, 15))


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
    work = Path("/tmp/sotksurf-%d" % int(time.time()))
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
        stage.type_line("wget -q -O /tmp/ks http://10.0.2.2:%d/ksurface.bin && chmod +x /tmp/ks; echo BAJADO-$?" % port)
        if stage.wait(r"BAJADO-0", 120, start=start) is None:
            print("FAIL · la sonda no se pudo bajar")
            return 2

        for tanda in TANDAS:
            b = stage.offset()
            stage.type_line("/tmp/ks %s" % " ".join(str(s) for s in tanda))
            done = stage.wait(r"\[ksurface\] DONE", 60, start=b)
            data = stage.serial_bytes()[b:]
            served = re.findall(rb"\[ksurface\] sel=(-?\d+) getpid-DISTINTO", data)
            for s in served:
                fails.append("el kernel atendio el selector %s (no llego a orch)" % s.decode())
            if MARK in data:
                fails.append("DebugPutChar: el invitado escribio en el serial del kernel")
            if re.search(rb"Debug halt syscall|halting", data):
                fails.append("el kernel se detuvo con %s" % tanda)
            host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
            if host:
                fails.append("fallo del host con %s: %s" % (tanda, host))
            if done is None:
                fails.append("ksurface no termino con %s" % tanda)
                b = stage.offset()
                stage.type_line("echo sigue-$((6*7))")
                if stage.wait(r"sigue-42", 30, start=b) is None:
                    fails.append("la maquina no contesta despues de %s" % tanda)
                    break
                continue
            print("info · tanda %s..%s: %d selectores, %d atendidos por el kernel"
                  % (tanda[0], tanda[-1], len(tanda), len(served)))

        b = stage.offset()
        stage.type_line("/tmp/ks rax %s" % " ".join(str(n) for n in RAX))
        done = stage.wait(r"\[ksurface\] DONE", 60, start=b)
        data = stage.serial_bytes()[b:]
        if MARK in data:
            fails.append("rax=1: el invitado escribio en la consola del kernel")
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
        if host:
            fails.append("fallo del host con rax 1..14: %s" % host)
        back = re.findall(rb"\[ksurface\] rax=(\d+) vuelve", data)
        if done is None:
            fails.append("ksurface rax no termino (volvieron %d de %d)" % (len(back), len(RAX)))
        else:
            print("info · rax 1..14: %d de %d volvieron, marcador %s"
                  % (len(back), len(RAX), "PRESENTE" if MARK in data else "ausente"))

        b = stage.offset()
        stage.type_line("echo vivo-$((6*7))")
        if stage.wait(r"vivo-42", 60, start=b) is None:
            fails.append("la shell del atacante no contesta al final")

        for f in fails:
            print("FAIL · " + f)
        if not fails:
            print("PASS · ningun selector del kernel alcanzable desde el invitado; la maquina sigue viva")
        print("=== KERNEL-SURFACE: %s ===" % ("PASS" if not fails else "FAIL"))
        return 0 if not fails else 1
    finally:
        stage.stop()
        httpd.shutdown()
        print("serial: %s" % (work / "serial.log"))


if __name__ == "__main__":
    sys.exit(main())
