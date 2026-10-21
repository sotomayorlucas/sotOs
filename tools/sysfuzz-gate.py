#!/usr/bin/env python3
"""sysfuzz · fuzzing de la superficie de syscalls desde la sesion del atacante.

  tools/sysfuzz-gate.py [--seed N] [--rounds N] [--per N] [--res WxH]

Arranca la VM con egress ON (la sesion baja la herramienta por la red, como un
atacante: el binario no va en la imagen, donde seria una huella), corre
src/test/sysfuzz y mira tres cosas:

  1. ningun fallo del HOST en el serial (los mismos patrones que la demo);
  2. el padre de sysfuzz sigue imprimiendo `batch=`: su nanosleep y su wait4 los
     atiende el orquestador, asi que si el padre se detiene, orch se colgo;
  3. al terminar, la shell del atacante todavia contesta.

Un proceso del invitado que muere (SIGSEGV, cap de faults agotado) NO es fallo:
es la contencion.  Sale con 0 si no hubo fallo del host, cuelgue ni shell muda.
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
os.environ.setdefault("SOTOS_DEMO_EGRESS", "on")   # el asistente arranca con la red real
from demo import script as S  # noqa: E402
from demo.stage import Stage  # noqa: E402

FUZZ_DIR = ROOT / "src" / "test" / "sysfuzz"
ATTACKER_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
STALL_SECS = 90          # sin un batch nuevo en este tiempo = orch colgado
VM_MIB = 4096            # la memoria que Stage le da a QEMU
MARGIN_MIB = 1536        # lo que el resto del escritorio necesita para no caer
FLOOR_MIB = 1024         # durante la corrida: por debajo de esto se apaga la VM


def meminfo_mib(key):
    for line in open("/proc/meminfo"):
        if line.startswith(key + ":"):
            return int(line.split()[1]) // 1024
    return 0


def build():
    subprocess.run(["make", "-s", "-f", "Makefile.fixture"], cwd=FUZZ_DIR, check=True)
    return FUZZ_DIR / "sysfuzz.bin"


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", default="0x51f0")
    ap.add_argument("--rounds", type=int, default=60)
    ap.add_argument("--per", type=int, default=300)
    ap.add_argument("--res", default="1280x800")
    ap.add_argument("--verbose", action="store_true",
                    help="el hijo imprime cada syscall antes de hacerla (para reproducir una semilla)")
    args = ap.parse_args()

    # La primera corrida se lanzo sin mirar: con un vLLM de ~5 GB en el host, los
    # 4 GiB de la VM agotaron RAM y swap, el OOM killer se llevo la sesion grafica
    # entera.  Antes de arrancar, lo mismo que hace fleet-live-gate: hay lugar o SKIP.
    avail, swap = meminfo_mib("MemAvailable"), meminfo_mib("SwapFree")
    if avail < VM_MIB + MARGIN_MIB:
        print("SKIP · hacen falta %d MiB libres (VM %d + margen %d) y hay %d (swap libre %d)"
              % (VM_MIB + MARGIN_MIB, VM_MIB, MARGIN_MIB, avail, swap))
        return 0
    binpath = build()
    httpd = serve(binpath.parent)
    port = httpd.server_address[1]
    work = Path("/tmp/sotfuzz-%d" % int(time.time()))
    stage = Stage(ROOT, work, display="none", res=args.res)
    stage.start()
    verdict = 1
    try:
        # con SOTOS_DEMO_EGRESS=on, Stage.boot deja la red del atacante en ON
        if stage.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            print("FAIL · no arranco")
            return 2
        if not stage.ensure_view("attacker", S.VIEW_MARKERS["attacker"]):
            print("FAIL · no se llego a la vista del atacante")
            return 2
        # Tipear recien con el prompt de la shell en pantalla.  Entre el marcador y el prompt orch siembra el arranque
        # (los certificados CA, ~1 s sin volver al bucle que drena el teclado) y la cola de virtio-input, 64 eventos =
        # 16 teclas, descarta lo que sigue: «wget -q -O /tmp/sf http…» llegaba como «wget -q -O /tmphttp…».
        ready = stage.wait(S.BOOT_READY, 5)
        if ready is None or stage.wait(ATTACKER_PROMPT, 60, start=ready) is None:
            print("FAIL · la shell del atacante no mostro el prompt")
            return 2
        start = stage.offset()
        stage.type_line("wget -q -O /tmp/sf http://10.0.2.2:%d/sysfuzz.bin && chmod +x /tmp/sf && "
                        "/tmp/sf %s %d %d%s; echo FIN-$?" % (port, args.seed, args.rounds, args.per,
                                                                " v" if args.verbose else ""))
        if stage.wait(r"\[sysfuzz\] start", 120, start=start) is None:
            print("FAIL · sysfuzz no arranco (descarga o exec)")
            return 1

        last_batch, last_t, hang = -1, time.monotonic(), False
        done = None
        while True:
            data = stage.serial_bytes()[start:]
            batches = [int(m) for m in re.findall(rb"\[sysfuzz\] batch=(\d+)", data)]
            if batches and batches[-1] != last_batch:
                last_batch, last_t = batches[-1], time.monotonic()
            done = re.search(rb"\[sysfuzz\] DONE[^\r\n]*", data)
            if done:
                break
            host = [p for p in S.HOST_FAULTS if re.search(p.encode(), stage.serial_bytes())]
            if host:
                print("FAIL · fallo del host durante el fuzzing: %s (ultimo batch %d)" % (host, last_batch))
                return 1
            if not stage.alive():
                print("FAIL · QEMU murio (ultimo batch %d)" % last_batch)
                return 1
            if meminfo_mib("MemAvailable") < FLOOR_MIB:
                print("ABORT · al host le quedan %d MiB: se apaga la VM antes que el OOM killer"
                      % meminfo_mib("MemAvailable"))
                return 2
            if time.monotonic() - last_t > STALL_SECS:
                hang = True
                break
            time.sleep(2)

        data = stage.serial_bytes()[start:]
        lines = [l.decode("utf-8", "replace") for l in re.findall(rb"\[sysfuzz\] batch=[^\r\n]*", data)]
        for l in lines[-5:]:
            print("   ", l)
        if hang:
            seed_line = lines[-1] if lines else "(ninguno)"
            print("FAIL · el padre de sysfuzz no avanza hace %ds: orch colgado? ultimo: %s"
                  % (STALL_SECS, seed_line))
            return 1
        print("   ", done.group(0).decode())

        b = stage.offset()
        stage.type_line("echo vivo-$((6*7))")
        alive = stage.wait(r"vivo-42", 60, start=b) is not None
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), stage.serial_bytes())]
        contained = len(re.findall(rb"code=139", stage.serial_bytes()))
        print("PASS · ningun fallo del host" if not host else "FAIL · fallo del host: %s" % host)
        print("PASS · la shell contesta despues del fuzzing" if alive else "FAIL · la shell no contesta")
        print("info · procesos contenidos por cap de faults (code=139): %d" % contained)
        verdict = 0 if (not host and alive) else 1
        print("=== SYSFUZZ: %s ===" % ("PASS" if verdict == 0 else "FAIL"))
        return verdict
    finally:
        stage.stop()
        httpd.shutdown()
        print("serial: %s" % (work / "serial.log"))


if __name__ == "__main__":
    sys.exit(main())
