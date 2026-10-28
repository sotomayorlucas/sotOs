#!/usr/bin/env python3
"""kernel-release · lo que corre es un kernel de release, y los gates siguen viendo los fallos del host.

  tools/kernel-release-gate.py [--build DIR]

Punto H7 de docs/hardening.md.  Mira el build (por defecto build/):

  CONFIG   gen_config.h: CONFIG_DEBUG_BUILD apagado, CONFIG_PRINTING prendido
           (seL4_DebugPutChar es la salida de todo userland);
  IMAGEN   el kernel no trae el codigo de las syscalls de depuracion (los
           mensajes de DebugHalt y DebugNameThread solo existen en debug);
  FALLOS   cada patron de HOST_FAULTS (tools/demo/script.py) que emite el
           kernel sigue en la imagen: si el kernel de release dejara de
           imprimirlos, los gates dirian PASS sobre una maquina rota.

El mutante es un build debug: `--build ../sotOs-sel4/build` (la demo de Arsenal)
tiene que dar FAIL.  Que el sistema anda con este kernel lo prueban los gates de
siempre (demo-auto, sysfuzz, kernel-surface, kernel-regs).
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from demo import script as S  # noqa: E402

DEBUG_ONLY = [b"Debug halt syscall", b"SysDebugNameThread"]
# Los patrones de HOST_FAULTS que imprime el kernel (los demas los imprime userland).
KERNEL_FAULTS = [p for p in S.HOST_FAULTS if p in ("KERNEL EXCEPTION", "Invocation of invalid cap")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default=str(ROOT / "build"))
    build = Path(ap.parse_args().build)
    cfg = (build / "kernel/gen_config/kernel/gen_config.h").read_text()
    img = (build / "images/kernel-x86_64-pc99").read_bytes()
    text = subprocess.run(["strings", "-n", "6"], input=img, capture_output=True).stdout
    fails = []
    debug = re.search(r"^#define CONFIG_DEBUG_BUILD\b", cfg, re.M) is not None
    printing = re.search(r"^#define CONFIG_PRINTING\b", cfg, re.M) is not None
    print("  CONFIG   · DEBUG_BUILD=%s PRINTING=%s" % ("on" if debug else "off", "on" if printing else "off"))
    if debug:
        fails.append("el kernel es de debug (CONFIG_DEBUG_BUILD)")
    if not printing:
        fails.append("sin CONFIG_PRINTING userland no tiene salida y los gates no ven nada")
    left = [d.decode() for d in DEBUG_ONLY if d in text]
    print("  IMAGEN   · %s" % ("restos de depuracion: %s" % left if left else
                               "sin el codigo de DebugHalt ni DebugNameThread"))
    if left:
        fails.append("la imagen trae las syscalls de depuracion: %s" % left)
    if len(KERNEL_FAULTS) != 2:
        fails.append("HOST_FAULTS cambio: revisar que patrones imprime el kernel")
    gone = [p for p in KERNEL_FAULTS if p.encode() not in text]
    print("  FALLOS   · %d/%d patrones del kernel en la imagen (%s)"
          % (len(KERNEL_FAULTS) - len(gone), len(KERNEL_FAULTS), ", ".join(KERNEL_FAULTS)))
    if gone:
        fails.append("el kernel ya no imprime %s: los gates no verian ese fallo" % gone)
    for f in fails:
        print("FAIL · " + f)
    if not fails:
        print("PASS · kernel de release con printing; los fallos del host siguen a la vista")
    print("=== KERNEL-RELEASE: %s ===" % ("PASS" if not fails else "FAIL"))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
