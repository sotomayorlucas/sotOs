#!/usr/bin/env python3
"""meltdown-boot · sin SKIM, el kernel no arranca en una CPU que puede ser vulnerable a Meltdown, y lo dice.

  tools/meltdown-boot-gate.py

Punto H8 de docs/hardening.md.  sotOs compila seL4 sin KernelSkimWindow
(ADR-005): la ventana del kernel, con el mapa de toda la memoria fisica, queda
mapeada en las tablas de pagina de usuario.  En una CPU vulnerable cualquier
hilo del invitado la lee.  Arranca el kernel y el root (sin disco: alcanza con
llegar a usuario) con cuatro CPUID:

  persona            la CPU del host (KVM) tal como la ve la demo: tiene que
                     decir «no vulnerable» y llegar a usuario
  rdctl-no=off       IA32_ARCH_CAPABILITIES sin RDCL_NO: no arranca (upstream)
  -arch-capabilities una Intel que no publica el MSR: no arranca (parche 0008;
                     upstream solo avisaba y seguia; en sotKernel, meltdown_check)
  tcg                -accel tcg -cpu max, el camino sin KVM del justfile: se
                     informa (no es una CPU real, no hay Meltdown que medir).
                     Hoy no arranca por otra razon: el kernel pide PCID y
                     `max` en TCG no lo trae («PCIDs not supported»)

El mutante es el kernel sin 0008: en el tercer caso llega a usuario.  sotKernel
tampoco separa las tablas de pagina del usuario de las del kernel: el mismo gate.
"""
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
try:
    from persona_cpu import cpu_arg  # noqa: E402  (la CPU de la persona: rama seL4)
except ImportError:
    def cpu_arg():
        return "host"                # native arranca con -cpu host (tools/demo/stage.py)

USER = b"sotOs \xc2\xb7 root task starting"      # el root, en los dos kernels
OK = re.compile(rb"meltdown: no vulnerable", re.I)     # seL4 0008 y sotKernel lo dicen igual
NO_BOOT = b"no arranca"


def boot(accel, cpu, budget=60):
    images = ROOT / "build" / "images"
    with tempfile.TemporaryDirectory(prefix="sotmeltdown-") as tmp:
        serial = Path(tmp) / "serial.log"
        argv = ["qemu-system-x86_64", "-m", "3072", "-display", "none", "-vga", "none",
                "-no-reboot", "-serial", "file:%s" % serial] + accel + ["-cpu", cpu] + [
                "-kernel", str(images / "kernel-x86_64-pc99"),
                "-initrd", str(images / "sotOs-root-image-x86_64-pc99")]
        q = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        data = b""
        t0 = time.time()
        while time.time() - t0 < budget and q.poll() is None:
            time.sleep(0.5)
            data = serial.read_bytes() if serial.exists() else b""
            if USER in data or NO_BOOT in data:
                time.sleep(1)
                data = serial.read_bytes()
                break
        q.kill()
        q.wait()
        err = q.stderr.read().decode(errors="replace").strip()
        return data, err


def main():
    kvm = ["-enable-kvm"]
    persona = cpu_arg()
    cases = [
        ("persona", kvm, persona, True),
        ("rdctl-no=off", kvm, persona + ",arch-capabilities=on,rdctl-no=off", False),
        ("-arch-capabilities", kvm, persona + ",-arch-capabilities", False),
    ]
    fails = []
    for name, accel, cpu, should_boot in cases:
        data, err = boot(accel, cpu)
        booted = USER in data
        verdict = [l for l in data.split(b"\n") if re.search(rb"meltdown", l, re.I)]
        say = verdict[-1].decode(errors="replace").strip() if verdict else "(nada sobre Meltdown)"
        print("info · %-19s · %s · %s" % (name, "llego a usuario" if booted else "no arranco", say))
        if not data and err:
            fails.append("%s: QEMU no arranco: %s" % (name, err.splitlines()[-1]))
            continue
        if booted != should_boot:
            fails.append("%s: %s" % (name, "arranco en una CPU que puede ser vulnerable" if booted
                                     else "no arranco en una CPU que no es vulnerable"))
        if should_boot and not OK.search(data):
            fails.append("%s: arranco sin decir que la CPU no es vulnerable" % name)
        if not should_boot and not booted and NO_BOOT not in data and b"vulnerable" not in data:
            fails.append("%s: no arranco pero no dijo por que" % name)
    data, _ = boot(["-accel", "tcg"], "max", budget=60)
    verdict = ([l for l in data.split(b"\n") if re.search(rb"meltdown", l, re.I)]
               or [l for l in data.split(b"\n") if l.strip()])
    print("info · %-19s · %s · %s" % ("tcg -cpu max", "llego a usuario" if USER in data else "no arranco",
                                      verdict[-1].decode(errors="replace").strip() if verdict else "(nada)"))
    for f in fails:
        print("FAIL · " + f)
    if not fails:
        print("PASS · sin SKIM solo arranca una CPU que no es vulnerable, y lo dice")
    print("=== MELTDOWN-BOOT: %s ===" % ("PASS" if not fails else "FAIL"))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
