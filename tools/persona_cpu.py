#!/usr/bin/env python3
"""El procesador que CPUID le muestra al invitado, sacado de la persona.

  tools/persona_cpu.py            imprime el valor para `-cpu` de QEMU
  tools/persona_cpu.py --shell    lo mismo, entre comillas simples (para el justfile)

En seL4 la instruccion cpuid no pasa por el orquestador: la contesta el hipervisor.
/proc/cpuinfo, dmesg y la tabla SMBIOS dicen el procesador de la persona
(src/lucas/hw_identity.h), y con `-cpu host` CPUID decia el de la maquina que corre
la VM -- una comparacion que sandbox-tells (cpu-model) y cualquier muestra evasiva
hacen en dos lineas.  La forma coherente es la del despliegue: QEMU presenta la
marca, familia, modelo y stepping de la persona (los flags siguen siendo los del
host, que es lo que el invitado puede ejecutar).
"""
import re
import sys
from pathlib import Path

HWID = Path(__file__).resolve().parent.parent / "src" / "lucas" / "hw_identity.h"


def _define(text, name):
    m = re.search(r"^#define\s+%s\s+(.+?)\s*(?:/\*.*)?$" % name, text, re.M)
    if not m:
        raise SystemExit("persona_cpu: falta %s en %s" % (name, HWID))
    return m.group(1).strip()


def cpu_arg():
    text = HWID.read_text()
    model_id = _define(text, "HWID_CPU_MODEL").strip('"')
    sig = int(_define(text, "HWID_CPU_SIGNATURE").rstrip("uU"), 16)
    stepping = sig & 0xF
    model = (sig >> 4) & 0xF
    family = (sig >> 8) & 0xF
    if family in (6, 15):
        model += ((sig >> 16) & 0xF) << 4
    if family == 15:
        family += (sig >> 20) & 0xFF
    if "," in model_id or "'" in model_id:
        raise SystemExit("persona_cpu: la marca no puede llevar coma ni comilla: %r" % model_id)
    return "host,model-id=%s,family=%d,model=%d,stepping=%d" % (model_id, family, model, stepping)


if __name__ == "__main__":
    arg = cpu_arg()
    print("'%s'" % arg if "--shell" in sys.argv[1:] else arg)
