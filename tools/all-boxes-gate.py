#!/usr/bin/env python3
"""all-boxes · el operador ve TODAS las cajas, tambien cuando son mas de ocho.

La respuesta de orch lleva ocho por mensaje, y hasta el 2026-12-30 ahi terminaba: con nueve procesos vivos `list`
decia «8 entries» y el panel mostraba ocho, sin avisar que faltaban (S-034).  Un atacante que lanzara ocho procesos
primero trabajaba en el noveno sin que el operador lo viera.

  1. una sesion SSH deja vivos DIEZ procesos ademas de su shell;
  2. el operador escribe `list`: las filas tienen que ser las que anuncia, y todos esos procesos estar entre ellas;
  3. `kill <pid>` de una de ellas la termina, `list` ya no la muestra viva, y la sesion y las demas siguen (S-020);
  4. con la sesion abierta, `simreboot` dice que NO reinicio, y `poweroff` apaga la maquina (S-059): hasta el
     2026-12-30 el primero contestaba «rc=0» y el segundo no apagaba y cerraba la consola;
  5. ningun fallo del host.

Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
"""
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from demo import script as S  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402

MANY = 10
ROW = re.compile(rb"pid=(\d+) tier=\d+ state=(\w+) exit=")
HEAD = re.compile(rb"sotos> list \xc2\xb7 (\d+) entries")


def end(code, text):
    print(text)
    print("=== ALL-BOXES: %s ===" % ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED")[code])
    return code


def main():
    if not os.access("/dev/kvm", os.W_OK):
        return end(3, "sin /dev/kvm")
    st = Stage(ROOT, Path("/tmp/all-boxes-%d" % time.time()), display="none")
    s = HoneySession(18022)
    try:
        st.start()
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return end(2, "no llego a la consola del operador · serial: %s" % st.serial)
        if not s.open():
            return end(2, "la sesion SSH no abrio · serial: %s" % st.serial)
        s.run("for i in $(seq %d); do sleep 300 & done" % MANY)
        alive = int(re.search(r"\d+", s.run("jobs | grep -c Running") or "0").group())
        if alive < MANY:
            return end(2, "la sesion solo pudo dejar %d procesos vivos" % alive)
        at = st.offset()
        st.type_line("list")
        if st.wait(HEAD.pattern.decode(), 30, start=at) is None:
            return end(2, "la consola no contesto a `list` · serial: %s" % st.serial)
        time.sleep(2)
        out = st.serial_bytes()[at:]
        said = int(HEAD.search(out).group(1))
        rows = ROW.findall(out)
        living = {p for p, state in rows if state != b"EXITED"}
        print("list anuncia %d y muestra %d filas; %d cajas vivas, pid mas alto %s"
              % (said, len(rows), len(living), max((int(p) for p in living), default=0)))
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        if len(rows) != said:
            return end(1, "las filas no son las que anuncia")
        if len(living) < MANY + 1:
            return end(1, "faltan cajas: hay al menos %d (la shell y %d procesos)" % (MANY + 1, MANY))
        # la mas nueva de los procesos de fondo: terminarla a mano no puede tocar a la shell ni a las otras
        victim = max(int(p) for p in living)
        at = st.offset()
        st.type_line("kill %d" % victim)
        if st.wait(r"kill . pid=%d terminated|kill .. pid=%d terminated" % (victim, victim), 15, start=at) is None:
            return end(1, "`kill %d` no la termino" % victim)
        time.sleep(2)
        at = st.offset()
        st.type_line("list")
        st.wait(HEAD.pattern.decode(), 30, start=at); time.sleep(2)
        after = {p for p, state in ROW.findall(st.serial_bytes()[at:]) if state != b"EXITED"}
        left = int(re.search(r"\d+", s.run("jobs >/dev/null; jobs | grep -c Running") or "0").group())
        print("kill %d: quedan %d cajas vivas; la sesion cuenta %d procesos de fondo" % (victim, len(after), left))
        if str(victim).encode() in after or len(after) != len(living) - 1:
            return end(1, "la caja terminada sigue viva, o cayo otra con ella")
        if left != MANY - 1:
            return end(1, "la sesion no se entero de que uno murio, o murieron mas")
        at = st.offset()
        st.type_line("simreboot")
        if st.wait(r"simreboot .+ NOT done", 15, start=at) is None:
            return end(1, "`simreboot` con la sesion abierta no dice que no se hizo")
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        st.type_line("poweroff")
        for _ in range(40):
            if not st.alive():
                break
            time.sleep(0.5)
        if st.alive():
            return end(1, "`poweroff` con la sesion abierta no apago la maquina")
        print("simreboot avisa que no; poweroff apaga con el atacante adentro")
        return end(0, "el operador ve todas, termina la que elige y apaga cuando quiere")
    except StageError as e:
        return end(3 if "already running" in str(e) else 2, str(e))
    finally:
        s.close()
        st.stop()
        print("serial: %s" % st.serial)


if __name__ == "__main__":
    sys.exit(main())
