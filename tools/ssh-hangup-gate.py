#!/usr/bin/env python3
"""ssh-hangup · al que se le cae la conexion se le termina el shell, como en un sshd de verdad.

Un cliente que muere sin despedirse deja solo un FIN.  El señuelo no hacia nada con el si habia un shell colgando: la sesion
quedaba viva para siempre, y tiene lugar para cuatro.  Cuatro clientes cortados y no entraba nadie mas (S-046).

  1. cuatro atacantes entran, uno tras otro, y a cada uno se le mata el cliente (SIGKILL) con el shell abierto;
  2. entran dos mas, y cada uno mata su propio shell (`kill -9 $$`);
  3. entra otro, y su shell contesta;
  4. la consola del operador no lista ninguna caja de los que se fueron.

Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
"""
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
WORK = Path("/tmp/ssh-hangup-%d" % time.time())
os.environ["SOTOS_DEMO_EGRESS"] = "off"
from demo import script as S  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402

DROPS, GRACE = 4, 12          # el señuelo espera 2 s por lo que estaba saliendo, y el otro lado puede no contestar enseguida


def end(code, text):
    print(text)
    print("=== SSH-HANGUP: %s ===" % ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED")[code])
    return code


def main():
    if not os.access("/dev/kvm", os.W_OK):
        return end(3, "sin /dev/kvm")
    WORK.mkdir(parents=True, exist_ok=True)
    st, last = Stage(ROOT, WORK, display="none"), None
    try:
        st.start()
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return end(2, "no llego a la consola del operador · %s" % st.serial)
        for i in range(DROPS):
            s = HoneySession(18022)
            if not s.open(tries=3):
                return end(1 if i else 2, "el atacante %d no pudo entrar, con %d cortados antes · %s" % (i + 1, i, st.serial))
            s.close()                       # SIGKILL al ssh: sin despedida
        # y dos que se matan solos: el shell muere por una señal, no por un exit
        for i in range(2):
            s = HoneySession(18022)
            if not s.open(tries=3):
                return end(1, "despues de %d cortados no entra nadie mas" % (DROPS + i))
            s.run("kill -9 $$", 5); s.close()
        time.sleep(GRACE)
        at = st.offset()
        st.type_line("list")
        time.sleep(3)
        listed = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", st.serial_bytes()[at:].decode("utf-8", "replace"))
        if "entries" not in listed:
            return end(2, "la consola no contesto `list` · %s" % st.serial)
        alive = re.findall(r"pid=\d+ tier=\d state=(?!ZOMBIE|EXITED)\w+", listed)
        last = HoneySession(18022)
        said = last.run("echo SIGO-$((40+2))") if last.open(tries=3) else ""
        print("cortados: %d; cajas vivas despues: %s; el siguiente: %r" % (DROPS, alive, said.strip()[-30:]))
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        if "SIGO-42" not in said:
            return end(1, "despues de %d clientes cortados no entra nadie mas" % DROPS)
        if alive:
            return end(1, "las cajas de los que se fueron siguen vivas")
        return end(0, "cada corte termino su sesion, y el señuelo sigue atendiendo")
    except StageError as e:
        return end(3 if "already running" in str(e) else 2, str(e))
    finally:
        if last:
            last.close()
        st.stop()
        print("registros: %s" % WORK)


if __name__ == "__main__":
    sys.exit(main())
