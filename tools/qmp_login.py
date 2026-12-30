"""sotOs · del arranque a la vista pedida, para las sondas que teclean por QMP.

El mismo paso que tools/lib/operator-console.sh y tools/demo/stage.py: con teclado, sotShell abre primero el login
del operador y su asistente, despues la consola del operador, y F12 lleva a la shell canary.  Las sondas esperaban
la shell canary, que antes abria sola (S-023).

`q` es el Qmp de cada sonda: solo se usa su key(qcode).
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo"))
from stage import keystrokes  # noqa: E402

CANARY_READY = "bbsh: entering fault loop"


def _wait(serial, marker, budget, after=0):
    end = time.time() + budget
    while time.time() < end:
        try:
            with open(serial, "rb") as f:
                f.seek(after)
                if marker.encode() in f.read():
                    return True
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    return False


def to_operator(q, serial, budget=240):
    if not _wait(serial, "deception session setup", budget):
        raise SystemExit("[login] el login del operador no aparecio")
    time.sleep(1)
    for k in keystrokes(os.environ.get("SOTOS_OP_PW", "sotdeception")):
        q.key(k)
        time.sleep(0.08)
    q.key("ret")
    for _ in range(12):                 # cada pantalla del asistente avanza con Enter
        if _wait(serial, "OPERATOR CONSOLE", 3):
            time.sleep(1)
            return
        q.key("ret")
    raise SystemExit("[login] el asistente no termino en la consola (¿SOTOS_OP_PW?)")


def to_canary(q, serial, budget=240):
    to_operator(q, serial, budget)
    at = os.path.getsize(serial)
    q.key("f12")
    if not _wait(serial, CANARY_READY, 60, after=at):
        raise SystemExit("[login] F12 no abrio la shell canary")
    time.sleep(3)
