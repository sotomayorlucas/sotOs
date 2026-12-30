#!/usr/bin/env python3
"""static-pie · el programa que trae un visitante corre.

Un static-pie no tiene cargador y se reubica solo.  Es lo que Rust hace para musl y muchos de Go, o sea lo que alguien
sube a la maquina que acaba de abrir.  El señuelo contestaba «Exec format error» (S-050).

Se compila src/test/static_pie (libc, TLS, hilos que se esperan y comparten un mutex, fork, y se vuelve a cargar por
/proc/self/exe), se corre aca, y despues lo
baja un atacante por SSH con wget y lo corre: tiene que decir lo mismo.

Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
"""
import functools
import http.server
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
WORK = Path("/tmp/static-pie-%d" % time.time())
os.environ["SOTOS_DEMO_EGRESS"] = "on"
from demo import script as S  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def end(code, text):
    print(text)
    print("=== STATIC-PIE: %s ===" % ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED")[code])
    return code


def main():
    if not os.access("/dev/kvm", os.W_OK):
        return end(3, "sin /dev/kvm")
    (WORK / "web").mkdir(parents=True, exist_ok=True)
    exe = WORK / "web/x"
    cc = subprocess.run(["cc", "-O2", "-fPIE", "-static-pie", "-pthread", "-s", "-o", str(exe), str(ROOT / "src/test/static_pie/static_pie.c")],
                        capture_output=True, text=True)
    if cc.returncode:
        return end(3, "este compilador no hace static-pie: %s" % cc.stderr.strip()[-200:])
    want = subprocess.run([str(exe)], capture_output=True, text=True, timeout=20).stdout.split("\n")
    if len(want) < 8:
        return end(2, "la referencia no corrio entera: %r" % want)
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(WORK / "web")))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    st, s = Stage(ROOT, WORK, display="none"), HoneySession(18022)
    try:
        st.start()
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return end(2, "no llego a la consola del operador · %s" % st.serial)
        if not s.open():
            return end(2, "la sesion SSH no abrio · %s" % st.serial)
        s.run("wget -q -O /tmp/x http://10.0.2.2:%d/x; chmod +x /tmp/x" % web.server_address[1], 60)
        if str(exe.stat().st_size) not in (s.run("wc -c < /tmp/x") or ""):
            return end(2, "el programa no llego entero al señuelo · %s" % st.serial)
        got = (s.run("/tmp/x 2>&1", 40) or "").split("\n")
        after = s.run("echo SIGO-$((40+2)); /tmp/x otra | head -1", 40) or ""
        same = [w for w in want if w] == [g.rstrip() for g in got if g.strip()]
        print("\n".join("  %s %s" % ("=" if i < len(want) and g.rstrip() == want[i] else "≠", g.rstrip()) for i, g in enumerate(got) if g.strip()))
        # muchos hilos a la vez: aca hay un tope (el de todo el sistema) y no importa cual; importa que otro visitante entre igual
        s.run("(/tmp/x muchos > /tmp/m 2>&1 &)", 5); time.sleep(6)
        crowd = (s.run("cat /tmp/m", 15) or "").strip()
        other = HoneySession(18022)
        in_too = other.open(tries=2) and "ENTRE-42" in (other.run("echo ENTRE-$((40+2))", 15) or "")
        other.close()
        print("  con muchos hilos: %r; otro visitante entra: %s" % (crowd, in_too))
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        if not same:
            return end(1, "no dice lo mismo que en Linux; alla: %r" % want)
        if "SIGO-42" not in after or "tipo=DYN" not in after:
            return end(1, "despues de correrlo el shell no sigue bien: %r" % after[-200:])
        if "a la vez=" not in crowd or not in_too:
            return end(1, "un programa con muchos hilos deja afuera al siguiente visitante, o ni contesta: %r" % crowd)
        return end(0, "corre igual que en Linux")
    except StageError as e:
        return end(3 if "already running" in str(e) else 2, str(e))
    finally:
        s.close(); st.stop(); web.shutdown()
        print("registros: %s" % WORK)


if __name__ == "__main__":
    sys.exit(main())
