#!/usr/bin/env python3
"""egress-cut · cuando el operador corta la red, se corta lo que YA estaba abierto.

`sotctl policy net off` cambiaba una bandera que solo se mira al conectar: una descarga en curso seguia hasta el final
y un shell inverso no se cortaba nunca (S-038).

  1. la sesion baja un archivo que no termina, de un servidor del gate en el 127.0.0.1 del host (10.0.2.2 adentro);
  2. el operador escribe `sotctl policy net off` en su consola, con la descarga andando;
  3. en la captura de QEMU, desde un segundo despues de la orden el invitado no manda nada a ese servidor;
  4. la descarga termina con error adentro, y la sesion SSH del atacante sigue viva: se corto la red, no el engaño;
  5. una conexion nueva al mismo servidor se rechaza.

El servidor es local y no hace falta Internet.  Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
"""
import os
import re
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
WORK = Path("/tmp/egress-cut-%d" % time.time())
PCAP = WORK / "red.pcap"
os.environ["SOTOS_DEMO_EGRESS"] = "on"
os.environ["SOTOS_DEMO_QEMU_EXTRA"] = "-object filter-dump,id=dump0,netdev=net0,file=%s" % PCAP
from demo import script as S  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402

GUEST = bytes.fromhex("525400123456")
sent = [0]


class Drip(BaseHTTPRequestHandler):
    """Un archivo que no termina, de a poco."""
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "1000000000"); self.end_headers()   # con tamaño: cortado no es terminado
        try:
            while True:
                self.wfile.write(b"x" * 512); self.wfile.flush(); sent[0] += 512; time.sleep(0.1)
        except OSError:
            pass

    def log_message(self, *a):
        pass


def guest_frames(port):
    """Momentos en que el invitado mando algo a ese puerto, segun la captura."""
    data, off, out = PCAP.read_bytes(), 24, []
    while off + 16 <= len(data):
        sec, usec, n, _ = struct.unpack("<IIII", data[off:off + 16])
        f = data[off + 16:off + 16 + n]; off += 16 + n
        if len(f) >= 38 and f[6:12] == GUEST and f[12:14] == b"\x08\x00" and f[23] == 6:
            l4 = f[14 + (f[14] & 15) * 4:]
            if struct.unpack(">H", l4[2:4])[0] == port:
                out.append(sec + usec / 1e6)
    return out


def end(code, text):
    print(text)
    print("=== EGRESS-CUT: %s ===" % ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED")[code])
    return code


def main():
    if not os.access("/dev/kvm", os.W_OK):
        return end(3, "sin /dev/kvm")
    WORK.mkdir(parents=True, exist_ok=True)
    web = ThreadingHTTPServer(("127.0.0.1", 0), Drip); web.daemon_threads = True
    port = web.server_address[1]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    st, s = Stage(ROOT, WORK, display="none"), HoneySession(18022)
    try:
        st.start()
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return end(2, "no llego a la consola del operador · %s" % st.serial)
        if not s.open():
            return end(2, "la sesion SSH no abrio · %s" % st.serial)
        s.run("(wget -q -O /tmp/goteo http://10.0.2.2:%d/; echo TERMINO-$? > /tmp/fin) & true" % port)
        time.sleep(4)
        if sent[0] < 2048:
            return end(2, "la descarga no arranco (%d bytes): no hay nada que cortar" % sent[0])
        at = st.offset()
        st.type_line("sotctl policy net off")
        said = st.wait(r"POLICY net.egress = OFF", 20, start=at)
        when = time.time()
        if said is None:
            return end(1, "la consola no aplico el corte con una sesion abierta · %s" % st.serial)
        time.sleep(5)
        late = [t for t in guest_frames(port) if t > when + 1.0]
        fin = s.run("cat /tmp/fin 2>/dev/null; echo VIVA") or ""
        again = s.run("wget -T 4 -O- http://10.0.2.2:%d/ 2>&1 | tail -1" % port) or ""
        print("descarga: %d bytes antes del corte; tramas al servidor desde 1 s despues: %d; adentro: %r; de nuevo: %r"
              % (sent[0], len(late), fin.strip()[-40:], again.strip()[-60:]))
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        if late:
            return end(1, "la descarga siguio despues del corte")
        if "VIVA" not in fin:
            return end(1, "el corte se llevo tambien la sesion del atacante")
        if not re.search(r"TERMINO-[1-9]", fin):
            return end(1, "quien bajaba no se entero de que la conexion murio")
        if "refused" not in again:
            return end(1, "una conexion nueva no se rechaza")
        return end(0, "el corte corta lo abierto y no rompe la sesion")
    except StageError as e:
        return end(3 if "already running" in str(e) else 2, str(e))
    finally:
        s.close(); st.stop(); web.shutdown()
        print("registros: %s" % WORK)


if __name__ == "__main__":
    sys.exit(main())
