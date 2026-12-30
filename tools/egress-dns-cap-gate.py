#!/usr/bin/env python3
"""egress-dns-cap · con la salida guardada, preguntar nombres se puede; sacar datos en los nombres, no.

En `guarded` el puerto 53 sale hacia los resolvedores de sotOs, y un nombre es un mensaje: cualquiera que tuviera un
dominio propio podia sacar por ahi lo que quisiera (S-044).

  1. el atacante pregunta dos nombres corrientes: en la captura de QEMU salen;
  2. manda un archivo en trozos, un trozo por nombre, mucho mas de lo que pregunta una persona;
  3. en la captura, de esos trozos sale lo que dice el tope (lucas/dns_meter.h) y no mas, y llego a salir alguno: el
     tope corta, no apaga;
  4. adentro la consulta cortada se contesta REFUSED, y la sesion sigue viva;
  5. el corte deja el hallazgo.

Los nombres terminan en `.invalid`, que no es de nadie.  No hace falta Internet: se mira lo que sale, no lo que vuelve.
Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
"""
import os
import re
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
WORK = Path("/tmp/egress-dns-cap-%d" % time.time())
PCAP = WORK / "red.pcap"
os.environ["SOTOS_DEMO_EGRESS"] = "guarded"
os.environ["SOTOS_DEMO_QEMU_EXTRA"] = "-object filter-dump,id=dump0,netdev=net0,file=%s" % PCAP
from demo import script as S  # noqa: E402
from demo.stage import Stage, StageError  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402

GUEST = bytes.fromhex("525400123456")
H = (ROOT / "include/lucas/dns_meter.h").read_text()
BURST, RATE = (int(re.search(r"#define %s\s+(\d+)u" % n, H).group(1)) for n in ("DNS_METER_BURST", "DNS_METER_PER_SEC"))
PIECES = 260


def queries():
    """{nombre: largo del mensaje} de lo que el invitado mando a algun puerto 53; un reintento es la misma consulta."""
    data, off, out = PCAP.read_bytes(), 24, {}
    while off + 16 <= len(data):
        n = struct.unpack("<I", data[off + 8:off + 12])[0]
        f = data[off + 16:off + 16 + n]; off += 16 + n
        if len(f) < 60 or f[6:12] != GUEST or f[12:14] != b"\x08\x00" or f[23] != 17:
            continue
        udp = f[14 + (f[14] & 15) * 4:]
        if struct.unpack(">H", udp[2:4])[0] != 53:
            continue
        msg, name, i = udp[8:struct.unpack(">H", udp[4:6])[0]], [], 12
        while i < len(msg) and msg[i]:
            name.append(msg[i + 1:i + 1 + msg[i]].decode("latin1")); i += 1 + msg[i]
        out[".".join(name)] = len(msg)
    return out


def end(code, text):
    print(text)
    print("=== EGRESS-DNS-CAP: %s ===" % ("PASS", "FAIL", "INCONCLUSIVE", "BLOCKED")[code])
    return code


def main():
    if not os.access("/dev/kvm", os.W_OK):
        return end(3, "sin /dev/kvm")
    WORK.mkdir(parents=True, exist_ok=True)
    st, s = Stage(ROOT, WORK, display="none"), HoneySession(18022)
    try:
        st.start()
        if st.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            return end(2, "no llego a la consola del operador · %s" % st.serial)
        if not s.open():
            return end(2, "la sesion SSH no abrio · %s" % st.serial)
        s.run("nslookup uno.invalid; nslookup dos.invalid", 60)
        first = queries()
        t0 = time.time()
        s.run("i=0; while [ $i -lt %d ]; do nslookup -type=a p$i.%s.invalid >/tmp/r 2>&1; i=$((i+1)); done; echo LISTO"
              % (PIECES, "a" * 40), 120)
        took = time.time() - t0
        last = s.run("cat /tmp/r; echo VI\"\"VA") or ""
        out = {n: v for n, v in queries().items() if re.match(r"p\d+\.a{40}\.", n)}
        limit = BURST + RATE * (took + 30)
        found = st.serial_bytes().decode("utf-8", "replace").count("DNS CORTADO")
        print("corrientes: %s; trozos que salieron: %d de %d (%d bytes en %d s; el tope da %d); avisos: %d; la ultima: %r"
              % (sorted(first), len(out), PIECES, sum(out.values()), took, limit, found, last.strip()[-90:]))
        faults = st.faults(S.HOST_FAULTS)
        if faults:
            return end(1, "fallo del host: %s" % faults)
        if not {"uno.invalid", "dos.invalid"} <= set(first):
            return end(1, "una consulta corriente no salio")
        if "VIVA" not in last:
            return end(2, "la sesion no contesto despues de los %d nombres" % PIECES)
        if not out:
            return end(2, "ningun trozo llego a salir: no se midio un tope")
        if sum(out.values()) > limit or len(out) == PIECES:
            return end(1, "por los nombres salio mas de lo que dice el tope")
        # uno largo, como los de un tunel de verdad (con 64 letras de lugar no se leia, y quien preguntaba no oia nada)
        s.run("nslookup -type=a %s.invalid >/tmp/largo 2>&1" % ".".join(["b" * 60] * 3), 40)
        long_one = s.run("cat /tmp/largo") or ""
        if any("bbbb" in n for n in queries()) or "REFUSED" not in long_one:
            return end(1, "un nombre largo no se trata igual: %r" % long_one[-80:])
        if "REFUSED" not in last:
            return end(1, "la consulta cortada no se contesta REFUSED")
        if not found:
            return end(1, "se corto sin dejar dicho nada")
        return end(0, "lo corriente pasa, lo demas se corta y queda dicho")
    except StageError as e:
        return end(3 if "already running" in str(e) else 2, str(e))
    finally:
        s.close(); st.stop()
        print("registros: %s" % WORK)


if __name__ == "__main__":
    sys.exit(main())
