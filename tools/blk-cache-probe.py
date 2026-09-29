#!/usr/bin/env python3
"""sotOs · que regimen de cache tiene de verdad el disco.

POR QUE ESTE PROBE EXISTE ANTES QUE CUALQUIER CODIGO.

El arbol arrastra un TODO --VIRTIO_BLK_T_FLUSH sin negociar-- y tres notas en
docs/known-gaps.md que lo dan por sentado con la misma premisa: "los datos
pueden quedar en el cache del host, asi que el WAL no sobrevive un corte de
luz". Nadie midio esa premisa. Y hay una razon concreta para dudar de ella:

  src/sotfs/storage_virtio_blk.c:287 escribe `io_out32(0x04, 0)`, o sea features
  = 0, y el offset 0x00 (Device Features) no se lee en ninguna linea. QEMU, en
  virtio_blk_set_status, cuando el guest llega a DRIVER_OK hace

      if (!has_feature(CONFIG_WCE))
          blk_set_enable_write_cache(s->blk, has_feature(FLUSH));

  Con features=0 no se negocia ni FLUSH ni CONFIG_WCE, asi que QEMU APAGA el
  write cache del BlockBackend. Y con el cache apagado el block layer le mete
  BDRV_REQ_FUA a cada escritura.

Si eso es asi, el TODO no agrega durabilidad: la TRUECA. Negociar FLUSH prende
el writeback y a partir de ahi nada es durable hasta el proximo flush --se gana
mucha velocidad y se pierde la durabilidad de un corte a mitad de sesion, que
hoy seria gratis--. Ademas reabriria el frame torn: el comentario de
wal.c:625-629 justifica el orden payload-antes-que-header diciendo "si el header
aterrizo, el payload ya bajo", y eso vale a nivel de completion del device, no
de plato: con writeback el host puede bajarlos en cualquier orden.

O sea que el numero que este probe saca decide si el item se hace, se hace al
reves, o no se hace.

EL EXPERIMENTO, y por que tiene dos muestras y no una.

query-block reporta `inserted.cache.writeback`. Queda por ver si ese campo es
el valor VIVO de blk_enable_write_cache --el que muta set_status-- o el modo
configurado en el -drive. Si fuera lo configurado, la medicion no contesta nada.
Se decide sin leer una linea de QEMU: ningun gate del arbol pasa `cache=` en el
cmdline (verificado sobre justfile y tools/), asi que el BlockBackend NACE en el
default, que es writeback. Entonces:

  · muestra TEMPRANA, antes de que el invitado llegue a DRIVER_OK
  · muestra TARDIA, despues

Si el campo cambia entre las dos, es el valor vivo y la hipotesis queda medida.
Si no cambia nunca, el campo es el configurado y hay que decirlo, no inventar
una conclusion.

Uso: blk-cache-probe.py <qmp.sock> <serial.log> [segundos]
"""
import json, socket, sys, time

QMP    = sys.argv[1]
SERIAL = sys.argv[2]
BUDGET = float(sys.argv[3]) if len(sys.argv) > 3 else 120.0

MID = "·"


class Qmp:
    """Mismo molde que tools/f12-probe.py."""

    def __init__(self, path):
        for _ in range(80):
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.1)
        else:
            raise SystemExit("qmp connect timeout")
        self.f = self.s.makefile("rwb", buffering=0)
        self.f.readline()
        self.cmd("qmp_capabilities")

    def cmd(self, ex, **a):
        m = {"execute": ex}
        if a:
            m["arguments"] = a
        self.f.write((json.dumps(m) + "\n").encode())
        while True:
            r = json.loads(self.f.readline())
            if "return" in r or "error" in r:
                return r


def cache_state(q):
    """(writeback, direct, no_flush) del primer device con medio insertado."""
    r = q.cmd("query-block").get("return", [])
    for dev in r:
        ins = dev.get("inserted")
        if not ins:
            continue
        c = ins.get("cache", {})
        return (c.get("writeback"), c.get("direct"), c.get("no-flush"),
                dev.get("device") or dev.get("qdev") or "?")
    return (None, None, None, "?")


def stats(q):
    """(wr_ops, wr_bytes, flush_ops, wr_ns) sumados sobre los devices.

    wr_total_time_ns es el que cierra el SEGUNDO eslabon. query-block dice si
    el cache esta apagado; que estar apagado implique un fsync del host por
    escritura es interno de QEMU y no se puede leer desde este arbol. Pero se
    puede medir su consecuencia: el costo por escritura. Contra un arranque
    identico con `cache=unsafe` --que le dice a QEMU que ignore los flushes--
    la diferencia de tiempo por write ES la durabilidad que se esta pagando.
    """
    r = q.cmd("query-blockstats").get("return", [])
    wr = by = fl = ns = 0
    for dev in r:
        s = dev.get("stats") or {}
        wr += s.get("wr_operations", 0)
        by += s.get("wr_bytes", 0)
        fl += s.get("flush_operations", 0)
        ns += s.get("wr_total_time_ns", 0)
    return wr, by, fl, ns


def serial_has(marker):
    try:
        with open(SERIAL, "rb") as fh:
            return marker.encode() in fh.read()
    except FileNotFoundError:
        return False


def main():
    t0 = time.time()
    q = Qmp(QMP)
    print("=== regimen de cache del disco " + MID + " medido, no deducido ===")

    early = cache_state(q)
    e_wr, e_by, e_fl, e_ns = stats(q)
    print("muestra TEMPRANA (invitado todavia no llego a DRIVER_OK):")
    print("  device=%s writeback=%s direct=%s no-flush=%s" % (early[3], early[0], early[1], early[2]))
    print("  wr_ops=%d wr_bytes=%d flush_ops=%d" % (e_wr, e_by, e_fl))

    # Seguir el campo hasta que el invitado negocie (o hasta agotar presupuesto).
    transitions = []
    seen = early[0]
    driver_ok_at = None
    late = early
    while time.time() - t0 < BUDGET:
        time.sleep(0.15)
        cur = cache_state(q)
        if cur[0] != seen:
            transitions.append((round(time.time() - t0, 2), seen, cur[0],
                                serial_has("[virtio-blk] init done")))
            seen = cur[0]
        late = cur
        if driver_ok_at is None and serial_has("[virtio-blk] init done"):
            driver_ok_at = round(time.time() - t0, 2)
            # una muestra inmediatamente despues del DRIVER_OK del invitado
            post = cache_state(q)
            p_wr, p_by, p_fl, p_ns = stats(q)
            print("\nel invitado llego a DRIVER_OK a los %.2fs:" % driver_ok_at)
            print("  writeback=%s direct=%s no-flush=%s" % (post[0], post[1], post[2]))
            print("  wr_ops=%d wr_bytes=%d flush_ops=%d" % (p_wr, p_by, p_fl))
        if driver_ok_at is not None and time.time() - t0 > driver_ok_at + 25:
            break

    l_wr, l_by, l_fl, l_ns = stats(q)
    print("\nmuestra TARDIA (%.1fs de arranque):" % (time.time() - t0))
    print("  writeback=%s direct=%s no-flush=%s" % (late[0], late[1], late[2]))
    print("  wr_ops=%d wr_bytes=%d flush_ops=%d" % (l_wr, l_by, l_fl))
    if l_wr:
        print("  COSTO POR ESCRITURA = %.1f us  (wr_total_time_ns/wr_ops)"
              % (l_ns / l_wr / 1000.0))

    print("\ntransiciones de writeback observadas: %d" % len(transitions))
    for t, a, b, dok in transitions:
        print("  t=%6.2fs  %s -> %s  (virtio-blk init done ya en el log: %s)" % (t, a, b, dok))

    print("\n=== lectura ===")
    if not transitions and early[0] == late[0]:
        print("  El campo NO cambio en todo el arranque. Dos explicaciones y este")
        print("  probe no las separa: o el invitado no mueve el cache, o")
        print("  query-block reporta el modo CONFIGURADO y no el vivo.")
        if late[0] is False:
            print("  writeback=false con un cmdline que nunca paso cache=: el default")
            print("  de QEMU es writeback, asi que algo lo apago. Eso solo puede")
            print("  haber sido la negociacion del invitado.")
        elif late[0] is True:
            print("  writeback=true: el disco esta cacheando en el host. La premisa")
            print("  del TODO se sostiene y el flush hace falta de verdad.")
    else:
        print("  El campo CAMBIO durante el arranque, o sea que es el valor VIVO de")
        print("  blk_enable_write_cache y no el modo del -drive. La hipotesis queda")
        print("  medible con este instrumento.")

    if l_fl == 0:
        print("  flush_operations = 0: el invitado no mando NI UN T_FLUSH en todo el")
        print("  arranque, que es lo que se espera con vblk_flush() como stub.")
    else:
        print("  flush_operations = %d: alguien esta mandando flushes." % l_fl)

    # Linea maquina-legible para el gate. Una sola, con todo lo que decide,
    # para que el gate no tenga que parsear prosa: la prosa de arriba es para
    # el que lee el log, esta es para el que asierta.
    print("\n[blkprobe] writeback_early=%s writeback_late=%s no_flush=%s "
          "transitions=%d wr_ops=%d wr_bytes=%d flush_ops=%d us_per_write=%.1f"
          % (early[0], late[0], late[2], len(transitions), l_wr, l_by, l_fl,
             (l_ns / l_wr / 1000.0) if l_wr else 0.0))


if __name__ == "__main__":
    main()
