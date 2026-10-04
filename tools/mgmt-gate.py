#!/usr/bin/env python3
"""Fase 2 · el canal de control contra la VM REAL (criterio de salida del roadmap, la mitad que no es invisibilidad).

Arranca el guest con una UART nueva en 0x2E8 (COM4) conectada a un socket del host y habla con mgmtd por el protocolo real.  No usa
sothostd: prueba el guest por si solo, con un cliente (tools/mgmt_client.py) que reusa el tercer parser, el de Python.

Comprueba, en este orden:
  - mgmtd arranca solo si hay UART, con exactamente 8 puertos de E/S, y el kernel NIEGA las sondas fuera de su rango;
  - el saludo negocia version y anuncia `ro` (y la feature `cfg1`: lecturas de configuracion); antes del saludo nada se atiende (NOHELLO); una version rara se rechaza;
  - PING / HEALTH / SESSIONS / PROCESSES / CHAIN / STOS contestan con datos coherentes;
  - TODA operacion CONTROL de sotabi (9..16) vuelve DENIED -- y, desde la Fase 6, tambien las de ESCRITURA de configuracion (48..63) mientras el despliegue no haya dado la capacidad -- y una que no existe, BADOP: no es lo mismo «no puedes» que «no hay»;
  - el canal sobrevive a basura, a tramas con CRC roto y a tramas cortadas, y lo CUENTA (nada se pierde en silencio);
  - la presencia de la UART no cambia el modo de arranque (sin COM2: demo con guion, no login de operador).

Exit: 0 PASS · 1 FAIL · 2 falta algo.  Usage: tools/mgmt-gate.py [--timeout S] [--com2]
"""
import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import mgmt_client as mc  # noqa: E402
from honey_ssh import HoneySession  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS" if ok else "FAIL") + " · " + name + (f"  [{detail}]" if detail else ""), flush=True)
    return ok


def free_port():
    import socket
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def qemu_args(work, com2, ssh_port, op_console=False):
    # COM1: un archivo (se lee el log) o, para manejar la sotShell como operador, un socket
    a = ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-monitor", "none",
         "-serial", (f"unix:{work}/com1.sock,server=on,wait=off" if op_console else f"file:{work}/com1.log")]
    if com2:
        a += ["-serial", f"file:{work}/com2.ndjson"]
    a += ["-enable-kvm", "-cpu", "host",
          "-kernel", f"{ROOT}/build/images/kernel-x86_64-pc99",
          "-initrd", f"{ROOT}/build/images/sotOs-root-image-x86_64-pc99",
          "-blockdev", f"driver=file,filename={work}/overlay.qcow2,node-name=f0",
          "-blockdev", "driver=qcow2,file=f0,node-name=disk0",
          "-device", "virtio-blk-pci,drive=disk0",
          "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56",
          # COM4: una UART bidireccional nueva, sin crear un COM3 (que la persona no tiene).  El host la ve como un socket.
          "-chardev", f"socket,id=ctl0,path={work}/ctl.sock,server=on,wait=off",
          "-device", "isa-serial,chardev=ctl0,iobase=0x2e8,irq=3"]
    return a


def wait_for(path, pattern, timeout, proc):
    rx = re.compile(pattern)
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return None
        try:
            with open(path, "rb") as f:
                m = rx.search(f.read().decode("utf-8", "replace"))
            if m:
                return m
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    return None


def body_ok(r, id_):
    return r is not None and r.get(1) == mc.T_RSP and r.get(2) == id_ and r.get(4) == mc.OK and 5 in r


ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def operator_sotctl():
    """El OPERADOR, en la consola de la sotShell (COM1), escribe `sotctl process`: mgmtd tiene que figurar en la lista, con el mismo pid que dice el canal.

    Es el camino real de `sotctl process` (sotShell -> orch -> truth-core -> procd), no el del canal: lo unico en comun es la tabla de procd, que es
    justo lo que se anuncio.  Con COM2 presente el arranque es el de operador (login), asi que este arranque difiere del de las demas pruebas.
    """
    import socket
    work = tempfile.mkdtemp(prefix="mgmt-gate-op.")
    proc = None
    try:
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", f"{ROOT}/build/images/sotfs.img", "-F", "raw", f"{work}/overlay.qcow2"], check=True)
        proc = subprocess.Popen(qemu_args(work, True, free_port(), op_console=True), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        end = time.time() + 120
        while not os.path.exists(f"{work}/com1.sock") and time.time() < end:
            time.sleep(0.5)
        con = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        con.connect(f"{work}/com1.sock")
        con.setblocking(False)
        buf = bytearray()

        def pump(secs):
            t_end = time.time() + secs
            while time.time() < t_end:
                try:
                    d = con.recv(65536)
                    if d: buf.extend(d)
                    elif d == b"": return
                except BlockingIOError:
                    time.sleep(0.1)

        def text():
            return ANSI.sub("", buf.decode("utf-8", "replace")).replace("\r", "")

        def wait_for(pat, secs):
            t_end = time.time() + secs
            while time.time() < t_end:
                pump(0.5)
                if re.search(pat, text()): return True
            return False

        ok = wait_for(r"Contrasena", 300)
        check("[operador] la consola de la sotShell llega al login", ok)
        if not ok:
            return
        time.sleep(2)
        con.sendall((os.environ.get("SOTOS_OP_PW", "sotdeception") + "\r").encode())
        pump(4)
        for _ in range(6):                                      # features -> services -> family -> persona -> confirm
            con.sendall(b"\r"); pump(2)
        mark = len(buf)
        con.sendall(b"sotctl process\r")
        got = wait_for(r"live sotboxes", 45)
        out = ANSI.sub("", bytes(buf[mark:]).decode("utf-8", "replace")).replace("\r", "")
        check("[operador] `sotctl process` responde en la sotShell", got, out[-300:] if not got else "")
        m = re.search(r"\[sotctl\]\s+(\d+)\s+(\d+)\s+t(\d)\s+(\d+)\s+mgmtd\b", out)
        check("[operador] `sotctl process` LISTA a mgmtd (sesion 0 = de sistema)", m is not None and m.group(4) == "0", (m.group(0) if m else out[-400:]))
        # y el canal dice lo mismo: el mismo pid, porque las dos vistas leen la misma tabla
        link2 = mc.Link(f"{work}/ctl.sock")
        link2.hello()
        i, r = link2.request(mc.OP["PROCESSES"])
        rows = (r.get(5, {}) if r else {}).get(2, [])
        mg = [x for x in rows if x.get(5) == "mgmtd"]
        check("[operador] el pid de mgmtd en `sotctl process` es el mismo que informa el canal", bool(m) and len(mg) == 1 and str(mg[0].get(0)) == m.group(1),
              f"sotctl={m.group(1) if m else None} canal={[x.get(0) for x in mg]}")
        link2.close()
        con.close()
    finally:
        if proc and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--com2", action="store_true", help="con COM2: arranque de operador (login) en vez de demo con guion")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--skip-operator", action="store_true", help="no arrancar la segunda VM (la sotShell como operador)")
    args = ap.parse_args()

    for p in ("build/images/kernel-x86_64-pc99", "build/images/sotfs.img", "build/images/sotOs-root-image-x86_64-pc99"):
        if not os.path.exists(os.path.join(ROOT, p)):
            print(f"[mgmt-gate] falta {p} · just build"); return 2
    if not os.access("/dev/kvm", os.W_OK):
        print("SKIP · no hay /dev/kvm"); return 0
    for t in ("qemu-system-x86_64", "qemu-img"):
        if shutil.which(t) is None:
            print(f"[mgmt-gate] falta {t}"); return 2
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("[mgmt-gate] BLOCKED: otro QEMU vivo"); return 3

    work = tempfile.mkdtemp(prefix="mgmt-gate.")
    proc = None
    link = None
    try:
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", f"{ROOT}/build/images/sotfs.img", "-F", "raw",
                        f"{work}/overlay.qcow2"], check=True)
        ssh_port = free_port()
        proc = subprocess.Popen(qemu_args(work, args.com2, ssh_port), stdout=subprocess.DEVNULL, stderr=open(f"{work}/qemu.err", "wb"),
                                start_new_session=True)
        print(f"[mgmt-gate] QEMU pid {proc.pid} · COM4 en {work}/ctl.sock", flush=True)

        m = wait_for(f"{work}/com1.log", r"\[mgmtd\] arriba[^\n]*", args.timeout, proc)
        com1 = open(f"{work}/com1.log", "rb").read().decode("utf-8", "replace") if os.path.exists(f"{work}/com1.log") else ""
        if not check("mgmtd arranca", m is not None, (m.group(0)[:150] if m else "no apareció «[mgmtd] arriba»")):
            print(com1[-3000:]); return 1
        ports = re.findall(r"spawn_native\((sotOs-[a-z]+)\): io-authority ports=(\d+)", com1)
        mg = [int(n) for (b, n) in ports if b == "sotOs-mgmtd"]
        check("mgmtd tiene EXACTAMENTE 8 puertos de E/S", mg == [8], f"{ports}")
        others = [(b, n) for (b, n) in ports if b != "sotOs-mgmtd" and b != "sotOs-shell" and n != "0"]
        check("ningun otro nativo ganó puertos", not others, f"{others}")
        a = re.search(r"autoridad: (\d+)/(\d+) puertos ajenos negados", com1)
        check("el kernel NIEGA las sondas fuera de 0x2E8-0x2EF", a is not None and a.group(1) == a.group(2) and int(a.group(2)) >= 8,
              a.group(0) if a else "sin línea de autoridad")
        if args.com2:
            check("con COM2 el arranque es el de operador", "operator" in com1.lower() or "login" in com1.lower())
        else:
            check("sin COM2 el arranque NO cambia (demo con guion, sin login de operador)",
                  not re.search(r"password:|operator login", com1, re.I), "")

        link = mc.Link(f"{work}/ctl.sock")
        # antes del saludo no se atiende nada
        i, r = link.request(mc.OP["PING"])
        check("antes del HELLO: NOHELLO", r is not None and r.get(1) == mc.T_ERR and r.get(4) == mc.NOHELLO, f"{r}")
        # una version imposible se rechaza y no abre la sesion
        r = link.hello(vmin=7, vmax=9)
        check("HELLO sin versión común: BADVER", r is not None and r.get(1) == mc.T_ERR and r.get(4) == mc.BADVER, f"{r}")
        r = link.hello()
        ack = r.get(5) if isinstance(r, dict) else None
        check("HELLO_ACK: versión 1, caps [ro], build", r is not None and r.get(1) == mc.T_ACK and ack and ack.get(0) == 1
              and ack.get(3) == ["ro"] and ack.get(2) == ["cfg1"] and isinstance(ack.get(1), str), f"{ack}")
        auth = (ack or {}).get(5, {})
        check("el saludo anuncia la autoridad medida (todas negadas)", auth.get(0, 0) >= 8 and auth.get(0) == auth.get(1), f"{auth}")
        boot_id = (ack or {}).get(4)

        i, r = link.request(mc.OP["PING"])
        pb = r.get(5, {}) if r else {}
        check("PING: RSP con el mismo boot_id", body_ok(r, i) and pb.get(0) == boot_id, f"{pb}")

        i, r = link.request(mc.OP["HEALTH"])
        hb = r.get(5, {}) if r else {}
        check("HEALTH: RAM, uptime real y sotboxes", body_ok(r, i) and hb.get(0, 0) > 0 and hb.get(5, 0) > 0 and 4 in hb, f"{hb}")
        # El uptime tiene que ser TIEMPO REAL: se mide contra el reloj del host, no contra lo que el guest dice de si mismo.
        t_a, up_a = time.time(), hb.get(5, 0)
        time.sleep(3.0)
        i, r = link.request(mc.OP["HEALTH"])
        hb2 = r.get(5, {}) if r else {}
        t_b, up_b = time.time(), hb2.get(5, 0)
        d_host, d_guest = (t_b - t_a) * 1000, up_b - up_a
        check("uptime: el avance del guest coincide con el reloj del host (±15%)", abs(d_guest - d_host) < 0.15 * d_host,
              f"host {d_host:.0f} ms · guest {d_guest} ms")

        for name, op, ok_keys in (("SESSIONS", mc.OP["SESSIONS"], (0, 1, 2)), ("PROCESSES", mc.OP["PROCESSES"], (0, 1, 2)),
                                  ("CHAIN", mc.OP["CHAIN"], (0, 1, 2))):
            i, r = link.request(op)
            b = r.get(5, {}) if r else {}
            check(f"{name}: página con total/cursor/filas", body_ok(r, i) and all(k in b for k in ok_keys) and isinstance(b.get(2), list)
                  and b.get(0, -1) >= len(b.get(2, [])), f"total={b.get(0)} filas={len(b.get(2, [])) if b else '?'}")
        i, r = link.request(mc.OP["PROCESSES"])
        rows = (r.get(5, {}) if r else {}).get(2, [])
        check("PROCESSES: cada fila trae pid, ppid, estado, tier, sesión y comm", all(set(x.keys()) == {0, 1, 2, 3, 4, 5} for x in rows), f"{rows[:2]}")
        mg_rows = [x for x in rows if x.get(5) == "mgmtd"]
        check("PROCESSES lista a mgmtd (el operador puede auditar al agente), con sesion 0 = de sistema", len(mg_rows) == 1 and mg_rows[0].get(4) == 0, f"{mg_rows}")
        mgmtd_pid = mg_rows[0].get(0) if mg_rows else None

        # --- la cadena de engaño de daVE: lo que mintio el sistema hasta ahora (acumulado de las cajas que terminaron) ---
        i, r = link.request(mc.OP["CHAIN_DAVE"])
        db = r.get(5, {}) if r else {}
        drows = db.get(2, [])
        last = drows[-1] if drows else {}
        com1_now = open(f"{work}/com1.log", "rb").read().decode("utf-8", "replace")
        ran_policy = re.search(r"\[dave\] deception · .* · aplicada (\d+) veces · mintio (\d+)", com1_now)
        check("CHAIN_DAVE: la ultima fila es el acumulado desde el arranque", body_ok(r, i) and last.get(0) == 0xFFFF and len(last.get(4, [])) == 7 and len(last.get(5, [])) == 7, f"{last}")
        if ran_policy:
            ap, mu = sum(last.get(4, [])), sum(last.get(5, []))
            check("CHAIN_DAVE: el acumulado refleja las politicas que ya corrieron (aplicada > 0, mintio > 0)", ap > 0 and mu > 0 and last.get(1, 0) >= 1, f"aplicada={ap} mintio={mu} cajas={last.get(1)} · la consola dice «{ran_policy.group(0)[:90]}»")
            # OTRA fuente: lo que la consola imprimio caja por caja tiene que sumar exactamente lo que el canal informa (esperando a que no corran mas cajas)
            pat = re.compile(r"\[dave\] deception · .*? · aplicada (\d+) veces · mintio (\d+)")
            def logged():
                t = open(f"{work}/com1.log", "rb").read().decode("utf-8", "replace")
                ms = pat.findall(t)
                return len(ms), sum(int(a) for a, _ in ms), sum(int(b) for _, b in ms)
            prev, stable_since = logged(), time.time()
            while time.time() - stable_since < 4:
                time.sleep(1)
                cur = logged()
                if cur != prev:
                    prev, stable_since = cur, time.time()
            i, r = link.request(mc.OP["CHAIN_DAVE"])
            last2 = ((r.get(5, {}) if r else {}).get(2) or [{}])[-1]
            n_lines, lap, lmu = prev
            check("CHAIN_DAVE coincide con la consola: lo que el canal dice que daVE aplico/mintio == la suma de los resumenes por caja",
                  (sum(last2.get(4, [])), sum(last2.get(5, []))) == (lap, lmu), f"canal {sum(last2.get(4, []))}/{sum(last2.get(5, []))} · consola {lap}/{lmu} en {n_lines} cajas con politica")
        else:
            print("[mgmt-gate] INFO · ninguna politica de daVE habia corrido todavia: se comprueba la forma, no el contenido")

        i, r = link.request(mc.OP["STOS"])
        sb = r.get(5, {}) if r else {}
        check("STOS: estadísticas del servidor STO", body_ok(r, i) and isinstance(sb.get(0), dict) and sb[0].get(3) == 64, f"{sb.get(0)}")

        # --- una sesion de atacante VIVA: orch esta en su bucle de faltas y mgmtd tiene que seguir contestando ---
        hs = HoneySession(ssh_port)
        opened = hs.open()
        sshp = hs if opened else None
        check("sesion de atacante abierta por SSH (honey)", opened)
        if sshp is not None:
            time.sleep(1.5)
            i, r = link.request(mc.OP["SESSIONS"])
            b = r.get(5, {}) if r else {}
            rows = b.get(2, [])
            check("SESSIONS durante el ataque: una sesion viva con persona, shell y pids", body_ok(r, i) and b.get(0, 0) >= 1 and rows
                  and isinstance(rows[0].get(3), str) and rows[0].get(3) and isinstance(rows[0].get(5), list) and len(rows[0][5]) >= 1,
                  f"{rows[:1]}")
            i, r = link.request(mc.OP["PROCESSES"])
            pr = (r.get(5, {}) if r else {}).get(2, [])
            check("PROCESSES durante el ataque: hay filas de la sesion (sesion != 0)", any(x.get(4, 0) != 0 for x in pr), f"{[ (x.get(5), x.get(4)) for x in pr]}")
            i, r = link.request(mc.OP["CHAIN"])
            cr = (r.get(5, {}) if r else {}).get(2, [])
            check("CHAIN durante el ataque: functor por sotbox vivo", len(cr) >= 1 and all(x.get(4) in (0, 1, 2, 3) for x in cr), f"{cr[:2]}")
            ps_out = sshp.run("ps")
            check("el atacante NO ve a mgmtd en su `ps` (aunque el operador si lo ve en `sotctl process`)", "mgmtd" not in ps_out, ps_out[:120])
            n_ok = 0
            for _ in range(10):
                i, r = link.request(mc.OP["HEALTH"], timeout=3)
                n_ok += 1 if body_ok(r, i) else 0
                time.sleep(0.2)
            check("10 HEALTH seguidos con el atacante vivo", n_ok == 10, f"{n_ok}/10")
            sshp.close()

        # --- lectura por capacidad: las CONTROL de sotabi vuelven DENIED, lo inexistente BADOP ---
        denied = {}
        for op in range(9, 17):
            i, r = link.request(op)
            denied[op] = (r.get(4) if r and r.get(1) == mc.T_RSP else None)
        check("sotabi CONTROL 9..16: todas DENIED", all(v == mc.DENIED for v in denied.values()), f"{denied}")
        bad = {}
        for op in (4, 5, 6, 7, 8, 17, 35, 99, 65535):
            i, r = link.request(op)
            bad[op] = (r.get(4) if r and r.get(1) == mc.T_RSP else None)
        check("operaciones inexistentes o sin implementar: BADOP (no DENIED)", all(v == mc.BADOP for v in bad.values()), f"{bad}")

        # --- Fase 6: la ESCRITURA transaccional es una capacidad que el despliegue no dio (sin fw_cfg `opt/sotos/mgmt_write`): vuelve DENIED, no BADOP ni un error de otra cosa ---
        wr = {}
        for op in (48, 49, 50, 51, 52, 63):
            body = {0: 1, 1: 0, 2: [{0: 1, 1: 0, 2: 2}]} if op == 48 else {0: 1}
            i, r = link.request(op, body)
            wr[op] = (r.get(4) if r and r.get(1) == mc.T_RSP else None)
        check("Fase 6 · sin la capacidad de escritura, PREPARE/COMMIT/ROLLBACK/REVERT (48..51) y todo 52..63 son DENIED", all(v == mc.DENIED for v in wr.values()), f"{wr}")
        i, r = link.request(mc.OP["CFG_GET"])
        cb = r.get(5, {}) if r and r.get(4) == mc.OK else {}
        check("Fase 6 · las LECTURAS de configuracion si contestan: CFG_GET con persona, egreso y «escritura habilitada = 0»", cb.get(6) == 0 and cb.get(1, 0) >= 2 and cb.get(2) in (0, 1, 3), f"{r}")
        i, r = link.request(mc.OP["CFG_HISTORY"])
        check("Fase 6 · CFG_HISTORY: pagina vacia (no hay motor sin escritura)", r is not None and r.get(4) == mc.OK and r.get(5, {}).get(0) == 0, f"{r}")
        i, r = link.request(mc.OP["CFG_TXN"], {0: 1})
        check("Fase 6 · CFG_TXN de una transaccion que no existe es NOTFOUND (no DENIED: es una lectura)", r is not None and r.get(4) == mc.NOTFOUND, f"{r}")

        # --- robustez del canal ---
        before = link.request(mc.OP["PING"])[1].get(5, {})
        link.send_raw(bytes(range(256)) * 3)                                   # basura sin SYNC
        good = mc.mv.frame(mc.mv.enc({0: 1, 1: mc.T_REQ, 2: 777, 3: 0}))
        link.send_raw(good[:-1] + bytes([good[-1] ^ 1]))                       # CRC roto
        link.send_raw(good[:6])                                                # trama cortada, seguida de una buena
        i, r = link.request(mc.OP["PING"], id_=778)
        after = r.get(5, {}) if r else {}
        check("tras basura + CRC roto + trama cortada el canal sigue vivo", body_ok(r, i), f"{r}")
        check("y lo CUENTA (bad_frames/junk_bytes suben)", after.get(2, 0) > before.get(2, 0) or after.get(4, 0) > before.get(4, 0),
              f"antes {before} · despues {after}")
        link.send_raw(mc.mv.frame(b"\xff\xff\xff"))                            # trama valida con CBOR invalido
        r = link.recv_frame()
        check("payload que no es CBOR canónico: ERR BADMSG", r is not None and r.get(1) == mc.T_ERR and r.get(4) == mc.BADMSG, f"{r}")
        i, r = link.request(mc.OP["PING"], ver=9)
        check("versión distinta de la negociada: ERR BADVER", r is not None and r.get(1) == mc.T_ERR and r.get(4) == mc.BADVER, f"{r}")
        i, r = link.request(mc.OP["SESSIONS"], body={0: "no-es-un-uint"})
        check("argumento mal tipado: BADARGS", r is not None and r.get(4) == mc.BADARGS, f"{r}")
        i, r = link.request(mc.OP["SESSIONS"], body=[1, 2, 3])
        check("un body que no es un mapa: BADARGS (no se ignora en silencio)", r is not None and r.get(4) == mc.BADARGS, f"{r}")
        i, r = link.request(mc.OP["SESSIONS"], body={0: 5})
        b = r.get(5, {}) if r else {}
        check("un cursor pasado del final devuelve una pagina vacia, no un error ni memoria ajena", body_ok(r, i) and b.get(2) == [] and b.get(1) <= b.get(0, 0), f"{b}")
        for cur in (0xFFFFFFFF, 0x80000000, 0xFFFFFFFFFFFFFFFF, 1 << 40):
            for opn in ("SESSIONS", "PROCESSES", "CHAIN", "CHAIN_DAVE", "STOS"):
                i, r = link.request(mc.OP[opn], body={0: cur})
                b = r.get(5, {}) if r else {}
                rows_ = b.get(2) if opn != "STOS" else b.get(3)
                if not (body_ok(r, i) and rows_ == []):
                    check(f"cursor hostil {cur:#x} en {opn}: pagina vacia", False, f"{r}")
                    break
            else:
                continue
            break
        else:
            check("cursores hostiles (2^31, 2^32-1, 2^40, 2^64-1) en las cinco listas: paginas vacias, el agente sigue vivo", True)

        # --- latencia de ida y vuelta (la UART emulada modela el baudio: es un numero, no una promesa) ---
        t0 = time.time(); N = 20
        for _ in range(N):
            link.request(mc.OP["HEALTH"])
        rt = (time.time() - t0) / N * 1000
        print(f"[mgmt-gate] HEALTH ida y vuelta: {rt:.1f} ms de media sobre {N}")
        check("latencia de HEALTH bajo el plazo de 2 s del protocolo", rt < 2000, f"{rt:.1f} ms")

        check("la VM sigue viva al final", proc.poll() is None)
    finally:
        if link: link.close()
        if proc and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        if args.keep:
            print(f"[mgmt-gate] --keep: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    if not args.skip_operator:
        print("== arranque de OPERADOR (COM2 presente: login en la sotShell)", flush=True)
        operator_sotctl()

    bad = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(bad)}/{len(RESULTS)} comprobaciones" + (f" · FALLARON: {bad}" if bad else ""))
    print("PASS · mgmt-gate" if not bad else "FAIL · mgmt-gate")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
