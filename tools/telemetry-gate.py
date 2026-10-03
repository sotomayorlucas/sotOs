#!/usr/bin/env python3
"""Fase 3 · telemetria en vivo, contra la VM REAL (criterio de salida del roadmap).

    «Un fork crece en vivo en el navegador, y el mismo evento aparece en la UI y en el archivo NDJSON con identico id.»

Arranca el daemon con el perfil de laboratorio (telemetria + canal de control + entrada de consola), la VM real, y:
  * una sesion de atacante por el SSH señuelo (subshells anidados = forks, un canario, un archivo de contraseñas) y el OPERADOR en la sotShell
    (`dave cpuevade.exe` = un PE real de la personalidad Windows; `fork-bomb` = un arbol de procesos que crece);
  * un cliente del WebSocket en vivo y un receptor syslog UDP, ambos desde el principio;
  * y a mitad de camino MATA AL DAEMON (la VM sigue viva: R7), la sesion de atacante sigue produciendo eventos con el daemon caido, y un daemon nuevo
    readopta la VM.

Despues compara CUATRO vistas del mismo flujo -- lo que vio el WebSocket, lo que guardo la base (REST), lo que quedo en los archivos NDJSON exportados y lo
que llego por syslog -- y exige que sean EL MISMO conjunto de eventos con EL MISMO texto, sin huecos de `seq`, sin repetidos y sin una sola linea rechazada.
Cada registro del host se valida ademas contra el esquema JSON del contrato (tools/sottrace_schema.py, vista host).

Exit: 0 PASS · 1 FAIL · 2 falta algo.   Usage: tools/telemetry-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from honey_ssh import HoneySession  # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", os.path.join(HERE, "sothostd-gate.py"))
shd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shd)

FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok:
        FAILS.append(name)
    return ok


def info(msg):
    print("INFO · " + msg, flush=True)


def free_port(udp=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TelWS(threading.Thread):
    """Un cliente del WebSocket de telemetria: guarda el texto EXACTO del registro de cada frame y cuando llego."""
    def __init__(self, port, since):
        super().__init__(daemon=True)
        self.ws = shd.WS(port, f"/api/v1/telemetry/ws?since={since}")
        self.frames = []            # (t_local_ms, raw_text, parsed)
        self.lagged = 0
        self.hello = None
        self.alive = self.ws.status == 101
        self.start()

    def run(self):
        pre = '{"type":"event","e":'
        try:
            while True:
                op, p = self.ws.recv()
                if op == 8:
                    break
                if op != 1:
                    continue
                t = p.decode("utf-8")
                if t.startswith(pre):
                    raw = t[len(pre):-1]
                    self.frames.append((int(time.time() * 1000), raw, json.loads(raw)))
                else:
                    o = json.loads(t)
                    if o.get("type") == "hello": self.hello = o
                    if o.get("type") == "lagged": self.lagged += o.get("missed", 0)
        except (EOFError, OSError, ValueError):
            pass
        self.alive = False


class Syslog(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.s.settimeout(0.5)
        self.port = self.s.getsockname()[1]
        self.msgs = []
        self.stop = False
        self.start()

    def run(self):
        while not self.stop:
            try:
                d, _ = self.s.recvfrom(65535)
                self.msgs.append(d.decode("utf-8", "replace"))
            except socket.timeout:
                pass
            except OSError:
                break


def stat(api):
    st, j = api.call("GET", "/api/v1/telemetry/stats")
    return j if st == 200 else None


def settle(api, quiet=5.0, timeout=60):
    """Espera a que el conteo de eventos deje de crecer durante `quiet` segundos."""
    last, since = None, time.time()
    end = time.time() + timeout
    while time.time() < end:
        s = stat(api)
        n = s["store"]["events"] if s else -1
        if n != last:
            last, since = n, time.time()
        elif time.time() - since >= quiet:
            return n
        time.sleep(0.5)
    return last


def all_events(api):
    out, since = [], 0
    while True:
        st, j = api.call("GET", f"/api/v1/telemetry/events?since={since}&limit=2000")
        if st != 200 or not j["events"]:
            break
        out += j["events"]
        since = j["events"][-1]["unmapped"]["sotos"]["seq"]
        if len(j["events"]) < 2000:
            break
    return out


def exported(state, instance):
    d = os.path.join(state, instance, "export")
    lines = []
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            lines += [l for l in open(os.path.join(d, f), encoding="utf-8").read().split("\n") if l]
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18580)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not os.access("/dev/kvm", os.W_OK):
        print("SKIP · no hay /dev/kvm"); return 0
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("[telemetry-gate] BLOCKED: otro QEMU vivo"); return 3
    for t in ("build/images/kernel-x86_64-pc99", "build/images/sotfs.img", "build/images/sotOs-root-image-x86_64-pc99"):
        if not os.path.exists(os.path.join(ROOT, t)):
            print(f"[telemetry-gate] falta {t} · just build"); return 2

    state = tempfile.mkdtemp(prefix="tel-gate.")
    ssh_port, sl = free_port(), Syslog()
    text = open(a.profile).read().replace("../../build/images", os.path.join(ROOT, "build/images"))
    text = text.replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    text = text.replace('# syslog = "udp://127.0.0.1:514"', f'syslog = "udp://127.0.0.1:{sl.port}"')
    prof = os.path.join(state, "profile.toml")
    open(prof, "w").write(text)
    inst = re.search(r'name = "([a-z0-9-]+)"', text).group(1)
    log = os.path.join(state, "daemon.log")
    pidfile = os.path.join(state, inst, "qemu.pid")

    d1 = shd.Daemon(a.bin, prof, state, a.port, log)
    d2 = None
    ws1 = ws2 = con = hs = None
    try:
        api = d1.start()
        print(f"== daemon 1 en 127.0.0.1:{a.port} · estado {state}", flush=True)
        st, j = api.call("POST", "/api/v1/vm/start", {})
        check("la VM arranca", st == 200 and j and j.get("state") == "running", (st, j))
        ws1 = TelWS(a.port, 0)
        check("el WebSocket de telemetria conecta", ws1.alive)

        # ── el guest esta arriba cuando mgmtd contesta; la telemetria, cuando hay eventos ──
        st, h = shd.wait_guest(api, 120)
        check("el guest esta arriba (mgmtd contesta por el canal de control)", st == 200)
        t0 = time.time()
        while time.time() - t0 < 60 and not (stat(api) or {"store": {"events": 0}})["store"]["events"]:
            time.sleep(1)
        s0 = stat(api)
        check("hay eventos en la base desde el arranque (COM2 -> archivo -> base)", s0 and s0["store"]["events"] > 0, s0 and s0["store"])

        # ── el OPERADOR en la sotShell: una caja de la personalidad Windows y un arbol de procesos que crece ──
        con = shd.Console(a.port)
        check("la consola de la sotShell llega al login", con.wait_for("Contrasena", 240))
        time.sleep(2)
        con.send((os.environ.get("SOTOS_OP_PW", "sotdeception") + "\r").encode()); time.sleep(4)
        for _ in range(6):
            con.send(b"\r"); time.sleep(2)
        n_before_fork = (stat(api) or {"store": {"events": 0}})["store"]["events"]
        con.send(b"dave cpuevade.exe\r"); time.sleep(18)
        t_fork0 = time.time()
        con.send(b"fork-bomb\r"); time.sleep(12)
        n_after = settle(api, quiet=4, timeout=40)
        check("el operador genero eventos nuevos (dave cpuevade.exe + fork-bomb)", n_after and n_after > n_before_fork, (n_before_fork, n_after))

        # ── el ATACANTE por el SSH señuelo ──
        hs = HoneySession(ssh_port)
        check("sesion de atacante abierta por SSH", hs.open())
        hs.run("( ( ( id ); true ); true ); echo fork-anidado")
        hs.run("cat /etc/shadow; cat /root/.aws/credentials 2>/dev/null; ls /tmp")
        n1 = settle(api, quiet=4, timeout=40)

        # ── el daemon MUERE; la VM y la sesion siguen; el daemon nuevo la readopta ──
        pre_kill = len(ws1.frames)
        d1.stop()
        time.sleep(1.0)
        hs.run("( ( echo mientras-el-daemon-esta-caido ) ); cat /etc/passwd; ls /etc")
        time.sleep(3)
        d2 = shd.Daemon(a.bin, prof, state, a.port + 1, log)
        api = d2.start()
        s = api.status()
        check("el daemon nuevo READOPTA la VM", s["state"] == "running" and s.get("adopted") is True, (s["state"], s.get("adopted")))
        last_seq = max([f[2]["unmapped"]["sotos"]["seq"] for f in ws1.frames] or [0])
        ws2 = TelWS(a.port + 1, last_seq)
        hs.run("( ( echo despues-de-readoptar ) ); id")
        n2 = settle(api, quiet=6, timeout=60)
        hs.close(); hs = None
        info(f"eventos en la base: {n_before_fork} antes del operador · {n1} tras el atacante · {n2} al final · el WebSocket 1 vio {pre_kill} antes de la muerte del daemon")

        # ── LAS CUATRO VISTAS ──
        time.sleep(3)                                              # que el exportador y syslog drenen
        db = all_events(api)
        seqs = [e["unmapped"]["sotos"]["seq"] for e in db]
        check("la base tiene los eventos con `seq` consecutivo 1..N: ni un hueco ni un repetido",
              seqs == list(range(1, len(seqs) + 1)), f"{len(seqs)} eventos · primeros/ultimos {seqs[:3]}..{seqs[-3:]}")
        by_seq_db = {e["unmapped"]["sotos"]["seq"]: e for e in db}

        frames = {}
        for ws in (ws1, ws2):
            for t_ms, raw, o in ws.frames:
                frames.setdefault(o["unmapped"]["sotos"]["seq"], raw)
        check("el WebSocket (los dos daemons juntos) vio EXACTAMENTE los mismos eventos que la base",
              sorted(frames) == sorted(by_seq_db), f"WS {len(frames)} · base {len(by_seq_db)} · faltan en WS {sorted(set(by_seq_db) - set(frames))[:5]}")
        lines = exported(state, inst)
        ex = {}
        for l in lines:
            o = json.loads(l)
            ex.setdefault(o["unmapped"]["sotos"]["seq"], []).append(l)
        dup = {k: v for k, v in ex.items() if len(v) > 1}
        check("los archivos NDJSON exportados tienen los mismos eventos que la base",
              sorted(ex) == sorted(by_seq_db), f"archivo {len(ex)} · base {len(by_seq_db)} · faltan {sorted(set(by_seq_db) - set(ex))[:5]}")
        info(f"{len(lines)} lineas exportadas · {len(dup)} repetidas (la garantia es «al menos una vez»; deduplicar por (instance, seq))")
        same_text = [k for k in frames if k in ex and ex[k][0] == frames[k]]
        check("el MISMO TEXTO, byte a byte, en el WebSocket y en el archivo exportado (mismo `metadata.uid`, mismo `seq`)",
              len(same_text) == len(frames) and len(frames) > 0, f"{len(same_text)}/{len(frames)}")
        same_obj = [k for k in by_seq_db if k in ex and json.loads(ex[k][0]) == by_seq_db[k]]
        check("y la base devuelve el mismo registro que el archivo", len(same_obj) == len(by_seq_db), f"{len(same_obj)}/{len(by_seq_db)}")
        sys_msgs = [m for m in sl.msgs if " sotos-event - " in m]
        sl.stop = True
        sy = [json.loads(m.split(" sotos-event - ", 1)[1]) for m in sys_msgs]
        sy_seqs = sorted({o["unmapped"]["sotos"]["seq"] for o in sy})
        check("syslog (UDP, RFC 5424) entrego los mismos eventos, con el JSON intacto", sy_seqs == sorted(by_seq_db),
              f"syslog {len(sy_seqs)} · base {len(by_seq_db)} · {len(sys_msgs)} datagramas")

        # ── el esquema JSON del contrato, sobre lo que SALIO ──
        allf = os.path.join(state, "export-all.ndjson")
        open(allf, "w").write("\n".join(lines) + "\n")
        r = subprocess.run([sys.executable, os.path.join(HERE, "sottrace_schema.py"), "check", allf, "--view", "host", "--require-kinds", "0,30,31,32"],
                           capture_output=True, text=True)
        check("TODA linea exportada cumple el contrato (esquema JSON, vista host) y hay anclas, sondeos, procesos y procedencia de daVE",
              r.returncode == 0, (r.stdout + r.stderr)[-500:])

        # ── pérdida: nada rechazado, y la metrica lo dice ──
        s = stat(api)
        check("ninguna linea rechazada (R6: todo descarte se cuenta, y no hubo)", s["loss"]["rejected_lines"] == 0, (s["loss"], s["recent_rejects"][:2]))
        check("la perdida del invitado se expone como metrica", "guest_lost_events" in s["loss"], s["loss"])
        info(f"perdidos en el invitado: {s['loss']['guest_lost_events']} · duplicados descartados: {s['loss']['duplicates']} · atraso {s['ingest']['lag_bytes']} B · "
             f"ajuste del reloj {'LISTO' if s['clock']['fit_ready'] else 'sin ajuste'} ({s['clock']['anchors_in_fit']} anclas)")
        st, _, body, _ = api.raw("GET", "/api/v1/telemetry/metrics")
        check("/metrics (formato Prometheus) responde con los contadores", st == 200 and b"sotos_events_total" in body and b"sotos_guest_lost_events" in body, (st, body[:120]))

        # ── personalidades ──
        by_os = {}
        for e in db:
            k = e["unmapped"]["sot_kind"]
            if k != 0:
                by_os.setdefault(e["device"]["os"]["type_id"], set()).add(k)
        check("hay eventos de las DOS personalidades: Linux (lucAs) y Windows (daVE)", 200 in by_os and 100 in by_os, {k: sorted(v) for k, v in by_os.items()})
        check("el sondeo del entorno (kind 30) y la procedencia (kind 32) salen de la caja Windows", 30 in by_os.get(100, ()) and 32 in by_os.get(100, ()), sorted(by_os.get(100, ())))
        win_prov = [e for e in db if e["unmapped"]["sot_kind"] == 32]
        check("la procedencia de daVE lleva sujeto, predicado y objeto, y no perdio nada (`plost` = 0)",
              win_prov and all({"nt", "pred", "objk", "object", "dseq"} <= set(e["unmapped"]) for e in win_prov) and all(e["unmapped"]["plost"] == 0 for e in win_prov),
              win_prov[:1])

        # ── el fork CRECE ──
        sp = [e for e in db if e["unmapped"]["sot_kind"] == 31]
        children = {(e["unmapped"]["sotos"]["boot"], e["process"]["pid"]): (e["unmapped"]["sotos"]["boot"], e["actor"]["process"]["pid"]) for e in sp}
        def depth(n):
            d = 0
            while n in children and d < 50:
                n = children[n]; d += 1
            return d
        maxd = max([depth(c) for c in children] or [0])
        check("el arbol de procesos CRECIO: hay procesos nacidos, con parentesco, y una cadena de profundidad >= 2",
              len(sp) >= 3 and maxd >= 2, f"{len(sp)} nacimientos · profundidad {maxd}")
        arrivals = sorted(t for (t, raw, o) in ws1.frames if o["unmapped"]["sot_kind"] == 31)
        if len(arrivals) >= 2:
            spread = arrivals[-1] - arrivals[0]
            info(f"los nacimientos llegaron al navegador a lo largo de {spread} ms ({len(arrivals)} eventos)")
        # latencia: de cuando paso (hora estimada con el TSC) a cuando llego al WebSocket, para lo que se leyo EN VIVO
        lat = [t - raw_o["time"] for (t, raw, raw_o) in ws1.frames if raw_o["unmapped"]["sotos"]["time_source"] == "tsc-fit"]
        lat = sorted(l for l in lat if -5000 < l < 600000)
        if lat:
            p50, p95 = lat[len(lat) // 2], lat[int(len(lat) * 0.95)]
            info(f"retraso evento->navegador (hora estimada con el TSC): p50 {p50} ms · p95 {p95} ms · n={len(lat)}")
            check("el retraso evento->navegador es de segundos, no de minutos (p95 < 3 s)", p95 < 3000, (p50, p95))
        fit = [e for e in db if e["unmapped"]["sotos"]["time_source"] == "tsc-fit"]
        check("hay eventos con la hora estimada por el ajuste del TSC (`time_source` = tsc-fit)", len(fit) > 0, s["clock"])
        bad_time = [e for e in fit if not (e["unmapped"]["sotos"]["received_ms"] - 120000 <= e["time"] <= e["unmapped"]["sotos"]["received_ms"] + 500)]
        check("y su `time` nunca es posterior a la recepcion (+500 ms de tolerancia) ni anterior en mas de 2 min", not bad_time, bad_time[:1])
        check("el TSC del invitado se conserva APARTE, como dato", all("tsc" in e["unmapped"] for e in db))
        check("el WebSocket no se quedo atras (`lagged` = 0)", ws1.lagged == 0 and ws2.lagged == 0, (ws1.lagged, ws2.lagged))
    finally:
        for c in (hs, con, ws1, ws2):
            try:
                if c is not None: c.close()
            except Exception:
                pass
        for d in (d1, d2):
            if d: d.stop()
        # la VM sobrevive al daemon: se mata por su pidfile
        try:
            os.kill(int(open(pidfile).read()), 9)
        except Exception:
            pass
        sl.stop = True
        if a.keep:
            print(f"[telemetry-gate] --keep: {state}")
        else:
            time.sleep(1)
            shutil.rmtree(state, ignore_errors=True)
    print(f"\n=== TELEMETRIA: {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
