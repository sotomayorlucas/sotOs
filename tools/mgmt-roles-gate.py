#!/usr/bin/env python3
"""Fase 7 · el criterio de salida, EN VIVO: otra persona opera con rol de SOLO LECTURA, sin acceso al host.  VM real + sothostd real (mTLS) + una sesion de atacante SSH real.

La persona «ana» tiene un certificado de cliente con rol `viewer` y llega al panel SOLO por TLS (como llegaria por un tunel o una VPN; el host no le da shell).  Se prueba con ella, con un
operador («oscar») y con un admin («ada»), todo contra el guest real:

  A. LECTURA: ana ve el estado de la VM, el estado del guest (salud, sesiones, procesos, cadena de functores), la telemetria EN VIVO de una sesion de atacante, y la consola como texto;
  B. ESCRITURA: ana no puede NADA que cambie algo -- ni el ciclo de vida, ni snapshots, ni la configuracion del engano, ni escenarios -- y la auditoria queda de uso exclusivo del admin;
  C. EL TECLADO DE LA CONSOLA: lo que ana teclea en el WebSocket de la consola NO llega al login del operador (se mide con el contador de asteriscos del prompt); lo de ada SI;
  D. ROLES POR LO QUE SE CAMBIA: oscar cambia la persona del senuelo (operator) pero NO el egreso (admin); ada si; oscar no puede revertir el cambio de egreso de ada;
  E. ATRIBUCION: la auditoria dice QUIEN hizo cada cosa (ana, oscar, ada), incluidos los rechazos, y su cadena de hashes verifica;
  F. REVOCACION: se saca a ana del roster con la sesion abierta: la proxima peticion es 403 y su WebSocket de eventos se cierra solo.

Necesita KVM y las imagenes (`just build`).  Usage: tools/mgmt-roles-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse, importlib.util, json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:500]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18702)
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3

    state = tempfile.mkdtemp(prefix="mgmt-roles.")
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    assert "enabled = true\n\n[telemetry]" in text, "el perfil de laboratorio cambio: no se encuentra [control]"
    text = text.replace("enabled = true\n\n[telemetry]", "enabled = true\nwrite = true\n\n[telemetry]")
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    t0 = time.time()
    con = hs = None
    try:
        ada = d.start()                                   # la identidad del gate (`gate-admin`) es el admin; ademas se emiten tres personas
        shd.pki("issue", "--dir", d.auth, "--name", "ana", "--role", "viewer")
        shd.pki("issue", "--dir", d.auth, "--name", "oscar", "--role", "operator")
        shd.pki("issue", "--dir", d.auth, "--name", "ada", "--role", "admin")
        ana, oscar, ada = d.api_as("ana"), d.api_as("oscar"), d.api_as("ada")
        for who in (ana, oscar, ada):
            who.load_token()
        st, w = ana.call("GET", "/api/v1/whoami")
        check("0 · ana entra con su certificado y el daemon dice quien es: viewer", st == 200 and (w["name"], w["role"]) == ("ana", "viewer"), (st, w))

        st, j = ana.call("POST", "/api/v1/vm/start", {})
        check("B · ana NO puede arrancar la VM (rol viewer)", st == 403 and j["error"] == "forbidden_role", (st, j))
        st, j = oscar.call("POST", "/api/v1/vm/start", {})
        check("D · oscar (operator) arranca la VM (QEMU real, KVM)", st == 200 and j.get("state") == "running", (st, j))
        shd.wait_guest(oscar, 120)
        con_ada = shd.Console(a.port, ctx=shd.make_ctx(d.auth, "ada"))
        con_ana = shd.Console(a.port, ctx=shd.make_ctx(d.auth, "ana"))
        check("C · ada y ana conectan la consola (WebSocket)", con_ada.alive and con_ana.alive, (con_ada.ws.status, con_ana.ws.status))
        check("C · el login del operador llega a las dos", con_ada.wait_for("Contrasena", 240) and con_ana.wait_for("Contrasena", 10))
        time.sleep(2)
        check("C · el saludo de la consola de ana NO ofrece teclado; el de ada si", (con_ana.hello or {}).get("input_enabled") is False and (con_ada.hello or {}).get("input_enabled") is True, (con_ana.hello, con_ada.hello))

        # ── C · el teclado: contador de asteriscos del login ──
        n0 = con_ada.stars()
        con_ana.send(b"xxxxx")
        n1 = con_ada.stars(settle=3.0)
        check("C · lo que ana teclea en la consola NO llega al login (los asteriscos no cambian)", n1 == n0, (n0, n1))
        con_ada.send(b"yyy")
        n2 = con_ada.stars(settle=3.0)
        check("C · lo que teclea ada SI llega (+3 asteriscos)", n2 == n0 + 3, (n0, n2))
        con_ada.send(b"\x15")                             # ^U: borra la linea del login
        time.sleep(1)
        con_ada.send((os.environ.get("SOTOS_OP_PW", "sotdeception") + "\r").encode()); time.sleep(4)
        for _ in range(6): con_ada.send(b"\r"); time.sleep(2)
        shd.wait_guest(ada, 60)

        # ── A · lectura: ana ve todo lo que un lector puede ver, incluida una sesion de atacante EN VIVO ──
        hs = HoneySession(ssh_port)
        check("A · hay una sesion de atacante SSH en el senuelo", hs.open())
        hs.run("uname -a; id; ls /etc | head -3; cat /etc/hostname", timeout=60)
        time.sleep(3)
        st, v = ana.call("GET", "/api/v1/vm")
        check("A · ana ve el estado de la VM", st == 200 and v["state"] == "running", (st, v))
        for what in ("health", "sessions", "processes", "chain", "stos"):
            st, j = ana.call("GET", f"/api/v1/guest/{what}")
            check(f"A · ana lee el estado del guest: {what}", st == 200 and j and j.get("op") == what, (st, str(j)[:200]))
        st, j = ana.call("GET", "/api/v1/guest/sessions")
        check("A · ana ve la sesion del atacante (hay al menos una sesion viva en el guest)", st == 200 and len(j["data"]["sessions"]) >= 1, (st, str(j)[:300]))
        st, j = ana.call("GET", "/api/v1/telemetry/events?limit=50")
        check("A · ana ve la telemetria EN VIVO de lo que hizo el atacante", st == 200 and len(j.get("events", [])) > 0, (st, str(j)[:200]))
        st, j = ana.call("GET", "/api/v1/console/text?lines=20")
        check("A · ana lee la consola como texto (rotulada no confiable)", st == 200 and j.get("untrusted") is True)
        st, j = ana.call("GET", "/api/v1/config")
        check("A · ana lee la configuracion del engano (persona, egreso)", st == 200 and "persona" in j, (st, j))

        # ── B · escritura: nada ──
        negadas = [("POST", "/api/v1/vm/pause", {}), ("POST", "/api/v1/vm/reset", {}), ("POST", "/api/v1/vm/kill", {}), ("POST", "/api/v1/vm/poweroff", {}),
                   ("POST", "/api/v1/snapshots", {"tag": "ana"}), ("POST", "/api/v1/snapshots/x/load", {}), ("DELETE", "/api/v1/snapshots/x", None),
                   ("POST", "/api/v1/config/apply", {"changes": [{"param": "persona", "value": 1}]}), ("POST", "/api/v1/config/apply", {"changes": [{"param": "egress", "value": "guarded"}], "confirm": True}),
                   ("POST", "/api/v1/config/revert", {"id": 1}), ("POST", "/api/v1/scenarios", {"name": "ana", "from_current": True}), ("DELETE", "/api/v1/scenarios/x", None),
                   ("GET", "/api/v1/audit", None)]
        for m, p, b in negadas:
            st, j = ana.call(m, p, b)
            check(f"B · ana: {m} {p} → 403 forbidden_role", st == 403 and j["error"] == "forbidden_role", (st, j))
        st, g = ada.call("GET", "/api/v1/guest/health")
        st_log = ada.call("GET", "/api/v1/audit?limit=300&prefix=vm.")[1]["entries"]
        check("B · tras todos esos intentos la VM sigue corriendo y la auditoria no tiene NINGUNA operacion de ana", ada.status()["state"] == "running" and st == 200
              and not any(e["actor"] == "ana" and e["op"] != "auth.denied" for e in ada.call("GET", "/api/v1/audit?limit=300")[1]["entries"]) and not any(e["actor"] == "ana" for e in st_log))

        # ── D · roles por lo que se cambia ──
        st, c0 = ada.call("GET", "/api/v1/config")
        p0 = c0["persona"]
        st, j = oscar.call("POST", "/api/v1/config/apply", {"changes": [{"param": "persona", "value": 1 if p0 != 1 else 2}], "confirm": True})
        check("D · oscar (operator) cambia la persona del senuelo en caliente", st == 200 and j["txn"]["state"] == "committed", (st, j))
        tp = j["txn"]["id"] if st == 200 else None
        st, j = oscar.call("POST", "/api/v1/config/apply", {"changes": [{"param": "egress", "value": "guarded"}], "confirm": True})
        check("D · oscar NO puede cambiar el egreso (admin), y el guest no recibio nada", st == 403 and j["need"] == "admin", (st, j))
        st, j = ada.call("POST", "/api/v1/config/apply", {"changes": [{"param": "egress", "value": "guarded"}], "confirm": True})
        check("D · ada (admin) si", st == 200 and j["txn"]["state"] == "committed", (st, j))
        te = j["txn"]["id"] if st == 200 else None
        st, j = oscar.call("POST", "/api/v1/config/revert", {"id": te})
        check("D · oscar NO puede revertir el cambio de egreso de ada (el rol es el de lo que se deshace)", st == 403 and j["need"] == "admin", (st, j))
        st, j = oscar.call("POST", "/api/v1/config/revert", {"id": tp})
        check("D · pero si revertir su propio cambio de persona", st == 200 and j["txn"]["kind"] == "revert", (st, j))
        st, j = ada.call("POST", "/api/v1/config/revert", {"id": te})
        check("D · ada revierte el egreso", st == 200, (st, j))
        check("D · el guest quedo como al principio (persona y egreso)", ada.call("GET", "/api/v1/config")[1]["persona"] == p0 and ada.call("GET", "/api/v1/config")[1]["egress"] == c0["egress"])
        st, j = oscar.call("POST", "/api/v1/snapshots/zzz/load", {})
        check("D · oscar no restaura snapshots (admin: descarta el estado vivo)", st == 403 and j["need"] == "admin", (st, j))
        st, j = oscar.call("POST", "/api/v1/vm/start", {"fresh": True})
        check("D · ni arranca `desde cero` (borra el disco y los snapshots)", st == 403, (st, j))

        # ── E · atribucion ──
        st, au = ada.call("GET", "/api/v1/audit?limit=300")
        ents = (au or {}).get("entries", [])
        por = lambda op, actor: any(e["op"] == op and e["actor"] == actor for e in ents)
        check("E · la auditoria dice QUIEN: vm.start de oscar", por("vm.start", "oscar"))
        check("E · cfg.commit de oscar y de ada, cfg.revert de oscar y de ada", por("cfg.commit", "oscar") and por("cfg.commit", "ada") and por("cfg.revert", "oscar") and por("cfg.revert", "ada"))
        check("E · los rechazos de ana quedaron a su nombre (auth.denied)", por("auth.denied", "ana"))
        check("E · y de oscar", por("auth.denied", "oscar"))
        check("E · la cadena de hashes de toda la auditoria verifica", st == 200 and au["chain_intact"] is True)

        # ── F · revocacion con la sesion abierta ──
        ev = shd.Events(a.port, ctx=shd.make_ctx(d.auth, "ana"))
        time.sleep(1)
        shd.pki("revoke", "--dir", d.auth, "--name", "ana")
        st, j = ana.call("GET", "/api/v1/vm")
        check("F · revocada, ana recibe 403 en la PROXIMA peticion (sin reiniciar nada)", st == 403 and j["error"] == "unknown_identity", (st, j))
        end = time.time() + 12
        while time.time() < end and ev.alive:
            time.sleep(0.5)
        check("F · y su WebSocket de eventos se cerro solo (el servidor revalida las sesiones largas)", not ev.alive, "sigue abierto")
        st, j = ada.call("GET", "/api/v1/vm")
        check("F · los demas siguen entrando", st == 200)
    finally:
        try: hs and hs.close()
        except Exception: pass
        d.stop()
        subprocess.run(["pkill", "-f", r"^qemu-system-x86_64 .*-name [a-z0-9-]+,process=sothostd-"], check=False)
        time.sleep(2)
        shutil.rmtree(state, ignore_errors=True)
    print(f"\n{len(FAILS)} fallas · {time.time()-t0:.0f} s")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
