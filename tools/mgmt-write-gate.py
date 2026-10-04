#!/usr/bin/env python3
"""Fase 6 · el criterio de salida, EN VIVO: cambiar un parametro del engano en caliente, revertirlo desde la API/UI y ver AMBAS acciones en la auditoria.

VM real (KVM) + sothostd real + sesiones de atacante SSH reales.  Se arranca con `[control] write = true` (la capacidad de escritura es una decision de despliegue).

  A. la capacidad: el saludo anuncia `rw`, la API dice que la escritura esta disponible;
  B. EL CRITERIO DE SALIDA: la persona del señuelo cambia EN CALIENTE (Alpine -> Debian): una sesion SSH NUEVA lo ve; se revierte (UNDO en el STO) y otra sesion NUEVA vuelve a ver Alpine;
     la auditoria tiene cfg.prepare, cfg.commit y cfg.revert, en orden, y su cadena de hashes verifica;
  C. la confirmacion explicita con una sesion de atacante VIVA: sin `confirm` -> 428 con las razones y no cambia nada; con `confirm` se aplica y la sesion sigue viva;
  D. el egreso: `guarded` pide confirmacion (deja salir DNS real), `open` se rechaza siempre; se revierte;
  E. el nivel de contencion de un proceso del atacante: se baja con confirmacion, se verifica en la cadena y se revierte;
  F. escenarios: se guarda, se aplica como UNA transaccion, se le saca un snapshot de la VM; el snapshot es el «deshacer grande» (descarta el estado vivo);
  G. el plazo (commit-confirmed): el daemon cae a mitad de un cambio -> el guest lo revierte SOLO al vencer el plazo; un COMMIT tardio es rechazado;
  H. el daemon vuelve a adoptar la VM y la auditoria sigue intacta.

Necesita KVM, las imagenes (`just build`) y el daemon compilado.  Usage: tools/mgmt-write-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml
"""
import argparse, importlib.util, json, os, pathlib, re, shutil, signal, socket, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import mgmt_client as mc               # noqa: E402
from honey_ssh import HoneySession    # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:400]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


def persona_of(ssh_port, gap=9):
    """El ID= de /etc/os-release que ve una sesion SSH NUEVA."""
    time.sleep(gap)                                       # el senuelo sirve UN shell por vez
    hs = HoneySession(ssh_port)
    if not hs.open():
        return None
    try:
        out = hs.run("cat /etc/os-release", timeout=30)
    finally:
        hs.close()
    m = re.search(r"(?m)^ID=\"?([a-z]+)", out)
    return m.group(1) if m else out[:60]


def rq(lk, op, body=None):
    """Una peticion por el cliente independiente: {status, body} (o status None si el guest no contesto)."""
    _id, r = lk.request(op, body)
    return {"status": r.get(4, 0) if r else None, "body": r.get(5) if r else None, "raw": r}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18699)
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3

    state = tempfile.mkdtemp(prefix="mgmt-write.")
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    assert "enabled = true\n\n[telemetry]" in text, "el perfil de laboratorio cambio: no se encuentra [control]"
    text = text.replace("enabled = true\n\n[telemetry]", "enabled = true\nwrite = true\n\n[telemetry]")
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    inst = re.search(r'name = "([a-z0-9-]+)"', text).group(1)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    con = hs_keep = None
    ctl_sock = os.path.join(state, inst, "control.sock")

    def op(cmd, wait=3): con.send((cmd + "\r").encode()); time.sleep(wait)
    def get(path): return api.call("GET", path)
    def post(path, body=None): return api.call("POST", path, body if body is not None else {})
    def cfg(): return get("/api/v1/config")[1]

    def quiesce(timeout=45):
        """Espera a que el guest de por terminadas las sesiones de atacante (tarda unos segundos tras cerrar el cliente SSH)."""
        end = time.time() + timeout
        c = None
        while time.time() < end:
            c = cfg()
            if c.get("sessions") == 0 and not c.get("pending"): return True
            time.sleep(1.5)
        return False

    t_all = time.time()
    try:
        api = d.start()
        api.call("POST", "/api/v1/vm/start", {})
        shd.wait_guest(api, 120)
        con = shd.Console(a.port)
        check("la consola llega al login", con.wait_for("Contrasena", 240)); time.sleep(2)
        op(os.environ.get("SOTOS_OP_PW", "sotdeception"), 4)
        for _ in range(6): op("", 2)
        shd.wait_guest(api, 60)

        # ── A · la capacidad ──
        st, g = get("/api/v1/guest")
        check("A · el saludo anuncia lectura Y escritura (el despliegue la pidio)", st == 200 and g["caps"] == ["ro", "rw"] and g["write"] is True, g.get("caps") if g else st)
        c0 = cfg()
        check("A · la API dice que la escritura esta habilitada y disponible; persona 0 (Alpine)", c0["write_enabled"] and c0["write_available"] and c0["persona"] == 0, c0)
        if c0["egress"] != "off":
            # El asistente de armado de sesion del operador (src/sotshell/commands_deception.c) arranca con net_mode = GUARDED (dave/deception/console.c): aceptarlo con Enter,
            # como hacen los gates, aplica `policy net guarded` (DNS real hacia cualquier IP).  Se normaliza POR LA API (queda auditado) para probar desde un punto conocido.
            info(f"el asistente del operador dejo el egreso en {c0['egress']!r} (su valor por defecto es «guarded»); se lleva a «off» por la API")
            st, r = post("/api/v1/config/apply", {"changes": [{"param": "egress", "value": "off"}]})
            check("A · se normaliza el egreso a «off» por la API (bajar a «off» no pide confirmacion)", st == 200 and cfg()["egress"] == "off", (st, r))
        check("A · la API de configuracion existe pero la de LECTURAS del guest sigue siendo solo GET (un POST ahi no existe: 404, la tabla de operaciones no lo lista)", post("/api/v1/guest/health")[0] == 404)

        # ── B · EL CRITERIO DE SALIDA ──
        p0 = persona_of(ssh_port, gap=2)
        check("B · antes del cambio, una sesion SSH nueva ve Alpine", p0 == "alpine", p0)
        # Un cliente SSH que muere NO termina la shell del guest: sigue contando como sesion de atacante VIVA (medido), asi que el cambio lleva `confirm`, como en la realidad.
        info(f"el guest cuenta {cfg().get('sessions')} sesion(es) de atacante vivas (sus clientes SSH ya murieron: la shell del guest no se entera)")
        t0 = time.time()
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 1}], "confirm": True})
        t_apply = time.time() - t0
        check("B · cambiar la persona EN CALIENTE (0 -> 1): valida, aplica, verifica por otra via y confirma", st == 200 and r["txn"]["state"] == "committed" and r["txn"]["items"][0]["old"] == 0 and r["txn"]["items"][0]["new"] == 1, (st, r))
        info(f"el ciclo completo (PREPARE + verificacion + COMMIT + 2 entradas de auditoria) tardo {t_apply * 1000:.0f} ms")
        txn = r["txn"]["id"] if st == 200 else 0
        check("B · el guest confirma el estado vivo: persona 1", cfg()["persona"] == 1)
        p1 = persona_of(ssh_port)
        check("B · una sesion SSH NUEVA ve ahora Debian (el cambio llego al engano)", p1 == "debian", p1)
        t0 = time.time()
        st, rv = post("/api/v1/config/revert", {"id": txn})
        check("B · revertir desde la API: STO_OP_UNDO + estado vivo restaurado", st == 200 and rv["txn"]["kind"] == "revert" and rv["txn"]["link"] == txn and rv["txn"]["items"][0]["new"] == 0, (st, rv))
        info(f"revertir tardo {(time.time() - t0) * 1000:.0f} ms")
        check("B · el guest confirma: persona 0 otra vez", cfg()["persona"] == 0)
        p2 = persona_of(ssh_port)
        check("B · una sesion SSH nueva vuelve a ver Alpine", p2 == "alpine", p2)
        st, au = get("/api/v1/audit?prefix=cfg&limit=50")
        ops = [e["op"] for e in reversed(au["entries"])] if st == 200 else []
        cfg_ok = [e["op"] for e in reversed(au["entries"]) if e["ok"]] if st == 200 else []
        check("B · la AUDITORIA tiene ambas acciones, en orden: cfg.prepare, cfg.commit, cfg.revert", cfg_ok[-3:] == ["cfg.prepare", "cfg.commit", "cfg.revert"], ops)
        check("B · y la cadena de hashes de TODA la auditoria verifica", st == 200 and au["chain_intact"] is True, au.get("chain_intact") if st == 200 else st)
        revs = [e for e in au["entries"] if e["op"] == "cfg.revert" and e["ok"]] if st == 200 else []
        rev = revs[0] if revs else {"args": {}}
        it = (rev["args"].get("items") or [{}])[0]
        check("B · la entrada del revert dice de que valor a cual volvio y a que transaccion revierte", rev["args"].get("reverts") == txn and it.get("old") == 1 and it.get("new") == 0, rev["args"])
        st, rv2 = post("/api/v1/config/revert", {"id": txn})
        check("B · revertir dos veces la misma transaccion es 409 (ya revertida)", st == 409, (st, rv2))

        # ── C · confirmacion con una sesion VIVA ──
        time.sleep(9)
        hs_keep = HoneySession(ssh_port)
        check("C · sesion de atacante abierta", hs_keep.open())
        check("C · el guest la cuenta como sesion viva", cfg().get("sessions", 0) >= 1, cfg())
        n_before = len(get("/api/v1/audit?limit=500")[1]["entries"])
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 1}]})
        check("C · con una sesion VIVA, cambiar la persona sin confirmar es 428 con las razones", st == 428 and r["error"] == "confirmation_required" and any("sesiones de atacante vivas" in x for x in r["reasons"]), (st, r))
        check("C · y no cambio nada ni dejo entradas de auditoria (el «¿seguro?» no es una operacion)", cfg()["persona"] == 0 and len(get("/api/v1/audit?limit=500")[1]["entries"]) == n_before)
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 1}], "confirm": True})
        check("C · con confirm: true se aplica (y avisa de las sesiones vivas)", st == 200 and r.get("txn", {}).get("warn") == ["live_sessions"], (st, r))
        check("C · la sesion del atacante sigue viva y respondiendo", "alive" in hs_keep.run("echo ali''ve", timeout=30))
        tc = r["txn"]["id"] if st == 200 else 0
        check("C · lo que dice la API coincide con lo que dice el guest", cfg()["persona"] == 1)
        check("C · se revierte", post("/api/v1/config/revert", {"id": tc})[0] == 200 and cfg()["persona"] == 0)

        # ── D · el egreso ──
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "egress", "value": "guarded"}]})
        check("D · egreso «guarded» sin confirmar: 428 (deja salir DNS real)", st == 428 and any("DNS REAL" in x for x in r["reasons"]), (st, r))
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "egress", "value": "guarded"}], "confirm": True})
        check("D · con confirm se aplica", st == 200 and cfg()["egress"] == "guarded", (st, r))
        td = r["txn"]["id"] if st == 200 else 0
        check("D · se revierte a «off»", post("/api/v1/config/revert", {"id": td})[0] == 200 and cfg()["egress"] == "off")
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "egress", "value": "open"}], "confirm": True})
        check("D · el egreso total («open») se rechaza SIEMPRE, aun con confirm: 403", st == 403 and r["error"] == "refused", (st, r))
        check("D · y el egreso sigue apagado", cfg()["egress"] == "off")

        # ── E · el nivel de un proceso del atacante ──
        st, ch = get("/api/v1/guest/chain")
        boxes = ch["data"]["sotboxes"] if st == 200 else []
        accepted = None
        for b in boxes:                                      # las shells del operador y los procesos de sistema se rechazan: se prueba con cada caja hasta dar con la del atacante
            if b["tier"] < 1: continue
            st, r = post("/api/v1/config/apply", {"changes": [{"param": "tier", "key": b["display_pid"], "value": b["tier"] - 1}], "confirm": True})
            if st == 200: accepted = (b, r); break
        check("E · bajar el nivel de contencion de un proceso del atacante (con confirmacion) se aplica y se verifica en CHAIN", accepted is not None, [(b["display_pid"], b["tier"]) for b in boxes])
        if accepted:
            b, r = accepted
            new_tier = [x for x in get("/api/v1/guest/chain")[1]["data"]["sotboxes"] if x["display_pid"] == b["display_pid"]][0]["tier"]
            check("E · CHAIN lo ve", new_tier == b["tier"] - 1, (new_tier, b["tier"]))
            check("E · se revierte y el nivel vuelve", post("/api/v1/config/revert", {"id": r["txn"]["id"]})[0] == 200
                  and [x for x in get("/api/v1/guest/chain")[1]["data"]["sotboxes"] if x["display_pid"] == b["display_pid"]][0]["tier"] == b["tier"])
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "tier", "key": 999999, "value": 1}], "confirm": True})
        check("E · un pid que no existe es 404", st == 404, (st, r))
        check("E · la sesion del atacante sigue respondiendo tras tocar su nivel", "alive2" in hs_keep.run("echo ali''ve2", timeout=30))
        hs_keep.close(); hs_keep = None

        # ── F · escenarios ──
        st, r = post("/api/v1/scenarios", {"name": "debian-cerrado", "description": "Debian, sin salida", "changes": [{"param": "persona", "value": 1}, {"param": "egress", "value": "off"}]})
        check("F · se guarda un escenario", st == 200 and r["scenario"]["name"] == "debian-cerrado", (st, r))
        st, r = post("/api/v1/scenarios/debian-cerrado/apply")
        check("F · un escenario que cambia la persona con sesiones vivas pide confirmacion y no aplica NADA", st == 428 and cfg()["persona"] == 0, (st, r))
        st, r = post("/api/v1/scenarios/debian-cerrado/apply", {"confirm": True})
        check("F · con confirmacion se aplica como UNA transaccion con los dos cambios", st == 200 and len(r["txn"]["items"]) == 2 and cfg()["persona"] == 1, (st, r))
        st, r = post("/api/v1/scenarios/debian-cerrado/snapshot")
        tag = r.get("tag") if st == 200 else None
        check("F · se guarda el escenario como SNAPSHOT de la VM (con la configuracion viva anotada)", st == 200 and tag and r["config"]["persona"] == 1, (st, r))
        tags = [x["tag"] for x in get("/api/v1/snapshots")[1]] if tag else []
        check("F · el snapshot existe", tag in tags, tags)
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 2}], "confirm": True})
        check("F · se cambia a otra persona", st == 200 and cfg()["persona"] == 2, (st, r))
        st, r = post(f"/api/v1/snapshots/{tag}/load")
        check("F · restaurar el snapshot (el deshacer GRANDE: descarta el estado vivo) responde OK", st == 200, (st, r))
        t_end = time.time() + 60
        c = None
        while time.time() < t_end:
            st, c = get("/api/v1/config")
            if st == 200 and c.get("persona") == 1: break
            time.sleep(2)
        check("F · tras restaurar, el guest vuelve a tener la persona del escenario (1): estaba en el snapshot", c and c.get("persona") == 1, c)
        check("F · el escenario aparece en la lista con su snapshot", any(s["name"] == "debian-cerrado" and s.get("snapshot", {}).get("tag") == tag for s in get("/api/v1/scenarios")[1]["scenarios"]))
        post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 0}], "confirm": True})
        check("F · se vuelve a Alpine", cfg()["persona"] == 0)

        # ── I · la configuracion PERSISTENTE sobrevive al reinicio (registro CONFIG en el WAL de sotfs); el egreso NO (manda el despliegue) ──
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 2}, {"param": "egress", "value": "guarded"}], "confirm": True})
        check("I · se confirman persona 2 y egreso «guarded» (una sola transaccion)", st == 200 and cfg()["persona"] == 2 and cfg()["egress"] == "guarded", (st, r))
        check("I · el guest ya los journaleo (un registro CONFIG en el WAL)", cfg().get("journaled", 0) >= 1, cfg())
        st, _ = post("/api/v1/vm/reset")
        check("I · reinicio de la VM", st == 200)
        shd.wait_guest(api, 120)
        end = time.time() + 60
        c = None
        while time.time() < end:
            st, c = get("/api/v1/config")
            if st == 200 and c.get("write_available"): break
            time.sleep(2)
        check("I · TRAS EL REINICIO la persona confirmada vuelve a ser la 2 (restaurada del WAL, sin que nadie la pida)", c and c.get("persona") == 2, c)
        check("I · el egreso NO se restauro (sigue «off»: el despliegue manda) y el guest AVISA la diferencia (boot_drift)", c and c.get("egress") == "off" and c.get("boot_drift") is True, c)
        check("I · el ledger del guest empezo de cero (las transacciones son de un arranque; lo persistente es el estado)", c and c.get("ledger") == 0, c)
        st, r = post("/api/v1/config/apply", {"changes": [{"param": "persona", "value": 0}], "confirm": True})
        check("I · se vuelve a Alpine tras el reinicio (y se journalea otra vez)", st == 200 and cfg()["persona"] == 0, (st, r))

        # ── G · el plazo: el daemon cae a mitad de un cambio ──
        info("G · se baja el daemon (la VM sigue viva: R7) y se habla con el guest DIRECTO por la UART")
        d.stop()
        time.sleep(1)
        lk = mc.Link(ctl_sock, timeout=8)
        ack = lk.hello()
        check("G · el guest anuncia la capacidad de escritura tambien al cliente independiente (Python)", ack and "rw" in ack[5][3], ack)
        body = {0: 1, 1: 2000, 2: [{0: 1, 1: 0, 2: 2}]}      # persona -> 2 (force: hay sesiones vivas), plazo 2 s, SIN confirmar el COMMIT
        rsp = rq(lk, mc.OP["CFG_PREPARE"], body)
        check("G · PREPARE aplica el cambio (queda PENDIENTE de la confirmacion del host)", rsp["status"] == mc.OK and rsp["body"][1] == 1, rsp)
        tid = rsp["body"][0]
        gv = rq(lk, mc.OP["CFG_GET"])
        check("G · mientras esta pendiente, lo vivo es lo nuevo (persona 2) y CFG_GET dice que hay un pendiente", gv["body"][0] == 2 and gv["body"][4] == tid, gv)
        time.sleep(4)                                          # el plazo era de 2 s; el sondeo de orch es esporadico
        gv = rq(lk, mc.OP["CFG_GET"])
        check("G · VENCIDO el plazo sin confirmar, el guest lo revirtio SOLO: persona 0 y nada pendiente", gv["body"][0] == 0 and gv["body"][4] == 0, gv)
        tv = rq(lk, mc.OP["CFG_TXN"], {0: tid})
        check("G · la transaccion queda EXPIRED (4)", tv["body"][1] == 4, tv)
        cm = rq(lk, mc.OP["CFG_COMMIT"], {0: tid})
        check("G · un COMMIT tardio es MGMT_E_STATE: no se aplica lo que ya no esta", cm["status"] == mc.STATE, cm)
        bad = rq(lk, mc.OP["CFG_PREPARE"], {0: 0, 1: 2000, 2: [{0: 1, 1: 0, 2: 2, 9: 7}]})
        check("G · un campo desconocido en un item es BADARGS (no se ignora en silencio)", bad["status"] == mc.BADARGS, bad)
        lk.close()

        # ── H · el daemon vuelve ──
        api = d.start()
        end = time.time() + 40
        c = None
        while time.time() < end:
            st, c = get("/api/v1/config")
            if st == 200: break
            time.sleep(2)
        check("H · el daemon nuevo re-adopta la VM y vuelve a hablar con el guest (escritura disponible)", c and c.get("write_available") is True and c.get("persona") == 0, c)
        st, au = get("/api/v1/audit?limit=500")
        check("H · la cadena de auditoria de TODO el recorrido verifica", st == 200 and au["chain_intact"] is True)
        info(f"recorrido completo: {time.time() - t_all:.0f} s · {len(au['entries'])} entradas de auditoria")
    finally:
        for c_ in (hs_keep, con):
            try:
                if c_: c_.close()
            except Exception: pass
        d.stop()
        try: os.kill(int(open(os.path.join(state, inst, "qemu.pid")).read()), 9)
        except Exception: pass
        time.sleep(1); shutil.rmtree(state, ignore_errors=True)
    print(f"\n=== ESCRITURA TRANSACCIONAL (en vivo): {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
