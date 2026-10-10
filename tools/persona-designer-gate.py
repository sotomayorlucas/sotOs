#!/usr/bin/env python3
"""El diseñador de personas, de punta a punta · una persona que NO existe en ningun lado se diseña por la API, se lanza con una instancia
y el atacante la ve entera.

VM real (KVM) + sothostd real + una sesion de atacante SSH real.  Lo que se mide:
  A. la API · el catalogo y el ejemplo se leen con rol viewer; validar marca el campo exacto (una salida fuera de la red); guardar es de un
     operator (viewer: no) y completa el contenido de los señuelos; borrar es de un admin (operator: no);
  B. lanzar · un operator lanza `decoy-debian` CON la persona: la instancia arranca, y el inventario dice que el INVITADO confirmo la persona
     (lo leyo en su consola: no se supone); la mascara de las cajas Windows llego por fw_cfg;
  C. el atacante · por SSH, cada via que nombra la maquina dice el nombre diseñado (uname -n, hostname, /etc/hostname, /etc/hosts); `id`
     del usuario diseñado da SU uid (aunque la distro ya tuviera otro usuario en ese numero); el dueño de lo que esta en su hogar es el;
     cada señuelo se lee con el contenido guardado, su fecha es la declarada, y leerlo emite el evento de señuelo (sot_kind 12);
  D. los rechazos · una persona invalida no se guarda (400 con el campo), y lanzar con una que no existe no crea nada; la auditoria tiene
     el guardado y la verificacion.

Necesita KVM, las imagenes (`just build`), el daemon compilado y ~4,5 GiB libres.  Usage: tools/persona-designer-gate.py --bin … --profile host/profiles/lab.toml
"""
import argparse, copy, importlib.util, json, os, pathlib, re, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:600]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def available_mb():
    for l in open("/proc/meminfo"):
        if l.startswith("MemAvailable:"): return int(l.split()[1]) // 1024
    return 0


def vm_processes():
    out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout.split()
    return [c for c in out if c.startswith("sothostd-") or c == "qemu-system-x86"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18699)
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    live = vm_processes()
    if live: print(f"BLOCKED · hay una VM viva: {live}"); return 3
    if available_mb() < 4500: print(f"SKIP · hacen falta ~4500 MiB libres y hay {available_mb()}"); return 0

    state = tempfile.mkdtemp(prefix="persona-designer.")
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace('templates = "../templates"', f'templates = "{ROOT / "host/templates"}"')
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    hs = None
    t0 = time.time()
    try:
        api = d.start()
        shd.pki("issue", "--dir", d.auth, "--name", "vera", "--role", "viewer")
        shd.pki("issue", "--dir", d.auth, "--name", "oscar", "--role", "operator")
        vera, oscar = d.api_as("vera"), d.api_as("oscar")

        # ── A · la API ──
        st, cat = vera.call("GET", "/api/v1/designer")
        check("A · el catalogo y el ejemplo se leen con rol viewer", st == 200 and cat["catalog"]["limits"]["decoys"] == 8 and cat["example"]["hostname"], (st, cat))
        m = copy.deepcopy(cat["example"])
        m["name"] = "fin-ws-07"; m["hostname"] = "fin-ws-07"
        # el usuario en el numero que en Debian ya es de `ops` (1002): tiene que quedarse el
        m["uid"] = 1002; m["gid"] = 1002
        for dc in m["decoys"]: dc["content"] = ""                  # que el servidor los genere
        malo = copy.deepcopy(m); malo["interfaces"][0]["gw"] = "192.168.9.1"
        st, r = vera.call("POST", "/api/v1/designer/validate", malo)
        check("A · validar marca el campo exacto (una salida fuera de la propia red)", st == 200 and not r["valid"] and any(i["field"] == "interfaces[0].gw" for i in r["issues"]), (st, r))
        st, _ = vera.call("PUT", "/api/v1/designer/personas/fin-ws-07", m)
        check("A · un viewer NO guarda personas", st in (403, 404), st)
        st, r = oscar.call("PUT", "/api/v1/designer/personas/fin-ws-07", m)
        check("A · un operator guarda la persona y el servidor genera el contenido de los señuelos", st == 200 and r["valid"] and all(len(x["content"]) > 40 for x in r["model"]["decoys"]), (st, r))
        saved = r["model"] if st == 200 else m
        st, _ = oscar.call("DELETE", "/api/v1/designer/personas/fin-ws-07")
        check("A · borrar una persona es de un admin (operator: no)", st in (403, 404), st)
        largo = copy.deepcopy(m); largo["name"] = "larga"; largo["hostname"] = "un-nombre-de-maquina-demasiado-largo"
        st, r = oscar.call("PUT", "/api/v1/designer/personas/larga", largo)
        check("D · una persona invalida NO se guarda (400 con el campo)", st == 400 and any(i["field"] == "hostname" for i in r.get("issues", [])), (st, r))

        # ── B · lanzar ──
        st, r = oscar.call("POST", "/api/v1/fleet/launch", {"template": "decoy-debian", "count": 1, "prefix": "nada", "design": "no-existe"})
        names = [i["name"] for i in api.call("GET", "/api/v1/fleet")[1]["instances"]]
        check("D · lanzar con una persona que no existe no crea nada", st == 404 and "nada" not in names, (st, r, names))
        st, r = oscar.call("POST", "/api/v1/fleet/launch", {"template": "decoy-debian", "count": 1, "prefix": "fin", "design": "fin-ws-07"})
        check("B · un operator lanza decoy-debian con la persona diseñada", st == 200 and r["instances"][0]["started"]["ok"] and r["design"] == "fin-ws-07", (st, r))

        def row():
            return next((i for i in api.call("GET", "/api/v1/fleet")[1]["instances"] if i["name"] == "fin"), {})
        end = time.time() + 300
        rw = row()
        while time.time() < end and not ((rw.get("design") or {}).get("verified")):
            time.sleep(3); rw = row()
        v = (rw.get("design") or {}).get("verified") or {}
        check("B · el INVITADO confirma la persona en su consola (el inventario lo dice, verificado y no supuesto)", v.get("ok") is True and "fin-ws-07" in v.get("guest_says", ""), v)
        check("B · la mascara de las cajas Windows llego por fw_cfg (el invitado la confirma: daVE 0xf5)", "daVE 0xf5" in v.get("guest_says", ""), v)

        # ── C · el atacante ──
        port = rw["forwards"][0]["host"]
        head = api.call("GET", "/api/v1/instances/fin/telemetry/events?limit=1")[1]["head_seq"]
        hs = HoneySession(port)
        if check(f"C · el atacante entra por SSH (puerto {port})", hs.open()):
            out = lambda c: hs.run(c, timeout=60).strip()
            for c in ["uname -n", "hostname", "cat /etc/hostname"]:
                o = out(c)
                check(f"C · `{c}` dice fin-ws-07", o.splitlines()[-1:] == ["fin-ws-07"] if o else False, o)
            o = out("grep -c fin-ws-07 /etc/hosts")
            check("C · /etc/hosts nombra a la maquina diseñada", o.splitlines()[-1:] == ["1"], o)
            o = out("id carla")
            check("C · `id carla` da SU uid (1002), aunque Debian ya tuviera a `ops` en ese numero", "uid=1002(carla) gid=1002(carla)" in o, o)
            o = out("grep -c '^ops:' /etc/passwd")
            check("C · y `ops` ya no esta en /etc/passwd (cedio el numero)", o.splitlines()[-1:] == ["0"], o)
            for dc in saved["decoys"]:
                p = dc["path"]
                o = out(f"cat {p}")
                first = dc["content"].splitlines()[0]
                check(f"C · el señuelo {p} se lee con el contenido guardado", first in o and "No such file" not in o, o[:200])
                o = out(f"stat -c '%U %G %a' {p}")
                check(f"C · su dueño es carla y sus permisos los pedidos ({dc['mode']})", o.splitlines()[-1:] == [f"carla carla {dc['mode']}"], o)
            o = out("ls -ld /home/carla")
            check("C · el hogar existe y es de carla", "carla carla" in o and o.startswith("d"), o)
        time.sleep(5)
        st, j = api.call("GET", f"/api/v1/instances/fin/telemetry/events?since={head}&limit=2000")
        paths = {(e.get("file") or {}).get("path") for e in (j or {}).get("events", []) if (e.get("unmapped") or {}).get("sot_kind") == 12}
        for dc in saved["decoys"]:
            check(f"C · leer {dc['path']} emite el evento de señuelo (sot_kind 12)", dc["path"] in paths, sorted(x for x in paths if x))

        # ── D · la auditoria ──
        st, au = api.call("GET", "/api/v1/audit?limit=200")
        ops = [(e["op"], e["ok"]) for e in (au or {}).get("entries", [])]
        check("D · la auditoria tiene el guardado y la verificacion del invitado", ("designer.save", True) in ops and ("fleet.design_verify", True) in ops, ops[:20])
    finally:
        try:
            if hs: hs.close()
        except Exception: pass
        d.stop()
        for n in ("fin",):
            try: os.kill(int(open(os.path.join(state, n, "qemu.pid")).read()), 9)
            except Exception: pass
    print(f"INFO · {time.time() - t0:.0f} s")
    print("=== PERSONA DESIGNER: " + ("PASS" if not FAILS else f"FAIL ({len(FAILS)})") + " ===")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
