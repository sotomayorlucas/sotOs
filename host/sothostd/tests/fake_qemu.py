#!/usr/bin/env python3
"""Un QEMU de mentira para los tests de ciclo de vida de sothostd.

Habla lo que el daemon necesita de QEMU y nada mas: abre el socket de QMP y el de la consola de verdad, escribe el
pidfile, y atiende los comandos QMP (estado, pausa, reset, apagado, snapshots como TRABAJOS).  Se comporta segun el
NOMBRE de la VM (-name), porque el entorno es global a los tests que corren en paralelo:
  *deaf*   ignora el apagado ACPI (un invitado que no atiende el boton)
"""
import json, os, socket, sys, threading, time

argv = sys.argv[1:]
def opt(flag):
    return argv[argv.index(flag) + 1] if flag in argv else None

def unix_path(spec):
    return spec.split(":", 1)[1].split(",")[0]

name = opt("-name").split(",")[0]
qmp_path = unix_path(opt("-qmp"))
serial = [argv[i + 1] for i, a in enumerate(argv) if a == "-serial"]
con_path = unix_path(serial[0])
with open(opt("-pidfile"), "w") as f:
    f.write(str(os.getpid()))
deaf = "deaf" in name

import subprocess
# El overlay REAL (qcow2 que crea el daemon con qemu-img): los snapshots viven DENTRO de el, como en QEMU de verdad.  Asi un snapshot guardado aca sobrevive a la VM y lo ve (y lo copia) quien clone la instancia.
overlay = next((x.split("filename=", 1)[1].split(",")[0] for x in argv if x.startswith("driver=file,filename=")), None)

def img(*a):
    return subprocess.run(["qemu-img", *a], capture_output=True, text=True)

def disk_snaps():
    if not overlay or not os.path.exists(overlay): return []
    try: return [s["name"] for s in json.loads(img("info", "--output=json", overlay).stdout).get("snapshots", [])]
    except (ValueError, OSError): return []

lock = threading.Lock()
st = {"status": "running", "snaps": disk_snaps(), "jobs": {}}
qmp_clients = []

def event(name, data=None):
    line = (json.dumps({"event": name, "data": data or {}, "timestamp": {"seconds": int(time.time()), "microseconds": 0}}) + "\n").encode()
    for c in list(qmp_clients):
        try: c.sendall(line)
        except OSError: pass

def listen(path):
    if os.path.exists(path): os.unlink(path)
    s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(4); return s

def serve_console(srv):
    while True:
        c, _ = srv.accept()
        try:
            c.sendall(b"\x1b[2J\x1b[Hfake-sotos: arranque\r\nIngreso del operador.\r\n  Contrasena: ")
            while True:
                d = c.recv(4096)
                if not d: break
                c.sendall(b"*" * len(d))
        except OSError:
            pass

def err(cls, desc):
    return {"error": {"class": cls, "desc": desc}}

def handle(cmd, a):
    with lock:
        if cmd == "qmp_capabilities": return {"return": {}}
        if cmd == "query-status": return {"return": {"status": st["status"], "running": st["status"] == "running"}}
        if cmd == "stop": st["status"] = "paused"; event("STOP"); return {"return": {}}
        if cmd == "cont": st["status"] = "running"; event("RESUME"); return {"return": {}}
        if cmd == "system_reset": event("RESET", {"guest": False}); return {"return": {}}
        if cmd == "system_powerdown":
            event("POWERDOWN")
            if not deaf: threading.Timer(0.3, lambda: os._exit(0)).start()
            return {"return": {}}
        if cmd == "quit": threading.Timer(0.05, lambda: os._exit(0)).start(); return {"return": {}}
        if cmd == "query-named-block-nodes":
            return {"return": [{"node-name": "f0"}, {"node-name": "disk0", "image": {"snapshots": [
                {"id": str(i + 1), "name": t, "vm-state-size": 4096 * (i + 1), "date-sec": 1760000000 + i, "date-nsec": 0,
                 "vm-clock-sec": 1, "vm-clock-nsec": 0} for i, t in enumerate(st["snaps"])]}}]}
        if cmd in ("snapshot-save", "snapshot-load", "snapshot-delete"):
            if a.get("devices") != ["disk0"] or ("vmstate" in a and a["vmstate"] != "disk0") or "job-id" not in a or "tag" not in a:
                return err("GenericError", "argumentos de snapshot invalidos: %r" % (a,))
            tag, jid = a["tag"], a["job-id"]
            if cmd == "snapshot-save":
                st["snaps"].append(tag)
                if overlay: img("snapshot", "-c", tag, overlay)
            elif tag not in st["snaps"]: return err("GenericError", "snapshot inexistente")
            elif cmd == "snapshot-delete":
                st["snaps"].remove(tag)
                if overlay: img("snapshot", "-d", tag, overlay)
            else: st["status"] = "running"
            st["jobs"][jid] = {"id": jid, "type": cmd.replace("snapshot-", "snapshot-"), "status": "concluded", "current-progress": 1, "total-progress": 1}
            return {"return": {}}
        if cmd == "query-jobs": return {"return": list(st["jobs"].values())}
        if cmd == "job-dismiss": st["jobs"].pop(a.get("id"), None); return {"return": {}}
        return err("CommandNotFound", "el comando %r no existe" % cmd)

def serve_qmp(srv):
    while True:
        c, _ = srv.accept()
        threading.Thread(target=client, args=(c,), daemon=True).start()

def client(c):
    qmp_clients.append(c)
    f = c.makefile("rwb", buffering=0)
    try:
        c.sendall(b'{"QMP":{"version":{"qemu":{"major":10,"minor":2,"micro":1},"package":"fake"},"capabilities":[]}}\n')
        for line in f:
            req = json.loads(line)
            r = handle(req["execute"], req.get("arguments") or {})
            if "id" in req: r["id"] = req["id"]
            c.sendall((json.dumps(r) + "\n").encode())
    except (OSError, ValueError):
        pass
    finally:
        if c in qmp_clients: qmp_clients.remove(c)

threading.Thread(target=serve_console, args=(listen(con_path),), daemon=True).start()
serve_qmp(listen(qmp_path))
