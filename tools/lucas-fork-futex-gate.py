#!/usr/bin/env python3
"""lucAs · fork con hilos parados en un FUTEX_WAIT con plazo.

El pentest del 2026-11-24 tiro la VM de la demo: un proceso con hilos esperando un lock con timeout hizo fork(), el hijo
heredaba por `*child = *parent` la tabla futex_waiters del padre (misma reply cap, mismo plazo) y al vencer el plazo
lucas_futex_timeout_scan despertaba la entrada del padre y despues la copia del hijo: Send sobre una cap ya consumida y
doble free del cslot -> assert de allocman -> el root server aborta y la VM queda muerta (el TCP de slirp sigue
aceptando, pero sshd no contesta nunca).  Evidencia: sotOs-gate-logs/2026-11-24-pentest-futex-fork-crash/serial.log.

La sonda corre DENTRO del señuelo con su python3:
  · 3 hilos en Lock.acquire(timeout=2) (FUTEX_WAIT_BITSET con plazo), el principal hace os.fork() a los 0,5 s y el hijo
    sigue vivo 4 s, pasado el plazo;  los tres acquire vuelven False (como en Linux) y el hijo sale con 7;
  · lo mismo con subprocess (vfork+exec en CPython) en lugar de os.fork();
  · despues la sesion sigue contestando y en la serie no hay abort / double-free / invoke-dead-cap.

Usage: tools/lucas-fork-futex-gate.py [--images DIR] [--expect-crash]
  --images        directorio con kernel/root-image/sotfs.img (por defecto build/images de este worktree)
  --expect-crash  gate A (antes del arreglo): PASS si la VM se cae como en el pentest
(necesita /dev/kvm y ~4,5 GiB libres; una VM a la vez)
"""
import argparse, base64, os, pathlib, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

PORT = 18124
SLOG = "/tmp/sotos-lucas-forkfutex-serial.log"
FAILS = []
CRASH_MARKS = ("root server abort()ed", "double-free-cslot", "invoke-dead-cap")

PROBE = r'''
import os, sys, threading, time, subprocess
def round_(name, do_fork):
    lk = threading.Lock(); lk.acquire()
    res = []
    def w():
        res.append(lk.acquire(timeout=2.0))
    ts = [threading.Thread(target=w) for _ in range(3)]
    for t in ts: t.start()
    # Espera activa, no time.sleep: en native (2026-11-24) un nanosleep del hilo principal no vuelve mientras otros
    # hilos estan en un FUTEX_WAIT con plazo; es otro bug, y aca solo hace falta llegar al fork con los hilos parados.
    t0 = time.monotonic()
    while time.monotonic() - t0 < 0.5: pass
    rc = do_fork()
    for t in ts: t.join()
    print("CHECK", name, "waiters=" + ",".join(str(r) for r in res), "child=" + str(rc), flush=True)
def by_fork():
    pid = os.fork()
    if pid == 0:
        time.sleep(4); os._exit(7)
    _, st = os.waitpid(pid, 0)
    return os.WEXITSTATUS(st)
def by_spawn():
    return subprocess.run(["sh", "-c", "sleep 4; exit 7"]).returncode
round_("fork", by_fork)
round_("spawn", by_spawn)
print("DONE", flush=True)
'''
WANT = "waiters=False,False,False child=7"


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:600]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def crashed():
    log = open(SLOG, "rb").read().decode("latin-1")
    return [l for l in log.splitlines() if any(m in l for m in CRASH_MARKS)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--images", default=str(ROOT / "build/images"))
    ap.add_argument("--expect-crash", action="store_true")
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("BLOCKED · hay una VM viva"); return 3
    img = pathlib.Path(a.images)
    for f in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
        if not (img / f).exists(): print(f"SKIP · falta {img / f}"); return 0
    q = subprocess.Popen(
        ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-serial", "stdio", "-enable-kvm", "-cpu", "host",
         "-kernel", str(img / "kernel-x86_64-pc99"), "-initrd", str(img / "sotOs-root-image-x86_64-pc99"),
         "-drive", f"file={img / 'sotfs.img'},format=raw,if=none,id=sd0", "-device", "virtio-blk-pci,drive=sd0",
         "-netdev", f"user,id=net0,hostfwd=tcp::{PORT}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:58"],
        stdin=subprocess.DEVNULL, stdout=open(SLOG, "wb"), stderr=subprocess.STDOUT)
    hs = None
    out = ""
    try:
        end = time.time() + 150
        while time.time() < end and b"N2 inbound LISTEN" not in open(SLOG, "rb").read(): time.sleep(1)
        if not check("la VM escucha en :22", b"N2 inbound LISTEN" in open(SLOG, "rb").read()): return 1
        time.sleep(2)
        hs = HoneySession(PORT)
        if not check("el atacante entra por SSH", hs.open()): return 1
        run = lambda c, t=40: hs.run(c, timeout=t).strip()
        b64 = base64.b64encode(PROBE.encode()).decode()
        run("rm -f /tmp/.ff.b64 /tmp/.ff.py")
        for i in range(0, len(b64), 900):          # en trozos que entran por el pty
            run(f"printf '%s' '{b64[i:i+900]}' >> /tmp/.ff.b64", 20)
        o = run("base64 -d /tmp/.ff.b64 > /tmp/.ff.py && wc -c < /tmp/.ff.py")
        if not check("la sonda llega entera al señuelo", o.split()[-1:] == [str(len(PROBE.encode()))], o): return 1
        try:
            out = run("python3 /tmp/.ff.py 2>&1; echo py-rc=$?", 90)
        except Exception as e:
            out = f"<sesion cortada: {e!r}>"
        time.sleep(3)
        try:
            alive = "vivo-42" in run("echo vivo-$((40+2))", 30)
        except Exception:
            alive = False
    finally:
        try:
            if hs: hs.close()
        except Exception: pass
        q.kill(); q.wait()
    marks = crashed()
    print("INFO · salida de la sonda:\n" + out)
    if a.expect_crash:
        check("gate A · la VM se cae como en el pentest (abort / double-free en la serie)", bool(marks), "sin marcas de crash")
        for m in marks[:4]: print("INFO · " + m)
    else:
        check("el root server no aborta (sin double-free / invoke-dead-cap)", not marks, marks[:4])
        check("fork con 3 hilos en un lock con timeout: los acquire vencen (False) y el hijo sale con 7",
              f"CHECK fork {WANT}" in out, out[-400:])
        check("lo mismo con subprocess (vfork+exec)", f"CHECK spawn {WANT}" in out, out[-400:])
        check("la sonda termina (DONE, py-rc=0)", "DONE" in out and "py-rc=0" in out, out[-300:])
        check("la sesion SSH sigue contestando despues", alive)
    tag = "A (espera crash)" if a.expect_crash else "B"
    print(f"=== LUCAS FORK-FUTEX gate {tag}: " + ("PASS" if not FAILS else f"FAIL ({len(FAILS)})") + f" · serie en {SLOG} ===")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
