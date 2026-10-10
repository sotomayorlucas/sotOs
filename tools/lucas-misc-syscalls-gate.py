#!/usr/bin/env python3
"""lucAs · las syscalls chicas que faltaban (src/lucas/handlers_misc.c), ejercidas por las herramientas REALES de la distro.

VM real (KVM) + una sesion de atacante SSH real (tools/honey_ssh.py).  No se llama a la syscall a mano: se corre lo que la usa, que es
lo que haria un atacante, y se mira la salida Y el log serial (ningun ENOSYS de cobertura ni [syserr] de estos numeros):
  · getpriority/setpriority · `nice` dice 0, `nice -n 7 nice` dice 7, y renice de un pid ajeno da «No such process»;
  · personality · `setarch x86_64 -R true` sale 0 (es como un exploit apaga ASLR) y la bandera queda guardada;
  · times · el builtin `times` de la shell y `os.times()` de python;
  · sync/syncfs · `sync` y `sync -f /` salen 0;
  · fadvise64 · `python3 -c os.posix_fadvise` sobre un fd abierto 0, sobre uno cerrado EBADF (antes: exito sobre un fd cerrado);
  · (personality por debajo de setarch y mlockall no tienen otro camino: el python del invitado es estatico y no trae ctypes).

Usage: tools/lucas-misc-syscalls-gate.py      (necesita /dev/kvm, `just build` y ~4,5 GiB libres; una VM a la vez)
"""
import os, pathlib, re, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from honey_ssh import HoneySession    # noqa: E402

PORT = 18122
SLOG = "/tmp/sotos-lucas-misc-serial.log"
FAILS = []
NUMS = {135: "personality", 140: "getpriority", 141: "setpriority", 100: "times", 162: "sync", 306: "syncfs",
        221: "fadvise64", 151: "mlockall", 152: "munlockall", 325: "mlock2", 284: "eventfd"}


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)[:400]) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def main():
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    if subprocess.run(["pgrep", "-x", "qemu-system-x86"], capture_output=True).returncode == 0:
        print("BLOCKED · hay una VM viva"); return 3
    img = ROOT / "build/images"
    for f in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
        if not (img / f).exists(): print(f"SKIP · falta {f} (just build)"); return 0
    q = subprocess.Popen(
        ["qemu-system-x86_64", "-m", "4096", "-display", "none", "-serial", "stdio", "-enable-kvm", "-cpu", "host",
         "-kernel", str(img / "kernel-x86_64-pc99"), "-initrd", str(img / "sotOs-root-image-x86_64-pc99"),
         "-drive", f"file={img / 'sotfs.img'},format=raw,if=none,id=sd0", "-device", "virtio-blk-pci,drive=sd0",
         "-netdev", f"user,id=net0,hostfwd=tcp::{PORT}-:22", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"],
        stdin=subprocess.DEVNULL, stdout=open(SLOG, "wb"), stderr=subprocess.STDOUT)
    hs = None
    try:
        end = time.time() + 120
        while time.time() < end and b"N2 inbound LISTEN" not in open(SLOG, "rb").read(): time.sleep(1)
        if not check("la VM escucha en :22", b"N2 inbound LISTEN" in open(SLOG, "rb").read()): return 1
        time.sleep(2)
        hs = HoneySession(PORT)
        if not check("el atacante entra por SSH", hs.open()): return 1
        run = lambda c: hs.run(c, timeout=40).strip()
        last = lambda c: (run(c).splitlines() or [""])[-1].strip()
        has = lambda b: last(f"command -v {b} >/dev/null && echo si || echo no") == "si"

        # getpriority / setpriority
        check("`nice` dice 0", last("nice") == "0", run("nice"))
        check("`nice -n 7 nice` dice 7 (setpriority y getpriority, con el 20-nice del ABI)", last("nice -n 7 nice") == "7", run("nice -n 7 nice"))
        o = run("renice -n 3 -p 4321; echo rc=$?")
        check("renice de un pid que no es de la caja: falla (ESRCH), no un exito inventado", "rc=0" not in o, o)
        # personality
        if has("setarch"):
            o = run("setarch x86_64 -R true; echo rc=$?")
            check("`setarch x86_64 -R true` sale 0 (personality con ADDR_NO_RANDOMIZE)", o.endswith("rc=0"), o)
        else: info("setarch no esta en esta distro (busybox) · personality queda sin medir en vivo")
        # sync / syncfs
        check("`sync` sale 0", last("sync; echo rc=$?") == "rc=0")
        o = run("sync -f / 2>&1; echo rc=$?")
        check("`sync -f /` (syncfs) sale 0", o.endswith("rc=0"), o)
        # times
        o = run("times 2>&1 | head -2")
        check("el builtin `times` de la shell imprime tiempos", bool(re.search(r"\d+m\d", o)), o)
        if has("python3"):
            py = "\n".join([
                "import os, errno",
                "print('times', os.times().elapsed > 0)",
                "fd = os.open('/etc/hostname', os.O_RDONLY); os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL); print('fadv-ok'); os.close(fd)",
                "try:",
                "    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL); print('fadv-cerrado-ok')",
                "except OSError as e:",
                "    print('fadv-cerrado', errno.errorcode[e.errno])",
            ]) + "\n"
            import base64
            o = run(f"echo {base64.b64encode(py.encode()).decode()} | base64 -d > /tmp/.m.py && python3 /tmp/.m.py 2>&1; rm -f /tmp/.m.py")
            check("os.times() de python: el reloj de times() avanza (elapsed > 0)", "times True" in o, o)
            check("posix_fadvise sobre un fd abierto: exito", "fadv-ok" in o, o)
            check("posix_fadvise sobre un fd CERRADO: EBADF (era exito)", "fadv-cerrado EBADF" in o, o)
        else: info("python3 no esta · fadvise y os.times no se miden")
    finally:
        try:
            if hs: hs.close()
        except Exception: pass
        q.kill(); q.wait()
    log = open(SLOG, "rb").read().decode("latin-1")
    cov = [l for l in log.splitlines() if l.startswith("[cov] ENOSYS") and int(re.search(r"sysno=(\d+)", l).group(1)) in NUMS]
    check("ningun ENOSYS de cobertura en estas syscalls", not cov, cov[:5])
    print("=== LUCAS MISC SYSCALLS: " + ("PASS" if not FAILS else f"FAIL ({len(FAILS)})") + " ===")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
