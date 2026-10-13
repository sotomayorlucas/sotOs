#!/usr/bin/env python3
"""Captura la pantalla del invitado por QMP y la arma como video.

Por que no rfbsrc (VNC + gstreamer en vivo): sus marcas de tiempo no siguen al
reloj real.  Una corrida de 1:44 salia como un video de 3:21 cortado antes del
final, y con el codificador mas rapido salia mas CORTO que la corrida.  Para un
video que despues se narra contra el serial eso no sirve.

Aca QEMU mismo vuelca cada cuadro (screendump a PNG) y cada uno se guarda con
la hora real en que se pidio.  Al armar, cada ranura de 1/fps toma el ultimo
cuadro anterior a su hora: el video dura exactamente lo que duro la corrida.

  screencap.py capture <qmp.sock> <dir> [--fps 10]   hasta SIGINT/SIGTERM
  screencap.py build   <dir> <salida.mp4> [--fps 30]
"""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


class Qmp:
    def __init__(self, path, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        self.buf = b""
        self._read()                                   # saludo
        self.call("qmp_capabilities")

    def _read(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("QMP cerrado")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def call(self, cmd, **args):
        self.sock.sendall(json.dumps({"execute": cmd, "arguments": args}).encode() + b"\n")
        while True:
            msg = self._read()
            if "event" in msg:
                continue
            if "error" in msg:
                raise RuntimeError("%s: %s" % (cmd, msg["error"]))
            return msg.get("return")


def capture(qmp_path, out, fps):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    stop = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.append(1))
    qmp = Qmp(qmp_path)
    t0 = time.monotonic()
    period = 1.0 / fps
    n = 0
    with (out / "times.txt").open("w") as times:
        while not stop:
            t = time.monotonic() - t0
            name = "c%06d.png" % n
            try:
                qmp.call("screendump", filename=str((out / name).resolve()), format="png")
            except (ConnectionError, OSError):
                break                                   # QEMU se fue
            times.write("%.4f %s\n" % (t, name))
            times.flush()
            n += 1
            nxt = t0 + n * period
            time.sleep(max(0.0, nxt - time.monotonic()))
    print("[screencap] %d cuadros en %.1f s" % (n, time.monotonic() - t0), file=sys.stderr)


def build(src, mp4, fps):
    src = Path(src)
    shots = []
    for line in (src / "times.txt").read_text().splitlines():
        t, name = line.split()
        if (src / name).is_file() and (src / name).stat().st_size:
            shots.append((float(t), name))
    if not shots:
        raise SystemExit("[screencap] sin cuadros en %s" % src)
    seq = src / "seq"
    seq.mkdir(exist_ok=True)
    for f in seq.iterdir():
        f.unlink()
    total = shots[-1][0]
    slots = int(total * fps) + 1
    j = 0
    for k in range(slots):
        tk = k / fps
        while j + 1 < len(shots) and shots[j + 1][0] <= tk:
            j += 1
        os.link(src / shots[j][1], seq / ("s%06d.png" % k))
    subprocess.run([
        "gst-launch-1.0", "-q", "multifilesrc",
        "location=%s" % (seq / "s%06d.png"), "index=0",
        "caps=image/png,framerate=%d/1" % fps,
        "!", "pngdec", "!", "videoconvert",
        "!", "video/x-raw,format=I420",
        "!", "x264enc", "speed-preset=medium", "tune=stillimage", "bitrate=8000",
        "key-int-max=%d" % (fps * 2),
        "!", "h264parse", "!", "mp4mux", "!", "filesink", "location=%s" % mp4,
    ], check=True)
    for f in seq.iterdir():
        f.unlink()
    seq.rmdir()
    print("[screencap] %s · %.1f s · %d cuadros unicos" % (mp4, total, len(shots)),
          file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture")
    c.add_argument("qmp")
    c.add_argument("dir")
    c.add_argument("--fps", type=float, default=10)
    b = sub.add_parser("build")
    b.add_argument("dir")
    b.add_argument("mp4")
    b.add_argument("--fps", type=int, default=30)
    args = ap.parse_args()
    if args.cmd == "capture":
        capture(args.qmp, args.dir, args.fps)
    else:
        build(args.dir, args.mp4, args.fps)


if __name__ == "__main__":
    main()
