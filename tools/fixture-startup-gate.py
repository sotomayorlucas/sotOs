#!/usr/bin/env python3
"""Exercise ransomware-demo and udp-send through the real serial operator console.

Uses the current build, COM2 to select operator boot, and a disposable QEMU
snapshot. Evidence is raw serial; no reconstructed marker is counted as a pass.
This measures repeated commands in one boot, not independent full-demo boots.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

import os

ROOT = Path(__file__).resolve().parents[1]
OPERATOR_PASSWORD = os.environ.get("SOTOS_OP_PW", "sotdeception")  # as the other gates
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--pairs", type=int, default=12)
parser.add_argument("--out", type=Path, default=ROOT / "evidence/maintenance-fixtures")
args = parser.parse_args()
if not 1 <= args.pairs <= 100:
    parser.error("--pairs must be between 1 and 100")
if subprocess.run(["ps", "-C", "qemu-system-x86_64", "--no-headers"], capture_output=True).returncode == 0:
    raise SystemExit("BLOCKED: another QEMU is running; no process was stopped")
args.out.mkdir(parents=True, exist_ok=True)
runtime = tempfile.TemporaryDirectory(prefix="sotos-fixture-startup-")
serial = Path(runtime.name) / "serial.log"
trace = Path(runtime.name) / "trace.log"
images = ROOT / "build/images"
for name in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
    if not (images / name).is_file():
        raise SystemExit("Missing build artifact: " + name)
if (images / "PROVENANCE").is_file():
    shutil.copy2(images / "PROVENANCE", args.out / "PROVENANCE")
command = [
    "qemu-system-x86_64", "-m", "4096", "-display", "none", "-vga", "none",
    "-serial", "stdio", "-serial", "file:" + str(trace), "-enable-kvm", "-cpu", "host",
    "-kernel", str(images / "kernel-x86_64-pc99"),
    "-initrd", str(images / "sotOs-root-image-x86_64-pc99"),
    "-drive", "file=" + str(images / "sotfs.img") + ",format=raw,if=none,id=sd0",
    "-device", "virtio-blk-pci,drive=sd0", "-snapshot",
    "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56",
]
(args.out / "command.json").write_text(json.dumps(command, indent=2) + "\n")
rows = []
with serial.open("wb") as output:
    vm = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    def raw_bytes():
        # DrvFS may transiently return ENODATA while QEMU extends a Windows
        # file. Retry the read, never interpret it as an empty guest result.
        for retry in range(20):
            try:
                return serial.read_bytes()
            except OSError as error:
                if error.errno != 61:
                    raise
                time.sleep(0.1)
        raise RuntimeError("serial file temporarily unavailable after 20 reads")

    def wait_prompt(start, seconds):
        # The operator boot opens on the deception session setup (login, then a
        # wizard whose every step advances with Enter; dave/deception/console.c).
        # The banner "sotOs operator console" is printed BEFORE it, so waiting
        # for the banner and typing put the first command into the password
        # field.  Log in, walk the wizard, and only then report the prompt.
        deadline = time.monotonic() + seconds
        logged_in, last_enter = False, 0.0
        while time.monotonic() < deadline:
            chunk = raw_bytes()[start:]
            if b"Wrong password" in chunk:
                raise RuntimeError("operator login rejected (set SOTOS_OP_PW)")
            if not logged_in:
                if b"deception session setup" in chunk:
                    time.sleep(1)
                    vm.stdin.write(OPERATOR_PASSWORD.encode() + b"\r")
                    vm.stdin.flush()
                    logged_in, last_enter = True, time.monotonic()
            elif re.search(rb"sotos:/[^ \r\n]*[#>] ", chunk[chunk.index(b"deception session setup"):]):
                return chunk
            elif time.monotonic() - last_enter >= 2:
                vm.stdin.write(b"\r")
                vm.stdin.flush()
                last_enter = time.monotonic()
            if vm.poll() is not None:
                raise RuntimeError("QEMU exited before the operator prompt")
            time.sleep(0.2)
        raise TimeoutError("operator prompt not observed" if logged_in else "operator login never showed")

    def send(line):
        for value in (line + "\n").encode():
            vm.stdin.write(bytes([value]))
            vm.stdin.flush()
            time.sleep(0.02)  # UART FIFO remains bounded while the guest polls.

    try:
        print("fixture-startup: booting current image with serial operator console", flush=True)
        wait_prompt(0, 150)
        for pair in range(1, args.pairs + 1):
            for fixture in ("ransomware-demo", "udp-send"):
                start = serial.stat().st_size
                send(fixture)
                # The shell may print a prompt just before orch enters the
                # fixture fault loop; require the guest's own result as well.
                wanted = b"[ransom] originals deleted" if fixture == "ransomware-demo" else b"[udp-send] sent=2"
                deadline = time.monotonic() + 45
                chunk = b""
                while time.monotonic() < deadline:
                    chunk = raw_bytes()[start:]
                    if wanted in chunk:
                        break
                    if re.search(rb"spawn (?:failed|rc=[1-9])|\[udp-send\].*FAILED|\[ransom\] FAIL", chunk):
                        break
                    if vm.poll() is not None:
                        break
                    time.sleep(0.2)
                if fixture == "ransomware-demo":
                    contained = re.search(rb"originals deleted ok=([0-9]+) contained=([0-9]+)", chunk)
                    ok = bool(b"staged 8 documents" in chunk and contained and
                              int(contained[1]) > 0 and int(contained[2]) > 0 and
                              b"RANSOMWARE candidate" in chunk)
                else:
                    ok = b"[udp-send] sent=2" in chunk
                row = {"pair": pair, "fixture": fixture, "pass": ok,
                       "raw_offset": start, "raw_length": len(chunk)}
                rows.append(row)
                print(json.dumps(row), flush=True)
                if not ok:
                    raise RuntimeError("fixture result incomplete; preserving raw evidence")
        send("quit")
        try:
            vm.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
    except (RuntimeError, TimeoutError) as error:
        print("INCONCLUSIVE: " + str(error), flush=True)
    finally:
        if vm.poll() is None:
            vm.terminate()
            try:
                vm.wait(timeout=10)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait()
report = {"pairs_requested": args.pairs, "results": rows,
          "serial_sha256": hashlib.sha256(serial.read_bytes()).hexdigest(),
          "scope": "same-boot repeated operator commands; current image; QEMU snapshot"}
shutil.copy2(serial, args.out / "serial.log")
shutil.copy2(trace, args.out / "trace.log")
(args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
runtime.cleanup()
passed = len(rows) == 2 * args.pairs and all(row["pass"] for row in rows)
print("fixture-startup: " + ("PASS" if passed else "INCONCLUSIVE"), flush=True)
raise SystemExit(0 if passed else 2)
