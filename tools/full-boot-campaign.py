#!/usr/bin/env python3
"""M-FULL · a campaign of INDEPENDENT boots that start the fixtures.

tools/fixture-startup-gate.py repeats the fixtures inside ONE boot.  The open
item was different: a fixture that failed to start in one boot out of twelve,
under the FULL demo battery.  A same-boot repetition says nothing about that.

This runs the gate N times with --pairs 1.  Every attempt is its own QEMU
process on a disposable snapshot of the same images, so nothing carries from
one to the next.  For each attempt it records the interval, the gate's exit
code, each fixture's result, the raw serial's hash, and what the framed console
channel says about that boot (intact, and whether it reproduces the raw log).
The fault strings are looked for with tools/serial-absent.py, which answers
INCONCLUSIVE rather than absent when it cannot prove it.

Nothing is retried and nothing is dropped: an attempt that fails, hangs or is
inconclusive is a row like any other, and its raw evidence stays in its folder.

    full-boot-campaign.py --boots 36 --out evidence/full-campaign-<date>

Exit 0 only if every attempt passed and proved its fault absence; 1 otherwise.
"""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAULTS = ["Invocation of invalid cap", "CapFault", "VMFault", "code=139", "PANIC: ", "spawn failed"]


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--boots", type=int, default=12)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--require-profile", default="FULL",
                    help="refuse to run unless build/images/DEMO.json has this profile ('any' to skip)")
    args = ap.parse_args()
    if not 1 <= args.boots <= 500:
        ap.error("--boots must be between 1 and 500")

    images = ROOT / "build/images"
    demo = json.loads((images / "DEMO.json").read_text()) if (images / "DEMO.json").is_file() else {}
    if args.require_profile != "any" and demo.get("profile") != args.require_profile:
        print(f"[campaign] BLOCKED: images are profile {demo.get('profile')!r}, wanted {args.require_profile!r} "
              "(just build-full / just build-lean)")
        return 2
    args.out.mkdir(parents=True, exist_ok=False)
    config = {
        "started_utc": utc(), "boots_requested": args.boots, "demo": demo,
        "provenance": (images / "PROVENANCE").read_text() if (images / "PROVENANCE").is_file() else None,
        "images_sha256": {name: sha256(images / name) for name in
                          ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img")},
        "host": {"kernel": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(),
                 "kvm": os.access("/dev/kvm", os.W_OK)},
        "per_attempt": "tools/fixture-startup-gate.py --pairs 1 (own QEMU, -snapshot, 4096 MiB, KVM)",
        "fault_needles": FAULTS,
    }
    (args.out / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    env = dict(os.environ, PATH=str(ROOT / "tools/run/shim") + os.pathsep + os.environ["PATH"])

    rows = []
    for index in range(1, args.boots + 1):
        folder = args.out / f"attempt-{index:03d}"
        folder.mkdir()
        env["SOTOS_FRAMES_DIR"] = str(folder)
        row = {"attempt": index, "started_utc": utc()}
        began = time.monotonic()
        try:
            gate = subprocess.run([sys.executable, str(ROOT / "tools/fixture-startup-gate.py"), "--pairs", "1",
                                   "--out", str(folder)], env=env, capture_output=True, text=True, timeout=600)
            row["gate_rc"], output = gate.returncode, gate.stdout + gate.stderr
        except subprocess.TimeoutExpired as error:
            row["gate_rc"], output = "timeout", (error.stdout or "") + (error.stderr or "")
        row["seconds"] = round(time.monotonic() - began, 1)
        row["ended_utc"] = utc()
        (folder / "gate.out").write_text(output if isinstance(output, str) else output.decode("utf-8", "replace"))
        report = json.loads((folder / "report.json").read_text()) if (folder / "report.json").is_file() else {}
        row["fixtures"] = {r["fixture"]: r["pass"] for r in report.get("results", [])}
        serial, frames = folder / "serial.log", folder / "frames-1.log"
        row["serial_sha256"], row["serial_bytes"] = sha256(serial), serial.stat().st_size if serial.is_file() else 0
        if frames.is_file() and serial.is_file():
            subprocess.run([sys.executable, str(ROOT / "tools/serial-frames.py"), str(frames), "--raw", str(serial),
                            "--json", str(folder / "frames.json")], capture_output=True)
            summary = json.loads((folder / "frames.json").read_text())
            row["frames"] = {"status": summary["status"], "records": summary["records"],
                             "raw_agrees": summary["raw"]["agrees"], "raw_torn_lines": summary["raw_torn_lines"]}
        else:
            row["frames"] = None
        if serial.is_file():
            absent = subprocess.run([sys.executable, str(ROOT / "tools/serial-absent.py"), str(serial), *FAULTS],
                                    env=dict(env, SOTOS_FRAMES=str(folder / "frames.log")), capture_output=True, text=True)
            row["faults"] = {0: "ABSENT", 1: "PRESENT", 2: "INCONCLUSIVE"}.get(absent.returncode, "ERROR")
            (folder / "faults.out").write_text(absent.stderr)
        else:
            row["faults"] = "NO-SERIAL"
        row["pass"] = (row["gate_rc"] == 0 and row["fixtures"] == {"ransomware-demo": True, "udp-send": True}
                       and row["faults"] == "ABSENT")
        rows.append(row)
        print(json.dumps(row), flush=True)
        (args.out / "attempts.json").write_text(json.dumps(rows, indent=2) + "\n")

    passed = sum(1 for row in rows if row["pass"])
    seconds = sorted(row["seconds"] for row in rows)
    result = {"ended_utc": utc(), "attempts": len(rows), "passed": passed, "failed": len(rows) - passed,
              "failed_attempts": [row["attempt"] for row in rows if not row["pass"]],
              "seconds_min_median_max": [seconds[0], seconds[len(seconds) // 2], seconds[-1]],
              "frames_intact": sum(1 for row in rows if row["frames"] and row["frames"]["status"] == "INTACT"),
              "frames_agree_with_raw": sum(1 for row in rows if row["frames"] and row["frames"]["raw_agrees"])}
    (args.out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("[campaign] " + json.dumps(result))
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
