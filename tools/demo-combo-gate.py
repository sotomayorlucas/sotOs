#!/usr/bin/env python3
"""Rehearse the runbook: just run-demo, visible operator prompt, watch, SSH attack.

Live logs stay on the Linux filesystem to avoid DrvFS cache/ENODATA races.
The gate prints their paths immediately and copies completed evidence to --out.
It stops only the process groups it created. It does not rebuild the image.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LOG_NAMES = ("operator.log", "attacker-report.log", "client.log",
             "operator-check.log", "faults-check.log", "live-check.log")


def stop_owned(process):
    """Every child passed here was launched in its own session/process group."""
    if process is None:
        return
    # Even if the group leader has exited, its QEMU/ssh child may remain.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        process.poll()  # reap the group leader while checking for descendants
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=8)


def wait_raw(path, pattern, process, seconds, start=0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if re.search(pattern, path.read_bytes()[start:]):
            return
        if process.poll() is not None:
            raise RuntimeError(f"run-demo exited rc={process.returncode} before required raw evidence")
        time.sleep(0.2)
    raise TimeoutError("required raw console marker was not observed before the deadline")


def send_serial(process, text):
    for value in text.encode():
        process.stdin.write(bytes([value]))
        process.stdin.flush()
        time.sleep(0.02)


def session_live_evidence(data, conn):
    """An intact opening or completed close proves this session reached COM1.

    Requiring only ACCEPT lost valid evidence when that one line interleaved;
    CLOSE is an independent complete event, never a reconstruction of ACCEPT.
    """
    prefix = rb"(?m)^\[sottrace\] tsc=[0-9]+ pid=[0-9]+ conn=" + str(int(conn)).encode()
    event = (rb" (?:ACCEPT from [0-9.]+:[0-9]+ -> :22"
             rb"|CLOSE rx=[1-9][0-9]* tx=[1-9][0-9]*)\r?$")
    return bool(re.search(prefix + event, data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "evidence/demo-combo")
    parser.add_argument("--live-dir", type=Path,
                        help="New Linux directory for tails shown in operator/attacker windows")
    parser.add_argument("--hold-seconds", type=int, default=0,
                        help="Keep the observed live host for 0..300 seconds after checks")
    parser.add_argument("--boot-timeout", type=int, default=180)
    args = parser.parse_args()
    if not 0 <= args.hold_seconds <= 300:
        parser.error("--hold-seconds must be between 0 and 300")
    if not 1 <= args.boot_timeout <= 600:
        parser.error("--boot-timeout must be between 1 and 600")
    if subprocess.run(["ps", "-C", "qemu-system-x86_64", "--no-headers"],
                      capture_output=True).returncode == 0:
        raise SystemExit("BLOCKED: another QEMU is running; no process was stopped")
    for name in ("kernel-x86_64-pc99", "sotOs-root-image-x86_64-pc99", "sotfs.img"):
        if not (ROOT / "build/images" / name).is_file():
            raise SystemExit("Missing current build artifact: " + name)
    live = args.live_dir or Path(tempfile.mkdtemp(prefix="sotos-demo-combo-"))
    if str(live.resolve()).startswith("/mnt/"):
        parser.error("--live-dir must be on the native Linux filesystem, not DrvFS")
    live.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    if any((live / name).exists() or (args.out / name).exists() for name in LOG_NAMES):
        raise SystemExit("Choose new live/output directories; prior evidence is preserved")
    for name in LOG_NAMES:
        (live / name).touch()
    provenance = ROOT / "build/images/PROVENANCE"
    if provenance.is_file():
        shutil.copy2(provenance, live / "PROVENANCE")
    paths = {name: str(live / name) for name in LOG_NAMES}
    paths["live_directory"] = str(live)
    paths["output_directory"] = str(args.out)
    (args.out / "live-paths.json").write_text(json.dumps(paths, indent=2) + "\n")
    print("LIVE_PATHS " + json.dumps(paths), flush=True)

    operator = live / "operator.log"
    report = {"host_command": ["just", "run-demo"],
              "attack_command": ["bash", "tools/demo-ssh.sh", "attack"],
              "port": 18022, "operator_prompt": False, "watch_active": False,
              "live_event": False,
              "attack_rc": None, "operator_rc": None, "faults_rc": None,
              "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "scope": "Current local machine, current build, real run-demo plus watch and SSH attack; raw serial checks"}
    host = attack = None
    failure = None
    try:
        with operator.open("ab", buffering=0) as console:
            host = subprocess.Popen(["just", "run-demo"], cwd=ROOT, stdin=subprocess.PIPE,
                                    stdout=console, stderr=subprocess.STDOUT, start_new_session=True)
            # Unlike the earlier fixture-only probe, the runbook requires a
            # visible prompt. Its fflush(stdout) is part of this verification.
            wait_raw(operator, rb"sotos:/[^\r\n]*> ", host, args.boot_timeout)
            report["operator_prompt"] = True
            print("COMBO operator prompt observed; sending watch", flush=True)
            watch_offset = operator.stat().st_size
            send_serial(host, "watch\n")
            wait_raw(operator, rb"sotOs DECEPTION MONITOR", host, 25, watch_offset)
            report["watch_active"] = True
            print("COMBO watch active; starting real SSH attack on :18022", flush=True)
            environment = dict(os.environ,
                DEMO_SSH_PORT="18022", DEMO_SSH_CLIENT_LOG=str(live / "client.log"),
                DEMO_SSH_SERIAL_LOG=str(operator), PYTHONUNBUFFERED="1")
            with (live / "attacker-report.log").open("ab", buffering=0) as transcript:
                attack = subprocess.Popen(["bash", "tools/demo-ssh.sh", "attack"], cwd=ROOT,
                    env=environment, stdout=transcript, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, start_new_session=True)
                report["attack_rc"] = attack.wait(timeout=125)
            # A fixed snapshot prevents the checkers reading a file that is
            # still being extended by the live operator console.
            shutil.copy2(operator, live / "operator-at-check.log")
            for name, command, key in (
                ("operator-check.log", [sys.executable, "tools/demo-ssh-evidence.py", "operator",
                                        str(live / "operator-at-check.log")], "operator_rc"),
                ("faults-check.log", [sys.executable, "tools/serial-absent.py",
                    str(live / "operator-at-check.log"), "Invocation of invalid cap", "CapFault", "code=139"], "faults_rc"),
            ):
                result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
                (live / name).write_bytes(result.stdout + result.stderr)
                report[key] = result.returncode
                print((result.stdout + result.stderr).decode(errors="replace").rstrip(), flush=True)
            if report["operator_rc"] == 0:
                chain = re.search(rb"conn=([0-9]+) procd_slot=([0-9]+)",
                                  (live / "operator-check.log").read_bytes())
                if chain:
                    report["live_event"] = session_live_evidence(
                        (live / "operator-at-check.log").read_bytes()[watch_offset:], int(chain[1]))
            live_message = ("[demo-live] intact raw session event on COM1 matches the credential/session chain"
                            if report["live_event"] else
                            "[demo-live] INCONCLUSIVE: no intact COM1 opening/close for the checked SSH session")
            (live / "live-check.log").write_text(live_message + "\n")
            print(live_message, flush=True)
            print("COMBO checks " + json.dumps({key: report[key] for key in
                  ("attack_rc", "operator_rc", "faults_rc")}), flush=True)
            if args.hold_seconds:
                print(f"COMBO keeping this host visible for {args.hold_seconds} seconds", flush=True)
                deadline = time.monotonic() + args.hold_seconds
                while time.monotonic() < deadline and host.poll() is None:
                    time.sleep(min(1, max(0, deadline - time.monotonic())))
    except (OSError, RuntimeError, TimeoutError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        failure = str(error) or type(error).__name__
        print("COMBO INCONCLUSIVE: " + failure, flush=True)
    finally:
        stop_owned(attack)
        stop_owned(host)
        report["failure"] = failure
        report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for path in live.iterdir():
            if path.is_file():
                shutil.copy2(path, args.out / path.name)
        report["sha256"] = {name: hashlib.sha256((live / name).read_bytes()).hexdigest()
                            for name in LOG_NAMES}
        if (live / "operator-at-check.log").is_file():
            report["operator_at_check_sha256"] = hashlib.sha256((live / "operator-at-check.log").read_bytes()).hexdigest()
        passed = (failure is None and report["operator_prompt"] and report["watch_active"] and report["live_event"]
                  and all(report[key] == 0 for key in ("attack_rc", "operator_rc", "faults_rc")))
        report["verdict"] = "PASS" if passed else "FAIL" if report["attack_rc"] == 1 or report["faults_rc"] == 1 else "INCONCLUSIVE"
        (args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("DEMO COMBO: " + report["verdict"] + " · evidence " + str(args.out), flush=True)
    return 0 if passed else 1 if report["verdict"] == "FAIL" else 2


if __name__ == "__main__":
    raise SystemExit(main())
