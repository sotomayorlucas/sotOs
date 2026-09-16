#!/usr/bin/env python3
"""Retain one gate execution and serialize access to its shared build tree.

Each gate owns its workload and PASS/FAIL rules. This wrapper
owns the output directory, cooperative lock, process group and exit record.
"""

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from .process import OwnedProcess, shell_status, stop_signals
else:
    from process import OwnedProcess, shell_status, stop_signals

ROOT = Path(__file__).resolve().parents[2]
GATES = {'bbsh': 'tools/bbsh-gate.sh', 'ls-churn': 'tools/ls-churn-oom-gate.sh',
         'mmap-leak': 'tools/mmap-leak-gate.sh', 'orch-vspace': 'tools/orch-vspace-leak-gate.sh',
         'endurance': 'scripts/v1.5-endurance-run.sh', 'fidelity': 'tools/fidelity/fidelity-diff.sh',
         'baremetal': 'tools/eval/baremetal-rerun.sh', 'combo': 'tools/watch-combo-gate.sh'}
CLEANUP_GRACE = {'endurance': 25, 'baremetal': 30, 'combo': 30}


def output_directory(root, name, selected):
    if selected:
        directory = Path(selected).resolve()
        directory.mkdir(parents=True, exist_ok=False)
        return directory
    parent = (Path(os.environ.get('EVID_ROOT', root / 'evidence')) if name == 'endurance'
              else root / 'evidence/gates')
    parent = parent.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    prefix = 'v1.5' if name == 'endurance' else name
    return Path(tempfile.mkdtemp(prefix=f'{prefix}-{stamp}-', dir=parent))


def run_gate(root, name, arguments, selected=None):
    # Resolve the script BEFORE anything durable happens.  argparse only checks
    # the gate NAME, so a stale path used to get all the way past the evidence
    # directory and the build lock before dying in Popen — leaving a junk
    # bundle behind for a gate that could never run.  Fail here instead.
    script = root / GATES[name]
    if not script.is_file():
        print(f'[gate] ERROR: {name} points at {GATES[name]}, which is not in the tree.',
              file=sys.stderr)
        return 2
    directory = output_directory(root, name, selected)
    print('[gate] evidence: ' + str(directory), flush=True)
    interpreter = sys.executable if script.suffix == '.py' else 'bash'
    command = [interpreter, str(script), *arguments]
    record = {'version': 1, 'gate': name, 'argv': command, 'status': 'starting',
              'started_utc': datetime.now(timezone.utc).isoformat()}
    record_path = directory / 'run.json'
    record_path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    owner = None
    grace = CLEANUP_GRACE.get(name, 10)
    result = 2
    lock_path = root / 'tmp/integration-build.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    # DrvFS evidence directories cannot hold FIFOs. Runtime IPC belongs on
    # Linux's /tmp; only durable, regular files belong in the output bundle.
    with stop_signals() as requested, lock_path.open('a') as lock, \
            tempfile.TemporaryDirectory(prefix='sotos-gate-', dir='/tmp') as runtime:
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                record['status'] = 'blocked'
                print('[gate] BLOCKED: another migrated gate owns this build tree.', flush=True)
                result = 3
                return result
            if requested:
                record['status'] = 'interrupted'
                result = 128 + requested[0]
                return result
            env = dict(os.environ, SOTOS_GATE_ACTIVE=name, SOTOS_GATE_DIR=str(directory),
                       SOTOS_GATE_RUNTIME=runtime)
            with (directory / 'run.log').open('xb') as log, selectors.DefaultSelector() as selector:
                owner = OwnedProcess(command, new_session=name != 'baremetal',
                                     cwd=root, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                record.update(status='running', pid=owner.process.pid, runtime_directory=runtime)
                record_path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
                selector.register(owner.process.stdout, selectors.EVENT_READ)
                while owner.process.poll() is None and not requested:
                    for key, _ in selector.select(timeout=0.1):
                        data = key.fileobj.read1(65536)
                        if data:
                            log.write(data)
                            log.flush()
                            sys.stdout.buffer.write(data)
                            sys.stdout.buffer.flush()
                        else:
                            selector.unregister(key.fileobj)
                # Include the campaign's child cleanup (endurance allows 15 s).
                owner.stop(grace=grace)
                # BOUNDED drain.  stdout.read() waits for EVERY holder of the
                # pipe's write end to close it, and owner.stop() only signals
                # the gate's own process group — while tools/run/qemu.py starts
                # QEMU with start_new_session=True and QEMU inherits this pipe.
                # If qemu.py is SIGKILLed past its grace window its `finally`
                # never runs, the orphaned QEMU keeps the write end open, and an
                # unbounded read() would hang here HOLDING THE BUILD LOCK rather
                # than returning a verdict.  Time-box it and say so out loud.
                if selector.get_map():
                    deadline = time.monotonic() + grace
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            print('[gate] WARN: output pipe still open after '
                                  f'{grace}s (orphaned child?) · drain truncated',
                                  file=sys.stderr, flush=True)
                            break
                        if not selector.select(timeout=min(0.1, remaining)):
                            continue
                        data = owner.process.stdout.read1(65536)
                        if not data:
                            break   # EOF · every writer closed
                        log.write(data)
                        log.flush()
                        sys.stdout.buffer.write(data)
                        sys.stdout.buffer.flush()
                owner.process.stdout.close()
            result = 128 + requested[0] if requested else shell_status(owner.process.returncode)
            record['status'] = 'interrupted' if requested else 'exited'
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            record.update(status='error', error=str(error))
            print('[gate] ERROR: ' + str(error), file=sys.stderr)
        finally:
            if owner:
                owner.stop(grace=grace)
            record.update(exit_code=result, finished_utc=datetime.now(timezone.utc).isoformat())
            # The gate's numeric status is retained, not converted into a PASS
            # by this layer. The UART and the gate's own assertions are primary.
            config = root / 'build/images/DEMO.json'
            launched = any((directory / marker).exists() for marker in ('qemu.json', 'qemu', 'inputs.json'))
            if owner and launched and config.is_file():
                shutil.copyfile(config, directory / 'image-demo-config.json')
            record['sha256'] = {}
            # Campaigns retain per-boot serial and nested soak bundles. Do not
            # follow symlinks into unrelated trees when recording their hashes.
            for parent, dirs, files in os.walk(directory, followlinks=False):
                dirs[:] = sorted(name for name in dirs if not (Path(parent) / name).is_symlink())
                for filename in sorted(files):
                    path = Path(parent) / filename
                    if path.is_symlink() or not path.is_file() or path == record_path:
                        continue
                    with path.open('rb') as stream:
                        record['sha256'][path.relative_to(directory).as_posix()] = hashlib.file_digest(stream, 'sha256').hexdigest()
            record_path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('gate', choices=GATES)
    parser.add_argument('arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        return run_gate(ROOT, args.gate, args.arguments, os.environ.get('SOTOS_GATE_OUT'))
    except (OSError, ValueError) as error:
        print('[gate] ERROR: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
