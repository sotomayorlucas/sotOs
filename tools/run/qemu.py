#!/usr/bin/env python3
"""Run an explicit QEMU argv with a deadline, owned cleanup and a lifecycle log.

This supervisor records termination, not a guest verdict. UART streams stay
on the descriptors selected by the caller and are never decoded or repaired.
"""

import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys
import time

from process import OwnedProcess, shell_status, stop_signals


def file_hash(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def supervise(command, timeout, record, images=(), grace=5):
    if ((timeout is not None and (not math.isfinite(timeout) or timeout <= 0))
            or not math.isfinite(grace) or grace <= 0):
        raise ValueError('timeout and grace must be positive')
    data = {'version': 1, 'argv': command, 'timeout_s': timeout, 'grace_s': grace,
            'status': 'starting', 'inputs': {}}
    # A previous run must never be replaced, even when startup fails.
    with record.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, indent=2)
    owner = None
    result = 2
    started = time.monotonic()
    with stop_signals() as requested:
        try:
            data['inputs'] = {str(path): file_hash(path) for path in images}
            if requested:
                data['status'] = 'interrupted'
                result = 128 + requested[0]
                return result
            owner = OwnedProcess(command)
            data.update(status='running', pid=owner.process.pid)
            record.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
            deadline = time.monotonic() + timeout if timeout is not None else math.inf
            while owner.process.poll() is None and not requested and time.monotonic() < deadline:
                time.sleep(0.05)
            if requested:
                data['status'] = 'interrupted'
                result = 128 + requested[0]
            elif owner.process.returncode is None:
                data['status'] = 'timed-out'
                result = 124
            else:
                data['status'] = 'exited'
                result = shell_status(owner.process.returncode)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            data.update(status='error', error=str(error))
            print('qemu-runner: ' + str(error), file=sys.stderr)
        finally:
            if owner:
                owner.stop(grace)
                data['child_returncode'] = owner.process.returncode
            data.update(exit_code=result, elapsed_s=round(time.monotonic() - started, 3))
            record.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=float, help='Omit when the campaign owns the deadline')
    parser.add_argument('--grace', type=float, default=5)
    parser.add_argument('--record', type=Path, required=True)
    parser.add_argument('--image', type=Path, action='append', default=[])
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('an explicit command is required after --')
    try:
        return supervise(command, args.timeout, args.record, args.image, args.grace)
    except (OSError, ValueError) as error:
        print('qemu-runner: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
