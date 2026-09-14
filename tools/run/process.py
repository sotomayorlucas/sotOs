"""POSIX process ownership for local gates; never discover processes to kill.

Each OwnedProcess creates one process group, normally in a new session.
Cleanup signals only that group and waits for its direct child. Callers own
logs and verdicts.
"""

from contextlib import contextmanager
import os
import signal
import subprocess
import time


@contextmanager
def stop_signals():
    requested = []

    def remember(signum, frame):
        requested.append(signum)

    previous = {sig: signal.signal(sig, remember) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield requested
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


class OwnedProcess:
    def __init__(self, command, new_session=True, **kwargs):
        # Credential caches may be tied to a controlling terminal. Such callers
        # keep their session while still owning a separate group for teardown.
        scope = {'start_new_session': True} if new_session else {'process_group': 0}
        self.process = subprocess.Popen(command, **scope, **kwargs)
        self.group = self.process.pid
        self.stopped = False

    def signal_group(self, signum):
        try:
            os.killpg(self.group, signum)
            return True
        except ProcessLookupError:
            return False

    def stop(self, grace=5):
        if self.stopped:
            return
        self.stopped = True
        self.signal_group(signal.SIGTERM)
        deadline = time.monotonic() + grace
        while self.signal_group(0) and time.monotonic() < deadline:
            self.process.poll()  # Reap our child even if descendants still exist.
            time.sleep(0.05)
        if self.signal_group(0):
            self.signal_group(signal.SIGKILL)
        self.process.wait()


def shell_status(returncode):
    return returncode if returncode >= 0 else 128 - returncode
