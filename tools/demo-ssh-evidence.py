#!/usr/bin/env python3
"""Check demo observations without treating command echoes as execution.

Serial correlation narrows the run/session; it does not authenticate writers
of the shared debug console.
"""
import argparse
from pathlib import Path
import re
import sys
import time


def lines_of(data):
    return data.decode('utf-8', 'surrogateescape').replace('\r', '').split('\n')


def shell_ready(client, operator=None):
    # PS1 in orch/main.c is Alpine's hostname:cwd prompt. A TCP listener or
    # SSH banner is not enough: auth and launching the guest may take 20s.
    # BusyBox appends CSI 6n (cursor-position query) to its first prompt.
    # Ignore terminal controls for readiness only; evidence tokens stay exact.
    rendered = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', client)
    prompt = any(re.fullmatch(r'[A-Za-z0-9_.-]+:[^\n]*[#$] ', line)
                 for line in lines_of(rendered))
    if operator is None:
        return prompt
    # orch names what it actually spawned: `busybox ash` or `glibc bash`, and `-i`
    # for an interactive session.  This pattern said `busybox sh -i` after orch
    # stopped printing that, and the standalone demo could never become ready:
    # the prompt was on the client and the tool waited 60 s for a line that no
    # longer existed.  tests/host/serial/test_demo_ssh_evidence.py now builds the
    # line from orch's own format string, so the two cannot drift apart again.
    launched = any(re.fullmatch(r'\[orch\] ssh-shell: (?:busybox ash|glibc bash) -i Tier-2 over SSH '
                                r'conn=[0-9]+ · entering fault loop', line)
                   for line in lines_of(operator))
    return prompt and launched


def wait_shell(path, operator_path=None, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            client = Path(path).read_bytes()
            operator = Path(operator_path).read_bytes() if operator_path else None
        except OSError:
            pass
        else:
            if shell_ready(client, operator):
                print('[demo-ready] SSH shell prompt observed; sending recon commands')
                return 0
        time.sleep(0.1)
    print('[demo-ready] INCONCLUSIVE: SSH shell readiness not observed before deadline')
    return 2


def client_evidence(data, write_token, done_token, ssh_rc):
    lines = lines_of(data)
    observed = {
        'passwd': any(line.startswith('root:x:0:0:') for line in lines),
        'identity': any(re.match(r'^(uid=[0-9]+\(|Linux [^ ]+ )', line) for line in lines),
        'write_readback': write_token in lines,
        'completion': done_token in lines,
        'ssh_completed': ssh_rc == 0,
    }
    tell = any(re.search(r'permission denied|read-only file system', line, re.I) for line in lines)
    return (1 if tell else 0 if all(observed.values()) else 2), observed, tell


def operator_evidence(data):
    """Require one exact credential/session/write chain in this run's raw log."""
    # Only LF-terminated physical lines; discard a final partial record and
    # strip CR only when it is the CRLF terminator, never inside an event.
    lines = [line.removesuffix(b'\r').decode('utf-8', 'surrogateescape')
             for line in data.split(b'\n')[:-1]]
    connections = set()
    for line in lines:
        # These network writers can be preempted after their header, before
        # the complete credential record is printed. Accept only an empty
        # header from known sources, not arbitrary prefixes or command echoes.
        # The credential bytes themselves must already be contiguous in raw
        # serial. No normalizer, byte joining or emitter authentication here.
        network_header = r'(?:\[(?:route|tcp-data|virtio-net)(?:\] )?)?'
        found = re.fullmatch(network_header + r'\[synth-srv\] SSH cred '
                             r'conn=([0-9]+) user=root pass=hunter2', line)
        if found:
            connections.add(int(found[1]))
    chains = []
    for conn in sorted(connections):
        slots = set()
        for line in lines:
            found = re.fullmatch(r'\[orch\] ssh-shell: procd set_session slot=([0-9]+) '
                                 + r'sess=' + str(conn) + r' comm=busybox rc=0', line)
            if found:
                slots.add(int(found[1]))
        for slot in sorted(slots):
            # procd slot and caller->synthetic_pid are different namespaces.
            # The write may also belong to a child of this SSH shell. Session
            # identity, shared by the process tree, is the correlation key.
            pattern = (r'\[isolated\] pid=[0-9]+ tier=2 sess=' + str(conn)
                       + r' · sotfs create /etc/cron\.d/persist → session upper '
                       + r'\(tagged, base intact\)')
            if any(re.fullmatch(pattern, line) for line in lines):
                chains.append((conn, slot))
    # Standalone should have precisely one SSH recon session. Multiple complete
    # chains cannot identify which one produced the client observations.
    return (0 if len(chains) == 1 else 2), chains


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    client = modes.add_parser('client')
    client.add_argument('path')
    client.add_argument('write_token')
    client.add_argument('done_token')
    client.add_argument('ssh_rc', type=int)
    operator = modes.add_parser('operator')
    operator.add_argument('path')
    ready = modes.add_parser('ready')
    ready.add_argument('path')
    ready.add_argument('--operator-log')
    ready.add_argument('--timeout', type=float, default=60)
    args = parser.parse_args()
    if args.mode == 'ready':
        return wait_shell(args.path, args.operator_log, args.timeout)
    try:
        data = Path(args.path).read_bytes()
    except OSError as error:
        print('[demo-evidence] INCONCLUSIVE:', error)
        return 2
    if args.mode == 'client':
        rc, observed, tell = client_evidence(data, args.write_token, args.done_token, args.ssh_rc)
        for label, value in observed.items():
            print('[demo-client] %s=%s' % (label, 'observed' if value else 'not observed'))
        if tell:
            print('[demo-client] failure: permission/read-only tell in client transcript')
        return rc
    rc, chains = operator_evidence(data)
    if rc == 0:
        print('[demo-operator] raw credential → session → isolated create: conn=%d procd_slot=%d' % chains[0])
        print('[demo-operator] console reports containment; emitter attribution remains unverified')
    else:
        print('[demo-operator] INCONCLUSIVE: need one raw credential/session/path chain; found %d' % len(chains))
    return rc


if __name__ == '__main__':
    sys.exit(main())
