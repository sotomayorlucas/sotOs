#!/usr/bin/env python3
"""Host demo checks: command echo, partial SSH sessions, and unrelated serial."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[3] / "tools"
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location('demo_ssh_evidence', HERE / 'demo-ssh-evidence.py')
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)
combo_spec = importlib.util.spec_from_file_location('combo', HERE / 'demo-combo-gate.py')
combo = importlib.util.module_from_spec(combo_spec)
combo_spec.loader.exec_module(combo)
NONCE = 'abc123'
WRITE = 'SOTOS_DEMO_WRITE_' + NONCE + '_OK'
DONE = 'SOTOS_DEMO_DONE_' + NONCE + '_OK'
IDENTITY = 'uid=0(root) gid=0(root)\nroot:x:0:0:root:/root:/bin/ash\n'


def chain(conn=1, slot=6, synthetic_pid=2):
    return ('[synth-srv] SSH cred conn=%d user=root pass=hunter2\n'
            '[orch] ssh-shell: procd set_session slot=%d sess=%d comm=busybox rc=0\n'
            '[isolated] pid=%d tier=2 sess=%d · sotfs create /etc/cron.d/persist '
            '→ session upper (tagged, base intact)\n') % (conn, slot, conn, synthetic_pid, conn)


class DemoEvidenceTest(unittest.TestCase):
    def test_live_event_is_intact_and_belongs_to_checked_connection(self):
        opened = b'[sottrace] tsc=123 pid=0 conn=1 ACCEPT from 10.0.2.2:34300 -> :22\r\n'
        closed = b'[sottrace] tsc=234 pid=0 conn=1 CLOSE rx=2710 tx=4113\r\n'
        self.assertTrue(combo.session_live_evidence(opened, 1))
        self.assertTrue(combo.session_live_evidence(closed, 1))
        self.assertFalse(combo.session_live_evidence(closed, 2))
        self.assertFalse(combo.session_live_evidence(opened.replace(b'34300', b'343[other] mixed\n00'), 1))
        self.assertFalse(combo.session_live_evidence(closed.replace(b'rx=2710', b'rx=0'), 1))

    def classify(self, text, rc=0):
        return demo.client_evidence(text.encode(), WRITE, DONE, rc)[0]

    def test_client_requires_write_readback_completion_and_exit(self):
        self.assertEqual(self.classify(IDENTITY + WRITE + '\n' + DONE + '\n'), 0)
        for text in (IDENTITY, IDENTITY + WRITE + '\n', IDENTITY + DONE + '\n',
                     IDENTITY + 'prompt# echo ' + WRITE + '\nprompt# echo ' + DONE + '\n'):
            self.assertEqual(self.classify(text), 2)
        self.assertEqual(self.classify(IDENTITY + WRITE + '\n' + DONE + '\n', 255), 2)

    def test_tell_is_a_failure_even_with_other_markers(self):
        self.assertEqual(self.classify(IDENTITY + WRITE + '\n' + DONE + '\nPermission denied\n'), 1)

    def test_actual_generated_command_never_contains_complete_tokens(self):
        script = (HERE / 'demo-ssh.sh').read_text()
        start = script.index('commands() {')
        function = script[start:script.index('\n}\n', start) + 3]
        output = subprocess.check_output(['bash', '-c', 'NONCE="$1"; sleep() { :; }; wait_for_shell() { :; }; '
                                         + function + '\ncommands', 'test', NONCE]).decode()
        self.assertNotIn(WRITE, output)
        self.assertNotIn(DONE, output)
        self.assertEqual(len(output.splitlines()), 6)
        # Run only the generated write/readback command, with its destination
        # replaced by a test-owned temp file. This catches nested printf escapes.
        command = output[output.index('printf '):output.rindex('\nexit\n')]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'persist'
            command = command.replace('/etc/cron.d/persist', str(dest))
            got = subprocess.check_output(['bash', '-c', command]).decode()
            self.assertEqual(got.splitlines(), [WRITE, DONE])
            self.assertEqual(dest.read_text(), WRITE + '\n')

    def test_operator_requires_the_same_connection_session_and_path(self):
        # Native procd slot 6 is not synthetic pid 2, and a session child may
        # create the file. Neither requires equality across PID namespaces.
        self.assertEqual(demo.operator_evidence(chain(slot=6, synthetic_pid=2).encode())[0], 0)
        self.assertEqual(demo.operator_evidence(chain(slot=6, synthetic_pid=8).encode())[0], 0)
        for raw in (chain().replace('sess=1 · sotfs', 'sess=2 · sotfs'),
                    chain().replace('/etc/cron.d/persist', '/tmp/unrelated'),
                    '[canary] pid=1 read /etc/passwd\n[isolated] session overlay\n',
                    chain().replace('SSH cred', 'SSH cr\ned')):
            self.assertEqual(demo.operator_evidence(raw.encode())[0], 2)

    def test_multiple_complete_sessions_are_ambiguous(self):
        self.assertEqual(demo.operator_evidence((chain() + chain(2, 7)).encode())[0], 2)

    def test_contiguous_credential_after_only_a_known_network_header(self):
        for prefix in ('[tcp-data] ', '[route', '[virtio-net] '):
            self.assertEqual(demo.operator_evidence((prefix + chain()).encode())[0], 0)
        for prefix in ('sotos> echo ', 'echo ', '[guest] ', '[other] ', '"',
                       '[route] dst=10.0.2.2 ', '[tcp-data] [route] '):
            self.assertEqual(demo.operator_evidence((prefix + chain()).encode())[0], 2)

    def test_operator_never_joins_bytes_or_accepts_unterminated_records(self):
        for raw in (chain().replace('user=root', 'user=ro\rot'),
                    chain().replace('user=root', 'user=ro\not'),
                    chain().replace('hunter2\n', 'hunter2 extra\n'),
                    chain().replace('sess=1 comm', 'sess=\r1 comm'),
                    chain().replace('/etc/cron.d/persist', '/etc/cron.\rd/persist'),
                    chain().rstrip('\n'),
                    '\n'.join(chain().splitlines()[1:]) + '\n' + chain().splitlines()[0]):
            self.assertEqual(demo.operator_evidence(raw.encode())[0], 2)
        self.assertEqual(demo.operator_evidence(chain().replace('\n', '\r\n').encode())[0], 0)

    def test_readiness_requires_prompt_not_listener_banner_or_auth(self):
        for data in (b'LISTEN 18022\n', b'SSH-2.0-OpenSSH\n', b'Authenticated\n'):
            self.assertFalse(demo.shell_ready(data))
        self.assertTrue(demo.shell_ready(b'Warning: known host\r\nprod-db-01:/# '))
        self.assertTrue(demo.shell_ready(b'prod-db-01:/# \x1b[6n'))
        self.assertTrue(demo.shell_ready(b'\x1b[32mprod-db-01:/# \x1b[0m\x1b[6n'))
        self.assertFalse(demo.shell_ready(b'\x1b[6n'))

    def test_standalone_readiness_also_requires_raw_guest_launch(self):
        prompt = b'prod-db-01:/# '
        self.assertFalse(demo.shell_ready(prompt, b'N2 inbound LISTEN\n'))
        # The line is built from orch's own printf, not retyped here: retyped, it kept
        # saying `busybox sh -i` after orch changed, and this test passed against a
        # marker the product no longer printed.
        source = (ROOT / 'src/orch/main.c').read_text(encoding='utf-8')
        fmt = re.search(r'printf\("(\[orch\] ssh-shell: %s %s Tier-2 over SSH conn=%u · entering fault loop)\\n"', source)
        self.assertIsNotNone(fmt, 'orch no longer prints the ssh-shell launch marker in this form')
        shells = re.search(r'use_bash \? "([^"]+)" : "([^"]+)"', source[fmt.end():])   # the arguments of that printf
        self.assertIsNotNone(shells)
        for shell in shells.groups():
            line = fmt.group(1).replace('%s', shell, 1).replace('%s', '-i', 1).replace('%u', '1')
            self.assertTrue(demo.shell_ready(prompt, (line + '\n').encode()), line)
            self.assertTrue(demo.shell_ready(prompt, (line + '\r\n').encode()), line)
            exec_line = fmt.group(1).replace('%s', shell, 1).replace('%s', '-c <exec>', 1).replace('%u', '1')
            self.assertFalse(demo.shell_ready(prompt, (exec_line + '\n').encode()), 'an exec session is not an interactive shell')
        self.assertFalse(demo.shell_ready(
            prompt, '[orch] ssh-shell: busybox sh -i Tier-2 over SSH conn=1 · entering fault loop\n'.encode()))

    def test_attack_script_with_fake_transport_never_claims_containment(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            mocks = {
                'sleep': '#!/bin/sh\nexit 0\n',
                'ss': '#!/bin/sh\necho "LISTEN 0 128 127.0.0.1:18022"\n',
                'qemu-system-x86_64': '#!/bin/sh\necho unexpected-QEMU >&2\nexit 99\n',
                'ssh': '''#!/usr/bin/python3
import os, re, select, sys, time
time.sleep(0.2)
if select.select([sys.stdin], [], [], 0)[0]:
    print('unexpected-input-before-prompt', file=sys.stderr)
    sys.exit(98)
print('prod-db-01:/# ', end='', flush=True)
data = sys.stdin.read()
open(os.environ['MOCK_INPUT'], 'w').write(data)
print()
print('uid=0(root) gid=0(root)')
print('root:x:0:0:root:/root:/bin/ash')
if os.environ['MOCK_MODE'] == 'complete':
    nonce = re.search(r"'SOTOS_DEMO_WRITE_' '([0-9a-f]+)_OK'", data)[1]
    print('SOTOS_DEMO_WRITE_' + nonce + '_OK')
    print('SOTOS_DEMO_DONE_' + nonce + '_OK')
else:
    print(data, end='')
''',
            }
            for name, source in mocks.items():
                path = tmp / name
                path.write_text(source)
                path.chmod(0o755)
            for mode, expected in (('complete', 0), ('echo-only', 2)):
                env = dict(os.environ, PATH=str(tmp) + os.pathsep + os.environ['PATH'],
                           MOCK_MODE=mode, MOCK_INPUT=str(tmp / 'stdin'),
                           DEMO_SSH_CLIENT_LOG=str(tmp / 'client.log'))
                got = subprocess.run(['bash', str(HERE / 'demo-ssh.sh'), 'attack'],
                                     cwd=ROOT, env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(got.returncode, expected, got.stdout + got.stderr)
                self.assertNotIn('unexpected-QEMU', got.stderr)
                self.assertNotIn('unexpected-input-before-prompt', (tmp / 'client.log').read_text())
                self.assertNotIn('attacker deceived + contained', got.stdout)
                if expected == 0:
                    self.assertIn('Containment and recording are pending operator verification', got.stdout)
                else:
                    self.assertNotIn('CLIENT CHECK: PASS', got.stdout)


if __name__ == '__main__':
    unittest.main()
