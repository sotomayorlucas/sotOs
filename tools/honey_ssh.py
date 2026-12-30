#!/usr/bin/env python3
"""Una sesion de atacante contra el SSH señuelo, comandada desde Python (para las pruebas del repo).

`HoneySession(port).open()` entra como root con una contraseña cualquiera (el señuelo acepta todo) y deja un shell interactivo;
`run(cmd)` ejecuta un comando y devuelve SU salida (sin el eco del tty ni los escapes ANSI), delimitada por un marcador que el
guest imprime y que no aparece en lo que se teclea (`__E""ND_n__` se teclea, `__END_n__` se imprime).
"""
import os
import re
import signal
import subprocess
import tempfile
import time

ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-B]|\x1b[=>]")


class HoneySession:
    def __init__(self, port, password="hunter2"):
        self.port = port
        self.password = password
        self.p = None
        self.buf = b""
        self.n = 0
        self._ask = None

    def _spawn(self):
        d = tempfile.mkdtemp(prefix="honey-ssh.")
        self._ask = os.path.join(d, "ask.sh")
        with open(self._ask, "w") as f:
            f.write(f"#!/bin/sh\necho {self.password}\n")
        os.chmod(self._ask, 0o755)
        env = dict(os.environ, SSH_ASKPASS=self._ask, SSH_ASKPASS_REQUIRE="force", DISPLAY="x")
        self.p = subprocess.Popen(
            ["ssh", "-tt", "-p", str(self.port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-o", "LogLevel=ERROR",
             "-o", "ConnectTimeout=6", "root@127.0.0.1"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        os.set_blocking(self.p.stdout.fileno(), False)
        self.buf = b""

    def _pump(self, secs):
        end = time.time() + secs
        while time.time() < end:
            try:
                d = self.p.stdout.read(65536)
                if d:
                    self.buf += d
                    return True
            except (BlockingIOError, OSError):
                pass
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def open(self, tries=8, per_try=30):
        for _ in range(tries):
            self._spawn()
            end = time.time() + per_try
            self.n += 1
            sent = False
            while time.time() < end and self.p.poll() is None:
                self._pump(0.3)
                if not sent and len(self.buf) > 15:
                    time.sleep(1.0)
                    try:
                        self.p.stdin.write(b'echo __RE""ADY__\r'); self.p.stdin.flush(); sent = True
                    except OSError:             # el señuelo le cerro: se intenta de nuevo, no es un error del gate
                        break
                if b"__READY__" in self.buf:
                    return True
            self.close()
            time.sleep(3)
        return False

    def run(self, cmd, timeout=25):
        self.n += 1
        tag = f"__END_{self.n}__"
        typed = f'{cmd}; echo __E""ND_{self.n}__\r'.encode()
        self.buf = b""
        self.p.stdin.write(typed); self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            self._pump(0.3)
            if re.search(rb"(?m)^" + tag.encode() + rb"\s*$", ANSI.sub(b"", self.buf).replace(b"\r", b"")):
                break
        txt = ANSI.sub(b"", self.buf).replace(b"\r", b"").decode("utf-8", "replace")
        lines = txt.split("\n")
        # El eco del comando tecleado puede partirse en varias lineas (el pty del señuelo envuelve): termina en `ND_n__` y NO es el marcador
        # entero.  La salida del comando empieza despues de esa linea y termina en el marcador impreso (`__END_n__` completo).
        start = 0
        for i, l in enumerate(lines):
            if l.strip() == tag:
                break
            if l.rstrip().endswith(f"ND_{self.n}__"):
                start = i + 1
                break
        out = []
        for l in lines[start:]:
            if l.strip() == tag:
                break
            out.append(l)
        return "\n".join(out).strip("\n")

    def close(self):
        if self.p is not None:
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.p.wait()
            self.p = None
