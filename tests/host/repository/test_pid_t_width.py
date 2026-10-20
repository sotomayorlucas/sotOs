#!/usr/bin/env python3
"""sotOs · un `pid_t` es de 32 bits: wait4(-1) y kill(-1) no pueden leer el -1 como 4294967295.

Hallazgo (docs/management-plane.md §13.5): en la persona SUSE el shell no esperaba a sus hijos (`sleep 3` devolvia el prompt al instante; la salida de `cat` llegaba con un comando de retraso). La libc de
esa persona pasa el -1 de `waitpid(-1, ...)` en los 32 bajos del registro (0x00000000ffffffff); el guest lo leia como el pid 4294967295, ningun hijo lo tenia y wait4 daba ECHILD.  Linux trunca a `pid_t`.

Los traductores de argumentos de pid (`sotbox_pid_arg_to_key` para wait4, `sotbox_pid_arg_to_synthetic` para kill) son la unica frontera por donde entra un pid del invitado: la prueba exige que lo
trunquen ANTES de mirar el signo.  El comportamiento en vivo lo prueba tools/canary-personas-gate.sh (`sleep 2` espera, la salida llega en orden, en las cuatro personas).
"""
import re
import unittest
from pathlib import Path

SRC = (Path(__file__).resolve().parents[3] / "src/orch/sotbox_table.c").read_text(encoding="utf-8")


def body(name):
    m = re.search(r"^int64_t " + name + r"\(int64_t pid\) \{\n(.*?)\n\}", SRC, re.S | re.M)
    assert m, f"no encuentro {name}"
    return m.group(1)


class PidTWidth(unittest.TestCase):
    def test_el_helper_trunca_a_32_bits_con_signo(self):
        self.assertRegex(SRC, r"static int64_t pid_arg_as_pid_t\(int64_t pid\) \{ return \(int64_t\)\(int32_t\)pid; \}")

    def test_wait4_y_kill_truncan_antes_de_mirar_el_signo(self):
        for fn in ("sotbox_pid_arg_to_key", "sotbox_pid_arg_to_synthetic"):
            b = body(fn).lstrip()
            self.assertTrue(b.startswith("pid = pid_arg_as_pid_t(pid);"), f"{fn} tiene que truncar a pid_t en su primera linea:\n{b[:120]}")


if __name__ == "__main__":
    unittest.main()
