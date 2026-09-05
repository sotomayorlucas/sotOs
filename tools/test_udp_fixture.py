#!/usr/bin/env python3
"""Run the shipped UDP fixture with injected socket results; sends no traffic."""
from pathlib import Path
import subprocess

fixture = Path(__file__).resolve().parents[1] / "src/test/lucas_udp_send/udp_send.bin"
cases = [
    ("retval=3", "retval=2", 0, "[udp-send] sent=2\n"),
    ("error=EAFNOSUPPORT", "retval=2", 1, "[udp-send] socket FAILED\n"),
    ("retval=3", "error=EIO", 1, "[udp-send] sendto FAILED\n"),
    ("retval=3", "retval=1", 1, "[udp-send] sendto FAILED\n"),
]
for socket, sendto, expected_code, expected_output in cases:
    result = subprocess.run([
        "strace", "-qq", "-e", "trace=socket,sendto",
        "-e", "inject=socket:" + socket, "-e", "inject=sendto:" + sendto,
        str(fixture),
    ], capture_output=True, text=True, timeout=10)
    assert result.returncode == expected_code, result
    assert result.stdout == expected_output, result
    assert "INJECTED" in result.stderr, result
print("UDP fixture: 4 scenarios PASS (network syscalls injected; no datagrams)")
