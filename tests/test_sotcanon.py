#!/usr/bin/env python3
"""Self-contained check of the sotcanon pipeline (no strace, no QEMU needed).

Builds a strace-style reference and a sottrace-serial-style candidate for the
same program, with two known divergences injected into the candidate, and
asserts the diff finds exactly those and accounts for what it can't verify.

  python3 tests/test_sotcanon.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import sotcanon_from_serial as SER   # noqa: E402
import sotcanon_from_strace as STR   # noqa: E402
import sotcanon_diff as DIFF         # noqa: E402

LONG = "/opt/" + "a" * 70 + "/lib.so"     # > 63 chars: exercises truncation

STRACE = """\
100   1.000001 execve("/bin/prog", ["prog"], 0x7ffd00 /* 3 vars */) = 0 <0.000100>
100   1.000002 brk(NULL)       = 0x5600000 <0.000010>
100   1.000003 access("/etc/ld.so.preload", 0x4) = -1 ENOENT (No such file or directory) <0.000010>
100   1.000004 openat(-100, "/etc/ld.so.cache", 0x80000) = 3 <0.000010>
100   1.000005 fstat(3, {st_mode=0100644, st_size=1}) = 0 <0.000010>
100   1.000006 mmap(NULL, 8192, 0x1, 0x2, 3, 0) = 0x7f0000 <0.000010>
100   1.000007 close(3)        = 0 <0.000010>
100   1.000008 openat(-100, "%s", 0x80000) = 3 <0.000010>
100   1.000009 close(3)        = 0 <0.000010>
100   1.000010 openat(-100, "/etc/hostname", 0) = 3 <0.000010>
100   1.000011 read(3, "vm\\n", 4096)  = 3 <0.000010>
100   1.000012 write(1, "vm\\n", 3)    = 3 <0.000010>
100   1.000013 close(3)        = 0 <0.000010>
100   1.000014 vfork( <unfinished ...>
100   1.000020 <... vfork resumed>) = 101 <0.000500>
101   1.000021 execve("/bin/true", ["true"], 0x7ffd00 /* 3 vars */) = 0 <0.000100>
101   1.000022 exit_group(0)   = ?
101   1.000023 +++ exited with 0 +++
100   1.000024 wait4(-1,  <unfinished ...>
100   1.000030 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 101 <0.000100>
100   1.000031 exit_group(0)   = ?
""" % LONG

# (synthetic_pid, sysno, args, ret, fs_open_path)   ptrs are arbitrary non-zero
P = 0x7FFD0000
CAND = [
    (1, 59, [P, P, P], 0, None),                   # execve: sotOs sees no path
    (1, 12, [0], 0x5A00000, None),
    (1, 21, [P, 4], -2, None),
    (1, 257, [0xFFFFFF9C, P, 0x80000, 0xDEAD], 3, "/etc/ld.so.cache"),
    (1, 5, [3, P], 0, None),
    (1, 9, [0, 8192, 1, 2, 3, 0], 0x7F1000, None),
    (1, 3, [3], 0, None),
    (1, 257, [0xFFFFFF9C, P, 0x80000, 0], 3, LONG[:63]),   # cut like path[64]
    (1, 3, [3], 0, None),
    (1, 257, [0xFFFFFF9C, P, 0, 0], -2, "/etc/hostname"),  # INJECTED: ENOENT
    # INJECTED: read(3, ...) missing
    (1, 1, [1, P, 3], 3, None),
    (1, 3, [3], -9, None),                                 # consequence: EBADF
    (1, 58, [], 2, None),
    (2, 59, [P, P, P], 0, None),
    (2, 231, [0], None, None),
    (1, 61, [0xFFFFFFFFFFFFFFFF, P, 0, 0], 2, None),
    (1, 231, [0], None, None),
]


def serial_lines():
    tsc = 1000
    for pid, nr, args, ret, path in CAND:
        a = (args + [0] * 6)[:6]
        yield "[sottrace] tsc=%d pid=%d ENTER sys=%d args=%s rip=0x401000" % (
            tsc, pid, nr, ",".join("%x" % x for x in a))
        tsc += 7
        if path is not None:
            yield "[sottrace] tsc=%d pid=%d FS OPEN bytes=0 path=%s" % (tsc, pid, path)
        if ret is not None:
            tsc += 50
            yield "[sottrace] tsc=%d pid=%d EXIT  sys=%d ret=%d rip=0x401000" % (
                tsc, pid, nr, ret)
        yield "noise on the serial line that must be ignored"


def main():
    ref = STR.convert(io.StringIO(STRACE), "ref", warn=io.StringIO())
    cand = SER.convert(serial_lines(), "cand", warn=io.StringIO())
    rep = DIFF.diff(ref, cand)
    c, n = rep["counts"], rep["notes"]
    out = io.StringIO()
    DIFF.report_text(rep, 5, out)
    print(out.getvalue())
    assert c["missing"] == 1, c          # the read
    assert c["errno"] == 2, c            # openat ENOENT + close EBADF
    assert c["extra"] == 0, c
    # consequence of the failed open: close(3) names an fd that, in the
    # candidate, was never opened -> logical f2 vs inherited u3
    assert c["args"] == 1, c
    assert c["ret"] == 0, c              # pointers/fds compare by class, not value
    assert n.get("trunc_match") == 1, n  # long path equal up to 63 chars
    assert n.get("unverified", 0) >= 3, n  # execve x2 + access paths unseen
    # wait4 returned the vfork child on both sides under the same logical id
    w_ref = [r for r in ref if r["name"] == "wait4"][0]
    w_cand = [r for r in cand if r["name"] == "wait4"][0]
    assert w_ref["ret"] == w_cand["ret"] == "t1", (w_ref, w_cand)
    print("OK")


def test_snapshot_and_pid0():
    """sotshell snapshot format (arg0 only) + FS OPEN with pid=0."""
    lines = [
        "  [sottrace] tsc=10 pid=1 ENTER sys=2 arg0=0x401000",
        "[sottrace] tsc=11 pid=0 FS OPEN bytes=0 path=/etc/passwd",
        "  [sottrace] tsc=12 pid=1 EXIT  sys=2 ret=3",
    ]
    (r,) = SER.convert(lines, "snap", warn=io.StringIO())
    assert r["name"] == "open" and r["args"][0] == "/etc/passwd", r
    assert r["args"][1] is None and r.get("snap") and r.get("path_inferred"), r
    assert "dt" not in r, r          # snapshot tsc= is a seq, not a TSC
    print("OK snapshot/pid0")


if __name__ == "__main__":
    main()
    test_snapshot_and_pid0()
