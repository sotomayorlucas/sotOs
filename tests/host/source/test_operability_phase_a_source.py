#!/usr/bin/env python3
"""Source-level gate for Operability Phase A slice 1.

This catches the confirmed round-2 issues before expensive live gates:
caller-context loss on unlink/unlinkat, rmdir base mutation/WAL leakage, and
SCM_RIGHTS held-ref leaks when the receiver has no fd slot.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
FS = ROOT / "src/lucas/handlers_fs.c"
SOTFS = ROOT / "src/lucas/backends_sotfs.c"
NET = ROOT / "src/lucas/handlers_net.c"


def fail(msg: str) -> None:
    print(f"[operability-phase-a] FAIL: {msg}")
    sys.exit(1)


def fn_body(text: str, name: str) -> str:
    match = re.search(
        rf"(?:static\s+)?(?:int64_t|int|void)\s+{name}\([^)]*\)\s*\{{",
        text,
        flags=re.S,
    )
    if not match:
        fail(f"{name} not found")

    depth = 0
    for i in range(match.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[match.start() : i + 1]
    fail(f"{name} body did not close")
    raise AssertionError("unreachable")


def require_bracket(body: str, needle: str, label: str) -> None:
    pos = body.find(needle)
    if pos < 0:
        fail(f"{label}: missing {needle}")

    before = body.rfind("lucas_set_current_caller(st)", 0, pos)
    after = body.find("lucas_set_current_caller(NULL)", pos)
    if before < 0 or after < 0:
        fail(f"{label}: VFS mutation is not bracketed by caller context")


fs = FS.read_text()
unlink = fn_body(fs, "lucas_sys_unlink")
unlinkat = fn_body(fs, "lucas_sys_unlinkat")
require_bracket(unlink, "m->ops->unlink(m->backend_state, suffix)", "unlink")
require_bracket(unlinkat, "m->ops->unlink(m->backend_state, suffix)", "unlinkat file")
require_bracket(unlinkat, "m->ops->rmdir(m->backend_state, suffix)", "unlinkat rmdir")

sotfs = SOTFS.read_text()
rmdir = fn_body(sotfs, "lucas_sotfs_rmdir_root")
required_rmdir = {
    "target lookup": "int tgt = sotfs_find_edge(&g_sotfs, parent_id, leaf)",
    "owner guard": "lucas_sotfs_session_owner(tgt) != caller->cow_session",
    "base no-op": "base inode",
    "wal suppression": "if (!session_rmdir)",
}
for label, needle in required_rmdir.items():
    if needle not in rmdir:
        fail(f"rmdir missing {label}: {needle}")
if rmdir.find("sotfs_find_edge(&g_sotfs, parent_id, leaf)") > rmdir.find("sotfs_rewrite_rmdir"):
    fail("rmdir owner guard must run before sotfs_rewrite_rmdir")
if rmdir.find("if (!session_rmdir)") > rmdir.find("sotfs_wal_log_rmdir"):
    fail("rmdir WAL must be suppressed for session rmdir")

net = NET.read_text()
if "typedef struct unix_scm_entry" not in net:
    fail("SCM entries must explicitly track ownership metadata")
if "owns_ref" not in net:
    fail("SCM entries must record whether the channel owns a held ref")
if "unix_scm_release_entry(&ch->scm[E][i])" not in net:
    fail("SCM delivery must release held refs when receiver has no fd slot")
if "uint32_t f = (uint32_t)(nf >= 0 ? nf : -1)" not in net:
    fail("SCM delivery must still report fd -1 on receiver EMFILE")
if "unix_scm_release_entry(&ch->scm[E2][k])" not in net:
    fail("SCM teardown must release queued owned refs via the same helper")

print("[operability-phase-a] PASS: source gates cover caller-context, rmdir containment, and SCM release")
