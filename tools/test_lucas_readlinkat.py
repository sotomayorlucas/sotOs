#!/usr/bin/env python3
"""Source-level regression gate for lucAs readlinkat fidelity.

BB-003 was caused by lucas_sys_readlinkat ignoring dirfd and returning EINVAL
for every non-/proc/self/exe path before consulting the contained symlink table
or VFS readlink op.  A full boot gate is still the end-to-end proof; this host
gate prevents the narrow stub shape from coming back.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/lucas/handlers_fs.c"


def fail(msg: str) -> None:
    print(f"[lucas-readlinkat] FAIL: {msg}")
    sys.exit(1)


text = SRC.read_text()
match = re.search(
    r"int64_t lucas_sys_readlinkat\(.*?\n\}",
    text,
    flags=re.S,
)
if not match:
    fail("lucas_sys_readlinkat not found")

body = match.group(0)

required = {
    "dirfd resolution": "u7_resolve_at(st, (int64_t)dirfd, rawpath, path, sizeof(path))",
    "proc-fd guard": "readlink_proc_fd(st, path, buf_vaddr, bufsiz)",
    "session symlink readlink": "lucas_symlink_get(st->cow_session, path)",
    "VFS readlink": "m->ops->readlink(m->backend_state, suffix, local",
    "non-symlink EINVAL": "if (!is_proc_exe) return -(int64_t)LX_EINVAL",
}

positions = {}
for name, needle in required.items():
    pos = body.find(needle)
    if pos < 0:
        fail(f"missing {name}: {needle}")
    positions[name] = pos

if not (
    positions["dirfd resolution"]
    < positions["proc-fd guard"]
    < positions["session symlink readlink"]
    < positions["VFS readlink"]
):
    fail("readlinkat no longer resolves dirfd, proc-fd, symlink, then VFS in order")

if positions["non-symlink EINVAL"] < positions["session symlink readlink"]:
    fail("readlinkat rejects non-proc-exe paths before session symlink lookup")

if "(void)dirfd" in body:
    fail("readlinkat still marks dirfd unused")

print("[lucas-readlinkat] PASS: dirfd-aware symlink/VFS readlinkat path is gated")
