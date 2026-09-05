#!/usr/bin/env python3
"""Check or format the explicitly adopted C files with the pinned tool."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from inventory import ROOT, POLICY, classify, path_problems

VERSION = "18.1.8"
SCOPE = Path(__file__).with_name("format-scope.txt")


def select_paths(root, scope, requested, policy):
    """Reject paths outside the adoption list, imports and redirected files."""
    names = [line.strip() for line in scope.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if len(set(names)) != len(names):
        raise ValueError("duplicate entry in format scope")
    root = root.resolve()
    for name in names:
        if path_problems(name) or Path(name).suffix not in {".c", ".h"}:
            raise ValueError("invalid C source path: " + name)
        category, origin, _ = classify(name, policy)
        if origin != "project" or category not in {
                "component", "shared-interface", "host-test", "guest-source"}:
            raise ValueError("not project C source: " + name)
        path = root / name
        if path.is_symlink() or path.resolve() != path or not path.is_file():
            raise ValueError("missing or redirected source: " + name)
    unknown = set(requested) - set(names)
    if unknown:
        raise ValueError("outside format scope: " + ", ".join(sorted(unknown)))
    return [root / name for name in names if not requested or name in requested]


def format_files(paths, root, executable, write):
    version = subprocess.check_output([executable, "--version"], text=True)
    match = re.search(r"\bversion (\d+\.\d+\.\d+)\b", version)
    if not match or match.group(1) != VERSION:
        raise ValueError(f"clang-format {VERSION} required; found {version.strip()}")
    changes = []
    for path in paths:
        before = path.read_bytes()
        after = subprocess.check_output([
            executable, "--style=file:" + str(root / ".clang-format"),
            "--assume-filename=" + str(path)], input=before)
        if after != before:
            changes.append((path, before, after))
    # Prepare the whole result before writing; tool/config errors leave inputs alone.
    if write:
        if any(path.read_bytes() != before for path, before, _ in changes):
            raise ValueError("source changed during formatting; rerun on a stable tree")
        for path, _, after in changes:
            path.write_bytes(after)
    for path, _, _ in changes:
        print(("formatted: " if write else "format differs: ") + str(path.relative_to(root)))
    print(f"clang-format {VERSION}: {len(paths)} files, {len(changes)} differences")
    return 0 if write or not changes else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Read-only check (default)")
    mode.add_argument("--write", action="store_true", help="Apply format to the selected files")
    parser.add_argument("--clang-format", default=os.environ.get("CLANG_FORMAT"))
    parser.add_argument("paths", nargs="*", help="Repository-relative paths in format-scope.txt")
    args = parser.parse_args()
    try:
        paths = select_paths(ROOT, SCOPE.read_text(encoding="utf-8"), args.paths,
                             json.loads(POLICY.read_text(encoding="utf-8")))
        local = ROOT / "tmp/format-venv/bin/clang-format"
        executable = args.clang_format or (str(local) if local.is_file()
                                          else shutil.which("clang-format"))
        if not executable:
            raise ValueError("clang-format missing; setup: docs/development/style.md")
        return format_files(paths, ROOT, executable, args.write)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"format: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
