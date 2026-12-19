#!/usr/bin/env python3
"""Inventory repository inputs without traversing caches or dependency links.

Classification assigns a migration family, not an upstream license attestation.
This command never moves, deletes or formats files. Git enumerates tracked and
nonignored untracked paths; only the workspace root is inspected for local cruft.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import unicodedata


ROOT = Path(__file__).resolve().parents[2]
POLICY = Path(__file__).with_name("layout.json")
TEXT_SUFFIXES = {".c", ".h", ".S", ".s", ".py", ".sh", ".md", ".tex",
                 ".cmake", ".json", ".yml", ".yaml", ".tla", ".thy"}
SOURCE_SUFFIXES = {".c", ".h", ".S", ".s", ".py", ".sh"}
RESERVED = re.compile(r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)


def under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def classify(name, policy):
    """Return (category, origin, destination family), in precedence order."""
    path = PurePosixPath(name)
    parts = path.parts
    for prefix, destination in policy["imported_trees"].items():
        if under(name, prefix):
            return "imported-source", "upstream-or-adapter", destination
    if len(parts) == 1:
        kind = policy["root_files"].get(name)
        return (kind, "project", ".") if kind else ("unclassified", "unknown", None)
    if parts[0] == "src":
        if name == "src/CMakeLists.txt":
            return "build", "project", "cmake"
        if parts[1] == "test":
            if len(parts) == 3:
                return "build", "project", "tests"
            group = parts[2]
            if group in policy["guest_ports"]:
                # Build recipes and provenance notes are local integration;
                # everything else stays out of the project formatter.
                local = path.name.startswith(("CMakeLists", "Makefile", "README", "VENDOR"))
                return ("port-recipe" if local else "port-payload",
                        "project" if local else "upstream-unverified", "ports/" + group)
            if group.endswith(("_host", "_unit")):
                return "host-test", "project", "tests/host/" + group
            if group == "assets":
                return "fixture-data", "project-or-generated", "tests/fixtures/assets"
            # Shared objects, headers and assets bundled with an otherwise
            # local guest probe need provenance review, not mass formatting.
            local = (len(parts) == 4 and (path.suffix in SOURCE_SUFFIXES - {".h"}
                     or path.name.startswith(("CMakeLists", "Makefile", "README"))))
            return ("guest-source" if local else "guest-payload",
                    "project" if local else "binary-or-generated-review",
                    "tests/guest/" + group)
        destination = policy["components"].get(parts[1])
        if destination:
            return "component", "project", destination
        return "unclassified", "unknown", None
    if parts[0] == "include":
        return "shared-interface", "project", "include"
    if parts[0] == "tests":
        return "host-test", "project", "tests/host"
    if parts[0] in {"tools", "scripts"}:
        if path.name.startswith("test_"):
            return "host-test", "project", "tests/host"
        if path.name.endswith(("-gate.sh", "_gate.sh")) or name == "scripts/smoke-l1-l8.sh":
            return "integration-gate", "project", "tests/integration"
        if under(name, "tools/eval"):
            return "evaluation", "project", "tools/eval"
        if under(name, "tools/captures") or path.name.startswith("serial-"):
            return "evidence-tool", "project", "tools/evidence"
        return "host-tool", "project", "tools"
    if parts[0] == "docs":
        if under(name, "docs/papers") or under(name, "docs/paper") or parts[1].startswith("paper-"):
            rendered = path.suffix.lower() in {".pdf", ".docx"}
            return ("publication-artifact" if rendered else "publication-source",
                    "retained-delivery" if rendered else "project", "docs/papers")
        if under(name, "docs/evidence"):
            return "evidence-report", "retained", "docs/evidence"
        if under(name, "docs/captures") or under(name, "docs/assets"):
            return "document-asset", "retained", "docs/assets"
        return "documentation", "project", "docs"
    if parts[0] == "captures":
        return "document-asset", "retained", "docs/assets"
    categories = {"formal": "formal-model", "patches": "upstream-patch",
                  "deploy": "deployment", ".github": "automation",
                  "cmake": "build", "conf": "configuration", "bench": "benchmark",
                  "ports": "port-recipe", "vendor": "imported-source"}
    if parts[0] in categories:
        return categories[parts[0]], "upstream" if parts[0] == "vendor" else "project", parts[0]
    # Top-level trees that are their own subproject: the kernel, the NT port, the host side,
    # the personas and the documentation vault.  They arrived after the first inventory and
    # every file of theirs was "unclassified": the check was red for reasons nobody read.
    tree = policy.get("root_trees", {}).get(parts[0])
    if tree:
        return tree, "project", parts[0]
    if parts[0] in policy["managed_roots"]:
        return policy["managed_roots"][parts[0]], "local-or-materialized", parts[0]
    return "unclassified", "unknown", None


def path_problems(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        return ["unsafe repository-relative path"]
    issues = []
    for part in path.parts:
        if (part.endswith((".", " ")) or RESERVED.match(part)
                or re.search(r'[<>:"|?*\x00-\x1f]', part)):
            issues.append("nonportable path component: " + part)
    return issues


def git_paths(root, *flags):
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z", *flags],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return set(filter(None, result.stdout.decode("utf-8", "surrogateescape").split("\0")))


def documentation_paths(root, exclude_names=()):
    """Current repository Markdown, including drafts but not local run trees."""
    excluded = {"external", "projects", "build", ".sot_cache", "evidence", "output", "tmp"}
    names = git_paths(root) | git_paths(root, "--others", "--exclude-standard")
    for name in sorted(names):
        relative = PurePosixPath(name)
        if (relative.suffix != ".md" or relative.name in exclude_names
                or relative.parts[0] in excluded or relative.parts[0].startswith("build-")
                or path_problems(name)):
            continue
        ancestors = [root.joinpath(*relative.parts[:i]) for i in range(1, len(relative.parts) + 1)]
        if not any(parent.is_symlink() for parent in ancestors) and (root / name).is_file():
            yield root / name


def build_inventory(root, policy, references=()):
    tracked = git_paths(root)
    names = tracked | git_paths(root, "--others", "--exclude-standard")
    records, issues, seen = [], [], {}
    references = {name: [] for name in references}
    for name in sorted(names):
        problems = path_problems(name)
        if problems:
            issues.extend({"path": name, "problem": problem} for problem in problems)
            # Never resolve or read an unsafe path, including a crafted index.
            if "unsafe repository-relative path" in problems:
                continue
        key = unicodedata.normalize("NFC", name).casefold()
        if key in seen:
            issues.append({"path": name, "problem": "case/Unicode collision with " + seen[key]})
        seen[key] = name
        category, origin, destination = classify(name, policy)
        if category == "unclassified":
            issues.append({"path": name, "problem": "no classification rule"})
        entry = {"path": name, "tracked": name in tracked, "category": category,
                 "origin": origin, "destination_family": destination}
        current = root / name
        # A tracked path can live below an untracked directory symlink. Do
        # not use is_file/read_bytes until all ancestors have been checked.
        ancestors = [root.joinpath(*PurePosixPath(name).parts[:i])
                     for i in range(1, len(PurePosixPath(name).parts))]
        if any(parent.is_symlink() for parent in ancestors):
            entry["kind"] = "symlink-ancestor"
            issues.append({"path": name, "problem": "symlink ancestor; content not inspected"})
        elif current.is_symlink():
            entry.update(kind="symlink", target=os.readlink(current))
        elif current.is_file():
            entry.update(kind="file", bytes=current.stat().st_size)
            if references and (current.suffix in TEXT_SUFFIXES or current.name in {"justfile", "CMakeLists.txt"}):
                for number, line in enumerate(current.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    for target, hits in references.items():
                        if target in line:
                            hits.append({"path": name, "line": number})
        else:
            entry["kind"] = "absent-or-directory"
            issues.append({"path": name, "problem": "missing input or unsupported directory entry"})
        records.append(entry)
    local = []
    known = set(policy["repository_roots"]) | set(policy["root_files"]) | set(policy["managed_roots"])
    for current in sorted(root.iterdir(), key=lambda p: p.name):
        if current.name not in known and not current.name.startswith("build-"):
            local.append({"path": current.name, "kind": "symlink" if current.is_symlink()
                          else "directory" if current.is_dir() else "file"})
    counts = Counter(record["category"] for record in records)
    return {"schema_version": 1, "scope": "tracked working files plus nonignored untracked files; no recursive dependency traversal",
            "tracked": len(tracked), "untracked": len(names - tracked), "files": len(records),
            "categories": dict(sorted(counts.items())), "issues": issues,
            "unclassified_local_roots": local, "references": references, "records": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", help="emit the full file and destination inventory")
    parser.add_argument("--check", action="store_true", help="fail on missing classifications, unsafe paths or unknown local roots")
    parser.add_argument("--references", action="append", default=[], metavar="PATH",
                        help="list literal references to a repository path; repeat for more paths")
    args = parser.parse_args()
    try:
        report = build_inventory(args.root.resolve(), json.loads(POLICY.read_text(encoding="utf-8")), args.references)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print("repository inventory failed: " + str(error), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print(f"Repository: {report['tracked']} tracked + {report['untracked']} untracked inputs")
        for category, count in report["categories"].items():
            print(f"  {category:24s} {count:5d}")
        for issue in report["issues"]:
            print("  ISSUE " + json.dumps(issue, ensure_ascii=True))
        for entry in report["unclassified_local_roots"]:
            print("  LOCAL " + json.dumps(entry, ensure_ascii=True))
        for target, hits in report["references"].items():
            print(f"  REFERENCES {target}: {len(hits)} literal mentions")
        print(f"Classification/path issues: {len(report['issues'])}; unknown local roots: {len(report['unclassified_local_roots'])}")
    return int(args.check and bool(report["issues"] or report["unclassified_local_roots"]))


if __name__ == "__main__":
    sys.exit(main())
