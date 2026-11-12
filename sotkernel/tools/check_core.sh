#!/usr/bin/env bash
# Checks the core against the Ring 0 rules that a compiler can see:
#   * -ffreestanding build with -Werror -Wvla (no VLAs), stack usage per function bounded
#   * the only undefined symbols are memset/memmove/memcpy and panic (no malloc, no libc)
#   * no direct recursion (a function whose body calls itself)
set -uo pipefail
cd "$(dirname "$0")/../core"
fail=0
obj=$(mktemp -d)
for f in arena.c kern.c; do
    clang -std=c11 -ffreestanding -O2 -Wall -Wextra -Werror -Wvla -Wframe-larger-than=2048 -c "$f" -o "$obj/${f%.c}.o" || fail=1
done
und=$(nm -u "$obj"/*.o | awk '{print $2}' | sort -u | grep -vxE 'memset|memmove|memcpy|panic|kst|arena_tab|arena_[a-z_]+|ck_.*' || true)
if [ -n "$und" ]; then echo "FAIL · undefined symbols outside the allowed set:"; echo "$und"; fail=1
else echo "OK   · no libc/allocator symbols (only mem*, panic and the core's own)"; fi
# direct recursion: a function name that appears as a call inside its own body
rec=$(python3 - <<'PY'
import re,glob
bad=[]
for f in glob.glob("*.c"):
    if f.startswith("test_"): continue
    src=open(f).read()
    for m in re.finditer(r"^([a-z_][a-z0-9_]*)\(([^;{]*)\)\n\{", src, re.M):
        name=m.group(1); start=m.end()
        depth=1; i=start
        while depth and i<len(src):
            depth+= (src[i]=="{") - (src[i]=="}"); i+=1
        if re.search(r"\b"+name+r"\s*\(", src[start:i]): bad.append(f"{f}:{name}")
print("\n".join(bad))
PY
)
if [ -n "$rec" ]; then echo "FAIL · direct recursion: $rec"; fail=1; else echo "OK   · no direct recursion"; fi
rm -rf "$obj"; exit $fail
