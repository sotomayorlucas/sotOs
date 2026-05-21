#!/usr/bin/env bash
# sotOs · run benchmarks, capture JSON output to docs/eval/results/
#
# Current limitation: this script does not yet automate the "switch which
# child the root spawns" step. The default root spawns sotOs-sto_hello
# and sotOs-sto_cap_revoke. To bench a specific binary, you currently
# need to:
#
#   1. Edit src/root/main.c so the spawn_child target name matches the
#      benchmark binary (e.g. "sotOs-bench_baseline").
#   2. Rebuild: just build
#   3. Run: just run > /tmp/output.log (or use the QEMU command directly).
#   4. Extract the JSON between ===BENCH-JSON-BEGIN=== and ===BENCH-JSON-END===.
#
# A future iteration will accept argv[2]="bench_name" in the rootserver
# and dispatch dynamically. For now this script just lists what bench
# binaries are available and tells the user the manual steps.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESULTS_DIR="$ROOT/docs/eval/results"
TS="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="$RESULTS_DIR/$TS"

mkdir -p "$OUT_DIR"

BENCHES=(
    bench_baseline
    bench_sto_ops
    bench_throughput
    bench_sweep_cost
)

echo "=== sotOs · benchmark driver ==="
echo "Available bench binaries (embedded in CPIO):"
for b in "${BENCHES[@]}"; do
    test -f "$ROOT/build/projects/sotOs/bench/${b#bench_}/sotOs-$b" \
        && echo "  ✓ sotOs-$b" \
        || echo "  ✗ sotOs-$b (build first: just build)"
done

cat <<EOF

== Manual run procedure ==

For each bench you want to measure:

1. Edit src/root/main.c:
     - Replace "sotOs-sto_hello" or "sotOs-sto_cap_revoke" in
       sotos_spawn_child() with the bench name, e.g. "sotOs-bench_baseline".
2. Rebuild:
     just build
3. Run with QEMU, capture serial:
     timeout 60 qemu-system-x86_64 -m 512 -display none -serial stdio \\
       -enable-kvm -cpu host \\
       -kernel build/images/kernel-x86_64-pc99 \\
       -initrd build/images/sotOs-root-image-x86_64-pc99 \\
       2>&1 | tee $OUT_DIR/<benchname>.log
4. Extract JSON:
     sed -n '/===BENCH-JSON-BEGIN===/,/===BENCH-JSON-END===/p' \\
       $OUT_DIR/<benchname>.log | sed '1d;\$d' > $OUT_DIR/<benchname>.json

When you have all four .json files, fill in docs/eval/results-template.md
and commit a copy of it as $OUT_DIR/results.md.

Results dir: $OUT_DIR

EOF
