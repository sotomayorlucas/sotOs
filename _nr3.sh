cd $HOME/sotOs
git fetch -q origin && git reset --hard -q origin/$(git rev-parse --abbrev-ref HEAD)
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
echo "===== gate: wal-compaction (8 arranques) ====="
bash tools/wal-compaction-gate.sh > /tmp/wc.out 2>&1; e=$?; cat /tmp/wc.out; echo "exit=$e"
echo "===== gate: bootstrap-wire ====="
bash tools/bootstrap-wire-gate.sh > /tmp/bw.out 2>&1; e=$?; cat /tmp/bw.out; echo "exit=$e"
echo "===== smoke (imagen fresca) ====="
rm -f build/images/sotfs.img
just build-full >/dev/null 2>&1
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
bash scripts/smoke-l1-l8.sh > $HOME/smoke-wal.log 2>&1; echo "exit=$?"
grep -a 'Summary: ' $HOME/smoke-wal.log
grep -a 'MISSING' $HOME/smoke-wal.log | sed 's/.*✗ *//' | awk '{print $1}' | sort -u > /tmp/fwal.txt
echo "--- fallas nuevas vs baseline b66 ---"; comm -13 /tmp/base.txt /tmp/fwal.txt; echo "(vacio = ninguna)"
just build-lean >/dev/null 2>&1
