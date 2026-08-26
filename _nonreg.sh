cd $HOME/sotOs
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
echo "===== gate: bootstrap-wire ====="
bash tools/bootstrap-wire-gate.sh; echo "exit=$?"
echo "===== gate: io-authority ====="
bash tools/io-authority-gate.sh 2>&1 | tail -12; echo "exit=$?"
echo "===== gate: sotbox-cap ====="
bash tools/sotbox-cap-gate.sh 2>&1 | tail -12; echo "exit=$?"
echo "===== smoke (imagen fresca) ====="
rm -f build/images/sotfs.img
just build-full >/dev/null 2>&1
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
bash scripts/smoke-l1-l8.sh > $HOME/smoke-5f.log 2>&1; echo "exit=$?"
grep -a 'Summary: ' $HOME/smoke-5f.log
grep -a 'MISSING' $HOME/smoke-5f.log | sed 's/.*✗ *//' | awk '{print $1}' | sort -u > /tmp/f5f.txt
echo "--- fallas nuevas vs baseline b66 ---"; comm -13 /tmp/base.txt /tmp/f5f.txt; echo "(vacio = ninguna)"
just build-lean >/dev/null 2>&1
