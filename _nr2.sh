cd $HOME/sotOs
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
r() { echo "===== $1 ====="; bash tools/$1 > /tmp/$1.out 2>&1; e=$?; tail -14 /tmp/$1.out; echo "exit=$e"; }
r bootstrap-wire-gate.sh
r io-authority-gate.sh
r sotbox-cap-gate.sh
r compositor-map-gate.sh
echo "===== smoke (imagen fresca) ====="
rm -f build/images/sotfs.img
just build-full >/dev/null 2>&1
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
bash scripts/smoke-l1-l8.sh > $HOME/smoke-5e.log 2>&1; echo "exit=$?"
grep -a 'Summary: ' $HOME/smoke-5e.log
grep -a 'MISSING' $HOME/smoke-5e.log | sed 's/.*✗ *//' | awk '{print $1}' | sort -u > /tmp/f5e.txt
echo "--- fallas nuevas vs baseline b66 ---"; comm -13 /tmp/base.txt /tmp/f5e.txt; echo "(vacio = ninguna)"
just build-lean >/dev/null 2>&1
