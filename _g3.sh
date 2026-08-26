cd $HOME/sotOs
git fetch -q origin && git reset --hard -q origin/$(git rev-parse --abbrev-ref HEAD)
just build >/dev/null 2>&1
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
echo "===== bootstrap-wire ====="
bash tools/bootstrap-wire-gate.sh > /tmp/g1.txt 2>&1; e1=$?; cat /tmp/g1.txt; echo "exit=$e1"
echo "===== sotbox-cap ====="
bash tools/sotbox-cap-gate.sh > /tmp/g2.txt 2>&1; e2=$?; tail -16 /tmp/g2.txt; echo "exit=$e2"
