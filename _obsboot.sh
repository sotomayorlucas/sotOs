cd $HOME/sotOs
just build-full 2>&1 | tail -2
pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null; sleep 1
L=$HOME/b80.log
timeout 400 qemu-system-x86_64 -m 4096 -display none -vga none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -device virtio-gpu-pci -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > $L 2>&1 &
q=$!
for i in $(seq 1 380); do LC_ALL=C grep -qa 'scripted demo complete' $L && break; kill -0 $q 2>/dev/null || break; sleep 1; done
sleep 4; kill $q 2>/dev/null; wait $q 2>/dev/null
echo "lineas=$(wc -l < $L) abort=$(LC_ALL=C grep -ac 'root server abort' $L) demo=$(LC_ALL=C grep -ac 'scripted demo complete' $L)"
echo "=== pares (badge, op) observados ==="
LC_ALL=C grep -ao 'badge=0x[0-9a-f]* op=[0-9]*' $L | sort -u
