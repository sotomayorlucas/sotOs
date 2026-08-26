cd $HOME/sotOs
for i in $(seq 1 120); do ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 || break; sleep 2; done
L=$HOME/b78.log
timeout 320 qemu-system-x86_64 -m 4096 -display none -vga none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -device virtio-gpu-pci -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > $L 2>&1 &
q=$!
for i in $(seq 1 300); do LC_ALL=C grep -qa "scripted demo complete" $L && break; kill -0 $q 2>/dev/null || break; sleep 1; done
sleep 4; kill $q 2>/dev/null; wait $q 2>/dev/null
echo "lineas=$(wc -l < $L) abort=$(LC_ALL=C grep -ac 'root server abort' $L) demo=$(LC_ALL=C grep -ac 'scripted demo complete' $L)"
echo "--- self-map ---"; LC_ALL=C grep -ao 'self-map[^|]\{0,55\}' $L | head -2
echo "--- cap-send ---"; LC_ALL=C grep -ao 'frame cap(s) sent[^|]\{0,40\}\|cap-send FAILED[^|]\{0,30\}\|refused (st=[0-9]*)' $L | head -5
echo "--- create_pool ---"; LC_ALL=C grep -ao 'l13-create_pool[^|]\{0,80\}' $L | head -4
echo "--- scanout ---"; LC_ALL=C grep -ao 'scanout exported[^|]\{0,55\}\|scanout page [0-9]*/[0-9]* refused[^|]\{0,20\}' $L | head -3
echo "--- ctl ---"; LC_ALL=C grep -ao 'ctl [a-z]*[^|]\{0,50\}' $L | sort -u | head -5
echo "--- hashes ---"; LC_ALL=C grep -ao 'fnv1a=0x[0-9a-f]*' $L | sort -u | wc -l
echo "--- surfaces/commits ---"; echo "surf=$(LC_ALL=C grep -ac create_surface $L) commits=$(LC_ALL=C grep -ac 'wl-compositor. commit' $L)"
