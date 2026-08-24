#!/usr/bin/env bash
# sotOs · how much guest memory does a boot actually need?
#
# WHY.  Two places in the tree make claims about the memory floor and they point
# at different causes.  `src/root/bootstrap.c` says the 4 MiB CNode is what
# forces `-m 4096` ("the -m 2048 headless boot wedges into 'orch shell-loop
# captive'").  A planning note instead listed "remaining .bss targets", implying
# the 48 MB of .bss orch carries is the pressure.  Both cannot be the binding
# constraint, and shaving megabytes off the wrong one is work that buys nothing.
# This measures which.
#
# It distinguishes three outcomes, not two.  The first version of this probe did
# not, and reported four boot failures that were really one leftover QEMU
# holding the disk-image lock -- "did NOT reach LISTEN" for a QEMU that never
# started.  That is the same confusion as counting markers in a merged stdout:
# an infrastructure failure wearing a product failure's clothes.
#
#   BOOTED     · reached `N2 inbound LISTEN`
#   NO LISTEN  · QEMU ran, the guest booted or tried to, and never got there
#   NOT RUN    · QEMU never started · says nothing about the guest
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

SIZES=${SIZES:-"1024 1536 2048 2560 3072 4096"}
OUT=${OUT:-$HOME/sotOs-gate-logs/memfloor}
WAIT=${WAIT:-200}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[memfloor] BLOCKED: a QEMU is already running · it holds the image lock"
  ps -C qemu-system-x86_64 --no-headers -o pid,args | cut -c1-90
  exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[memfloor] missing $t"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

printf '%8s  %-10s  %s\n' size result note
for MB in $SIZES; do
  L="$OUT/m$MB.log"
  timeout $((WAIT + 40)) qemu-system-x86_64 -m "$MB" -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$L" 2>&1 &
  P=$!
  ok=0
  for _ in $(seq 1 "$WAIT"); do
    LC_ALL=C grep -qa 'N2 inbound LISTEN' "$L" 2>/dev/null && { ok=1; break; }
    kill -0 $P 2>/dev/null || break
    sleep 1
  done
  kill $P 2>/dev/null; wait $P 2>/dev/null
  # Did QEMU itself refuse to run?  Its own errors are the first thing in the
  # log and never look like guest output.
  if LC_ALL=C grep -qa '^qemu-system-x86_64: ' "$L" && [ "$(wc -l < "$L")" -lt 10 ]; then
    printf '%6s MB  %-10s  %s\n' "$MB" 'NOT RUN' \
           "$(head -1 "$L" | cut -c1-70)"
    continue
  fi
  last=$(LC_ALL=C grep -aoE '\[[a-z-]+\][^·]{0,40}' "$L" | tail -1 | tr -d '\n')
  printf '%6s MB  %-10s  %s lines · last: %s\n' "$MB" \
         "$([ $ok -eq 1 ] && echo BOOTED || echo 'NO LISTEN')" \
         "$(wc -l < "$L")" "${last:-?}"
done
echo
echo "logs: $OUT"
