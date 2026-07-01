#!/usr/bin/env bash
# Frente-1 · LIVE L3 TCP-fingerprint sweep — the live counterpart to the host-unit
# matrix (`just test-sotnet-fp-unit`).  Over a tap, the guest's REAL sotnet stack
# answers active probes (SLIRP cannot deliver them), so this exercises it for real.
#
# RUN WITH SUDO (raw sockets + tap + iptables):
#     sudo bash tools/frente1-l3-sweep.sh
#
# It: (1) brings up the host tap fabric (net-tap-setup.sh · guest = 10.7.0.50),
# (2) boots sotOs over tap as ITS OWN qemu (never pkills another), (3) waits for the
# guest to lease 10.7.0.50, (4) runs the 2^3 option-reflection matrix + RST-to-closed
# (frente1-l3-probe.py), (5) corroborates with nmap -O, (6) tears down its own qemu +
# the temporary iptables RST-drop.  Prereq: `just build` done; KVM available.
set -uo pipefail
cd "$(dirname "$0")/.."
TAP=sotos0; GUEST=10.7.0.50; HOSTIP=10.7.0.1; SERIAL=/tmp/frente1-l3.log
BUILD=build

[ "$(id -u)" = 0 ] || { echo "run with sudo: sudo bash tools/frente1-l3-sweep.sh"; exit 2; }
[ -f "$BUILD/images/sotOs-root-image-x86_64-pc99" ] || { echo "build first: just build"; exit 1; }

QPID=""
cleanup() {
  [ -n "$QPID" ] && kill "$QPID" 2>/dev/null
  iptables -D OUTPUT -p tcp -s "$HOSTIP" -d "$GUEST" --tcp-flags RST RST -j DROP 2>/dev/null || true
}
trap cleanup EXIT

# 1. host tap fabric (idempotent)
echo "[l3-sweep] bringing up the tap fabric ..."
bash tools/net-tap-setup.sh || { echo "tap setup failed"; exit 1; }

# 2. boot sotOs over tap — OWN qemu pid only (the operator's write-lock qemu, if any,
#    is never touched: no pkill, we kill exactly $QPID on exit)
echo "[l3-sweep] booting sotOs over tap (own qemu) · serial=$SERIAL ..."
qemu-system-x86_64 -m 4096 -display none -serial file:"$SERIAL" -enable-kvm -cpu host \
  -kernel "$BUILD/images/kernel-x86_64-pc99" \
  -initrd "$BUILD/images/sotOs-root-image-x86_64-pc99" \
  -drive file="$BUILD/images/sotfs.img",format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev tap,id=net0,ifname="$TAP",script=no,downscript=no,vhost=on \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 </dev/null >/dev/null 2>&1 &
QPID=$!

# 3. wait for the guest to lease 10.7.0.50 + answer ARP/ping
echo "[l3-sweep] waiting for guest $GUEST (DHCP lease + reachable) ..."
up=0
for i in $(seq 1 70); do
  if grep -aqE "lease=10\.7\.0\.50" "$SERIAL" 2>/dev/null && ping -c1 -W1 "$GUEST" >/dev/null 2>&1; then
    echo "  guest up at ${i}s"; up=1; break
  fi
  kill -0 "$QPID" 2>/dev/null || { echo "  qemu exited early — see $SERIAL"; break; }
  sleep 1
done
if [ "$up" != 1 ]; then
  echo "FAIL · guest $GUEST not reachable. Last serial net lines:"
  grep -aniE "dhcp|lease|arp|N2 inbound" "$SERIAL" 2>/dev/null | tail -8
  exit 1
fi

# 4. drop the host kernel's spurious RSTs to the guest during raw probing (we send the
#    SYNs ourselves, so the kernel would RST the unexpected SYN-ACKs)
iptables -C OUTPUT -p tcp -s "$HOSTIP" -d "$GUEST" --tcp-flags RST RST -j DROP 2>/dev/null \
  || iptables -A OUTPUT -p tcp -s "$HOSTIP" -d "$GUEST" --tcp-flags RST RST -j DROP

# 5. the option-reflection matrix (the load-bearing live evidence)
echo ""
SRC_IP="$HOSTIP" DST_IP="$GUEST" OPEN_PORT=22 CLOSED_PORT=33333 \
  python3 tools/frente1-l3-probe.py
RC=$?

# 5b. REMOVE the RST-drop before nmap.  It is only needed to keep OUR raw-probe
#     half-opens tidy during the matrix; left active it lets the guest's half-opens
#     (incl. nmap's own T2-T7 probe SYNs) linger and RETRANSMIT their SYN-ACKs — which
#     confounds nmap's OS fingerprint (it reads the retransmits as an odd stack and
#     scatters toward embedded devices).  nmap must run in normal conditions, exactly
#     as a standalone scan would; the trap still removes the rule on any early exit.
iptables -D OUTPUT -p tcp -s "$HOSTIP" -d "$GUEST" --tcp-flags RST RST -j DROP 2>/dev/null || true
sleep 2   # let the kernel RST-reap any half-opens our probing left, before nmap

# 6. corroboration: nmap -O x3 — now in clean conditions (no RST-drop).  Consistent
#    clean Linux across all 3 confirms the stack answers fully under burst.
echo ""
echo "=== nmap -O --osscan-guess corroboration (3x · consistency under burst) ==="
if command -v nmap >/dev/null 2>&1; then
  for n in 1 2 3; do
    out=$(nmap -O -Pn --osscan-guess "$GUEST" 2>/dev/null)
    top=$(printf '%s\n' "$out" | grep -iE "OS details|Aggressive OS guesses" | head -1 | sed 's/^[[:space:]]*//')
    [ -z "$top" ] && top=$(printf '%s\n' "$out" | grep -iE "Too many fingerprints|All .* filtered" | head -1 | sed 's/^[[:space:]]*//')
    filt=$(printf '%s\n' "$out" | grep -oE "[0-9]+ filtered" | head -1)
    echo "  run$n: ${top:-(no OS line)}${filt:+  [$filt]}"
  done
else
  echo "(nmap not installed)"
fi

echo ""
echo "Serial: $SERIAL · pcap (optional): re-run with a tcpdump -i $TAP in another shell"
exit $RC
