#!/usr/bin/env bash
# sotOs · ¿se desaloja alguna vez una sesión SSH a mitad del handshake?
#
# WHY THIS EXISTS.  Nothing frees an SSH session slot -- orch owns the TCP table
# and never tells net-synth a connection closed -- so after the first eight
# sessions of a boot, EVERY new connection is served by evicting a live one. A
# 2400-session endurance run logged 2359 evictions.
#
# Evicting a COMPLETED handshake is harmless. Evicting one IN PROGRESS kills it:
# the crypto state is reset, the server re-greets on a live encrypted session,
# and the peer reads the literal bytes "SSH-" as a packet length. The run
# partitions perfectly:
#
#     1868 evictions with an identifiable victim
#       1863 at phase=AUTH          ->  0 stalled sessions
#          5 at phase=IDSENT/KEXED  ->  5 stalled sessions, all of them
#
# The eviction ladder protected connections that own a live shell, and refused
# newcomers when the victim had been touched RECENTLY. Neither covers a slow
# handshake: it has no shell yet, and while waiting for the client's next flight
# it looks idle -- the five fatal victims had idle=49..54.
#
# WHAT IT ASSERTS, in this order:
#
#   REACHED · evictions actually happened. Without this the gate passes
#             vacuously on any run that never saturated the pool, which is most
#             short runs -- the pool is eight and the default ladder here drives
#             more than that on purpose.
#   PHASE   · no eviction names a victim in IDSENT or KEXED. This is the
#             mechanism, and it is the assertion that fails against the old code.
#   EFFECT  · no connection greets and then never reaches a shell.
#
# Asserting the mechanism AND the effect is deliberate. The effect alone is
# rare (5 in 2400) so a short run can miss it by luck; the mechanism is
# observable on every eviction.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18143}
OUT=${OUT:-$HOME/sotOs-gate-logs/ssh-slot-eviction}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}
ROUNDS=${ROUNDS:-6}
PER_ROUND=${PER_ROUND:-4}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[ssh-evict] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[ssh-evict] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT/clients"

if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[ssh-evict] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[ssh-evict] booting..."
timeout 600 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 180); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-evict] FAIL · :22 never LISTENed"; exit 1; }
sleep 3
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

echo "[ssh-evict] $ROUNDS rondas de $PER_ROUND sesiones (pool = 8)"
for r in $(seq 1 "$ROUNDS"); do
  pids=()
  for c in $(seq 1 "$PER_ROUND"); do
    ( timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
        root@127.0.0.1 "echo EVICT_r${r}c${c}" \
        > "$OUT/clients/r${r}c${c}.out" 2> "$OUT/clients/r${r}c${c}.err" ) &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done
done
sleep 4

echo
echo "=== desalojos, por fase de la víctima ==="
LC_ALL=C grep -ao 'reusing slot [0-9]* (was conn=[0-9]*, phase=[0-9]*' "$SLOG" \
  | grep -o 'phase=[0-9]*' | sort | uniq -c
echo "=== rechazos (la alternativa correcta al desalojo) ==="
echo "  saturado : $(LC_ALL=C grep -ac 'SSH slot pool SATURATED' "$SLOG")"
echo "  protegido: $(LC_ALL=C grep -ac 'SSH slot pool fully protected' "$SLOG")"
echo

EV=$(LC_ALL=C grep -ac 'slot pool full' "$SLOG")
if [ "$EV" -lt 1 ]; then
  echo "INCONCLUSIVE · no hubo ningún desalojo, así que el gate no probó nada."
  echo "               El pool es de 8; subí ROUNDS/PER_ROUND para saturarlo."
  exit 2
fi
echo "  REACHED · $EV desalojo(s) · el ladder se ejercitó"

fail=0
BAD=$(LC_ALL=C grep -ao 'was conn=[0-9]*, phase=[12]' "$SLOG" | wc -l)
if [ "$BAD" -gt 0 ]; then
  echo "FAIL · MECANISMO · $BAD desalojo(s) de una conexión a mitad del handshake:"
  LC_ALL=C grep -ao 'reusing slot [0-9]* (was conn=[0-9]*, phase=[12], idle=[0-9]*)[^)]*' "$SLOG" | head -6 | sed 's/^/    /'
  echo "       Resetea su estado de cripto: el servidor vuelve a saludar sobre una"
  echo "       sesión cifrada y el par lee \"SSH-\" como longitud de paquete."
  fail=1
else
  echo "  PHASE   · ningún desalojo tocó una conexión en IDSENT/KEXED"
fi

# EFECTO · saludadas que nunca obtuvieron shell. Cota tomada del número de
# sesiones que este gate condujo, NO del máximo id visto en el log: las líneas
# partidas del serial ya inventaron conexiones en cuentas anteriores.
LIM=$(( ROUNDS * PER_ROUND + 40 ))
LC_ALL=C grep -ao "inbound SSH . conn=[0-9]*" "$SLOG" | grep -o '[0-9]*$' \
  | awk -v L="$LIM" '$1<L && $1>0' | sort -u > /tmp/ev_g.txt
LC_ALL=C grep -ao "conn=[0-9]* spawned" "$SLOG" | grep -o '[0-9]*' \
  | awk -v L="$LIM" '$1<L && $1>0' | sort -u > /tmp/ev_s.txt
ST=$(comm -23 /tmp/ev_g.txt /tmp/ev_s.txt | wc -l)
echo "  EFFECT  · saludadas=$(wc -l < /tmp/ev_g.txt) con-shell=$(wc -l < /tmp/ev_s.txt) estancadas=$ST"
if [ "$ST" -gt 0 ]; then
  echo "FAIL · $ST conexión(es) saludaron y nunca llegaron a un shell:"
  echo "       [$(comm -23 /tmp/ev_g.txt /tmp/ev_s.txt | tr '\n' ' ')]"
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · el pool desaloja, y nunca a mitad del handshake"; exit 0; }
exit 1
