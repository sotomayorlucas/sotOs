#!/usr/bin/env bash
# sotOs · sonda de COHERENCIA del perimetro de introspeccion.
#
# No mide syscalls: mide si lo que el invitado LEE sobre si mismo cierra.  El
# oraculo de gVisor no toca estos archivos, asi que una corrida limpia NO dice
# nada sobre ellos — esa es exactamente la trampa que dejo pasar el literal de
# /proc/self/statm durante dos corridas completas.
#
# Arranca, entra a la consola de operador y lee las fuentes que un runtime
# container-aware cruza, para poder compararlas entre si.
set -u
SLOG="${SLOG:-/tmp/sotos-introspect-serial.log}"
MON="$(mktemp -u /tmp/sotos-introspect-mon.XXXX)"
MEM="${SOTOS_INTROSPECT_MEM:-3072}"
: > "$SLOG"

mon(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2)
s.sendall((sys.argv[2]+"\n").encode()); time.sleep(0.2); s.close()
PY
}
waitfor(){ for i in $(seq 1 "${2:-60}"); do LC_ALL=C grep -qa "$1" "$SLOG" 2>/dev/null && return 0; sleep 1; done; return 1; }
typeline(){ python3 - "$MON" "$1" <<'PY' 2>/dev/null || true
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2)
m={' ':'spc','/':'slash','.':'dot','-':'minus','_':'shift-minus',':':'shift-semicolon'}
for ch in sys.argv[2]:
    k = m.get(ch) or (ch if ch.isalnum() else None)
    if k is None: continue
    s.sendall(("sendkey %s\n"%k).encode()); time.sleep(0.03)
s.sendall(b"sendkey ret\n"); time.sleep(0.3); s.close()
PY
}

timeout 600 qemu-system-x86_64 -m "$MEM" -display none -vga none \
  -serial "file:$SLOG" -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -device virtio-gpu-pci -device virtio-keyboard-pci \
  -monitor "unix:$MON,server,nowait" &
QPID=$!; trap 'kill $QPID 2>/dev/null; rm -f "$MON"' EXIT

waitfor 'busybox canary shell' 140 || { echo "FAIL · no llego al shell"; exit 1; }
sleep 3; mon "sendkey f12"; sleep 2

FILES="/proc/cgroups /proc/self/cgroup /proc/self/mountinfo
       /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.current
       /sys/fs/cgroup/cgroup.controllers /proc/meminfo /proc/uptime"

# --- vista del OPERADOR (oproot_read_file · backend estatico) ---
echo "=== VISTA OPERADOR ==="
for f in $FILES; do typeline "cat $f"; sleep 2; done

# --- vista del INVITADO (busybox dentro de una sotBox · VFS de lucas) ---
#
# Son DOS caminos distintos para los mismos archivos, y esa es justamente la
# pregunta: el operador resuelve por oproot_read_file y el invitado por el
# mount de /proc.  Si difieren, el sistema se contradice a si mismo segun quien
# pregunte — que es la forma exacta del defecto que este trabajo persigue.
echo "=== VISTA INVITADO ==="
typeline "bbsh"; sleep 12
for f in $FILES; do typeline "cat $f"; sleep 3; done
typeline "exit"; sleep 3
sleep 3; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
echo "serial: $SLOG"
