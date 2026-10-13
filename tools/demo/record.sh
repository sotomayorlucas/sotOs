#!/usr/bin/env bash
# Graba una corrida de demo-auto SIN servidor X ni root.
#
# QEMU vuelca la pantalla del invitado por QMP (screendump, SOTOS_DEMO_QMP en
# tools/demo/stage.py) y tools/demo/screencap.py arma el video con la hora real
# de cada cuadro.  Bajo GNOME/Wayland capturar la ventana de QEMU con x11grab da
# negro, y grabar el VNC con rfbsrc daba un video de otra duracion que la
# corrida (ver screencap.py).
#
# uso: tools/demo/record.sh <perfil> <salida.mp4> [mas argumentos de auto.py]
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ $# -ge 2 ] || { echo "uso: $0 <perfil> <salida.mp4> [args de auto.py]" >&2; exit 2; }
profile=$1; out=$2; shift 2
frames="${out%.*}.frames"
qmp=$(mktemp -u /tmp/sotos-demo-qmp.XXXXXX)
runlog=$(mktemp)
trap 'rm -f "$runlog" "$qmp"' EXIT
rm -rf "$frames"
export SOTOS_DEMO_QMP=$qmp

before=$(ls -d evidence/demo/auto-*/live 2>/dev/null)
PYTHONUNBUFFERED=1 python3 tools/demo/auto.py --profile "$profile" --display none --res 1920x1080 --hold 10 "$@" \
  > >(tee -a "$runlog") 2>&1 &
demo=$!

# Se graba desde el login del operador: antes el invitado todavia no paso a
# 1920x1080 y un cambio de tamaño a mitad del video no se puede armar.  El
# serial es el de ESTA corrida: la carpeta de evidencia que no existia antes.
serial=""
for _ in $(seq 1 960); do
  kill -0 "$demo" 2>/dev/null || { wait "$demo"; exit $?; }
  if [ -z "$serial" ]; then
    for d in evidence/demo/auto-*/live; do
      grep -qxF "$d" <<< "$before" || serial="$d/serial.log"
    done
  fi
  [ -n "$serial" ] && LC_ALL=C grep -qa 'armado de sesion de deception\|canary content active' "$serial" 2>/dev/null && break
  sleep 0.25
done

python3 tools/demo/screencap.py capture "$qmp" "$frames" --fps 10 &
cap=$!

# Se corta MIENTRAS QEMU sigue vivo: auto.py sostiene la ventana 10 s al final.
until LC_ALL=C grep -qa 'sosteniendo la ventana' "$runlog"; do
  kill -0 "$demo" 2>/dev/null || break
  sleep 0.5
done
sleep 7
kill -INT "$cap" 2>/dev/null; wait "$cap" 2>/dev/null
wait "$demo"; rc=$?

python3 tools/demo/screencap.py build "$frames" "$out" --fps 30 && rm -rf "$frames" \
  && echo "[record] $out" || echo "[record] no se pudo armar · quedan los cuadros en $frames" >&2
exit $rc
