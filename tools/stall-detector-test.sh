#!/usr/bin/env bash
# Las DOS pruebas que le faltaban al detector de atascos.
#
# Un detector necesita que se demuestre que dispara cuando tiene que disparar
# Y que no dispara cuando no.  Las dos versiones anteriores fallaron una de las
# dos, y las dos se veian bien hasta que se midieron:
#
#   v1 (bytes del serial)        · no disparaba nunca  · fr32 durmio 50 min
#   v2 (veredictos de gtest)     · disparaba de mas    · fr33 corto en el 175
#
# Corre en el host, sin QEMU, en un segundo.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROG="$HERE/serial-progress.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
fallos=0

chk(){ # chk <descripcion> <esperado> <obtenido>
  if [ "$2" = "$3" ]; then printf '  ok   · %s\n' "$1"
  else printf '  FALLO · %s (esperaba %s, obtuve %s)\n' "$1" "$2" "$3"; fallos=$((fallos+1)); fi
}

# --- 1 · guest CLAVADO · solo llegan anuncios IPv6 -----------------------
# El progreso NO tiene que moverse, o el detector no dispara nunca (v1).
W="$TMP/wedged.log"
printf '[lucas] wait4 PARKED · pid=1 waiting_for=2\n' > "$W"
antes=$("$PROG" "$W")
for _ in 1 2 3 4 5; do
  printf '[virtio-net] rx 1526 bytes from buf[9] · ethertype=0x86dd\n' >> "$W"
  printf '[ipv6] unknown from fe80:0:0:0:0:0:0:2\n'                    >> "$W"
done
chk "guest clavado · el ruido IPv6 no cuenta como progreso" "$antes" "$("$PROG" "$W")"
chk "guest clavado · el log SI crecio en bytes (por eso v1 fallaba)" \
    "distinto" "$([ "$(wc -c < "$W")" -gt 60 ] && echo distinto || echo igual)"

# --- 2 · caso LENTO pero progresando · GetdentsTest/0.LargeDir ----------
# El progreso TIENE que moverse aunque no haya un solo veredicto de gtest, o
# el detector corta corridas sanas (v2).
S="$TMP/slow.log"
printf '|guest:1| [ RUN      ] GetdentsTest/0.LargeDir\n' > "$S"
antes=$("$PROG" "$S")
for n in 1 2 3; do
  printf '[sto] tx=%d BEGIN op=sotfs:create_file path=/tmp/dir/%d (real IPC)\n' "$n" "$n" >> "$S"
  printf '[wal] tx=%d kind=create_file parent=932 name=%d mode=644\n'          "$n" "$n" >> "$S"
  printf '[graph-curvature] op=sotfs:create_file mean_k=110.7\n'                        >> "$S"
done
despues=$("$PROG" "$S")
chk "caso lento · las transacciones STO cuentan como progreso" \
    "si" "$([ "$despues" -gt "$antes" ] && echo si || echo no)"
veredictos=$(LC_ALL=C grep -ac '\[ *\(OK\|FAILED\) *\]' "$S" || true)
chk "caso lento · y NO hay ni un veredicto de gtest (por eso v2 fallaba)" \
    "0" "$veredictos"

# --- 3 · mezcla · progreso real con ruido encima ------------------------
M="$TMP/mixed.log"
printf '[sto] tx=1 COMMIT (real IPC)\n' > "$M"
antes=$("$PROG" "$M")
printf '[ipv6] unknown from fe80:0:0:0:0:0:0:2\n' >> "$M"
printf '[sto] tx=2 COMMIT (real IPC)\n'           >> "$M"
chk "mezcla · cuenta el progreso y descuenta el ruido" \
    "$((antes + 1))" "$("$PROG" "$M")"

if [ "$fallos" = 0 ]; then echo "stall-detector · OK · 5 chequeos"; else
  echo "stall-detector · $fallos FALLO(S)"; fi
exit $(( fallos != 0 ))
