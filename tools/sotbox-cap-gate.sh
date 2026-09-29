#!/usr/bin/env bash
# sotOs · el único cap que tiene un sotbox, ¿está estrechado de verdad, y el
# confinamiento cierra cuando falla?  (§5c de docs/known-gaps.md)
#
# POR QUÉ NO ALCANZA CON QUE LA CAJA ARRANQUE. Un gate que bootea y ve sotbox
# corriendo prueba que el sistema funciona; NO prueba que la propiedad de
# seguridad sea la razón. Si el gate no atraviesa realmente la entrega de
# fallos, queda verde con cualquier cosa. Por eso la pata del medio es un
# MUTANTE que TIENE que morir: si sobrevive, el instrumento no sirve.
#
# LO QUE MIDE, y por qué cada cosa
#
#   SANO      · build normal. El fault EP se mintea Write|GrantReply. Las cajas
#               tienen que arrancar y ejecutar syscalls. Esta pata sola no
#               prueba nada de seguridad -- es la línea de base.
#
#   MUTANTE   · -DSotOsFaultEpRights=write · el fault EP queda solo-Write.
#               Este build es no-MCS, así que faulthandler.c exige
#                   capCanSend && (capCanGrant || capCanGrantReply)
#               y si no cae en handleDoubleFault, que imprime
#               "while trying to handle:". Un sotbox corre ENTERAMENTE por
#               fallos (linuxABI manda cada syscall a handleUnknownSyscall), así
#               que cada caja tiene que morir en su primer syscall.
#               Medido: esa cadena aparece 0 veces en un arranque sano.
#
#   CIERRA    · -DSotOsSetFlagsFailNth=1 · el primer SetFlags(linuxABI) falla.
#               Las tres ramas fail-closed son inalcanzables en un kernel sano,
#               así que sin el inyector son código que nadie corrió nunca. Tiene
#               que aparecer la negativa Y no tiene que arrancar la caja.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/sotbox-cap}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[cap-gate] BLOCKED: operator QEMU live"; exit 3; fi

rm -rf "$OUT"; mkdir -p "$OUT"

build_with() {   # build_with <arg-de-cmake-o-vacio>
    ( cd build && cmake $1 .. ) >"$OUT/cmake.log" 2>&1 || {
        echo "[cap-gate] cmake falló"; tail -3 "$OUT/cmake.log"; return 1; }
    just build >"$OUT/build.log" 2>&1 || {
        echo "[cap-gate] build falló"; grep -E "error:" "$OUT/build.log" | head -3; return 1; }
    return 0
}

boot() {   # boot <log> · arranca y corta al llegar a LISTEN o al morir
    local slog="$1" i
    : > "$slog"
    timeout 300 qemu-system-x86_64 -m 4096 -display none -vga none \
      -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < /dev/null > "$slog" 2>&1 &
    local q=$!
    for i in $(seq 1 240); do
        LC_ALL=C grep -qa 'N2 inbound LISTEN' "$slog" 2>/dev/null && break
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done
    # Esperar la CONDICION que se va a medir, no un reloj. Antes era `sleep 3`
    # despues de LISTEN, y eso es una asercion de wall-clock disfrazada de
    # conductual: medido, el mismo build sano dio 52 syscalls una vez y 8 otra,
    # sin que cambiara nada del producto. Cuando el conteo se queda corto el gate
    # se declara INCONCLUSIVE, o sea que la variacion del reloj apagaba el
    # instrumento en silencio. Ahora espera a que las cajas hayan ejecutado de
    # verdad, con un techo para no colgarse si nunca pasa.
    for i in $(seq 1 60); do
        [ "$(LC_ALL=C grep -ac '\[lucas\]' "$slog" 2>/dev/null)" -ge 40 ] && break
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done
    sleep 1
    kill "$q" 2>/dev/null; wait "$q" 2>/dev/null
}

# El separador «·» del serial son DOS bytes: un '.' de regex no lo matchea bajo
# LC_ALL=C y el conteo da cero, que se lee como "no pasó nada". Todos los
# patrones de acá son ASCII puro por esa razón.
g() { LC_ALL=C grep -ac "$1" "$2" 2>/dev/null; }

fail=0

############################  1 · SANO  ############################
echo "[cap-gate] 1/3 · build normal (Write+GrantReply)…"
build_with "-DSotOsFaultEpRights= -DSotOsSetFlagsFailNth=" || exit 2
boot "$OUT/sano.log"

S_LISTEN=$(g 'N2 inbound LISTEN' "$OUT/sano.log")
S_DBL=$(g 'while trying to handle' "$OUT/sano.log")
# [lucas] es el despachador de syscalls: una syscall de sotbox llega como FALLO,
# la levanta el bucle de fallos de orch y la despacha lucas. O sea que contar
# estas líneas es contar syscalls que efectivamente atravesaron la ruta que el
# mutante rompe -- no un proxy. Un arranque sano medido: 52.
S_RUN=$(g '\[lucas\]' "$OUT/sano.log")

if [ "$S_LISTEN" -eq 0 ]; then
    echo "INCONCLUSIVE · el build sano no llegó a LISTEN · el resto no se puede leer"
    LC_ALL=C grep -ao "\[orch\][^|]\{0,55\}" "$OUT/sano.log" | tail -3 | sed 's/^/               /'
    exit 2; fi
if [ "$S_RUN" -lt 20 ]; then
    echo "INCONCLUSIVE · sólo $S_RUN syscalls despachadas en el build sano · las cajas"
    echo "               casi no ejecutaron, así que el mutante no probaría nada"
    exit 2; fi
echo "  SANO     · LISTEN ok · $S_RUN syscalls despachadas · $S_DBL double-faults"
[ "$S_DBL" -eq 0 ] || { echo "FAIL · el build SANO ya tiene double-faults"; fail=1; }

############################  2 · MUTANTE  ############################
echo "[cap-gate] 2/3 · mutante Write-only (tiene que morir)…"
build_with "-DSotOsFaultEpRights=write" || exit 2
boot "$OUT/mutante.log"

M_DBL=$(g 'while trying to handle' "$OUT/mutante.log")
M_LISTEN=$(g 'N2 inbound LISTEN' "$OUT/mutante.log")

if [ "$M_DBL" -gt 0 ]; then
    echo "  MUTANTE  · murió como debía · $M_DBL double-fault(s), LISTEN=$M_LISTEN"
    LC_ALL=C grep -ao "^Caught [^|]\{0,40\}" "$OUT/mutante.log" | head -2 | sed 's/^/             /'
else
    echo "FAIL · MUTANTE · un fault EP solo-Write NO mató a las cajas."
    echo "       Eso no dice que el sistema esté bien: dice que este gate no"
    echo "       atraviesa la entrega de fallos, así que su verde no vale."
    echo "       (LISTEN=$M_LISTEN · syscalls=$(g '\[lucas\]' "$OUT/mutante.log") contra $S_RUN en el sano)"
    fail=1
fi

############################  3 · CIERRA  ############################
echo "[cap-gate] 3/3 · SetFlags(linuxABI) forzado a fallar…"
build_with "-DSotOsFaultEpRights= -DSotOsSetFlagsFailNth=1" || exit 2
boot "$OUT/cierra.log"

C_INJ=$(g 'TEST INJECT . failing SetFlags' "$OUT/cierra.log")
C_INJ2=$(g 'failing SetFlags call' "$OUT/cierra.log")
C_REF=$(g 'REFUSING' "$OUT/cierra.log")
C_UNC=$(g 'is NOT contained' "$OUT/cierra.log")

if [ "${C_INJ2:-0}" -eq 0 ]; then
    echo "INCONCLUSIVE · el inyector de SetFlags nunca disparó · el build no lleva"
    echo "               -DSotOsSetFlagsFailNth, así que la rama fail-closed no"
    echo "               se ejercitó y esta pata no midió nada."
    exit 2; fi
if [ "$C_REF" -gt 0 ]; then
    echo "  CIERRA   · el inyector disparó $C_INJ2 vez/veces y el sitio se negó a seguir"
    LC_ALL=C grep -ao "REFUSING[^|]\{0,50\}" "$OUT/cierra.log" | head -2 | sed 's/^/             /'
else
    echo "FAIL · CIERRA · SetFlags falló y NADIE se negó a continuar."
    echo "       Un hilo al que el kernel no enruta por handleUnknownSyscall"
    echo "       quedó en marcha con un cap vivo sobre el endpoint compartido."
    fail=1
fi

echo
echo "[cap-gate] restaurando el build sin inyectores…"
build_with "-DSotOsFaultEpRights= -DSotOsSetFlagsFailNth=" || {
    echo "AVISO · no pude restaurar el build limpio · corré 'just build' a mano"; }

[ "$fail" -eq 0 ] && { echo "PASS · el cap está estrechado, y el confinamiento cierra al fallar"; exit 0; }
exit 1
