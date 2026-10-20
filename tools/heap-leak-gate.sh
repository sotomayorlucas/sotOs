#!/usr/bin/env bash
# sotOs · ¿el data heap pierde bloques en cada arranque?
#
# EL DEFECTO. El bitmap de asignación PERSISTE --sotfs_blkdev_init lo re-lee del
# disco y recalcula g_used con un popcount-- pero el grafo que le daba nombre a
# esos bloques NO: es solo-RAM y se reconstruye entero desde el WAL. Y el replay
# no reengancha los bloques viejos: sotfs_file_write llama a sotfs_alloc_block →
# sotfs_blk_alloc, que barre por el bit-libre-más-bajo y devuelve bloques
# NUEVOS. Los del arranque anterior quedan marcados en uso, sin nadie que los
# referencie y sin nadie que los libere.
#
# O sea que el heap se achica solo, arranque tras arranque, con el invitado
# quieto. Un Linux real no pierde disco por rearrancar.
#
# CÓMO SE MIDE. La línea de arranque
#
#     [sotfs] blkdev · data heap up · N blocks total · used=U (P%) inherited
#
# se imprime ANTES del replay, así que U es lo que HEREDÓ del arranque anterior.
# Tres arranques sobre la MISMA imagen y sin actividad de invitado: si no hay
# fuga, U no se mueve entre el segundo y el tercero.
#
# Por qué el primero no cuenta: la imagen arranca fresca (U=0) y ese arranque
# instala los fixtures, así que el salto 1→2 es trabajo real, no fuga. La fuga
# es que el salto se REPITA con la misma actividad.
#
# QUÉ AFIRMA
#   ARRANCÓ  · los tres arranques llegaron a LISTEN y dieron su línea de heap.
#              Sin esto no hay tres números que comparar.
#   ESTABLE  · LA ASERCIÓN · used heredado en el 3er arranque == el del 2do.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/heap-leak}"
BOOTS="${BOOTS:-3}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[heap-leak] BLOCKED: operator QEMU live"; exit 3; fi

# IMAGEN FRESCA · el punto es contar desde cero. Es el mismo `rm -f sotfs.img`
# que ya hacen ~15 gates del árbol.
echo "[heap-leak] imagen fresca (rm sotfs.img)…"
rm -f build/images/sotfs.img
just build >/dev/null 2>&1 || { echo "[heap-leak] INCONCLUSIVE · el build falló"; exit 2; }
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 \
         build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[heap-leak] missing $t tras el build"; exit 2; }; done

rm -rf "$OUT"; mkdir -p "$OUT"
cp build/images/sotfs.img "$OUT/sotfs.img" || {
    echo "[heap-leak] no pude copiar la imagen"; exit 2; }

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[heap-leak] images built from ${short:-?} (dirty=${dirty:-?})"
fi

IN="$OUT/serial.in"

boot() {   # boot <n> · arranca, espera LISTEN, apaga LIMPIO
    local n="$1" slog="$OUT/boot$n.log"
    rm -f "$IN"; mkfifo "$IN"; : > "$slog"
    timeout 300 qemu-system-x86_64 -m 4096 -display none -vga none \
      -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file="$OUT/sotfs.img",format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0,hostfwd=tcp::18196-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < "$IN" > "$slog" 2>&1 &
    local qpid=$!
    exec 3>"$IN"
    local i ok=1
    for i in $(seq 1 240); do
        LC_ALL=C grep -qa 'N2 inbound LISTEN' "$slog" 2>/dev/null && { ok=0; break; }
        kill -0 "$qpid" 2>/dev/null || break
        sleep 1
    done
    if [ "$ok" -ne 0 ]; then
        exec 3>&- 2>/dev/null; kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
        return 1; fi

    # APAGADO LIMPIO · un kill deja la caché de bloques sin volcar y el bitmap
    # del disco atrasado, que es una fuente de variación DISTINTA de la que se
    # mide -- y de hecho la primera versión de este gate midió eso: los tres
    # arranques leyeron used=0 y el gate dio PASS sin haber medido nada.
    #
    # Va un '\n' de despertar primero. Se manda YA, sin esperar: queda en el
    # buffer del serial y despierta el bucle de idle-poweroff cuando corresponde,
    # en vez de depender de acertarle a la ventana de ~5 s del countdown.
    #
    # El primer carácter YA NO SE CONSUME: el bucle de idle devuelve al canal el
    # byte con que detecta actividad (sotshell_console_ungetchar), así que este
    # '\n' llega entero. El comentario viejo decía que mandar 'poweroff\n' de una
    # dejaba 'oweroff' como comando, y eso describe un sotshell ANTERIOR al login
    # del operador.
    #
    # PENDIENTE, no medido acá: hoy después del idle corre
    # sotshell_deception_startup, o sea el login. Este '\n' entra como envío vacío
    # y 'poweroff' como intento de contraseña, así que el apagado limpio que este
    # gate quiere NO se consigue sin tipear la contraseña del operador. Era igual
    # antes del arreglo (por otro camino), por eso no lo cambio sin medirlo.
    printf '\n' >&3
    local j
    for j in $(seq 1 240); do
        LC_ALL=C grep -qa 'operator console' "$slog" 2>/dev/null && break
        kill -0 "$qpid" 2>/dev/null || break
        sleep 1
    done
    printf 'poweroff\n' >&3
    local off=1
    for j in $(seq 1 90); do
        LC_ALL=C grep -qa 'POWEROFF · WAL checkpoint' "$slog" 2>/dev/null && { off=0; break; }
        kill -0 "$qpid" 2>/dev/null || break
        sleep 1
    done
    sleep 2
    exec 3>&- 2>/dev/null
    kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
    [ "$off" -eq 0 ] && return 0 || return 2   # 2 = arrancó pero NO apagó limpio
}

# El patrón se arma con dos mitades para que la cadena que se grepea no aparezca
# en ningún comando de este script -- la lección del gate que matcheaba su
# propio eco.
PAT="use""d=[0-9]*"

used_of() {  # used_of <n> · el used heredado que imprimió ese arranque
    LC_ALL=C grep -ao "$PAT" "$OUT/boot$1.log" 2>/dev/null | head -1 | cut -d= -f2
}

declare -a U
for n in $(seq 1 "$BOOTS"); do
    echo "[heap-leak] arranque $n/$BOOTS…"
    boot "$n"; brc=$?
    if [ "$brc" -eq 1 ]; then
        echo "INCONCLUSIVE · el arranque $n nunca llegó a LISTEN."
        LC_ALL=C grep -ao "\[sotfs\][^|]\{0,60\}" "$OUT/boot$n.log" 2>/dev/null \
          | tail -3 | sed 's/^/               /'
        exit 2
    elif [ "$brc" -eq 2 ]; then
        echo "INCONCLUSIVE · el arranque $n no apagó limpio (sin checkpoint+flush)."
        echo "               Sin volcar la caché de bloques el bitmap del disco"
        echo "               queda atrasado y el used heredado del arranque"
        echo "               siguiente mide ESO, no la fuga. La primera versión"
        echo "               de este gate no lo comprobaba y leyó used=0 tres"
        echo "               veces, dando PASS sin medir nada."
        LC_ALL=C grep -ao "\(scripted demo complete\|interactive input detected\|operator console\)" \
          "$OUT/boot$n.log" 2>/dev/null | sort | uniq -c | sed 's/^/                 /'
        exit 2
    fi
    u=$(used_of "$n")
    if [ -z "${u:-}" ]; then
        echo "INCONCLUSIVE · el arranque $n no imprimió el used heredado."
        echo "               El build no lleva la línea instrumentada de"
        echo "               'data heap up' (src/lucas/backends_sotfs.c), así que"
        echo "               no hay nada que comparar."
        exit 2; fi
    U[$n]=$u
    echo "  arranque $n · used heredado = $u"
done

echo
echo "  ARRANCÓ  · $BOOTS arranques, $BOOTS lecturas"

U2=${U[2]}; U3=${U[3]}
if [ "$U3" -eq "$U2" ]; then
    echo "  ESTABLE  · used heredado no se movió entre el 2do y el 3er arranque ($U2)"
    echo
    echo "PASS · el heap no pierde bloques por rearrancar"
    exit 0
fi

DELTA=$((U3 - U2))
echo "FAIL · ESTABLE · el used heredado creció sin actividad de invitado."
echo "       arranque 1: ${U[1]}   arranque 2: $U2   arranque 3: $U3"
echo "       delta 2→3:  $DELTA bloques por arranque"
if [ "$DELTA" -gt 0 ]; then
  TOT=$(LC_ALL=C grep -ao "· [0-9]* blocks total" "$OUT/boot3.log" | head -1 \
        | tr -dc '0-9')
  if [ -n "${TOT:-}" ] && [ "$TOT" -gt 0 ]; then
    echo "       a ese ritmo el heap ($TOT bloques) se agota en $(( (TOT - U3) / DELTA )) arranques."
  fi
  echo
  echo "       El bitmap persiste pero el grafo que nombraba esos bloques no:"
  echo "       es solo-RAM y se reconstruye desde el WAL, y las escrituras del"
  echo "       replay toman bloques NUEVOS por bit-libre-más-bajo. Los del"
  echo "       arranque anterior quedan en uso, sin dueño y sin quien los libere."
fi
exit 1
