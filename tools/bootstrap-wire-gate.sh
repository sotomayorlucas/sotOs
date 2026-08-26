#!/usr/bin/env bash
# sotOs · ¿llega ENTERO el BOOTSTRAP que root le manda a orch?  (§5a)
#
# EL DEFECTO, y por qué nadie lo vio. orch_bootstrap_info_t creció hasta 123
# palabras; seL4_MsgMaxLength es 120. root llenaba 123 MRs y el kernel entregaba
# 120. No falla nada: seL4_SetMR más allá del límite escribe en la cola del
# propio IPC buffer (userData, después caps_or_badges) y el receptor lee ceros
# en los últimos tres campos. Tres ceros son indistinguibles de "root no delegó
# esto", que es exactamente la lectura que hizo orch.
#
# LO QUE COSTÓ, medido, no supuesto:
#   · el IRQ del segundo NIC (egress lwIP) y el tick del PIT nunca se armaron ·
#     el camino IRQ-driven que documentan los comentarios jamás corrió.
#   · free_start --de dónde en adelante el allocman de orch puede repartir
#     cslots-- se calcula como el máximo sobre cada slot que root reporta haber
#     llenado. Tres de esos reportes eran los perdidos: free_start=52 mientras
#     root había llenado 52, 53 y 54. El primer retype de arena apuntó al 52 y
#     el kernel contestó "Untyped Retype: Slot #52 in destination window
#     non-empty" -> seL4_DeleteFirst, el MISMO código que devuelve un untyped
#     con hijos. La sonda de arena culpó al untyped y excluyó un bloque sano de
#     32 MiB del pool de sotboxes.
#
# QUÉ AFIRMA, y por qué cada aserción es de contenido
#   ENTERO   · head + tail suman el total de la struct. No "el mensaje llegó":
#              la cuenta de palabras, que es lo único que distingue truncado.
#   FRONTERA · LA ASERCIÓN · cada slot que root dice haber llenado en el CSpace
#              de orch queda POR DEBAJO del free_start de orch. Son dos números
#              producidos por procesos distintos; compararlos es lo que detecta
#              la corrupción del grafo de capacidades, y ninguna de las dos
#              puntas puede hacerlo sola.
#   KERNEL   · el kernel no imprime "destination window non-empty" ni una vez.
#              Es el único testigo honesto que hubo del bug durante meses.
#   ARMADO   · el canal de IRQ de lwIP llega con ntf != 0 · si la cola se
#              perdiera de nuevo, esto vuelve a 0 y el resto sigue verde.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/bootstrap-wire}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[bs-wire] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[bs-wire] missing $t · corré 'just build'"; exit 2; }; done

rm -rf "$OUT"; mkdir -p "$OUT"
L="$OUT/boot.log"

# Todo lo que se mide pasa en el primer segundo de orch, así que no hace falta
# la batería completa ni llegar al demo. Se espera un marcador POSTERIOR al
# bootstrap para no cortar la corrida en medio de lo que se está midiendo.
timeout 240 qemu-system-x86_64 -m 4096 -display none -vga none \
  -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  < /dev/null > "$L" 2>&1 &
Q=$!
for i in $(seq 1 220); do
    LC_ALL=C grep -qa 'arena pool ready' "$L" 2>/dev/null && break
    kill -0 "$Q" 2>/dev/null || break
    sleep 1
done
sleep 2
kill "$Q" 2>/dev/null; wait "$Q" 2>/dev/null

# El serial entrelaza y parte líneas, así que se extrae con -o sobre el campo y
# NUNCA se filtra una línea entera: una línea sana partida al medio se leería
# como ausencia. (El `·` son DOS bytes: bajo LC_ALL=C un `.` no lo matchea.)
f() { LC_ALL=C grep -ao "$1" "$L" 2>/dev/null | head -1 | grep -o '[0-9]\+' | head -1; }

if [ ! -s "$L" ]; then echo "[bs-wire] INCONCLUSIVE · el arranque no dejó log"; exit 2; fi

# NUNCA dejar que `head -1` de una linea decida. El serial entrelaza y parte
# lineas, asi que la PRIMERA aparicion de un campo puede estar cortada al medio
# mientras otra copia del mismo dato esta entera unas lineas mas abajo. Medido
# dos veces en este mismo gate: "head=120 + tail=[sotinit] demo-noop..." se leyo
# como cola perdida con la cola perfectamente entregada. El dato lo publican
# TRES lineas independientes (root, la confirmacion de orch al aparcarla, y el
# resumen de orch), y se toma el MAXIMO sobre todas las apariciones de cada
# campo, ACOTADO al rango plausible. Los dos sentidos importan: un desgarro
# puede partir un numero (lo achica) y tambien pegar los digitos de la linea
# siguiente (lo agranda) -- medido, "orch_slot=47" salio como
# "orch_slot=4700000" y el gate reporto una frontera rota que no existia. El
# CSpace de orch son 14 bits, asi que cualquier valor >= 16384 no es un slot.
ORCH_CSPACE_SLOTS=16384
mx() { LC_ALL=C grep -ao "$1" "$L" 2>/dev/null | grep -o '[0-9]\+' | awk -v c=$ORCH_CSPACE_SLOTS '$1<c' | sort -n | tail -1; }

TOTAL=$(mx 'total=[0-9]*')
[ -n "${TOTAL:-}" ] || TOTAL=$(LC_ALL=C grep -ao "of [0-9]* words" "$L" | grep -o '[0-9]\+' | sort -n | tail -1)
HEAD=$(mx 'head=[0-9]*')
# la cola, por las tres vias
T1=$(LC_ALL=C grep -ao "tail parked @word [0-9]* ([0-9]* words)" "$L" | grep -o "([0-9]* words)" | grep -o "[0-9]\+" | sort -n | tail -1)
T2=$(LC_ALL=C grep -ao "tail=[0-9]*@" "$L" | grep -o '[0-9]\+' | sort -n | tail -1)
T3=$(LC_ALL=C grep -ao "tail=[0-9]* total=" "$L" | grep -o "[0-9]\+" | head -1 | sort -n | tail -1)
TAILN=0
for v in "${T1:-0}" "${T2:-0}" "${T3:-0}"; do [ "$v" -gt "$TAILN" ] && TAILN=$v; done

if [ -z "${HEAD:-}" ] || [ -z "${TOTAL:-}" ]; then
    echo "[bs-wire] INCONCLUSIVE · nadie reportó la cuenta del BOOTSTRAP."
    echo "                        (¿arrancó? líneas=$(wc -l < "$L"))"
    exit 2; fi

fail=0
if [ "$((HEAD + TAILN))" -lt "$TOTAL" ]; then
    echo "FAIL · ENTERO · orch armó $((HEAD + TAILN)) de $TOTAL palabras."
    echo "       Los campos del final llegan en cero y se leen como 'no delegado'."
    fail=1
else
    echo "  ENTERO   · head=$HEAD + tail=$TAILN = $TOTAL palabras"
fi

FREE=$(f 'free_start=[0-9]*')
# Cada slot que root anuncia haber llenado en el CSpace de orch. Los nombres son
# los que root imprime; agregar un cap nuevo sin sumarlo acá deja el gate ciego,
# así que la lista se mantiene junto con los mints de root/main.c.
MAX=0; WHO=""
for pat in 'orch_slot=[0-9]*' 'ntf_orch=[0-9]*' 'irqh_orch=[0-9]*' 'pith_orch=[0-9]*'; do
    while read -r v; do
        n=$(echo "$v" | grep -o '[0-9]\+')
        [ -n "$n" ] || continue
        [ "$n" -lt "$ORCH_CSPACE_SLOTS" ] || continue   # digitos pegados por un desgarro
        if [ "$n" -gt "$MAX" ]; then MAX=$n; WHO=$(echo "$v" | cut -d= -f1); fi
    done < <(LC_ALL=C grep -ao "$pat" "$L" 2>/dev/null)
done
if [ -z "${FREE:-}" ] || [ "$MAX" -eq 0 ]; then
    echo "INCONCLUSIVE · falta free_start ($FREE) o los slots de root (max=$MAX)."
    exit 2; fi
if [ "$FREE" -le "$MAX" ]; then
    echo "FAIL · FRONTERA · free_start=$FREE pero root llenó hasta el slot $MAX ($WHO)."
    echo "       El allocman de orch va a repartir slots que ya tienen un cap:"
    echo "       el retype falla con seL4_DeleteFirst y el error nombra al untyped,"
    echo "       no al slot. Así se excluyó un bloque sano de 32 MiB del pool."
    fail=1
else
    echo "  FRONTERA · free_start=$FREE > último slot que llenó root ($MAX · $WHO)"
fi

NE=$(LC_ALL=C grep -ac "destination window non-empty" "$L" 2>/dev/null)
if [ "${NE:-0}" -gt 0 ]; then
    echo "FAIL · KERNEL · $NE retype(s) contra un slot ocupado:"
    LC_ALL=C grep -ao "Slot #[0-9]* in destination window non-empty" "$L" | sort -u | head -3 | sed 's/^/       /'
    fail=1
else
    echo "  KERNEL   · ningún retype contra un slot ocupado"
fi

# Anclado en el TRIPLE, no en el prefijo de la linea: el serial entrelaza y
# parte lineas, y una linea sana partida al medio se lee como ausencia --
# medido, "lwIP IRQ channel" desaparecio mientras "ntf=52 handler=53 pit=54"
# seguia entero. `pit=` solo lo imprime esta linea, asi que el triple
# identifica sin necesitar el prefijo.
NTF=$(LC_ALL=C grep -ao "ntf=[0-9]* handler=[0-9]* pit=[0-9]*" "$L" | head -1 | sed 's/ntf=//; s/ .*//')
if [ -z "${NTF:-}" ]; then
    echo "INCONCLUSIVE · orch no reportó el canal de IRQ de lwIP."
    echo "               (buscado como 'ntf=N handler=N pit=N' · líneas=$(wc -l < "$L"))"
    exit 2
elif [ "$NTF" -eq 0 ]; then
    echo "FAIL · ARMADO · ntf=0 · la cola del BOOTSTRAP no llegó (o root no la delegó)."
    fail=1
else
    echo "  ARMADO   · canal de IRQ de lwIP · ntf=$NTF"
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · el BOOTSTRAP llega entero y el CSpace de orch no se pisa"; exit 0; }
exit 1
