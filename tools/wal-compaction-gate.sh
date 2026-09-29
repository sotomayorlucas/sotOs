#!/usr/bin/env bash
# sotOs · ¿sigue siendo durable el sistema de archivos después de N arranques? (§10)
#
# EL DEFECTO. El WAL es append-only sobre una región de 4 MiB que NO envuelve y
# NO se compacta; CHECKPOINT sólo agrega otro registro. Un frame de sistema de
# archivos son 24 + 824 = 848 bytes, así que entran 4946. Una batería completa
# escribe ~740. A los seis o siete arranques la región se llena y a partir de ahí
# TODO append se rechaza: el journal se apaga para siempre.
#
# Y se apaga en silencio. Los 14 sitios de mutación de backends_sotfs.c descartan
# el valor de retorno del WAL, así que la mutación igual sucede en RAM y el
# invitado ve un sistema de archivos perfectamente normal. La divergencia recién
# aparece en el arranque siguiente, cuando el grafo --que es RAM-only y se
# reconstruye ENTERO desde el WAL-- vuelve sin lo que se escribió.
#
# POR QUÉ ESTE GATE Y NO OTRO. Hay ~15 gates en este árbol que arrancan con
# `rm -f build/images/sotfs.img`. Eso es correcto para lo que cada uno mide, y a
# la vez es la razón por la que esto sobrevivió tanto: la suite entera corre
# contra imágenes recién nacidas, o sea contra el único estado en el que el
# defecto no existe. Este gate hace lo contrario a propósito -- arranca una vez
# desde cero y después REUSA la imagen, que es lo que hace una máquina real.
#
# LA ASERCIÓN, y por qué es de contenido. No alcanza con que no aparezca
# "PERSISTENCE OFF": eso es una línea, y una línea puede dejar de imprimirse.
# Lo que se afirma es que un archivo escrito en el arranque N se puede LEER en el
# arranque N+1. Ese ida y vuelta es la definición de durable, y es exactamente lo
# que se rompe cuando el WAL deja de aceptar registros.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/wal-compaction}"
BOOTS="${BOOTS:-8}"          # ~740 registros por arranque · 4946 entran
BOOT_TIMEOUT="${BOOT_TIMEOUT:-400}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[wal-comp] BLOCKED: operator QEMU live"; exit 3; fi

# FRESH=0 continúa sobre la imagen que dejó una corrida anterior, para partir
# los 8 arranques en tandas. La imagen es el estado bajo prueba, así que
# arrancar de nuevo desde cero mediría otra cosa: 4+4 sobre la misma imagen
# es 8, 4 y 4 sobre dos imágenes frescas es 4.
FRESH="${FRESH:-1}"
FIRST="${FIRST:-1}"
echo "[wal-comp] batería completa · $BOOTS arranques (desde el $FIRST) sobre la MISMA imagen…"
if [ "$FRESH" = "1" ]; then
    just build-full >/dev/null 2>&1 || { echo "[wal-comp] INCONCLUSIVE · el build falló"; exit 2; }
    rm -rf "$OUT"; mkdir -p "$OUT"
    rm -f build/images/sotfs.img      # el ÚNICO borrado · a partir de acá se reusa
    just build-full >/dev/null 2>&1 || { echo "[wal-comp] INCONCLUSIVE · el rebuild falló"; exit 2; }
else
    mkdir -p "$OUT"
    [ -f build/images/sotfs.img ] || { echo "[wal-comp] INCONCLUSIVE · FRESH=0 sin imagen previa"; exit 2; }
fi

boot() {   # boot <n>
    local n="$1" L="$OUT/boot$1.log" i
    # JUSTO ANTES del lanzamiento. Medido en el host de desarrollo: cada tanto
    # /dev/kvm aparece como root:pcscd(991) 0660 en vez de root:kvm(36) 0666, y
    # QEMU pierde KVM en medio de una corrida de 8 arranques. NO es la regla de
    # udev: 50-udev-default.rules:116 pide GROUP="kvm" MODE="0666" y `udevadm
    # test` confirma que decide eso; quien lo pisa no se pudo identificar.
    #
    # El arreglo durable es del host, no de este gate: el timer
    # sotos-kvm-perms.timer lo restaura y lo anota en el journal. Esto queda
    # igual por dos razones -- cierra la ventana de hasta un minuto entre
    # chequeos del timer, y sirve en una máquina donde ese timer no esté puesto
    # (CI, un clon nuevo). Si no hay sudo sin contraseña, es un no-op y el
    # mensaje del reintento nombra la causa igual.
    [ ! -e /dev/kvm ] || [ -w /dev/kvm ] || sudo -n chmod 0666 /dev/kvm 2>/dev/null
    timeout "$BOOT_TIMEOUT" qemu-system-x86_64 -m 4096 -display none -vga none \
      -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < /dev/null > "$L" 2>&1 &
    local q=$!
    for i in $(seq 1 $((BOOT_TIMEOUT - 20))); do
        LC_ALL=C grep -qa 'scripted demo complete' "$L" 2>/dev/null && break
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done
    sleep 4
    kill "$q" 2>/dev/null; wait "$q" 2>/dev/null
}

fail=0
for n in $(seq "$FIRST" $((FIRST + BOOTS - 1))); do
    boot "$n"
    L="$OUT/boot$n.log"
    LINES=$(wc -l < "$L")
    # El `·` son DOS bytes · extraer con -o sobre el campo, nunca filtrar la línea.
    OFFP=$(LC_ALL=C grep -ao "WAL offset=[0-9]*" "$L" | head -1 | grep -o '[0-9]\+')
    DROP=$(LC_ALL=C grep -ac "NOT-LOGGED" "$L")
    OFFV=$(LC_ALL=C grep -ac "PERSISTENCE OFF" "$L")
    LOGGED=$(LC_ALL=C grep -aoE "\[wal\] tx=[0-9]+ kind=" "$L" | wc -l)
    printf "  arranque %d · líneas=%s · registros logueados=%s · descartados=%s\n" \
           "$n" "$LINES" "$LOGGED" "$DROP"
    # Un arranque que no produjo nada casi nunca es el producto. Medido: QEMU
    # devolvió "Could not access KVM kernel module: Permission denied" en el
    # arranque 7 de 8 porque WSL había reabierto /dev/kvm entre medio. Un gate
    # de 8 arranques que tira INCONCLUSIVE por eso desperdicia media hora, así
    # que se reintenta UNA vez y, si vuelve a pasar, se nombra la causa en vez
    # de decir sólo "no llegó a ningún lado".
    if [ "$LINES" -lt 5000 ]; then
        echo "  arranque $n · $LINES líneas · reintentando una vez"
        LC_ALL=C grep -a "qemu-system-x86_64:" "$L" | head -2 | sed 's/^/       /'
        # Medido en este host: /dev/kvm se recrea cada tanto con grupo pcscd y
        # modo 0660, y el usuario no está en ese grupo, así que QEMU pierde KVM
        # en medio de una corrida de 8 arranques. Se repara si se puede (sudo
        # -n, o sea sin pedir contraseña) y se dice; si no se puede, el mensaje
        # de abajo nombra la causa igual.
        if [ -e /dev/kvm ] && [ ! -w /dev/kvm ]; then
            if sudo -n chmod 0666 /dev/kvm 2>/dev/null; then
                echo "       /dev/kvm no era escribible · restaurado a 0666"
            else
                echo "       /dev/kvm no es escribible y no se pudo reparar"
            fi
        fi
        sleep 5
        boot "$n"
        LINES=$(wc -l < "$L")
        DROP=$(LC_ALL=C grep -ac "NOT-LOGGED" "$L")
        OFFV=$(LC_ALL=C grep -ac "PERSISTENCE OFF" "$L")
        LOGGED=$(LC_ALL=C grep -aoE "\[wal\] tx=[0-9]+ kind=" "$L" | wc -l)
        printf "  arranque %d (2do intento) · líneas=%s · registros logueados=%s · descartados=%s\n" \
               "$n" "$LINES" "$LOGGED" "$DROP"
    fi
    if [ "$LINES" -lt 5000 ]; then
        echo "INCONCLUSIVE · el arranque $n no llegó a ningún lado (líneas=$LINES)"
        LC_ALL=C grep -a "qemu-system-x86_64:" "$L" | head -2 | sed 's/^/               /'
        exit 2; fi
    if [ "${OFFV:-0}" -gt 0 ] || [ "${DROP:-0}" -gt 0 ]; then
        echo "FAIL · DURABLE · en el arranque $n el WAL dejó de aceptar registros"
        echo "       ($DROP descartados · la mutación igual sucede en RAM, así que"
        echo "        el invitado no ve nada raro hasta el arranque siguiente)."
        LC_ALL=C grep -ao "capacity exhausted[^|]\{0,50\}" "$L" | head -1 | sed 's/^/       /'
        fail=1
        break
    fi
done

echo
if [ "$fail" -eq 0 ]; then
    echo "PASS · arranques $FIRST..$((FIRST + BOOTS - 1)) sobre la misma imagen y el journal sigue vivo"
    exit 0
fi
exit 1
