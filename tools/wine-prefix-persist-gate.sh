#!/usr/bin/env bash
# sotOs · ¿el prefijo wine horneado sobrevive un reboot, o se re-siembra cada vez?
#
# EL DEFECTO. lucas_seed_baked_wineprefix no emitía UN SOLO record de WAL contra
# cinco tipos de mutación: el mkdir de /.wine (modo 0700), un unlink y un
# create_file por hive, y el file_write de los bytes. Usaba el sotfs_file_write
# pelado --no el _mapped-- así que ni siquiera podía reportar qué bloques usó.
# Cada 4 KiB reclamaba un bit del bitmap persistente que ningún record iba a
# nombrar: al rearrancar los hives no estaban y sus bloques quedaban ocupados.
#
# Y no había forma barata de arreglarlo con los kinds que existían. El padre de
# los hives es /.wine, no la raíz, y KIND_UNLINK / KIND_CREATE_FILE llevan un
# parent_id numérico que sotfs_alloc_inode reasigna en cuanto el grafo tiene
# huecos. Por eso el borrado simplemente no se journaleaba.
#
# POR QUÉ ESTE CASO Y NO OTRO. system.reg son ~3 MiB. Con el WAL guardando
# contenido (blob de 512 bytes por record) journalearlo habría necesitado
# 3045115/512 = 5948 records × 848 B = 4,8 MiB, o sea MÁS QUE LA REGIÓN ENTERA
# del WAL, que son 4. Era injournaleable por construcción. Con mapas de bloques
# son 744 mapeos, 42 por frame: 18 records. Es el caso que separa las dos formas
# de journalear de manera menos ambigua que ningún otro del árbol.
#
# REQUISITOS. Necesita el subset de wine armado:
#     bash tools/wine-stage.sh        (podman + red · trae alpine:3.20)
#     bash tools/wine-bake-prefix.sh  (idem · hornea el prefijo)
# Sin eso el arranque no tiene hives que sembrar y el gate lo dice en vez de
# pasar en falso.
#
# QUÉ AFIRMA · las dos primeras son PRECONDICIONES.
#   SEMBRÓ   · el arranque 1 sembró los 4 hives, con system.reg en su tamaño
#              real. Sin esto no hay nada que medir.
#   MAPEÓ    · esa siembra emitió records kind=blkmap para /.wine. Si emitió
#              contenido en su lugar, el gate mide el defecto viejo.
#   REENGANCHA · LA ASERCIÓN · tras el reboot el replay no falla ningún record,
#              no hay bloques huérfanos ni con alias, y los bloques de los hives
#              están VIVOS -- o sea el grafo los nombra, no se re-alocaron.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/wine-prefix-persist}"
PORT="${PORT:-18197}"
# system.reg (~744 bloques) + user.reg (6) + userdef (1) + timestamp (1) = 752.
# El umbral va holgado: lo que se distingue es "volvieron los ~750" contra "no
# volvió ninguno", no un conteo exacto que se rompa si cambia una versión.
MIN_LIVE="${MIN_LIVE:-600}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[wine-persist] BLOCKED: operator QEMU live"; exit 3; fi

if [ ! -f build/wine-sysroot/share/wine/baseprefix/system.reg ]; then
    echo "[wine-persist] INCONCLUSIVE · falta el prefijo horneado."
    echo "               Correr primero:  bash tools/wine-stage.sh"
    echo "                                bash tools/wine-bake-prefix.sh"
    echo "               (los dos necesitan podman y red)"
    exit 2; fi
WANT_REG=$(stat -c%s build/wine-sysroot/share/wine/baseprefix/system.reg)

echo "[wine-persist] imagen fresca (rm sotfs.img)…"
rm -f build/images/sotfs.img
just build >/dev/null 2>&1 || { echo "[wine-persist] INCONCLUSIVE · el build falló"; exit 2; }
rm -rf "$OUT"; mkdir -p "$OUT"
cp build/images/sotfs.img "$OUT/sotfs.img" || {
    echo "[wine-persist] no pude copiar la imagen"; exit 2; }

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[wine-persist] images built from ${short:-?} (dirty=${dirty:-?})"
fi

IN="$OUT/serial.in"

boot() {   # boot <n> <comando-o-vacio> · devuelve 0 ok · 1 sin LISTEN · 2 sin apagado
    local n extra slog q i
    n="$1"; extra="$2"; slog="$OUT/boot${n}.log"
    rm -f "$IN"; mkfifo "$IN"; : > "$slog"
    timeout 900 qemu-system-x86_64 -m 4096 -display none -vga none \
      -serial stdio -enable-kvm -cpu host \
      -kernel build/images/kernel-x86_64-pc99 \
      -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file="$OUT/sotfs.img",format=raw,if=none,id=sd0 \
      -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
      -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
      < "$IN" > "$slog" 2>&1 &
    q=$!
    exec 3>"$IN"

    # NO ESCRIBIR TODAVÍA. Un byte mandado al abrir el FIFO se pierde antes de
    # que el invitado tenga el serial arriba, y entonces el idle-poweroff se
    # dispara solo y la corrida no mide nada. Medido: 'operator console'=0 con
    # un POWEROFF igual presente, porque lo hizo el temporizador y no el
    # comando. Se espera a un marcador tardío del arranque.
    local ok=1
    for i in $(seq 1 420); do
        grep -qa 'N2 inbound LISTEN' "$slog" 2>/dev/null && { ok=0; break; }
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done
    if [ "$ok" -ne 0 ]; then
        exec 3>&- 2>/dev/null; kill "$q" 2>/dev/null; wait "$q" 2>/dev/null
        return 1; fi

    # El PRIMER byte se consume para entrar a la consola (serial_getchar pone
    # got_input y lo descarta), así que va un '\n' de despertar antes.
    printf '\n' >&3
    for i in $(seq 1 300); do
        grep -qa 'operator console' "$slog" 2>/dev/null && break
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done

    if [ -n "$extra" ]; then
        printf '%s\n' "$extra" >&3
        local seen=1
        for i in $(seq 1 420); do
            grep -qa 'PRE-BAKED PREFIX seeded' "$slog" 2>/dev/null && { seen=0; break; }
            kill -0 "$q" 2>/dev/null || break
            sleep 1
        done
        # NO SE PIDE poweroff EN ESTA PATA, y no es una concesión: el handler de
        # wine entra en orch_fault_loop apenas termina de sembrar --un bucle
        # CAUTIVO que no vuelve hasta que muera todo el árbol de procesos de
        # wine, que según las notas del propio código puede ser un OOM o nunca.
        # La consola no va a leer un comando más. Por eso la siembra hace su
        # propio sotfs_wal_flush(): al llegar acá lo escrito ya es durable, y
        # matar QEMU es equivalente a un corte de luz después del flush.
        sleep 4
        exec 3>&- 2>/dev/null
        kill "$q" 2>/dev/null; wait "$q" 2>/dev/null
        [ "$seen" -eq 0 ] && return 0 || return 3
    fi

    printf 'poweroff\n' >&3
    local off=1
    for i in $(seq 1 120); do
        grep -qa 'POWEROFF · WAL checkpoint' "$slog" 2>/dev/null && { off=0; break; }
        kill -0 "$q" 2>/dev/null || break
        sleep 1
    done
    sleep 2
    exec 3>&- 2>/dev/null
    kill "$q" 2>/dev/null; wait "$q" 2>/dev/null
    [ "$off" -eq 0 ] && return 0 || return 2
}

step() {   # step <n> <comando> · arranca y reporta la causa si no sirvió
    boot "$1" "$2"; local rc=$?
    [ "$rc" -eq 0 ] && return 0
    if [ "$rc" -eq 1 ]; then
        echo "INCONCLUSIVE · el arranque $1 nunca llegó a LISTEN."
    elif [ "$rc" -eq 3 ]; then
        echo "INCONCLUSIVE · el arranque $1 nunca reportó la siembra del prefijo."
        LC_ALL=C grep -ao "\[wine[^|]\{0,55\}" "$OUT/boot${1}.log" 2>/dev/null \
          | tail -4 | sed 's/^/                 /'
    else
        echo "INCONCLUSIVE · el arranque $1 no apagó limpio · sin checkpoint+flush"
        echo "               el bitmap del disco queda atrasado y el arranque"
        echo "               siguiente mide eso, no la persistencia."
    fi
    exit 2
}

echo "[wine-persist] arranque 1 · sembrando el prefijo…"
step 1 "wine-baked"

REG=$(LC_ALL=C grep -ao "seeded /\.wine/system\.reg[^0-9]*[0-9]*" "$OUT/boot1.log" \
      | head -1 | grep -o '[0-9]*$')
if [ -z "${REG:-}" ] || [ "$REG" -ne "$WANT_REG" ]; then
    echo "INCONCLUSIVE · el arranque 1 no sembró system.reg entero"
    echo "               esperaba $WANT_REG bytes · vio '${REG:-<nada>}'"
    LC_ALL=C grep -ao "\[wine-baked\][^|]\{0,60\}" "$OUT/boot1.log" | head -4 | sed 's/^/                 /'
    exit 2; fi
echo "  SEMBRÓ   · system.reg $REG bytes + los otros 3 hives"

NMAP=$(LC_ALL=C grep -ac "kind=blkmap path=/\.wine" "$OUT/boot1.log")
if [ "$NMAP" -eq 0 ]; then
    echo "INCONCLUSIVE · la siembra no emitió NINGÚN mapa de bloques para /.wine."
    echo "               Con el WAL guardando contenido este archivo es"
    echo "               injournaleable: $WANT_REG/512 records de 848 B superan"
    echo "               la región entera. El gate estaría midiendo el defecto"
    echo "               viejo en vez de la corrección."
    exit 2; fi
echo "  MAPEÓ    · $NMAP records kind=blkmap para /.wine"

echo "[wine-persist] arranque 2 · sobre la MISMA imagen…"
step 2 ""

PI=$(LC_ALL=C grep -ao "post-init[^|]\{0,64\}" "$OUT/boot2.log" | head -1)
LIVE=$(printf '%s' "$PI" | grep -o 'live=[0-9]*' | cut -d= -f2)
ORPH=$(printf '%s' "$PI" | grep -o 'orphaned=[0-9]*' | cut -d= -f2)
ALIA=$(printf '%s' "$PI" | grep -o 'aliased=[0-9]*' | cut -d= -f2)
FAILED=$(LC_ALL=C grep -ao "replay applied[^|]*failed [0-9]*" "$OUT/boot2.log" \
         | head -1 | grep -o '[0-9]*$')

if [ -z "${LIVE:-}" ] || [ -z "${FAILED:-}" ]; then
    echo "INCONCLUSIVE · el arranque 2 no reportó las cuentas del heap / replay."
    echo "               El build no lleva la instrumentación de post-init."
    exit 2; fi

echo
fail=0
[ "${FAILED:-1}" -eq 0 ] || { echo "FAIL · el replay falló $FAILED record(s):"; \
  LC_ALL=C grep -ao "apply FAILED[^|]\{0,55\}" "$OUT/boot2.log" | head -4 | sed 's/^/       /'; fail=1; }
[ "${ORPH:-1}" -eq 0 ] || { echo "FAIL · $ORPH bloque(s) huérfano(s) tras el reboot."; fail=1; }
[ "${ALIA:-1}" -eq 0 ] || { echo "FAIL · $ALIA bloque(s) con ALIAS · dos archivos sobre la misma página."; fail=1; }
if [ "$LIVE" -lt "$MIN_LIVE" ]; then
    echo "FAIL · REENGANCHA · sólo $LIVE bloques vivos, esperaba >= $MIN_LIVE."
    echo "       Los ~750 de los hives no volvieron: el replay los reconstruyó"
    echo "       desde contenido journaleado (512 bytes por record) en vez de"
    echo "       reenganchar los que ya los tenían."
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "  REENGANCHA · live=$LIVE orphaned=$ORPH aliased=$ALIA · replay failed=$FAILED"
    echo
    echo "PASS · el prefijo horneado cruzó el reboot con sus bloques reenganchados"
    exit 0
fi
echo "       post-init del arranque 2: $PI"
exit 1
