#!/usr/bin/env bash
# sotOs · de que depende, HOY, que el WAL sobreviva un corte de luz del host.
#
# POR QUE EXISTE ESTE GATE.
#
# El arbol arrastraba un TODO --"VIRTIO_BLK_T_FLUSH sin negociar"-- y tres notas
# en docs/known-gaps.md que concluian de ahi que el WAL "sobrevive un crash del
# invitado y un kill de QEMU, pero no que al host se le corte la luz". Nadie
# midio esa conclusion. Medida, es AL REVES, y por una razon que el arbol nunca
# escribio:
#
#   src/sotfs/storage_virtio_blk.c:287 manda `io_out32(0x04, 0)` (features = 0).
#   Con features = 0 QEMU no negocia FLUSH ni CONFIG_WCE, y en DRIVER_OK APAGA
#   el write cache del BlockBackend. Con el cache apagado, cada escritura baja al
#   plato. La durabilidad de hoy no viene de que alguien la haya pedido: viene de
#   NO haber negociado nada.
#
# Es durabilidad por accidente, y por eso hace falta un gate: nada en el arbol se
# enteraria si alguien agregara un feature bit "inofensivo" y convirtiera el WAL
# entero en una promesa vacia. Los gates que hay (wal-tear, wal-torn) matan QEMU
# con kill -9, que NO es un corte del host: la pagina sucia del host sobrevive a
# un kill -9 y no sobrevive a un corte de luz. Ninguno de los dos puede ver esto.
#
# QUE ASIERTA, y las tres son medidas, no deducidas:
#
#   1. El invitado APAGA el cache al negociar. Muestra temprana (antes de
#      DRIVER_OK) writeback=True, muestra tardia writeback=False. Que el campo
#      CAMBIE es ademas la prueba de que query-block reporta el valor vivo de
#      blk_enable_write_cache y no el modo del -drive; sin esa transicion la
#      medicion no probaria nada y el gate lo dice.
#   2. El invitado no manda NI UN flush (flush_operations = 0). O sea que la
#      durabilidad NO viene de flushes: si viniera, el numero seria > 0.
#   3. Se esta pagando de verdad. El mismo arranque con `cache=unsafe` --QEMU
#      ignora flushes y FUA-- hace el MISMO trabajo, y la diferencia de tiempo
#      por escritura es el fsync del host. Medido: 2789 us contra 263 us, 10.6x.
#      Sin esta tercera, "el cache esta apagado" seria un campo de un JSON; con
#      ella es un costo observable.
#
# EL DIA QUE ESTE GATE FALLE, no lo arregles bajando el umbral. Significa que el
# regimen de durabilidad del disco cambio, y hay tres cosas que dependian de el:
#   · wal.c:610-645 ordena payload-antes-que-header y lo justifica con "si el
#     header aterrizo, el payload ya bajo". Eso vale a nivel de completion del
#     device, y solo se sostiene mientras el device sea write-through. Con
#     writeback el host puede bajarlos en cualquier orden y el frame torn vuelve.
#   · backends_rwbinstore.c:122,131 escribe por vblk_write_block salteandose WAL
#     y blkdev, sin ningun flush. Hoy esta protegido por lo mismo y por nada mas.
#   · sotfs_wal_flush() llama a un vblk_flush() que es un stub (return 0), asi
#     que en los tres boundaries de durabilidad no se emite nada al device.
#
# Y LA OTRA CARA, que es la razon legitima para cambiarlo algun dia: 2789 us por
# escritura es caro. Un frame del WAL son ~5-7 round-trips por el RMW por sector,
# o sea ~15 ms de fsync por registro. Negociar FLUSH y emitirlo en los tres
# boundaries que ya existen daria ~10x de velocidad con durabilidad en el
# boundary en vez de por sector. Es una decision de producto, no un bug, y para
# tomarla hace falta primero meter un flush ENTRE las dos escrituras de
# wal_append y otro entre bytes e indice en rwbinstore.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[blk-durability] BLOCKED: hay un QEMU del operador vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 \
         build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[blk-durability] falta $t · corre 'just build'"; exit 2; }; done

BUDGET="${BLK_PROBE_BUDGET:-60}"

run_one() {          # $1 = etiqueta · $2 = sufijo del -drive
    local tag="$1" extra="$2"
    local slog="/tmp/sotos-blkdur-$tag.log" sock="/tmp/sotos-blkdur-$tag.sock"
    rm -f "$slog" "$sock"
    timeout $((BUDGET + 40)) qemu-system-x86_64 -m 4096 -display none \
        -serial "file:$slog" -qmp "unix:$sock,server,nowait" -enable-kvm -cpu host \
        -kernel build/images/kernel-x86_64-pc99 \
        -initrd build/images/sotOs-root-image-x86_64-pc99 \
        -drive "file=build/images/sotfs.img,format=raw,if=none,id=sd0$extra" \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        </dev/null >/dev/null 2>&1 &
    local qpid=$!
    sleep 0.3
    python3 tools/blk-cache-probe.py "$sock" "$slog" "$BUDGET" \
        > "/tmp/sotos-blkdur-$tag.out" 2>&1
    kill $qpid 2>/dev/null; wait $qpid 2>/dev/null
    grep -a '^\[blkprobe\]' "/tmp/sotos-blkdur-$tag.out" | tail -1
}

kv() { sed -n "s/.*[[:space:]]$2=\([^ ]*\).*/\1/p" <<< "$1"; }

echo "=== durabilidad del disco · de que depende hoy ==="
echo "-- corrida 1/2 · configuracion real del arbol --"
DEF="$(run_one def "")"
[ -n "$DEF" ] || { echo "FAIL · el probe no devolvio nada (ver /tmp/sotos-blkdur-def.out)"; exit 1; }
echo "   $DEF"

echo "-- corrida 2/2 · cache=unsafe · piso sin durabilidad, para comparar --"
while ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; do sleep 1; done
UNS="$(run_one uns ",cache=unsafe")"
[ -n "$UNS" ] || { echo "FAIL · el probe no devolvio nada (ver /tmp/sotos-blkdur-uns.out)"; exit 1; }
echo "   $UNS"

d_early=$(kv "$DEF" writeback_early); d_late=$(kv "$DEF" writeback_late)
d_trans=$(kv "$DEF" transitions);     d_flush=$(kv "$DEF" flush_ops)
d_wrops=$(kv "$DEF" wr_ops);          d_us=$(kv "$DEF" us_per_write)
u_us=$(kv "$UNS" us_per_write);       u_wrops=$(kv "$UNS" wr_ops)

fail=0
ok(){ echo "PASS · $1"; }
no(){ echo "FAIL · $1"; fail=1; }

echo
# 1 · el invitado apaga el cache al negociar, y el campo es el vivo
if [ "$d_early" = "True" ] && [ "$d_late" = "False" ] && [ "${d_trans:-0}" -ge 1 ]; then
    ok "el invitado APAGA el write cache del host al negociar (True->False, $d_trans transicion(es))"
else
    no "el regimen de cache cambio · early=$d_early late=$d_late transiciones=$d_trans"
    echo "       Si late=True, el disco esta cacheando en el host y el WAL YA NO"
    echo "       sobrevive un corte de luz. Si no hubo transiciones, query-block"
    echo "       dejo de reportar el valor vivo y esta medicion no prueba nada."
fi

# 2 · la durabilidad no viene de flushes, porque no hay ninguno
if [ "${d_flush:-x}" = "0" ]; then
    ok "el invitado no manda ni un T_FLUSH (flush_operations=0) · vblk_flush() sigue siendo stub"
else
    no "flush_operations=$d_flush · alguien empezo a mandar flushes; revisar vblk_flush()"
fi

# 3 · se paga de verdad · el diferencial contra cache=unsafe
if [ "${d_wrops:-0}" -lt 20 ] || [ "${u_wrops:-0}" -lt 20 ]; then
    no "muestra insuficiente (def=$d_wrops writes, unsafe=$u_wrops) · el arranque no escribio"
else
    ratio=$(awk -v a="$d_us" -v b="$u_us" 'BEGIN{ if (b>0) printf "%.1f", a/b; else print "0" }')
    echo "   costo por escritura · real=${d_us}us  cache=unsafe=${u_us}us  ratio=${ratio}x"
    if awk -v r="$ratio" 'BEGIN{exit !(r>=3.0)}'; then
        ok "cada escritura paga un fsync del host (${ratio}x contra el piso sin durabilidad)"
    else
        no "el sobrecosto por escritura se fue (${ratio}x, se esperaba >=3x)"
        echo "       El campo puede seguir diciendo writeback=false y aun asi no"
        echo "       estarse pagando nada. Este es el chequeo que separa el JSON"
        echo "       de la durabilidad."
    fi
fi

echo
echo "=== $( [ $fail -eq 0 ] && echo 'BLK-DURABILITY: PASS' || echo 'BLK-DURABILITY: FAIL' ) ==="
echo "(seriales: /tmp/sotos-blkdur-{def,uns}.log · probes: /tmp/sotos-blkdur-{def,uns}.out)"
exit $fail
