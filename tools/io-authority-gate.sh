#!/usr/bin/env bash
# sotOs · ¿cuánta autoridad de I/O recibe cada proceso?  (§5a de docs/known-gaps.md)
#
# EL DEFECTO. root emitía UN cap de IOPort para 0x0000-0xFFFF y lo copiaba a
# orch, y orch copiaba ESE MISMO cap a cada hijo nativo, sin ninguna compuerta
# por binario. Dos cosas distintas estaban mal.
#
#   El alcance: 65536 puertos incluyen 0xCF8/0xCFC (todo el espacio de
#   configuración PCI, o sea cada BAR y cada bit de bus-master: reprogramar DMA
#   de las dos virtio-net y de la GPU), 0x604/0xB004 (ACPI PM1a_CNT: apagar la
#   máquina), 0x40-0x43 (el i8254 que root programa a 100 Hz y sobre el que
#   bloquea la bomba de egress de orch), más 0x60/0x64, 0x70/0x71, 0x92.
#
#   La herencia: una decisión amplia tomada una vez en un ancestro se volvía
#   autoridad ambiental de toda la descendencia. El grafo se ve acotado en sus
#   aristas superiores mientras cada nodo nuevo recibe otra vez el universo.
#   Medido: sotOs-sto lo recibía en cada spawn y no lee argv[2] jamás.
#
# POR QUÉ NO SE ARREGLA EN ORCH. Un cap de IOPort no se puede estrechar: seL4 no
# tiene derivación que achique su [first,last], y mint conserva el rango. La
# única fuente de uno más angosto es sot_X86_IOPortControl_Issue contra el cap
# IOPortControl, que vive sólo en root. Y los rangos tienen que ser DISJUNTOS:
# decodeX86PortControlInvocation llama a isIOPortRangeFree() y devuelve
# sot_RevokeFirst si algún puerto del pedido ya está emitido -- medido: emitir
# 0x3F8 con el rango completo vivo falló con err=9.
#
# QUÉ AFIRMA
#   EMITE     · root emite los doce rangos que orch maneja (H1 de
#               docs/hardening.md; antes eran cinco fragmentos que sumaban
#               0x0000-0xFFFF). Sin esto no hay nada angosto que repartir.
#   ORCH      · ningun cap de orch alcanza 0x00, 0x20, 0x64, 0x70, 0x92, 0xA0
#               (DMA, PICs, 8042, CMOS/NMI, reset rapido) ni 0x2F0 0x2F5, la
#               UART del testimonio, que es solo de procd: autotest de orch.
#   DOS       · LA ASERCIÓN CUANTITATIVA · sotOs-shell recibe exactamente 2
#               puertos. Un número, a propósito: "el shell sigue andando" es
#               compatible con darle 65536, que es como el permiso viejo
#               sobrevivió tanto. Una regresión sale acá como ports=65536.
#   CERO      · todo binario que no sea el shell recibe 0.
#   DENIEGA   · las sondas negativas del propio shell son rechazadas TODAS,
#               incluida 0x3FD con el cap de datos: ésa es la diferencia entre
#               dos puertos y el intervalo 0x3F8-0x3FD que los contiene.
#   FUNCIONA  · los dos puertos que sí tiene sirven · la consola de operador
#               responde, lo que requiere leer 0x3FD y después 0x3F8.
#
# Las sondas negativas son seguras: ensurePortOperationAllowed rechaza ANTES de
# invokeX86PortIn, así que un acceso fuera de rango no toca el bus.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/io-authority}"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[io-auth] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[io-auth] missing $t · run 'just build'"; exit 2; }; done

rm -rf "$OUT"; mkdir -p "$OUT"
L="$OUT/boot.log"
IN="$OUT/serial.in"
rm -f "$IN"; mkfifo "$IN"; : > "$L"

timeout 300 qemu-system-x86_64 -m 4096 -display none -vga none \
  -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  -chardev "socket,id=ctl0,path=$OUT/control.sock,server=on,wait=off" \
  -device isa-serial,chardev=ctl0,iobase=0x2e8,irq=3 \
  < "$IN" > "$L" 2>&1 &
Q=$!
exec 3>"$IN"

# Esperar un marcador TARDÍO antes de escribir: un byte mandado al abrir el FIFO
# se pierde antes de que el invitado tenga el serial arriba, y ahí el
# idle-poweroff se dispara solo y la corrida no mide nada.
for i in $(seq 1 240); do
    LC_ALL=C grep -qa 'N2 inbound LISTEN' "$L" 2>/dev/null && break
    kill -0 "$Q" 2>/dev/null || break
    sleep 1
done
# Un '\n' para DESPERTAR el bucle de idle antes de que se agote su presupuesto · ya NO es un byte de
# sacrificio: desde que el bucle devuelve al canal el byte con que detecta actividad
# (sotshell_console_ungetchar), este '\n' LLEGA, y llega al login del operador como un envio vacio que
# gasta uno de los tres intentos.  Da igual para lo que mide este gate: las lineas 'IOPort ...' las
# imprime el self-test de autoridad al arrancar, no la consola, asi que la espera de 'operator console'
# de abajo es solo para dejar asentar la corrida.
printf '\n' >&3
for i in $(seq 1 240); do
    LC_ALL=C grep -qa 'operator console' "$L" 2>/dev/null && break
    kill -0 "$Q" 2>/dev/null || break
    sleep 1
done
sleep 2
exec 3>&- 2>/dev/null
kill "$Q" 2>/dev/null; wait "$Q" 2>/dev/null

g() { LC_ALL=C grep -ac "$1" "$L" 2>/dev/null; }

fail=0

# H1 (docs/hardening.md) · root ya no emite cinco fragmentos que suman el espacio
# entero: emite solo los rangos que orch maneja, uno por cap.
RANGES=0
for r in pit com4 com2 uart-data uart-mid uart-lsr uart-msr fw_cfg pm-q35 pci-cfg pm-piix pci-io; do
    [ "$(g "IOPort $r ")" -gt 0 ] && RANGES=$((RANGES+1)); done
if [ "$RANGES" -lt 12 ]; then
    echo "INCONCLUSIVE · root emitió $RANGES de 12 rangos · sin ellos no hay"
    echo "               nada angosto que repartir y el resto no significa nada."
    LC_ALL=C grep -ao "IOPort [a-z_-]*[^|]\{0,50\}" "$L" | head -13 | sed 's/^/               /'
    exit 2; fi
if [ "$(g 'IOPort lo ')" -gt 0 ] || [ "$(g 'IOPort hi ')" -gt 0 ]; then
    echo "FAIL · EMITE · volvieron los fragmentos lo/hi: orch tiene el espacio entero otra vez"
    fail=1; fi
echo "  EMITE    · los 12 rangos de orch, ninguno de los fragmentos viejos"

OSELF=$(LC_ALL=C grep -ao "io-authority selftest · forbidden ports[^|]\{0,40\}" "$L" | head -1)
ODEN=$(printf '%s' "$OSELF" | grep -o 'denied=[0-9]*' | cut -d= -f2)
OALW=$(printf '%s' "$OSELF" | grep -o 'allowed=[0-9]*' | cut -d= -f2)
if [ -z "${ODEN:-}" ]; then
    echo "INCONCLUSIVE · orch no corrió su autotest de puertos prohibidos."
    exit 2; fi
if [ "${OALW:-1}" -eq 0 ] && [ "$ODEN" -ge 8 ]; then
    echo "  ORCH     · $ODEN/$ODEN accesos a 0x00 0x20 0x64 0x70 0x92 0xA0 0x2F0 0x2F5 rechazados con cada cap de orch"
else
    echo "FAIL · ORCH · orch alcanza puertos que no maneja ($OALW permitidos):"
    LC_ALL=C grep -ao "io-authority LEAK · port[^|]\{0,30\}" "$L" | head -4 | sed 's/^/       /'
    fail=1
fi

# Decision 5 del ADR 0013 · la UART del testimonio la recibe procd, y exactamente esos ocho puertos.
if LC_ALL=C grep -qaE 'IOPort testigo · 0x02F0-0x02F7 · procd slot=[1-9]' "$L"; then
    echo "  TESTIGO  · procd recibe 0x2F0-0x2F7"
else
    echo "FAIL · TESTIGO · procd no recibió su UART"; fail=1; fi

SHELL_PORTS=$(LC_ALL=C grep -ao "spawn_native(sotOs-shell): io-authority ports=[0-9]*" "$L" \
              | head -1 | grep -o '[0-9]*$')
if [ -z "${SHELL_PORTS:-}" ]; then
    echo "INCONCLUSIVE · el arranque no reportó la autoridad de I/O del shell."
    echo "               El build no lleva el invariante cuantitativo."
    exit 2; fi
if [ "$SHELL_PORTS" -eq 2 ]; then
    echo "  DOS      · sotOs-shell recibe exactamente 2 puertos"
else
    echo "FAIL · DOS · sotOs-shell recibe $SHELL_PORTS puertos, no 2."
    [ "$SHELL_PORTS" -ge 1000 ] && echo "       Eso es el rango completo de vuelta."
    fail=1
fi

# El gate arranca CON la UART de control (COM4, 0x2E8): asi mgmtd existe y se cuenta lo suyo aparte.  Cualquier OTRO binario con puertos falla.
OTHERS_BAD=$(LC_ALL=C grep -ao "spawn_native(sotOs-[a-z]*): io-authority ports=[0-9]*" "$L" \
             | grep -v "sotOs-shell" | grep -v "sotOs-mgmtd" | grep -v "ports=0" | head -3)
if [ -z "$OTHERS_BAD" ]; then
    echo "  CERO     · ningún otro binario nativo recibe puertos"
else
    echo "FAIL · CERO · un binario que no es el shell recibió autoridad de I/O:"
    printf '%s\n' "$OTHERS_BAD" | sed 's/^/       /'
    fail=1
fi

MGMT_PORTS=$(LC_ALL=C grep -ao "spawn_native(sotOs-mgmtd): io-authority ports=[0-9]*" "$L" | head -1 | grep -o '[0-9]*$')
if [ -z "${MGMT_PORTS:-}" ]; then
    echo "INCONCLUSIVE · mgmtd no se lanzó con la UART de control presente: no hay nada que contar."
    exit 2
elif [ "$MGMT_PORTS" -eq 8 ]; then
    echo "  OCHO     · sotOs-mgmtd recibe exactamente 8 puertos (0x2E8-0x2EF, su UART) y ninguno más"
else
    echo "FAIL · OCHO · sotOs-mgmtd recibe $MGMT_PORTS puertos, no 8."
    fail=1
fi
MG_AUTH=$(LC_ALL=C grep -ao "mgmtd\] arriba[^|]\{0,120\}autoridad: [0-9]*/[0-9]* puertos ajenos negados" "$L" | head -1)
MG_DEN=$(printf '%s' "$MG_AUTH" | grep -o 'autoridad: [0-9]*/[0-9]*' | grep -o '[0-9]*' | sed -n 1p)
MG_ALL=$(printf '%s' "$MG_AUTH" | grep -o 'autoridad: [0-9]*/[0-9]*' | grep -o '[0-9]*' | sed -n 2p)
if [ -n "${MG_DEN:-}" ] && [ "$MG_DEN" = "$MG_ALL" ] && [ "$MG_ALL" -ge 8 ]; then
    echo "  MGMTD    · $MG_DEN/$MG_ALL sondas de lectura fuera de 0x2E8-0x2EF negadas por el kernel (0x2E7 0x2F0 0x2F8 0x3F8 0x3FD 0x3E8 0xCF8 0xCFC ...)"
else
    echo "FAIL · MGMTD · mgmtd no reportó que el kernel le niega los puertos ajenos (${MG_AUTH:-sin línea})"
    fail=1
fi

# el del SHELL: orch imprime tambien un «io-authority selftest» (el de H1), antes
SELF=$(LC_ALL=C grep -ao "\[sotshell\] io-authority selftest[^|]\{0,50\}" "$L" | head -1)
DEN=$(printf '%s' "$SELF" | grep -o 'denied=[0-9]*' | cut -d= -f2)
ALW=$(printf '%s' "$SELF" | grep -o 'allowed=[0-9]*' | cut -d= -f2)
if [ -z "${DEN:-}" ]; then
    echo "INCONCLUSIVE · el shell no corrió su autotest de autoridad."
    echo "               Sin él no hay prueba de que el grant sean dos puertos"
    echo "               y no el intervalo que los contiene."
    # La causa casi siempre es el presupuesto, no el producto. Este gate está
    # dimensionado para la batería LEAN; con `just build-full` el arranque
    # tarda mucho más y QEMU se corta antes de que el shell llegue a su
    # autotest. Costó una corrida entera diagnosticarlo, así que lo dice.
    if LC_ALL=C grep -qa "operator console" "$L" 2>/dev/null; then
        echo "               La consola SÍ arrancó, así que el arranque iba bien y se"
        echo "               quedó sin tiempo: si el árbol está en 'just build-full',"
        echo "               volvé a 'just build-lean' y repetí."
        LC_ALL=C grep -a "terminating on signal" "$L" | tail -1 | sed 's/^/               /'
    fi
    exit 2; fi
if [ "${ALW:-1}" -eq 0 ] && [ "$DEN" -ge 6 ]; then
    echo "  DENIEGA  · $DEN/$DEN sondas negativas rechazadas (0x3F9 0x3FB 0x3FD 0x3F8-cruzado 0x2F8 0xCF8)"
else
    echo "FAIL · DENIEGA · $ALW sonda(s) que debían fallar fueron PERMITIDAS:"
    LC_ALL=C grep -ao "io-authority LEAK[^|]\{0,45\}" "$L" | head -4 | sed 's/^/       /'
    echo "       Una sola alcanza: si 0x3FD pasa con el cap de datos, el grant"
    echo "       es el intervalo de seis puertos y no los dos que se declaran."
    fail=1
fi

if [ "$(g 'operator console')" -gt 0 ]; then
    echo "  FUNCIONA · la consola respondió · leer 0x3FD y 0x3F8 sigue andando"
else
    echo "FAIL · FUNCIONA · la consola no respondió al despertarla."
    echo "       Los dos puertos que quedaron no alcanzan para lo que el shell"
    echo "       hacía antes, así que esto es un estrechamiento de más."
    fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · cada proceso recibe sólo los rangos que su tipo necesita"; exit 0; }
exit 1
