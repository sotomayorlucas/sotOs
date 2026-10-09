#!/usr/bin/env bash
# daVE · los valores de registro de la identidad de hardware.  hwident.exe (mingw-w64, sin CRT) lee el firmware
# (HKLM\HARDWARE\DESCRIPTION\System y la tabla 'RSMB'), el disco y la PLACA DE RED (Control\Class\{4d36e972-…} y
# NetworkCards) bajo las tres politicas, en un solo arranque:
#
#   sin politica  -> la VERDAD ("QEMU": es lo que la caja tiene sembrado)
#   LIMPIA        -> lo que dice una maquina comun ("ALASKA - 1072009", "AT/AT COMPATIBLE"), sin tocar el largo del dato
#   HONEY         -> la verdad otra vez (un analista real tiene artefactos de VM)
#
# Sin /dev/kvm sale SKIP.  Usage: tools/dave-hwident-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[hwident-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[hwident-gate] falta $t · corre 'just build'"; exit 2; }; done
LOG=/tmp/sotos-hwident.log; FIFO=/tmp/sotos-hwident.in
rm -f "$LOG" "$FIFO"; mkfifo "$FIFO"; : > "$LOG"
timeout 500 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < "$FIFO" > "$LOG" 2>&1 &
Q=$!; exec 3> "$FIFO"
for i in $(seq 1 460); do [ "$(LC_ALL=C grep -ac 'daVE/hwident: MEM' "$LOG")" -ge 3 ] && break; sleep 1; done
sleep 1
sleep 1; kill $Q 2>/dev/null; wait $Q 2>/dev/null || true; exec 3>&-; rm -f "$FIFO"
T=$(LC_ALL=C grep -a 'daVE/hwident:' "$LOG" | tr -d '\r')
echo "$T" | sed 's/^/    /'
fail=0; ok() { echo "PASS · $1"; }; no() { echo "FAIL · $1"; fail=1; }
# una linea por politica y por dato, en el orden en que corren: sin politica, LIMPIA, HONEY
nth() { echo "$T" | grep -a "$1" | sed -n "$2p"; }
for d in System.BiosVersion System.Identifier Disk.Identifier NIC.DriverDesc NIC.ComponentId NIC.MAC Card.Description RSMB; do
    [ "$(echo "$T" | grep -ac "$d")" -ge 3 ] || no "$d no aparece en las tres corridas"
done
nth System.Identifier 1 | grep -aq 'QEMU'            && ok "sin politica: la maquina dice la VERDAD (QEMU)"                  || no "sin politica la maquina no dice QEMU"
nth System.Identifier 2 | grep -aq 'AT/AT COMPATIBLE' && ok "politica LIMPIA: la maquina es un PC comun"                      || no "la limpia no reescribio el identificador de la maquina"
nth System.BiosVersion 2 | grep -aq 'ALASKA - 1072009' && ok "politica LIMPIA: el BIOS es uno comun"                          || no "la limpia no reescribio la version del BIOS"
nth System.Identifier 3 | grep -aq 'QEMU'            && ok "politica HONEY: la verdad (un analista real la tiene)"            || no "la honey tambien lo oculta"
nth Disk.Identifier 1 | grep -aq 'QEMU'              && ok "sin politica: el disco dice la VERDAD (un disco de QEMU)"         || no "sin politica el disco no dice QEMU"
nth Disk.Identifier 2 | grep -aq 'Samsung SSD'       && ok "politica LIMPIA: el disco es un SSD comun"                        || no "la limpia no reescribio el identificador del disco"
nth Disk.Identifier 3 | grep -aq 'QEMU'              && ok "politica HONEY: el disco virtual se ve"                           || no "la honey oculta el disco virtual"
nth NIC.DriverDesc 1 | grep -aq 'Red Hat VirtIO'     && ok "sin politica: la placa de red dice la VERDAD (virtio)"              || no "sin politica la placa no dice virtio"
nth NIC.DriverDesc 2 | grep -aq 'I219-V'             && ok "politica LIMPIA: la placa es la integrada de la placa madre"        || no "la limpia no reescribio la descripcion de la placa"
nth NIC.DriverDesc 3 | grep -aq 'Red Hat VirtIO'     && ok "politica HONEY: la placa virtual se ve"                             || no "la honey oculta la placa virtual"
nth NIC.ComponentId 1 | grep -aq 'VEN_1AF4'          && ok "sin politica: el ID de dispositivo PCI es el de virtio"             || no "sin politica el ID PCI no es el de virtio"
nth NIC.ComponentId 2 | grep -aq 'VEN_8086&DEV_15BC' && ok "politica LIMPIA: el ID PCI es el de LA MISMA placa que nombra"      || no "la limpia no reescribio el ID PCI, o no con el par de la I219-V"
nth NIC.MAC 1 | grep -aq '525400'                    && ok "sin politica: la MAC lleva el OUI de QEMU (52:54:00)"               || no "sin politica la MAC no es la de QEMU"
nth NIC.MAC 2 | grep -aq '7A5C14'                    && ok "politica LIMPIA: la MAC es la de administracion local de la persona" || no "la limpia no reescribio la MAC con la de la persona"
nth NIC.MAC 3 | grep -aq '525400'                    && ok "politica HONEY: la MAC de QEMU se ve"                              || no "la honey oculta la MAC de QEMU"
nth Card.Description 2 | grep -aq 'I219-V'           && ok "politica LIMPIA: el inventario NetworkCards cuenta lo mismo"        || no "NetworkCards y Control\\Class no coinciden bajo la limpia"
nth RSMB 1 | grep -aq 'ASUS System Product Name'     && ok "la tabla SMBIOS ('RSMB') describe una maquina comun, no una VM"   || no "la tabla SMBIOS no llego o no es la esperada"
[ "$(echo "$T" | grep -a RSMB | sort -u | wc -l)" -eq 1 ] && ok "...y es la MISMA bajo las tres politicas (es el firmware de la caja, no una mentira por politica)" || no "la tabla SMBIOS cambia segun la politica"
echo "$T" | grep -a RSMB | grep -aqi 'qemu\|bochs\|vmware\|virtualbox' && no "la tabla SMBIOS nombra un hipervisor" || ok "la tabla SMBIOS no nombra ningun hipervisor"
{ nth System.BiosVersion 2; nth System.Identifier 2; nth Disk.Identifier 2
  nth NIC.DriverDesc 2; nth NIC.ComponentId 2; nth NIC.MAC 2; nth Card.Description 2
} | grep -aqi 'qemu\|virtio\|red hat\|1af4\|525400' && no "la politica LIMPIA deja ver la VM en alguna parte" || ok "la limpia no deja ver la VM en ningun valor"
# CUANTOS PROCESADORES · por las cinco puertas (SystemBasicInformation y su mascara, PEB, KUSER_SHARED_DATA, afinidad del hilo,
# NUMBER_OF_PROCESSORS) tiene que salir UN numero: la verdad 1, la limpia el de la persona Windows (8), la honey 1.  La limpia
# reescribia solo la primera puerta.
[ "$(echo "$T" | grep -ac 'CPU sbi=')" -ge 3 ] || no "la linea de CPU no aparece en las tres corridas"
for k in 1 2 3; do nth 'CPU sbi=' $k | grep -aq 'coherente$' || no "corrida $k: los procesadores no coinciden entre puertas · $(nth 'CPU sbi=' $k)"; done
wcpu="$(sed -n 's/^ncpu *= *\([0-9]*\).*/\1/p' $(grep -l '^os *= *"windows"' persona/*.toml | head -1) 2>/dev/null)"
nth 'CPU sbi=' 1 | grep -aq 'sbi=1 .* coherente$'          && ok "sin politica: 1 procesador por las cinco puertas (la VERDAD)"            || no "sin politica no dice 1 por todas las puertas"
nth 'CPU sbi=' 2 | grep -aq "sbi=${wcpu:-8} .* coherente\$" && ok "politica LIMPIA: ${wcpu:-8} procesadores (la persona Windows) por las cinco puertas" || no "la limpia no dice ${wcpu:-8} por todas las puertas"
nth 'CPU sbi=' 3 | grep -aq 'sbi=1 .* coherente$'          && ok "politica HONEY: 1 procesador por las cinco puertas (la VM de un analista)" || no "la honey no dice 1 por todas las puertas"
# CUANTA MEMORIA · SystemBasicInformation, KUSER_SHARED_DATA y SystemPerformanceInformation (lo que arma GlobalMemoryStatusEx) decian 0.
# La verdad es la RAM de la maquina (la que mide orch), la limpia la de la persona Windows, la honey la verdad.
[ "$(echo "$T" | grep -ac 'MEM pages=')" -ge 3 ] || no "la linea de memoria no aparece en las tres corridas"
for k in 1 2 3; do nth 'MEM pages=' $k | grep -aq 'coherente$' || no "corrida $k: la memoria no coincide entre puertas · $(nth 'MEM pages=' $k)"; done
wram="$(sed -n 's/^ram_bytes *= *\([0-9]*\).*/\1/p' $(grep -l '^os *= *"windows"' persona/*.toml | head -1) 2>/dev/null)"
p1="$(nth 'MEM pages=' 1 | sed -n 's/.*MEM pages=\([0-9]*\).*/\1/p')"; p2="$(nth 'MEM pages=' 2 | sed -n 's/.*MEM pages=\([0-9]*\).*/\1/p')"
p3="$(nth 'MEM pages=' 3 | sed -n 's/.*MEM pages=\([0-9]*\).*/\1/p')"
# la VERDAD es lo que orch mide al arrancar (la misma que /proc/meminfo de lucAs), no un umbral: se compara con su propia linea
omib="$(LC_ALL=C grep -ao 'RAM delegada por [^·]*· [0-9]* MiB' "$LOG" | head -1 | grep -o '[0-9]* MiB' | grep -o '[0-9]*')"
[ "${p1:-0}" -gt 0 ] && [ "$((p1 / 256))" -eq "${omib:--1}" ] && ok "sin politica: $((p1 / 256)) MiB, la RAM que orch mide (${omib} MiB), por las tres puertas y los modulos de SMBIOS" || no "sin politica la RAM es ${p1:-0} paginas y orch mide ${omib:-?} MiB"
[ -n "$wram" ] && [ "${p2:-0}" -eq "$((wram / 4096))" ] && ok "politica LIMPIA: $((p2 / 256)) MiB (la persona Windows) por las tres puertas y los modulos de SMBIOS" || no "la limpia no presenta la RAM de la persona (${p2:-0} paginas, persona ${wram:-?} bytes)"
[ "${p3:-0}" -eq "${p1:-x}" ] && ok "politica HONEY: la RAM de la maquina, como la verdad" || no "la honey presenta otra RAM (${p3:-0} vs ${p1:-0})"
rm -f "$LOG"; exit $fail
