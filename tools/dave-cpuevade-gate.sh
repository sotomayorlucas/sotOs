#!/usr/bin/env bash
# daVE · lo que una muestra evasiva le pregunta a la CPU.  cpuevade.exe (mingw-w64, sin CRT) mira el bit de hipervisor de CPUID, el nombre
# del hipervisor y los tiempos de RDTSC y de RDTSC;CPUID;RDTSC.  El MISMO binario, dos arranques del MISMO sotKernel bajo QEMU/KVM:
#
#   normal                      -> BARE METAL  (CPUID faulting + reloj virtual: el kernel oculta el hipervisor)
#   -append "cpuid_raw=1 vtsc_raw=1"  -> VM DETECTED (lo que la CPU dice de verdad: sin esto el gate no probaria nada)
#
# Necesita KVM (CPUID faulting es de KVM): sin /dev/kvm sale SKIP.  Usage: tools/dave-cpuevade-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm: CPUID faulting no se puede probar"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[cpuevade-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[cpuevade-gate] falta $t · corre 'just build'"; exit 2; }; done

run() {  # append-string -> serial log path in $LOG
    local append=$1 FIFO=/tmp/sotos-cpuevade.in
    LOG=/tmp/sotos-cpuevade-$2.log
    rm -f "$LOG" "$FIFO"; mkfifo "$FIFO"; : > "$LOG"
    timeout 400 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host ${append:+-append "$append"} \
      -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
      -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
      -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < "$FIFO" > "$LOG" 2>&1 &
    local q=$!
    exec 3> "$FIFO"
    for i in $(seq 1 380); do LC_ALL=C grep -aqE 'daVE/cpuevade: (BARE METAL|VM DETECTED)' "$LOG" && break; sleep 1; done
    sleep 1; kill $q 2>/dev/null; wait $q 2>/dev/null || true
    exec 3>&-; rm -f "$FIFO"
}
fail=0
ok() { echo "PASS · $1"; }
no() { echo "FAIL · $1"; fail=1; }

echo "── arranque normal ──"
run "" normal
grep -a "daVE/cpuevade:" "$LOG" | tr -d '\r' | sed 's/^/    /'
grep -aq "cpu profile · slot .* · no hypervisor" "$LOG" && ok "la caja NT recibio el perfil 'sin hipervisor'" || no "la caja NT no recibio el perfil 'sin hipervisor'"
grep -aq "daVE/cpuevade: BARE METAL" "$LOG" && ok "la muestra evasiva dice BARE METAL (el kernel oculta el hipervisor y el reloj)" || no "la muestra evasiva ve una VM"
# El MODELO, no solo el bit · el procesador que ve CPUID tiene que ser el que declara la persona de esta caja (dave/deception/hw_persona.h,
# DHW_CPU_VERSION), el mismo que su tabla SMBIOS.  Sin esto la muestra veia el procesador del ANFITRION, que contradice a la tabla.
grep -aq 'CPUID brand string = "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz"' "$LOG" \
    && ok "...y el procesador que ve es el de la persona (i7-9700K), el mismo que dice la tabla SMBIOS" \
    || no "el procesador que ve CPUID no es el de la persona: $(LC_ALL=C grep -ao 'CPUID brand string = .*' "$LOG" | head -1 | tr -d '\r')"

echo "── arranque con cpuid_raw=1 vtsc_raw=1 (sin ocultar) ──"
run "cpuid_raw=1 vtsc_raw=1" raw
grep -a "daVE/cpuevade:" "$LOG" | tr -d '\r' | sed 's/^/    /'
grep -aq "daVE/cpuevade: VM DETECTED" "$LOG" && ok "sin el ocultamiento la MISMA muestra dice VM DETECTED (el gate tiene dientes)" || no "sin ocultar tambien dice BARE METAL: el gate no prueba nada"
# `cpuid_raw=1` apaga el CPUID faulting entero, asi que tampoco queda el modelo: la marca vuelve a ser la del anfitrion.  Que
# cambie es la prueba de que lo de arriba sale del perfil y no del hardware.
grep -aq 'CPUID brand string = "Intel(R) Core(TM) i7-9700K' "$LOG" \
    && no "sin ocultar tambien aparece el procesador de la persona: la marca no sale del perfil" \
    || ok "...y el procesador vuelve a ser el del anfitrion: la marca sale del perfil, no del hardware"

rm -f /tmp/sotos-cpuevade-*.log
exit $fail
