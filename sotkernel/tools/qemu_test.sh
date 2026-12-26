#!/usr/bin/env bash
# Boots the kernel image under QEMU and checks what it printed AND how it exited.
#   * the correct kernel must print every expected line and exit 33 (isa-debug-exit 0x10);
#   * two deliberately broken kernels must DIE with exit 35 and the right diagnosis:
#       -DSELFTEST_PANIC    boot_alloc() after boot_handoff()  -> "kassert failed: !ba_frozen"
#       -DSELFTEST_WX_BUG   .text mapped writable+executable   -> the W^X audit must trip
# Runs under TCG by default; QEMU_KVM=1 also runs the correct kernel under KVM with -cpu host.
set -uo pipefail
cd "$(dirname "$0")"
fail=0
boot() {  # elf [extra qemu args]
    local elf=$1; shift
    timeout 30 qemu-system-x86_64 -kernel "$elf" -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 "$@" 2>&1
}
expect() {  # desc rc-wanted output pattern...
    local desc=$1 want=$2 out=$3; shift 3
    if [ "$RC" != "$want" ]; then
        if cut_short "$out"; then not_judged "$desc" "$out"; return; fi		# H-038
        echo "FAIL · $desc: exit $RC, wanted $want"; fail=1
        echo "$out" | grep -aE "PANIC|kassert" | head -3 | sed 's/^/       /'      # a failure that does not repeat leaves at least its reason
        return
    fi
    for pat in "$@"; do
        if ! echo "$out" | grep -qE -- "$pat"; then
            if cut_short "$out"; then not_judged "$desc" "$out"; return; fi	# H-038
            echo "FAIL · $desc: missing /$pat/"; fail=1; return
        fi
    done
    echo "OK   · $desc"
}
# H-036 · A stage that judges a TIME is judged only on a host that was doing nothing else.  What the VM module hides is what an exit costs
# while the core runs as it did when the module took its minimums; with other work on the host the core steps its clock, shares itself
# with a busy sibling, or the thread moves to a slower one, and the same exit costs more ticks than were subtracted (measured: a traced
# instruction costs a guest process 1427..2577 ticks on a quiet host and 3209..10668 with seven CPUs' worth of someone else's work).
# That is the module's limit (invariant 2, H-036 b), not a fault of the change under test.  So a timed boot is bracketed, fb_mark before
# and fb_since after, and FOREIGN is the work the host did meanwhile that was not this script's own, in tenths of a CPU: the host's
# busy time from /proc/stat less the CPU time of this shell's children (the QEMU just run).  `timed` then says OK when the figure is
# within its line whatever the host did; FAIL when it is over the line on a quiet host; and SKIP, which is not an OK, when it is over
# the line and the host was busy.  A figure that is missing, or wrong in a way no load explains, is a FAIL always.
FOREIGN_MAX=${SOTK_FOREIGN_MAX:-10}; FOREIGN=0
fb_read() {
    local u n s i w q sq st
    read -r _ u n s i w q sq st _ < /proc/stat
    times > /tmp/sotk-times.$$                                     # in THIS shell: a subshell has no children of its own to report
    FB_B1=$((u + n + s + q + sq + st)); FB_A1=$((FB_B1 + i + w))
    FB_C1=$(awk 'NR == 2 { gsub(",", "."); split($1, a, /[ms]/); split($2, b, /[ms]/); printf "%d", (a[1] * 60 + a[2] + b[1] * 60 + b[2]) * 100 }' /tmp/sotk-times.$$)
}
fb_mark() { fb_read; FB_B=$FB_B1; FB_A=$FB_A1; FB_C=$FB_C1; }
fb_since() {  # sets FOREIGN
    fb_read
    FOREIGN=$(( ((FB_B1 - FB_B) - (FB_C1 - FB_C)) * 10 * $(nproc) / (FB_A1 - FB_A + 1) ))
    [ "$FOREIGN" -lt 0 ] && FOREIGN=0
    return 0
}
tenths() { echo "$(($1 / 10)).$(($1 % 10))"; }
timed() {  # within-its-line(1/0) a-load-could-explain-it(1/0) ok-text fail-text [serial]
    if [ "$1" = 1 ]; then
        echo "OK   · $3"
    elif [ "$2" = 1 ] && [ "$FOREIGN" -gt "$FOREIGN_MAX" ]; then
        echo "SKIP · $4: NOT JUDGED, the host did $(tenths "$FOREIGN") CPUs' worth of other work during this boot (a time is judged up to $(tenths "$FOREIGN_MAX"))"
    elif [ -n "${5:-}" ] && cut_short "$5"; then		# H-038: no figure, because the boot did not get as far as giving one
        not_judged "$4" "$5"
    else
        echo "FAIL · $4"; fail=1
    fi
}
# H-038 · A guest boot that ran out of its time is judged only on a host that was doing nothing else.  A Linux guest takes 3.2 to 4.2
# seconds to get to its end with five to eight CPUs' worth of other work on the host, and the root task of a test kernel is given five;
# with sixteen to seventeen CPUs' worth it takes 4.0 to 7.3, and 14 boots of 20 were past the five (measured, 60 boots; a host doing
# nothing else was not to be had).  A boot that the kernel's five seconds, or QEMU's own timeout, cut short says nothing of the change
# under test when the host was that busy.  So a guest boot goes through gb, which brackets it as a timed one is and, when the boot
# ran out of its time with more than FOREIGN_MAX of other work on the host, adds one line to the serial it leaves.  What is then
# judged on that serial says SKIP, which is not an OK, where it would have said FAIL.  On a quiet host the line is not added, and a
# boot that ran out of its time is a FAIL as before (SOTK_FOREIGN_MAX=9999 makes any host count as quiet).  What the boot did show
# is judged as ever: a line that is there is there, and a panic in the guest's log is a FAIL either way.
CUT_MARK="qemu_test: this boot ran out of its time on a busy host"
gb() {  # var command...: the boot; leaves its serial in $var, its exit code in $GRC, the host's other work in $GFOREIGN ($RC and $FOREIGN stay the caller's)
    local __var=$1 __o __keep=$FOREIGN; shift
    fb_mark; __o=$("$@"); GRC=$?; fb_since
    GFOREIGN=$FOREIGN; FOREIGN=$__keep
    if { [ "$GRC" = 124 ] || echo "$__o" | grep -qa "root: still running after 5 s"; } && [ "$GFOREIGN" -gt "$FOREIGN_MAX" ]; then
        __o="$__o"$'\n'"$CUT_MARK: $(tenths "$GFOREIGN") CPUs' worth of other work"
    fi
    printf -v "$__var" '%s' "$__o"
}
cut_short() { echo "$1" | grep -qaF "$CUT_MARK"; }  # serial
not_judged() {  # desc serial
    echo "SKIP · $1: NOT JUDGED, the guest did not get to its end in its time and the host did $(echo "$2" | grep -aF "$CUT_MARK" | sed 's/.*: //' | head -1) during this boot (such a boot is judged up to $(tenths "$FOREIGN_MAX"))"
}
fail_or_cut() {  # serial fail-text: what a boot did not show is a FAIL, unless that boot ran out of its time on a busy host
    if cut_short "$1"; then not_judged "$2" "$1"; else echo "FAIL · $2"; fail=1; fi
}
bash build_kernel.sh /tmp/sotk-good.elf >/dev/null || { echo "FAIL · build"; exit 1; }
out=$(boot /tmp/sotk-good.elf -cpu max); RC=$?
expect "correct kernel boots, exits 33" 33 "$out" \
    "long mode|sotkernel F1" "memmap\[[0-9]\] .*RAM" "#BP and #UD delivered and returned" \
    "boot tables have [0-9]+ leaves, [1-9][0-9]* writable\+executable" \
    "kernel tables have [1-9][0-9]* leaves, 0 writable\+executable" "SMEP=1" "tsc: [0-9]+ Hz" \
    "hello from ring 3" "user: hello exited with 42" \
    "user fault: vec 14 err=5 .*cr2=ffff800008000000" "user fault: vec 13" "user fault: vec 14 err=7" "user fault: vec 14 err=15" \
    "user fault: vec 128 .*rip=800000000000" "three hostile syscall pointers -> exit code ffd6" \
    "5 hostile programs ended by the kernel, 3 hostile pointers refused, none survived" \
    "hello via portal!" "portal: registers preserved, isolation both ways, faults/forged frames/mret misuse contained" \
    "sched: preemption, yield, sleep/wake and strict priority order verified" \
    "ipc: rendezvous both ways, -EPIPE on a dead server, misuse refused, notifications, dead receivers skipped" \
    "ipc: call\+reply round trip" \
    "MITIGATION LEVEL 0 \(none\)" "MITIGATION LEVEL 2 \(RSB \+ IBPB\)" \
    "allocator frozen" "F1 boot ok"
for n in 1 4 8; do
    out=$(boot /tmp/sotk-good.elf -cpu max -smp $n); RC=$?
    expect "SMP: -smp $n, every CPU comes up" 33 "$out" "ACPI MADT lists $n CPU" "smp: $n of $n CPUs online" "F1 boot ok"
    if [ "$n" -gt 1 ]; then
        for c in $(seq 1 $((n - 1))); do echo "$out" | grep -q "cpu $c: online" || { echo "FAIL · -smp $n: cpu $c never printed"; fail=1; }
        done
    fi
done
if [ "${QEMU_KVM:-0}" = 1 ]; then
    out=$(boot /tmp/sotk-good.elf -enable-kvm -cpu host -smp 4); RC=$?
    expect "SMP under KVM (-smp 4, -cpu host)" 33 "$out" "smp: 4 of 4 CPUs online" "F1 boot ok"
fi
# EL ROOT TASK SE CONSTRUYE ACA, NO MAS ABAJO.  La etapa de KVM de abajo lo ARRANCA (-initrd /tmp/sotk-root.elf) y
# la construccion estaba despues: cada comprobacion de root bajo KVM medía el ELF que habia dejado una corrida
# ANTERIOR, y en un /tmp limpio no habia ninguno.  Se vio cuando una asercion nueva fallo contra un root viejo que
# todavia no la tenia, mientras otra de la misma funcion pasaba porque ese root si la traia.
bash build_root.sh /tmp/sotk-root.elf >/dev/null || { echo "FAIL · build root task"; fail=1; }
if [ "${QEMU_KVM:-0}" = 1 ]; then      # CPUID faulting is a KVM feature: ring 3 must see no hypervisor, on every CPU; the broken kernel must be caught
    out=$(boot /tmp/sotk-good.elf -enable-kvm -cpu host -smp 2); RC=$?
    expect "ring 3's CPUID shows no hypervisor under KVM (-smp 2)" 33 "$out" "cpuid: ring 3 no longer sees the hypervisor" "user: CPUID from ring 3 shows no hypervisor" "F1 boot ok"
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_CPUID_NOHIDE >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -enable-kvm -cpu host -smp 2); RC=$?
    expect "broken kernel (MUT_CPUID_NOHIDE) shows the hypervisor: caught" 35 "$out" "PANIC: kassert failed: rc == 77"
    out=$(boot /tmp/sotk-good.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    expect "the CPU profile is per thread: the machine as it is shows the hypervisor, the virtual profile does not (KVM)" 33 "$out" "CPUID hypervisor bit: the machine as it is 0x0000000000000001, a thread with the virtual profile 0x0000000000000000"
    # ...and the profile carries the MODEL, not just the hypervisor bit: a thread with a profile reports ITS processor and one
    # without a profile reports the host's.  "sotKernel Test CPU" cannot come from any hardware, so reading it proves where it
    # came from; the host's own brand is whatever this machine is, so what is checked is that the two DIFFER.
    expect "the CPU profile carries the processor MODEL: the thread with a profile reports its own, not the host's (KVM)" 33 "$out" \
        'cpuid: the thread with the test profile sees "sotKernel Test CPU @ 1.00GHz"'
    echo "$out" | grep -qE 'cpuid: this thread \(no profile\) sees "sotKernel Test CPU' \
        && { echo "FAIL · a thread WITHOUT a profile is given the profile's model anyway"; fail=1; } \
        || echo "OK   · a thread without a profile still sees the real processor"
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_CPUID_HOST_MODEL >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    # El mutante contesta con el modelo del ANFITRION, que depende de la maquina: lo que se comprueba es que YA NO aparece la
    # marca del perfil, no cual aparece en su lugar -- una asercion sobre «Intel» fallaria en un anfitrion AMD.
    if echo "$out" | grep -qE 'the thread with the test profile sees "sotKernel Test CPU'; then
        echo "FAIL · broken kernel (MUT_CPUID_HOST_MODEL) still answers with the profile's model: not caught"; fail=1
    elif [ "$RC" != 33 ]; then
        echo "FAIL · broken kernel (MUT_CPUID_HOST_MODEL): exit $RC, wanted 33"; fail=1
    else
        echo "OK   · broken kernel (MUT_CPUID_HOST_MODEL) ignores the profile and answers with the host's model: caught"
    fi
    # EL SONDEO DEL ENTORNO SE CUENTA · el hilo de prueba corre pares de RDTSC y RDTSC;CPUID;RDTSC en bucle, que es
    # lo que hace una muestra evasiva.  Antes no dejaba rastro.  Se exige que NINGUNA de las dos cuentas sea cero;
    # el valor exacto depende de cuantas veces entro el bucle, asi que lo que se fija es que haya rastro.
    # `0x0{16}` y no `0x0+$`: la linea del serial termina en CR, asi que un ancla de fin de linea nunca pega -- se
    # fija la forma EXACTA de un cero (sot_puthex imprime 16 digitos) en vez de un prefijo, que tambien pegaria
    # dentro de 0x...01.
    if echo "$out" | grep -qE 'el hilo de prueba pregunto por el hipervisor · cpuid=0x0{16} '; then
        echo "FAIL · el sondeo por CPUID no se cuenta (cpuid=0)"; fail=1
    elif echo "$out" | grep -qE 'pregunto por el hipervisor · cpuid=0x[0-9a-f]+ rdtsc=0x0{16}'; then
        echo "FAIL · el sondeo por RDTSC no se cuenta (rdtsc=0)"; fail=1
    elif ! echo "$out" | grep -q 'pregunto por el hipervisor'; then
        echo "FAIL · el root task no informo el conteo de sondeo"; fail=1
    else
        echo "OK   · el sondeo del entorno (RDTSC y CPUID) queda contado por hilo (KVM)"
    fi
    # UN HILO RECICLADO EMPIEZA SIN CUENTAS · el hilo de prueba de arriba murio con cuentas de sondeo distintas de cero y su posicion del pool es la primera libre:
    # el hilo siguiente la ocupa y, si el kernel no las reinicia, hereda un sondeo que no hizo.  (Bajo TCG las cuentas valen cero con razon, asi que esto solo
    # dice algo aca, con KVM.)
    out=$(boot /tmp/sotk-good.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    if echo "$out" | grep -qE 'un hilo RECICLADO empieza con la cuenta en cero · cpuid=0x0{16} rdtsc=0x0{16}'; then
        echo "OK   · un hilo que ocupa una posicion reciclada del pool empieza con las cuentas de sondeo en cero (KVM)"
    else
        echo "FAIL · un hilo reciclado HEREDA las cuentas de sondeo del anterior"; fail=1
    fi
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_PROBE_STALE >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    if echo "$out" | grep -qE 'un hilo RECICLADO empieza con la cuenta en cero · cpuid=0x0{16} rdtsc=0x0{16}'; then
        echo "FAIL · broken kernel (MUT_PROBE_STALE) deja las cuentas del hilo anterior en el nuevo: not caught"; fail=1
    elif echo "$out" | grep -q 'un hilo RECICLADO empieza con la cuenta en cero'; then
        echo "OK   · broken kernel (MUT_PROBE_STALE) hereda las cuentas de sondeo en un hilo reciclado: caught"
    else
        echo "FAIL · broken kernel (MUT_PROBE_STALE): la prueba no llego a imprimir"; fail=1
    fi
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_NO_PROBE_COUNT >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    if echo "$out" | grep -qE 'pregunto por el hipervisor · cpuid=0x0{16} rdtsc=0x0{16}'; then
        echo "OK   · broken kernel (MUT_NO_PROBE_COUNT) emulates in silence and counts nothing: caught"
    else
        echo "FAIL · broken kernel (MUT_NO_PROBE_COUNT) still counts the probing: not caught"; fail=1
    fi
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_CPUID_ALWAYS_HIDE >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 2); RC=$?
    expect "broken kernel (MUT_CPUID_ALWAYS_HIDE) hides the hypervisor from every thread: caught" 33 "$out" "the machine as it is 0x0000000000000000"
    # ---- K-004: an NMI is the machine's, whatever the processor was doing when it came.  QEMU's own monitor sends one (guest_nmi_test.sh)
    # while a root task that does nothing else waits: in ring 3 and nowhere else, or asleep, which leaves the processor in the kernel's idle
    # loop.  Either way the kernel stops and says where it was (docs/decisions/0010-nmi-policy.md).  Before, from ring 3, it ended the
    # thread that happened to be running and went on to report a good boot: that is the mutant.  Under a program that never leaves
    # ring 3 a timer tick still puts the processor in ring 0 for a moment; a try in which the NMI found it there is repeated.
    nmi_at() {  # kernel.elf ring: leaves in $out a run in which the NMI found the processor in that ring
        bash build_root.sh /tmp/sotk-root-nmi.elf -DROOT_WAIT_NMI=$2 >/dev/null || fail=1
        for _ in 1 2 3; do
            out=$(bash guest_nmi_test.sh "$1" /tmp/sotk-root-nmi.elf "root: waiting for an NMI")
            echo "$out" | grep -qaE "exception 2 \(NMI\) in ring $2|user fault: vec 2" && return 0
        done
        return 1
    }
    nmi_stopped() {  # ring: the run in $out ended in the kernel's stop for an NMI in that ring, and in nothing else
        echo "$out" | grep -qa "PANIC: exception 2 (NMI) in ring $1" && echo "$out" | grep -qa "guest_nmi_test: qemu exit 35" &&
            ! echo "$out" | grep -qa "user fault: vec 2" && ! echo "$out" | grep -qa "root: exited" && ! echo "$out" | grep -qa "F1 boot ok"
    }
    if nmi_at /tmp/sotk-good.elf 3 && nmi_stopped 3; then
        echo "OK   · an NMI while a ring-3 program runs stops the kernel, which says where it was; the thread that was running is not ended for it"
    else
        echo "FAIL · an NMI while a ring-3 program runs did not stop the kernel with its diagnostic"; fail=1
        echo "$out" | grep -aE "PANIC|user fault: vec 2|guest_nmi_test" | head -3 | sed 's/^/       /'
    fi
    if nmi_at /tmp/sotk-good.elf 0 && nmi_stopped 0; then
        echo "OK   · an NMI while the processor idles in ring 0 stops the kernel the same way"
    else
        echo "FAIL · an NMI while the processor idles in ring 0 did not stop the kernel with its diagnostic"; fail=1
        echo "$out" | grep -aE "PANIC|user fault: vec 2|guest_nmi_test" | head -3 | sed 's/^/       /'
    fi
    bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_NMI_TO_THREAD >/dev/null || fail=1
    if nmi_at /tmp/sotk-mut.elf 3 && echo "$out" | grep -qa "user fault: vec 2" && echo "$out" | grep -qa "F1 boot ok" && ! echo "$out" | grep -qa "PANIC"; then
        echo "OK   · broken kernel (MUT_NMI_TO_THREAD): an NMI ends the thread that was running and the boot is reported good: caught"
    else
        echo "FAIL · broken kernel (MUT_NMI_TO_THREAD): not caught"; fail=1
    fi
fi
# ---- the VMX root module (optional, SOTK_VMX=1): needs nested VT-x on the host, so it is skipped where there is none.  A guest kernel
# must not see the hypervisor (CPUID.1:ECX bit 31, the VMX bit, leaf 0x40000000), and `rdtsc; cpuid; rdtsc` must cost about what
# it would on bare metal in spite of the VM exit.  The numbers are min/mean/max; the check is on the MINIMUM (the mean and the
# maximum carry the host's own jitter and are reported, not enforced: see docs/tcb-budget.md).
vmx_min() {  # out, column (1 = as it is, 3 = exit hidden)
    echo "$1" | grep -a 'vmx:   as it is' | sed -E 's/.*as it is ([0-9]+)\/[0-9]+\/[0-9]+ . handler time hidden ([0-9]+)\/[0-9]+\/[0-9]+ . exit hidden ([0-9]+)\/.*/\1 \2 \3/' | cut -d' ' -f"$2" | head -1
}
# H-034 · The self-test's hidden figure is judged only in a boot where the self-test says it can be.  The figure is what one
# measurement gave minus what an earlier one gave, in ticks of the TSC, and the same exit costs another number of ticks when the core's
# clock changes step (it does, for a millisecond or a few, even on a quiet machine: 4.8 to 4.6 GHz is 530 ticks of this exit, and the
# line is 300), when the thread lands on a slower core, or when the core's other thread is busy.  So the kernel takes its calibration
# again among the hidden samples, one for one, compares the calibration's own two halves, and says "it held" only when all of it
# agrees to 100 ticks (vmx.h).  Measured, 180 boots: on a quiet machine 59 of 60 held, none over the line; under twelve busy
# loops 79 of 120 held, none over the line (the highest 242), and all 30 figures over the line were in boots the kernel had
# marked.  A boot it marks says nothing about the mechanism and is repeated, up to eight; marked eight times, the stage says SKIP,
# which is not an OK.
calib_held() { echo "$1" | grep -qa "$2:   calibration .* it held"; }  # out, vmx|svm
held_boot() {  # kernel.elf vmx|svm: leaves in $out the first of up to eight boots in which the calibration held ($out holds the first already)
    for _ in 1 2 3 4 5 6 7; do
        calib_held "$out" "$2" && return 0
        out=$(boot "$1" -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1)
    done
    calib_held "$out" "$2"
}
if [ "${QEMU_KVM:-0}" = 1 ] && [ "$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null)" = Y ]; then
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmx.elf >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmx.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    expect "VMX root: a guest kernel does not see the hypervisor, VMX or the hypervisor leaves, and runs to its end" 33 "$out" \
        "a guest kernel sees: CPUID.1:ECX hypervisor=0 vmx=0, leaf 0x40000000 eax=0" "guest ran to its end" "F1 boot ok"
    if held_boot /tmp/sotk-vmx.elf vmx; then held=1; else held=0; fi
    raw=$(vmx_min "$out" 1); hid=$(vmx_min "$out" 3)
    if [ "$held" = 0 ]; then
        echo "SKIP · VMX root: in eight boots the self-test's own calibration never held (a loaded machine?): the hidden cost was not judged"
    elif [ -n "$raw" ] && [ -n "$hid" ] && [ "$hid" -le 300 ] && [ "$raw" -ge $((3 * hid)) ]; then
        echo "OK   · VMX root: rdtsc;cpuid;rdtsc costs $hid ticks to the guest (the exit costs $raw as it is)"
    else
        echo "FAIL · VMX root: the exit cost is not hidden (as it is: ${raw:-?}, hidden: ${hid:-?}, wanted hidden <= 300 and <= a third of the other)"; fail=1
    fi
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DMUT_VMX_NO_HIDE >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmxm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    if echo "$out" | grep -qa "a guest kernel sees: CPUID.1:ECX hypervisor=1"; then
        echo "OK   · broken VMX root (MUT_VMX_NO_HIDE) lets the guest see the hypervisor: caught"
    else
        echo "FAIL · broken VMX root (MUT_VMX_NO_HIDE): not caught"; fail=1
    fi
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DMUT_VMX_NO_TSC >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmxm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    raw=$(vmx_min "$out" 1); hid=$(vmx_min "$out" 3)
    if [ -n "$hid" ] && [ "$hid" -gt 300 ]; then
        echo "OK   · broken VMX root (MUT_VMX_NO_TSC) shows the exit's whole cost to the guest ($hid ticks): caught"
    else
        echo "FAIL · broken VMX root (MUT_VMX_NO_TSC): not caught (hidden: ${hid:-?})"; fail=1
    fi
    # ...and that the kernel does say so.  With SELFTEST_VMX_COST_STEP every exit costs 600 ticks more from the hidden phase on, as
    # after a step down of the core's clock; with SELFTEST_VMX_COST_UNEVEN every other sample of the calibration costs 300 more, as
    # on a core whose other thread is busy.  The mutant takes the calibration for good all the same: in the first case the figure it
    # then gives is the one this stage used to fail on, one boot in eight; in the second it answers for a measurement that does not
    # come out twice alike.
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DSELFTEST_VMX_COST_STEP >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmxm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    expect "VMX root: when an exit comes to cost more after the calibration, the self-test says that it moved and that boot's figure is not judged" 33 "$out" \
        "vmx:   calibration [0-9]+ .* among its samples: it MOVED under the test" "guest ran to its end"
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DSELFTEST_VMX_COST_UNEVEN >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmxm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    expect "VMX root: when the calibration does not come out twice alike, the self-test says so and that boot's figure is not judged" 33 "$out" \
        "vmx:   calibration [0-9]+ .* among its samples: it (is NOT ONE figure|MOVED under the test)" "guest ran to its end"
    # H-039 · One boot of this mutant does not always show it.  The 600 ticks the test adds stand on what the exit costs just then, and
    # that moves by itself: when the calibration was taken in a stretch where the exit cost 500 to 800 ticks more than it did in the
    # hidden phase, the step is gone and the figure is under the line.  Measured, 200 boots of this kernel with the host doing 1.5 to
    # 10 CPUs' worth of other work: 197 gave 650..3102 ticks and three gave 208, 54 and 0, each with the calibration among the hidden
    # samples within 202 of the one before (718 at the median).  So the boot is repeated, up to eight, as held_boot does, and the line
    # says which boot showed it when it was not the first.  Repeating cannot make this stage pass on its own: the kernel WITHOUT the
    # mutation says "it MOVED" (200 boots of 200) and so never gives a boot that both held and is over the line.
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DSELFTEST_VMX_COST_STEP -DMUT_VMX_CALIB_UNCHECKED >/dev/null || fail=1
    calib_step_caught() {  # kernel.elf: 0 when one of up to eight boots says "it held" and gives a hidden figure over the line; leaves $hid, $nb
        for nb in 1 2 3 4 5 6 7 8; do
            out=$(boot "$1" -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1)
            hid=$(vmx_min "$out" 3)
            calib_held "$out" vmx && [ -n "$hid" ] && [ "$hid" -gt 300 ] && return 0
        done
        return 1
    }
    if calib_step_caught /tmp/sotk-vmxm.elf; then
        echo "OK   · broken VMX root (MUT_VMX_CALIB_UNCHECKED): a calibration that moved is taken for good, and the figure it gives ($hid ticks) would be judged: caught$([ "$nb" -gt 1 ] && echo " (in boot $nb: the cost fell by itself in the ones before, and took the step away)")"
    else
        echo "FAIL · broken VMX root (MUT_VMX_CALIB_UNCHECKED): not caught in eight boots (last hidden: ${hid:-?})"; fail=1
    fi
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmxm.elf -DSELFTEST_VMX_COST_UNEVEN -DMUT_VMX_CALIB_UNCHECKED >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmxm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1)
    apart=$(echo "$out" | grep -a 'vmx:   calibration' | sed -E 's/.*its two halves ([0-9]+) apart.*/\1/' | head -1)
    if calib_held "$out" vmx && [ -n "$apart" ] && [ "$apart" -gt 100 ]; then
        echo "OK   · broken VMX root (MUT_VMX_CALIB_UNCHECKED): a calibration whose two halves are $apart ticks apart is taken for good: caught"
    else
        echo "FAIL · broken VMX root (MUT_VMX_CALIB_UNCHECKED), uneven calibration: not caught (halves apart: ${apart:-?})"; fail=1
    fi
    # ---- H-009 · the monitor (root/vmm_monitor.c and its devices) is given what it works with and is linked on its own before anything
    # is put under it: no boot shim, no root task, no embedded images (tools/build_vmm.sh).  Every monitor built below passes through
    # that link.  The mutant is a monitor that reaches for the root task's embedded kernel instead of the one it was given: it must not
    # build, and for that reason.  This says the monitor names nothing of its starter; it does not say that anyone else can start it.
    if bash build_vmm.sh - /tmp/sotk-vmm-alone.elf >/dev/null 2>&1 \
        && alone=$(VMM_DEFS=-DMUT_MONITOR_NAMES_BLOB bash build_vmm.sh - /tmp/sotk-vmm-alone-mut.elf 2>&1; echo "rc=$?") \
        && echo "$alone" | grep -q "the monitor does not link alone, it names: linux_img" && echo "$alone" | grep -qx "rc=1"; then
        echo "OK   · VMM: the monitor links on its own, with no boot shim, no root task and no embedded image; one that names the root task's kernel image does not build"
    else
        echo "FAIL · VMM: the monitor does not link on its own, or a monitor that names the root task's kernel image still builds"; fail=1
    fi
    # ---- a guest that is only ring 0 (guest/ring0.S) on the VM object the monitor drives: what CPUID says is not there must not run.
    # MONITOR and MWAIT fault in ring 3 before the hypervisor is ever asked, so a Linux process cannot ask this.  The mutant's "ran" is
    # KVM underneath running an L2 MONITOR that nobody intercepts as a no-op; on a real machine that MWAIT would idle the processor.
    # The same for what belongs to VMX itself: INVEPT and INVVPID (#UD), and CR4.VMXE, a reserved bit on a processor without VMX (#GP).
    # Before H-023 each of the three ended the guest (SOT_VMEXIT_ERROR), which is what the two mutants bring back.
    { bash build_ring0.sh /tmp/sotk-ring0.bin -DWITH_VMX_INSNS -DWITH_CR4_BITS && BIOS=/tmp/sotk-ring0.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0.elf; } >/dev/null || fail=1
    { bash build_ring0.sh /tmp/sotk-ring0t.bin -DTASK_SWITCH && BIOS=/tmp/sotk-ring0t.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0t.elf; } >/dev/null || fail=1
    ring0_boot() { boot "$1" -initrd "${2:-/tmp/sotk-vmm-r0.elf}" -enable-kvm -cpu host -smp 1 -m 1024; }
    # ---- H-008 · the module in a PRODUCTION kernel, which is what the sotOs image is built with (CMakeLists.txt: SOTK_PRODUCTION=1
    # SOTK_VMX=1).  Nothing of it runs at boot but the reservation of its memory: no self-test, no VMXON, one line that says it is there.
    # It comes up when a monitor asks for a VM, and the ring-0 guest then runs as it does on the test kernel.  Every other stage here
    # uses a test kernel, whose self-test has already turned VMX on before the monitor asks; this is the only one that starts from off.
    # The mutant is a production kernel whose boot runs the self-test.  What the sotOs image does with the module is not shown here:
    # nothing in sotOs asks for a VM yet.
    SOTK_PRODUCTION=1 SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkp.elf >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmkp.elf); RC=$?
    if [ "$RC" = 33 ] && echo "$out" | grep -qa "boot: VM module present, off until a monitor asks for a VM" && ! echo "$out" | grep -qaE "^(vmx|svm):" \
        && echo "$out" | grep -qa "ring0: MONITOR -> #UD" && echo "$out" | grep -qa "ring0: done" && echo "$out" | grep -qa "vmm: the guest asked for a reset: done"; then
        echo "OK   · VMX module in a production kernel: nothing of it speaks at boot but one line, and the ring-0 guest runs when a monitor asks"
    else
        echo "FAIL · VMX module in a production kernel: exit $RC; wanted 33, the module's one line, no self-test, and the ring-0 guest run to its end"; fail=1
    fi
    SOTK_PRODUCTION=1 SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkpm.elf -DMUT_PROD_VM_SELFTEST >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmkpm.elf); RC=$?
    if echo "$out" | grep -qaE "^vmx:"; then
        echo "OK   · broken kernel (MUT_PROD_VM_SELFTEST): a production kernel that runs the module's self-test at boot: caught"
    else
        echo "FAIL · broken kernel (MUT_PROD_VM_SELFTEST): not caught"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0.elf >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0.elf); RC=$?
    expect "VMX module: a ring-0 guest gets #UD for MONITOR and MWAIT, which CPUID says are not there" 33 "$out" \
        "ring0: MONITOR -> #UD" "ring0: MWAIT -> #UD" "ring0: done" "vmm: the guest asked for a reset: done"
    expect "VMX module: a ring-0 guest gets #UD for RDTSCP, which CPUID says is not there, and for INVLPGA, which is SVM's" 33 "$out" \
        "ring0: RDTSCP -> #UD" "ring0: INVLPGA -> #UD" "ring0: done"
    expect "VMX module: a ring-0 guest gets #UD for INVEPT and INVVPID and #GP for setting CR4.VMXE, as on a processor without VMX" 33 "$out" \
        "ring0: INVEPT -> #UD" "ring0: INVVPID -> #UD" "ring0: CR4.VMXE written -> #GP" "ring0: CR4.VMXE reads back clear" "ring0: done"
    # The same for a CR4 bit of any feature CPUID does not offer the guest (H-031): reserved on the processor CPUID describes, so #GP.
    # The mask is worked out from the guest's CPUID (vm_cr4_allowed), and a bit of a feature it does offer (DE) must still go in.
    # Before, only VMXE was refused.  SMXE under a hypervisor that has no SMX is refused before this module is asked, mutant or not.
    expect "VMX module: a ring-0 guest sets a CR4 bit of a feature CPUID offers (DE) and gets #GP for those of features it hides (UMIP, OSXSAVE, PKE, SMXE); GETSEC is #UD" 33 "$out" \
        "ring0: CR4.DE written -> ran" "ring0: CR4.DE reads back set" "ring0: CR4.UMIP written -> #GP" "ring0: CR4.OSXSAVE written -> #GP" \
        "ring0: CR4.PKE written -> #GP" "ring0: CR4.SMXE written -> #GP" "ring0: the CR4 bits CPUID hides read back clear" "ring0: GETSEC -> #UD" "ring0: done"
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_CR4_OPEN >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qa "ring0: CR4.OSXSAVE written -> ran" && echo "$out" | grep -qa "ring0: a CR4 bit CPUID hides reads back SET"; then
        echo "OK   · broken VMX module (MUT_VMX_CR4_OPEN): the guest sets CR4.OSXSAVE with no XSAVE in its CPUID: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_CR4_OPEN): not caught"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_NO_MONITOR_EXIT >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qa "ring0: MONITOR -> ran" && echo "$out" | grep -qa "ring0: MWAIT -> ran"; then
        echo "OK   · broken VMX module (MUT_VMX_NO_MONITOR_EXIT): MONITOR and MWAIT run in the guest: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_NO_MONITOR_EXIT): not caught"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_RDTSCP_RUNS >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qa "ring0: RDTSCP -> ran"; then
        echo "OK   · broken VMX module (MUT_VMX_RDTSCP_RUNS): RDTSCP runs in the guest: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_RDTSCP_RUNS): not caught"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_INVEPT_ENDS >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qaE "vmm: the VMX module gave up, reason 0x0*6 qualification 0x0*32" && ! echo "$out" | grep -qa "ring0: INVEPT -> #UD"; then
        echo "OK   · broken VMX module (MUT_VMX_INVEPT_ENDS): an INVEPT ends the guest instead of giving it #UD: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_INVEPT_ENDS): not caught"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_CR4_ENDS >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qaE "vmm: the VMX module gave up, reason 0x0*6 qualification 0x0*1c" && ! echo "$out" | grep -qa "CR4.VMXE written -> #GP"; then
        echo "OK   · broken VMX module (MUT_VMX_CR4_ENDS): writing CR4.VMXE ends the guest instead of giving it #GP: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_CR4_ENDS): not caught"; fail=1
    fi
    # A hardware task switch is not emulated (it is a 32-bit system's double-fault handler, mostly): the guest ends there, and the kernel
    # says why, because the exit reason alone means something else on the other vendor.
    out=$(ring0_boot /tmp/sotk-vmk0.elf /tmp/sotk-vmm-r0t.elf); RC=$?
    if echo "$out" | grep -qa "came back"; then
        echo "FAIL · VMX module: a far jump to a task state segment came back as if nothing"; fail=1
    else
        expect "VMX module: a hardware task switch ends the guest, and the kernel says that it does not emulate one" 33 "$out" \
            "ring0: a far jump to a task state segment" "vm: the guest asked for a hardware task switch, which this module does not emulate" \
            "vmm: the VMX module gave up, reason 0x0*6 qualification 0x0*9"
    fi
    # ---- H-035: an event cut off mid-delivery.  The ring-0 guest takes one timer interrupt with its stack on a page the monitor
    # watches for writes, so the first write to the page is the interrupt's own delivery: the processor leaves for the hypervisor
    # with the delivery half done.  The interrupt must still arrive, once, and the monitor must have seen the write by then.  Before
    # the fix it never arrived (the module dropped what the processor said it had been delivering), which is what the mutant does.
    { bash build_ring0.sh /tmp/sotk-ring0c.bin -DCUT_DELIVERY && VMM_DEFS=-DVMM_TEST_PROT BIOS=/tmp/sotk-ring0c.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0c.elf; } >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0.elf /tmp/sotk-vmm-r0c.elf); RC=$?
    expect "VMX module: an interrupt whose delivery a watched stack page cuts in two still arrives, once, after the monitor has seen the write" 33 "$out" \
        "ring0: waiting for the timer's interrupt with the stack's page read-only" \
        "ring0: the interrupt cut off mid-delivery arrived once, after the monitor saw its write to the stack's page" "ring0: done"
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_NO_REINJECT >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf /tmp/sotk-vmm-r0c.elf)
    if echo "$out" | grep -qa "ring0: the interrupt cut off mid-delivery NEVER arrived (the monitor saw its write to the stack's page)"; then
        echo "OK   · broken VMX module (MUT_VMX_NO_REINJECT): the interrupt cut off mid-delivery never arrives: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_NO_REINJECT): not caught"; fail=1
    fi
    # ---- an NMI is the machine's, so the host's (H-021).  QEMU's own monitor sends one while the ring-0 guest waits for it
    # (guest_nmi_test.sh).  The host's handler for an NMI is a stop, from either ring (K-004), so a host that took it ends there, having said that it
    # came out of the guest's run; a guest that took it says so itself.  About one time in six the NMI lands while the host itself
    # runs, between two entries: that try says nothing either way, and is repeated.
    { bash build_ring0.sh /tmp/sotk-ring0n.bin -DNO_MONITOR -DWAIT_NMI=3 && BIOS=/tmp/sotk-ring0n.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0n.elf; } >/dev/null || fail=1
    nmi_try() {  # kernel.elf: leaves in $out the first try in which the NMI arrived while the guest ran
        for _ in 1 2 3 4 5; do
            out=$(bash guest_nmi_test.sh "$1" /tmp/sotk-vmm-r0n.elf)
            echo "$out" | grep -qaE "vm: an NMI arrived while the guest ran|ring0: an NMI reached the guest" && return 0
        done
        return 1
    }
    if ! nmi_try /tmp/sotk-vmk0.elf; then
        echo "FAIL · VMX module: in five tries no NMI arrived while the guest ran"; fail=1
    elif echo "$out" | grep -qa "ring0: an NMI reached the guest"; then
        echo "FAIL · VMX module: an NMI sent to the machine was delivered to the guest"; fail=1
    elif echo "$out" | grep -qaE "PANIC: exception 2 \(NMI\)"; then
        echo "OK   · VMX module: an NMI that arrives while the guest runs is taken by the host's own handler (a panic, as for any NMI in ring 0); the guest never sees it"
    else
        echo "FAIL · VMX module: an NMI ended the guest's run and the host's handler never took it"; fail=1
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_NMI_TO_GUEST >/dev/null || fail=1
    if nmi_try /tmp/sotk-vmk0m.elf && echo "$out" | grep -qa "ring0: an NMI reached the guest"; then
        echo "OK   · broken VMX module (MUT_VMX_NMI_TO_GUEST): the processor delivers the machine's NMI to the guest: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_NMI_TO_GUEST): not caught"; fail=1
    fi
    # ...and the exit alone is not the host taking it: without the call to its handler the NMI is simply lost.  That the guest then
    # waits to the end and says that nothing reached it also shows the run ended without moving it.
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DMUT_VMX_NMI_DROPPED >/dev/null || fail=1
    if nmi_try /tmp/sotk-vmk0m.elf && ! echo "$out" | grep -qaE "PANIC: exception 2 \(NMI\)" && echo "$out" | grep -qa "ring0: no NMI reached the guest" && echo "$out" | grep -qa "ring0: done"; then
        echo "OK   · broken VMX module (MUT_VMX_NMI_DROPPED): the NMI ends the run and nobody takes it; the guest goes on where it was: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_NMI_DROPPED): not caught"; fail=1
    fi
    # ---- H-025: what the Intel module did right only because of the machine it ran on.  A run whose deadline has already passed comes
    # back at once with the guest unmoved -- on a processor without the preemption timer too (SELFTEST_VMX_NO_PT), where that check used
    # to be skipped and the guest ran until the host's next tick.  The monitor makes one such run before its loop (VMM_TEST_DEADLINE).
    BIOS=/tmp/sotk-ring0.bin RAM_MIB=16 VMM_DEFS=-DVMM_TEST_DEADLINE bash build_vmm.sh - /tmp/sotk-vmm-r0d.elf >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0.elf /tmp/sotk-vmm-r0d.elf); RC=$?
    expect "VMX module: a run whose deadline had passed comes back at once and the guest has not moved" 33 "$out" \
        "vmm: a run whose deadline had passed came back with reason 0x0*3, the guest where it was" "ring0: done"
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DSELFTEST_VMX_NO_PT >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf /tmp/sotk-vmm-r0d.elf); RC=$?
    expect "VMX module as on a processor without the preemption timer: the same, and the guest still runs to its end" 33 "$out" \
        "vmm: a run whose deadline had passed came back with reason 0x0*3, the guest where it was" \
        "ring0: INVEPT -> #UD" "ring0: CR4.VMXE written -> #GP" "ring0: done"
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DSELFTEST_VMX_NO_PT -DMUT_VMX_DEADLINE_NEEDS_PT >/dev/null || fail=1
    # The mutant enters the guest, and the guest moves.  Except in about one boot in twelve (2026-12-25: 1 of 24 by hand, and once in a
    # gate run), where the run came back as interrupted with the guest where it was.  The reading, not measured: the host's own tick was
    # already pending at that entry, which then ends before the guest's first instruction.  Such a boot says nothing about the mutant,
    # so up to three, and one in which the guest moved is enough.  The two stages of the correct kernel above are not repeated.
    for _ in 1 2 3; do
        out=$(ring0_boot /tmp/sotk-vmk0m.elf /tmp/sotk-vmm-r0d.elf)
        echo "$out" | grep -qa "vmm: a run whose deadline had passed came back with reason .*, the guest MOVED" && break
    done
    if echo "$out" | grep -qa "vmm: a run whose deadline had passed came back with reason .*, the guest MOVED"; then
        echo "OK   · broken VMX module (MUT_VMX_DEADLINE_NEEDS_PT, no timer): the guest runs past a deadline that had already passed: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_DEADLINE_NEEDS_PT): not caught"; fail=1
    fi
    # VMXON, the VMCS and the TLB entries of the guest's tables belong to one CPU, and this module does not move them.  The scheduler
    # runs everything on one CPU today, so the only way to see the refusal is a kernel that believes the VM lives on another
    # (SELFTEST_VM_OTHER_CPU): the call after the one that creates the VM must come back -EBUSY, not fault in ring 0.
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DSELFTEST_VM_OTHER_CPU >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf); RC=$?
    if echo "$out" | grep -qa "PANIC"; then
        echo "FAIL · VMX module: a call from a CPU other than the VM's panics the kernel"; fail=1
    else
        expect "VMX module: a call from a CPU other than the VM's is refused (-EBUSY) and the kernel goes on" 33 "$out" "vmm: [a-zA-Z ]+ 0xf{15}0" "F1 boot ok"
    fi
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk0m.elf -DSELFTEST_VM_OTHER_CPU -DMUT_VMX_ANY_CPU >/dev/null || fail=1
    out=$(ring0_boot /tmp/sotk-vmk0m.elf)
    if echo "$out" | grep -qa "ring0: done" && ! echo "$out" | grep -qaE "vmm: [a-zA-Z ]+ 0xf{15}0"; then
        echo "OK   · broken VMX module (MUT_VMX_ANY_CPU): a VM that lives on another CPU is driven from this one anyway: caught"
    else
        echo "FAIL · broken VMX module (MUT_VMX_ANY_CPU): not caught"; fail=1
    fi
    # ---- a firmware inside the monitor, with no disk (H-028).  Until here every line of acpi_fwcfg (the ACPI tables a firmware places,
    # and the loader script that patches them) had run only by hand, with Windows.  SeaBIOS and OVMF each run until they say they have
    # nothing to boot; then the monitor reads the tables the way an operating system does (VMM_TEST_ACPI, root/vmm_acpi.c): a BIOS's RSDP
    # in the F segment, a UEFI firmware's through the configuration table of its system table, and from there the root table, each table
    # with its sum, and the FADT's DSDT and FACS.  SeaBIOS runs the script and nothing more, so its FADT names a DSDT only if the script
    # patches one in: its mutant is the script as it was before, which left that FADT with neither.  OVMF links the two itself from any
    # pointer that reaches them, so the old script is no mutant for it: its mutant is a script in which nothing reaches them.
    # No Windows here, and no disk: what a real loader makes of these tables is not what this shows.
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkf.elf -DROOT_WAIT_FOREVER >/dev/null || fail=1
    fw_boot() {  # vmm.elf: a firmware under a nested hypervisor takes the time it takes, so no 5 s root leash
        timeout 60 qemu-system-x86_64 -kernel /tmp/sotk-vmkf.elf -initrd "$1" -display none -serial stdio \
            -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024 2>&1
    }
    fw_tables() {  # name image where-the-RSDP-is mutant what-the-mutant-is
        local name=$1 img=$2 where=$3 mut=$4 what=$5
        if [ ! -r "$img" ]; then
            echo "SKIP · VMM: $name with no disk and the ACPI tables it leaves ($img is not there)"
            echo "SKIP · broken VMM ($mut) under $name ($img is not there)"
            echo "SKIP · VMM: $name with no disk and the SMBIOS table it leaves ($img is not there)"
            echo "SKIP · broken VMM (MUT_SMBIOS_ANCHOR_LEN) under $name ($img is not there)"
            return
        fi
        BIOS=$img VMM_DEFS=-DVMM_TEST_ACPI bash build_vmm.sh - /tmp/sotk-vmm-fw.elf >/dev/null || fail=1
        gb out fw_boot /tmp/sotk-vmm-fw.elf; RC=$GRC
        expect "VMM: $name with no disk leaves an RSDP ($where) that sums to zero and leads to FADT, MADT and HPET, and its FADT to a DSDT and a FACS" 33 "$out" \
            "vmm: the firmware found nothing to boot" "vmm: ACPI check: RSDP at 0x[0-9a-f]+ \($where\), its 20 bytes sum to zero" \
            "tables; FADT, MADT and HPET are among them, each with a good sum" "vmm: ACPI check: the FADT leads to a DSDT of 0x[0-9a-f]+ bytes with a good sum" \
            "vmm: ACPI check: the FADT leads to a FACS" "vmm: ACPI check: all of it holds"
        # H-018 · and the machine's SMBIOS table, which the monitor hands over as two fw_cfg files: after the firmware it is read the way an
        # operating system reads it (root/vmm_smbios.c) -- the entry point where that kind of firmware leaves it, its sums, every structure
        # to the end-of-table, as many as were handed over, the identity of root/vmm_machine.h and memory devices that add up to the RAM.
        # The mutant's anchor gives a length that is not the table's: both firmwares refuse the pair, and the guest is left with SeaBIOS's
        # own table or with none.  What Windows' WMI makes of the table is not what this shows.
        expect "VMM: $name with no disk leaves the monitor's SMBIOS table ($where): well formed, every structure handed over, the machine's identity, the guest's RAM" 33 "$out" \
            "vmm: SMBIOS check: entry point at 0x[0-9a-f]+ \($where\), the 32-bit one, well formed and summing to zero" \
            "structures in 0x[0-9a-f]+ bytes, as many as the monitor built, the last an end-of-table" \
            ": the monitor's identity" "MiB: the guest's RAM" "vmm: SMBIOS check: all of it holds"
        BIOS=$img VMM_DEFS="-DVMM_TEST_ACPI -DMUT_SMBIOS_ANCHOR_LEN" bash build_vmm.sh - /tmp/sotk-vmm-fwm.elf >/dev/null || fail=1
        gb out fw_boot /tmp/sotk-vmm-fwm.elf
        if echo "$out" | grep -qa "vmm: ACPI check: all of it holds" && echo "$out" | grep -qa "vmm: SMBIOS check: FAILED"; then
            echo "OK   · broken VMM (MUT_SMBIOS_ANCHOR_LEN): the anchor's length is not the table's, and $name does not leave the monitor's SMBIOS table: caught"
        else
            fail_or_cut "$out" "broken VMM (MUT_SMBIOS_ANCHOR_LEN) under $name: not caught"
        fi
        BIOS=$img VMM_DEFS="-DVMM_TEST_ACPI -D$mut" bash build_vmm.sh - /tmp/sotk-vmm-fwm.elf >/dev/null || fail=1
        gb out fw_boot /tmp/sotk-vmm-fwm.elf
        if echo "$out" | grep -qa "vmm: ACPI check: the FADT has no DSDT" && echo "$out" | grep -qa "vmm: ACPI check: FAILED"; then
            echo "OK   · broken VMM ($mut): $what, and under $name the FADT has no DSDT: caught"
        else
            fail_or_cut "$out" "broken VMM ($mut) under $name: not caught"
        fi
    }
    fw_tables SeaBIOS "${SEABIOS_BIN:-/usr/share/seabios/bios.bin}" "in the F segment" MUT_ACPI_FADT_NO_DSDT "the loader script patches two slots in the blob's tail instead of the FADT"
    fw_tables OVMF "${OVMF_FD:-/usr/share/ovmf/OVMF.fd}" "from the UEFI configuration table" MUT_ACPI_DSDT_UNREACHED "nothing in the loader script leads to the DSDT"
    # ---- a real Linux on the VMX module: the VMM (root/vmm_monitor.c, started by root/vmm_main.c) boots a bzImage with the 64-bit boot protocol and serves its devices.  The
    # kernel image is not in the repository: LINUX_BZIMAGE=<path to a bzImage> (e.g. Alpine's vmlinuz-virt) turns this stage on.
    if [ -n "${LINUX_BZIMAGE:-}" ] && [ -r "$LINUX_BZIMAGE" ]; then
        # which kernel the Linux lines below are about: its sum has to be in guest-kernel.lock, and the line names it (ADR 0012)
        bash guest_kernel_id.sh "$LINUX_BZIMAGE" || fail=1
        bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm.elf >/dev/null || fail=1
        guest_boot() {  # kernel.elf
            boot "$1" -initrd /tmp/sotk-vmm.elf -enable-kvm -cpu host -smp 1 -m 1024
        }
        guest_min() { echo "$1" | grep -a 'rdtsc;cpuid;rdtsc from a Linux process' | sed -E 's/.*min ([0-9]+).*/\1/' | head -1; }
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk.elf >/dev/null || fail=1
        gb out guest_boot /tmp/sotk-vmk.elf; RC=$GRC; FOREIGN=$GFOREIGN
        # H-018 · the machine says who it is.  With no firmware the monitor puts the SMBIOS entry point where Linux scans for one (the F
        # segment) and the table behind it; Linux prints what it read there.  The identity is root/vmm_machine.h's, read from that file here,
        # so that choosing another machine does not mean editing this stage.  The mutant places nothing: Linux then finds no DMI at all.
        mach() { sed -nE "s/^#define[[:space:]]+$1[[:space:]]+\"(.*)\".*/\\1/p" ../root/vmm_machine.h; }
        dmi="DMI: $(mach VMM_SYS_MANUFACTURER) $(mach VMM_SYS_PRODUCT)/$(mach VMM_BOARD_PRODUCT), BIOS $(mach VMM_BIOS_VERSION) $(mach VMM_BIOS_DATE)"
        if echo "$out" | grep -qaF "SMBIOS 2.8 present." && echo "$out" | grep -qaF "$dmi"; then
            echo "OK   · Linux guest: it finds an SMBIOS table where a PC has one and reads the machine of root/vmm_machine.h from it"
        else
            fail_or_cut "$out" "Linux guest: no SMBIOS table with the machine of root/vmm_machine.h (wanted: $dmi)"
        fi
        VMM_DEFS=-DMUT_SMBIOS_NOT_PLACED bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-nodmi.elf >/dev/null || fail=1
        gb outm boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmm-nodmi.elf -enable-kvm -cpu host -smp 1 -m 1024
        if echo "$outm" | grep -qa "init: /proc/cpuinfo flags" && ! echo "$outm" | grep -qaF "$dmi" && ! echo "$outm" | grep -qa "SMBIOS [0-9.]* present"; then
            echo "OK   · broken VMM (MUT_SMBIOS_NOT_PLACED): the Linux guest boots and finds no SMBIOS table: caught"
        else
            fail_or_cut "$outm" "broken VMM (MUT_SMBIOS_NOT_PLACED): not caught"
        fi
        expect "Linux guest: boots to its init on the VMX module and sees no hypervisor, no VMX and no AVX" 33 "$out" \
            "Linux version 6\." "init: hello from the Linux guest" "init: /proc/cpuinfo flags: hypervisor absent, vmx absent, avx absent" \
            "init: CPUID.1:ECX hypervisor=0 vmx=0" "init: CPUID 0x40000000 eax=0" "vmm: the guest asked for a reset: done" \
            "ACPI: Using IOAPIC for interrupt routing" "tsc: Detected 2996\\.0+ MHz processor|tsc: Detected [0-9]+\\.[0-9]+ MHz processor" \
            "vmm: vector 0x0*ec injected 0x0*[1-9a-f][0-9a-f]+ times"
        if echo "$out" | grep -qaE "unchecked MSR access error|Call Trace|Kernel panic"; then
            echo "FAIL · Linux guest: its log has an MSR error, a call trace or a panic"; fail=1
        else
            echo "OK   · Linux guest: a clean log (no unchecked MSR access, no call trace, no panic)"
        fi
        m=$(guest_min "$out")
        timed "$([ -n "$m" ] && [ "$m" -le 4000 ] && echo 1 || echo 0)" "$([ -n "$m" ] && echo 1 || echo 0)" \
            "Linux guest: rdtsc;cpuid;rdtsc costs a process $m ticks at best (the exit costs ~35000 as it is)" \
            "Linux guest: the exit's cost is not hidden from a process (best: ${m:-?}, wanted <= 4000)" "$out"
        # The way pafish and al-khaser time it: after a pause (a cold exit), ten times.  They take the mean and want 0 < mean < 1000;
        # the stage judges the MEDIAN and that the clock never ran backwards, and reports the mean: nested under another hypervisor a
        # sample now and then carries that hypervisor's own delay (tens of thousands of ticks), which this one cannot hide.
        guest_pause() { echo "$1" | grep -a 'rdtsc;cpuid;rdtsc after a pause' | sed -E "s/.*$2 ([0-9]+).*/\\1/" | head -1; }
        pm=$(guest_pause "$out" median); pa=$(guest_pause "$out" mean); pb=$(guest_pause "$out" backwards)
        # The line the stage holds is 2000, not pafish's 1000: nested, the median itself was seen from 416 to 1119 over ten boots, and
        # a stage that fails one boot in ten says nothing.  Whether pafish's own line was met in THIS boot is said in the message.
        # (a clock that ran backwards, a median of zero or a missing figure is not something a busy host explains: those stay a FAIL)
        timed "$([ -n "$pm" ] && [ "$pm" -gt 0 ] && [ "$pm" -lt 2000 ] && [ "$pb" = 0 ] && [ -n "$m" ] && [ "$m" -le 600 ] && echo 1 || echo 0)" \
            "$([ -n "$pm" ] && [ "$pm" -gt 0 ] && [ "$pb" = 0 ] && [ -n "$m" ] && echo 1 || echo 0)" \
            "Linux guest: rdtsc;cpuid;rdtsc after a pause costs a process $pm ticks (median of ten; mean $pa, best warm $m; pafish wants a mean under 1000: $([ "${pa:-1000}" -lt 1000 ] && echo met || echo NOT met) in this boot)" \
            "Linux guest: a cold CPUID exit shows on the clock (median ${pm:-?}, wanted 1..1999; backwards ${pb:-?}; best warm ${m:-?}, wanted <= 600)" "$out"
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VM_NO_TSC_ANCHOR >/dev/null || fail=1
        # H-033 · The mutant is booted up to three times and one boot over the line is enough.  What this stage asks is whether the
        # measurement can see the defect, and it can, though not in every boot: 30 boots of the mutant gave 1628..5222, three of them
        # under the line; the correct kernel, 337..1227 over 30 boots.  Judging the mutant against the correct kernel's figure of the
        # same run separates no better (in the run this stage failed: 1710 against 1131).  The correct kernel's stage above is one
        # boot and stays so: repeating THAT would be hiding a fault.
        for _ in 1 2 3; do
            gb out2 guest_boot /tmp/sotk-vmkm.elf
            pm=$(guest_pause "$out2" median)
            [ -n "$pm" ] && [ "$pm" -ge 2000 ] && break
        done
        if [ -n "$pm" ] && [ "$pm" -ge 2000 ]; then
            echo "OK   · broken VMX module (MUT_VM_NO_TSC_ANCHOR: the exit's smallest cost subtracted, as before): a cold exit shows ($pm ticks): caught"
        else
            fail_or_cut "$out2" "broken VMX module (MUT_VM_NO_TSC_ANCHOR): not caught in three boots (last median: ${pm:-?})"
        fi
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VMX_NO_HIDE >/dev/null || fail=1
        gb out guest_boot /tmp/sotk-vmkm.elf; RC=$GRC
        if echo "$out" | grep -qa "init: /proc/cpuinfo flags: hypervisor PRESENT"; then
            echo "OK   · broken VMX root (MUT_VMX_NO_HIDE): the Linux guest sees the hypervisor: caught"
        else
            fail_or_cut "$out" "broken VMX root (MUT_VMX_NO_HIDE) with a Linux guest: not caught"
        fi
        # the narrow defect (the hypervisor bit and a vendor leaf, not the VMX bit): what the negative control of a detection test in
        # a Windows guest is built with, because Windows does not boot with the wide one
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VMX_SHOW_HV >/dev/null || fail=1
        gb out2 guest_boot /tmp/sotk-vmkm.elf
        if echo "$out2" | grep -qa "init: /proc/cpuinfo flags: hypervisor PRESENT, vmx absent" && echo "$out2" | grep -qa "init: CPUID.1:ECX hypervisor=1 vmx=0" &&
           echo "$out2" | grep -qaE "init: CPUID 0x40000000 eax=1073741824|Hypervisor detected: KVM"; then
            echo "OK   · broken VMX module (MUT_VMX_SHOW_HV): the Linux guest sees a hypervisor and no VMX: caught"
        else
            fail_or_cut "$out2" "broken VMX module (MUT_VMX_SHOW_HV) with a Linux guest: not caught"
        fi
        # the same guest from the ISO a real machine boots, where the screen is the only output
        bash ./baremetal_guest_test.sh "$LINUX_BZIMAGE" || fail=1
        bash ./baremetal_guest_test.sh "$LINUX_BZIMAGE" keepall || fail=1
        bash ./baremetal_guest_test.sh "$LINUX_BZIMAGE" heap4g || fail=1
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VMX_NO_TSC >/dev/null || fail=1
        gb out guest_boot /tmp/sotk-vmkm.elf; RC=$GRC
        m=$(guest_min "$out")
        if [ -n "$m" ] && [ "$m" -gt 4000 ]; then
            echo "OK   · broken VMX root (MUT_VMX_NO_TSC): a Linux process sees the exit's cost ($m ticks): caught"
        else
            fail_or_cut "$out" "broken VMX root (MUT_VMX_NO_TSC) with a Linux guest: not caught (best: ${m:-?})"
        fi
        # ---- I1 (docs/hybrid-guest-plan.md): page permissions from outside.  The monitor is built with its test window (VMM_TEST_PROT:
        # three ports a real guest's monitor never has); init finds the frame of a page of its own and asks for it to lose execute, then
        # write.  One exit each, at that page, with the access that was forbidden, and the instruction still completes.
        VMM_DEFS=-DVMM_TEST_PROT bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmmp.elf >/dev/null || fail=1
        gb out boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024; RC=$GRC
        expect "Linux guest on VMX: a page made no-execute traps one fetch at its own address, read-only traps one write; an unmapped range is refused" 33 "$out" \
            "init: prot nx: rc=0 read_hits=0 hits=1 rip_ok=1 gpa_ok=1 qual=4 ret=310 vmi=1" \
            "init: prot ro: rc=0 read_hits=0 hits=1 gpa_ok=1 qual=2 gla_ok=[12] ret=43 value=181" \
            "init: prot unmapped: rc=4294967274" "vmm: the guest asked for a reset: done"
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkp.elf -DMUT_VM_PROT_IGNORED >/dev/null || fail=1
        gb out boot /tmp/sotk-vmkp.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024; RC=$GRC
        if echo "$out" | grep -qa "init: prot nx: rc=0 read_hits=0 hits=0"; then
            echo "OK   · broken VMX module (MUT_VM_PROT_IGNORED): the call answers 0 and the page still executes: caught"
        else
            fail_or_cut "$out" "broken VMX module (MUT_VM_PROT_IGNORED): not caught"
        fi
        # ---- I2: single-step.  The monitor traces a page (no-execute; on each fetch, execute for one stepped instruction; no-execute
        # again).  It must see every instruction; a process that single-steps ITSELF over the traced code must take the traps it takes
        # untraced, at the same addresses; and a traced instruction must cost the process no more than a hidden CPUID exit may.
        step_per() { echo "$1" | grep -a 'init: step trace' | sed -E 's/.*per_instruction=([0-9]+).*/\1/' | head -1; }
        step_same() { echo "$1" | grep -qaE "init: step tf: traps_plain=1900 traps_traced=1900 same_addresses=1"; }
        gb out boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024; RC=$GRC; FOREIGN=$GFOREIGN
        expect "Linux guest on VMX: a traced page gives the monitor every instruction, one step each; a self-debugging process takes the same 1900 traps" 33 "$out" \
            "init: step trace: rc=0 fetches=[0-9]+ steps_match=1 all_seen=1" "init: step tf: traps_plain=1900 traps_traced=1900 same_addresses=1" \
            "vmm: the guest asked for a reset: done"
        m=$(step_per "$out")
        timed "$([ -n "$m" ] && [ "$m" -le 4000 ] && echo 1 || echo 0)" "$([ -n "$m" ] && echo 1 || echo 0)" \
            "Linux guest on VMX: a traced instruction (two exits to the monitor) costs the process $m ticks at best" \
            "Linux guest on VMX: tracing is not hidden from the process's clock (per instruction: ${m:-?}, wanted <= 4000)" "$out"
        # H-036 (b) · measured, not judged: what the same traced instruction costs the process when the host is made busy.  What the module
        # subtracts are minimums taken while the core ran at one pace; this stage starts one busy loop for every two CPUs, boots the same
        # guest, and stops them.  Each loop ends by itself after a minute, so none outlives a run that is killed.  The two figures and the
        # work the host did meanwhile are what docs/decisions/0011 is about; the figure under load has no line to be within.
        mq=$m; mqf=$FOREIGN; busy=()
        for _ in $(seq 1 $(( $(nproc) / 2 ))); do timeout 60 bash -c 'while :; do :; done' & busy+=($!); done
        fb_mark; outb=$(boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024); fb_since
        kill "${busy[@]}" 2>/dev/null; wait "${busy[@]}" 2>/dev/null
        mb=$(step_per "$outb")
        if [ -n "$mq" ] && [ -n "$mb" ]; then
            echo "OK   · Linux guest on VMX: with the host made busy the guest still boots and traces; measured, not judged: a traced instruction costs the process $mq ticks with $(tenths "$mqf") CPUs' worth of other work on the host, and $mb with $(tenths "$FOREIGN")"
        elif [ "$mqf" -gt "$FOREIGN_MAX" ]; then	# someone else's work was there before the loops, and with both the guest did not get to its figure
            echo "SKIP · Linux guest on VMX: a traced instruction with the host made busy: NOT MEASURED, the host was doing $(tenths "$mqf") CPUs' worth of other work before this stage added its own, and the guest gave no figure (as it was: ${mq:-?})"
        else
            echo "FAIL · Linux guest on VMX: no figure for a traced instruction with the host made busy (as it was: ${mq:-?}; busy: ${mb:-?})"; fail=1
        fi
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkp.elf -DMUT_VMX_NO_TSC >/dev/null || fail=1
        gb out boot /tmp/sotk-vmkp.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024; RC=$GRC
        m=$(step_per "$out")
        if [ -n "$m" ] && [ "$m" -gt 4000 ]; then
            echo "OK   · broken VMX module (MUT_VMX_NO_TSC): the process sees what tracing costs ($m ticks an instruction): caught"
        else
            fail_or_cut "$out" "broken VMX module (MUT_VMX_NO_TSC) with a traced page: not caught (per instruction: ${m:-?})"
        fi
        for mut in MUT_VM_STEP_EATS_DB MUT_VM_STEP_INTR_OVER_DB; do
            SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkp.elf -D$mut >/dev/null || fail=1
            gb out boot /tmp/sotk-vmkp.elf -initrd /tmp/sotk-vmmp.elf -enable-kvm -cpu host -smp 1 -m 1024; RC=$GRC
            if echo "$out" | grep -qa "init: step tf: traps_plain=1900" && ! step_same "$out"; then
                echo "OK   · broken VMX module ($mut): the self-debugging process loses traps of its own: caught"
            else
                fail_or_cut "$out" "broken VMX module ($mut): not caught"
            fi
        done
    else
        echo "SKIP · Linux guest on the VMX module: set LINUX_BZIMAGE=<bzImage> to run it"
    fi
elif [ "${QEMU_KVM:-0}" = 1 ]; then
    echo "SKIP · VMX root: this host has no nested VT-x (kvm_intel nested != Y)"
fi
# ---- H-008 · the same production kernel on a CPU with neither VMX nor SVM (emulated: no KVM, so this runs on any host).  It boots, says
# the module is there, and the monitor's first SOT_OBJ_VM_* is answered -SOT_ENOSYS (38), which the monitor prints and ends on.  The
# mutant goes on without asking whether the CPU has the extension: it writes to memory the boot never reserved, and the kernel stops
# on a page fault.
# An emulated CPU is not a machine without the extension, and not an AMD one: neither has been tried.
if bash build_vmm.sh - /tmp/sotk-vmm-none.elf >/dev/null 2>&1; then
    noext_boot() { boot "$1" -initrd /tmp/sotk-vmm-none.elf -accel tcg -cpu max,-vmx,-svm -smp 1 -m 1024; }
    SOTK_PRODUCTION=1 SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkn.elf >/dev/null || fail=1
    out=$(noext_boot /tmp/sotk-vmkn.elf); RC=$?
    expect "VM module in a production kernel, on a CPU with neither VMX nor SVM: it boots, and the monitor's first call is answered -SOT_ENOSYS" 33 "$out" \
        "cpu: .* VMX=0 " "boot: VM module present, off until a monitor asks for a VM" "vmm: mapping the guest RAM into the guest \(no VMX\?\) 0xffffffffffffffda"
    SOTK_PRODUCTION=1 SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmknm.elf -DMUT_VMX_UP_NO_READY >/dev/null || fail=1
    out=$(noext_boot /tmp/sotk-vmknm.elf); RC=$?
    if ! echo "$out" | grep -qa "0xffffffffffffffda"; then
        echo "OK   · broken VM module (MUT_VMX_UP_NO_READY): on a CPU with neither extension it does not answer -SOT_ENOSYS: caught"
    else
        echo "FAIL · broken VM module (MUT_VMX_UP_NO_READY): not caught"; fail=1
    fi
else
    echo "FAIL · VM module on a CPU with neither extension: the monitor did not build"; fail=1
fi
# ---- the same module on AMD (svm.c, svm_vm.c): needs nested SVM (kvm_amd nested = 1).  The same claims as above, the SVM bit
# (CPUID 0x80000001:ECX bit 2) in place of the VMX one.  The hidden cost is checked against SOTK_HIDE_MAX (default 300 ticks, the VMX
# guard) and, for a Linux process, SOTK_GUEST_HIDE_MAX (default 4000): under a nested hypervisor that is itself a guest (WSL2 on
# Hyper-V) an exit costs ~180000 ticks and its jitter alone is above both -- there they are reported as FAIL, not relaxed in place.
svm_min() {  # out, column (1 = as it is, 3 = exit hidden)
    echo "$1" | grep -a 'svm:   as it is' | sed -E 's/.*as it is ([0-9]+)\/[0-9]+\/[0-9]+ . handler time hidden ([0-9]+)\/[0-9]+\/[0-9]+ . exit hidden ([0-9]+)\/.*/\1 \2 \3/' | cut -d' ' -f"$2" | head -1
}
HIDE_MAX=${SOTK_HIDE_MAX:-300}; GUEST_HIDE_MAX=${SOTK_GUEST_HIDE_MAX:-4000}
if [ "${QEMU_KVM:-0}" = 1 ] && [ "$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null)" = 1 ]; then
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-svm.elf >/dev/null || fail=1
    out=$(boot /tmp/sotk-svm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    expect "SVM root: a guest kernel does not see the hypervisor, SVM or the hypervisor leaves, and runs to its end" 33 "$out" \
        "a guest kernel sees: CPUID.1:ECX hypervisor=0 svm=0, leaf 0x40000000 eax=0" "svm: .*guest ran to its end" "F1 boot ok"
    if held_boot /tmp/sotk-svm.elf svm; then held=1; else held=0; fi	# H-034, as in the Intel block; this side has never run (no AMD machine)
    raw=$(svm_min "$out" 1); hid=$(svm_min "$out" 3)
    if [ "$held" = 0 ]; then
        echo "SKIP · SVM root: in eight boots the self-test's own calibration never held (a loaded machine?): the hidden cost was not judged"
    elif [ -n "$raw" ] && [ -n "$hid" ] && [ "$hid" -le "$HIDE_MAX" ] && [ "$raw" -ge $((3 * hid)) ]; then
        echo "OK   · SVM root: rdtsc;cpuid;rdtsc costs $hid ticks to the guest (the exit costs $raw as it is)"
    else
        echo "FAIL · SVM root: the exit cost is not hidden enough (as it is: ${raw:-?}, hidden: ${hid:-?}, wanted hidden <= $HIDE_MAX and <= a third of the other)"; fail=1
    fi
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-svmm.elf -DMUT_VMX_NO_HIDE >/dev/null || fail=1
    out=$(boot /tmp/sotk-svmm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    if echo "$out" | grep -qa "a guest kernel sees: CPUID.1:ECX hypervisor=1 svm=1"; then
        echo "OK   · broken SVM root (MUT_VMX_NO_HIDE) lets the guest see the hypervisor and SVM: caught"
    else
        echo "FAIL · broken SVM root (MUT_VMX_NO_HIDE): not caught"; fail=1
    fi
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-svmm.elf -DMUT_VMX_NO_TSC >/dev/null || fail=1
    out=$(boot /tmp/sotk-svmm.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    raw=$(svm_min "$out" 1); hid=$(svm_min "$out" 3)
    if [ -n "$raw" ] && [ -n "$hid" ] && [ "$((3 * hid))" -gt "$raw" ]; then
        echo "OK   · broken SVM root (MUT_VMX_NO_TSC) shows the exit's whole cost to the guest ($hid of $raw ticks): caught"
    else
        echo "FAIL · broken SVM root (MUT_VMX_NO_TSC): not caught (as it is: ${raw:-?}, hidden: ${hid:-?})"; fail=1
    fi
    # ---- the ring-0 guest (guest/ring0.S) on the SVM module: the same claims as on Intel, by other means.  RDTSCP and INVLPGA run on
    # this processor unless they are intercepted (H-024: they were not); INVEPT, INVVPID and CR4.VMXE are not AMD's, so the
    # processor itself refuses them.  NEVER RUN: written on an Intel machine (H-007).  If the first run on AMD fails here, suspect
    # this stage as much as the module.
    { bash build_ring0.sh /tmp/sotk-ring0.bin -DWITH_VMX_INSNS && BIOS=/tmp/sotk-ring0.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0.elf; } >/dev/null || fail=1
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svk0.elf >/dev/null || fail=1
    out=$(boot /tmp/sotk-svk0.elf -initrd /tmp/sotk-vmm-r0.elf -enable-kvm -cpu host -smp 1 -m 1024); RC=$?
    expect "SVM module: a ring-0 guest gets #UD for MONITOR, MWAIT, RDTSCP and INVLPGA, which CPUID says are not there" 33 "$out" \
        "ring0: MONITOR -> #UD" "ring0: MWAIT -> #UD" "ring0: RDTSCP -> #UD" "ring0: INVLPGA -> #UD" "ring0: done"
    expect "SVM module: a ring-0 guest gets #UD for INVEPT and INVVPID and #GP for setting CR4 bit 13, as on Intel" 33 "$out" \
        "ring0: INVEPT -> #UD" "ring0: INVVPID -> #UD" "ring0: CR4.VMXE written -> #GP" "ring0: CR4.VMXE reads back clear"
    # H-035, as in the Intel block: svm_vm.c has always put EXITINTINFO back into EVENTINJ.  NEVER RUN, like the rest of this block.
    { bash build_ring0.sh /tmp/sotk-ring0c.bin -DCUT_DELIVERY && VMM_DEFS=-DVMM_TEST_PROT BIOS=/tmp/sotk-ring0c.bin RAM_MIB=16 bash build_vmm.sh - /tmp/sotk-vmm-r0c.elf; } >/dev/null || fail=1
    out=$(boot /tmp/sotk-svk0.elf -initrd /tmp/sotk-vmm-r0c.elf -enable-kvm -cpu host -smp 1 -m 1024); RC=$?
    expect "SVM module: an interrupt whose delivery a watched stack page cuts in two still arrives, once, after the monitor has seen the write" 33 "$out" \
        "ring0: the interrupt cut off mid-delivery arrived once, after the monitor saw its write to the stack's page" "ring0: done"
    SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svk0m.elf -DMUT_SVM_HIDDEN_INSN_RUNS >/dev/null || fail=1
    out=$(boot /tmp/sotk-svk0m.elf -initrd /tmp/sotk-vmm-r0.elf -enable-kvm -cpu host -smp 1 -m 1024)
    if echo "$out" | grep -qa "ring0: RDTSCP -> ran" && echo "$out" | grep -qa "ring0: INVLPGA -> ran"; then
        echo "OK   · broken SVM module (MUT_SVM_HIDDEN_INSN_RUNS): RDTSCP and INVLPGA run in the guest: caught"
    else
        echo "FAIL · broken SVM module (MUT_SVM_HIDDEN_INSN_RUNS): not caught"; fail=1
    fi
    # ---- a real Linux on the SVM module: the same VMM, the same bzImage (LINUX_BZIMAGE).  On AMD Linux calibrates the TSC against the
    # PIT, HPET and PM timer (there is no CPUID leaf 0x15 for it): the VMM's machine is a PC with both, which is what this stage needs.
    if [ -n "${LINUX_BZIMAGE:-}" ] && [ -r "$LINUX_BZIMAGE" ]; then
        bash guest_kernel_id.sh "$LINUX_BZIMAGE" || fail=1
        bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm.elf >/dev/null || fail=1
        sguest_boot() {  # kernel.elf: a nested guest is slow, so no 5 s root leash and a longer timeout than boot()'s
            timeout 300 qemu-system-x86_64 -kernel "$1" -initrd /tmp/sotk-vmm.elf -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024 2>&1
        }
        guest_min() { echo "$1" | grep -a 'rdtsc;cpuid;rdtsc from a Linux process' | sed -E 's/.*min ([0-9]+).*/\1/' | head -1; }
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svk.elf -DROOT_WAIT_FOREVER >/dev/null || fail=1
        gb out sguest_boot /tmp/sotk-svk.elf; RC=$GRC; FOREIGN=$GFOREIGN
        expect "Linux guest: boots to its init on the SVM module and sees no hypervisor, no VMX, no SVM and no AVX" 33 "$out" \
            "Linux version 6\." "init: hello from the Linux guest" "init: /proc/cpuinfo flags: hypervisor absent, vmx absent, avx absent" \
            "init: /proc/cpuinfo flags: svm absent" "init: CPUID 0x80000001:ECX svm=0" "init: CPUID.1:ECX hypervisor=0 vmx=0" \
            "init: CPUID 0x40000000 eax=0" "vmm: the guest asked for a reset: done" "ACPI: Using IOAPIC for interrupt routing" \
            "clocksource: Switched to clocksource (tsc|hpet)" "vmm: vector 0x0*ec injected 0x0*[1-9a-f][0-9a-f]+ times"
        if echo "$out" | grep -qaE "unchecked MSR access error|Call Trace|Kernel panic"; then
            echo "FAIL · Linux guest on SVM: its log has an MSR error, a call trace or a panic"; fail=1
        else
            echo "OK   · Linux guest on SVM: a clean log (no unchecked MSR access, no call trace, no panic)"
        fi
        m=$(guest_min "$out")
        timed "$([ -n "$m" ] && [ "$m" -le "$GUEST_HIDE_MAX" ] && echo 1 || echo 0)" "$([ -n "$m" ] && echo 1 || echo 0)" \
            "Linux guest on SVM: rdtsc;cpuid;rdtsc costs a process $m ticks at best" \
            "Linux guest on SVM: the exit's cost is not hidden from a process enough (best: ${m:-?}, wanted <= $GUEST_HIDE_MAX)" "$out"
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svkm.elf -DROOT_WAIT_FOREVER -DMUT_VMX_NO_HIDE >/dev/null || fail=1
        gb out sguest_boot /tmp/sotk-svkm.elf; RC=$GRC
        if echo "$out" | grep -qa "init: /proc/cpuinfo flags: hypervisor PRESENT" && echo "$out" | grep -qa "init: CPUID 0x80000001:ECX svm=1"; then
            echo "OK   · broken SVM root (MUT_VMX_NO_HIDE): the Linux guest sees the hypervisor and SVM: caught"
        else
            fail_or_cut "$out" "broken SVM root (MUT_VMX_NO_HIDE) with a Linux guest: not caught"
        fi
        # ---- I1 (docs/hybrid-guest-plan.md): page permissions from outside.  The monitor is built with its test window (VMM_TEST_PROT:
        # three ports a real guest's monitor never has); init finds the frame of a page of its own and asks for it to lose execute, then
        # write.  One exit each, at that page, with the access that was forbidden, and the instruction still completes.
        VMM_DEFS=-DVMM_TEST_PROT bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmmp.elf >/dev/null || fail=1
        sguestp_boot() {  # kernel.elf: the same, with the monitor that has its test window
            timeout 300 qemu-system-x86_64 -kernel "$1" -initrd /tmp/sotk-vmmp.elf -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024 2>&1
        }
        gb out sguestp_boot /tmp/sotk-svk.elf; RC=$GRC
        expect "Linux guest on SVM: a page made no-execute traps one fetch at its own address, read-only traps one write; an unmapped range is refused" 33 "$out" \
            "init: prot nx: rc=0 read_hits=0 hits=1 rip_ok=1 gpa_ok=1 qual=4 ret=310 vmi=1" \
            "init: prot ro: rc=0 read_hits=0 hits=1 gpa_ok=1 qual=2 gla_ok=[12] ret=43 value=181" \
            "init: prot unmapped: rc=4294967274" "vmm: the guest asked for a reset: done"
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkp.elf -DROOT_WAIT_FOREVER -DMUT_VM_PROT_IGNORED >/dev/null || fail=1
        gb out sguestp_boot /tmp/sotk-vmkp.elf; RC=$GRC
        if echo "$out" | grep -qa "init: prot nx: rc=0 read_hits=0 hits=0"; then
            echo "OK   · broken SVM module (MUT_VM_PROT_IGNORED): the call answers 0 and the page still executes: caught"
        else
            fail_or_cut "$out" "broken SVM module (MUT_VM_PROT_IGNORED): not caught"
        fi
        echo "SKIP · Linux guest on SVM: single-step (I2) is not implemented on AMD: the module answers -SOT_ENOSYS"
    else
        echo "SKIP · Linux guest on the SVM module: set LINUX_BZIMAGE=<bzImage> to run it"
    fi
elif [ "${QEMU_KVM:-0}" = 1 ] && grep -qw svm /proc/cpuinfo; then
    echo "SKIP · SVM root: this host has no nested SVM (kvm_amd nested != 1)"
fi
if [ "${QEMU_KVM:-0}" = 1 ]; then
    out=$(boot /tmp/sotk-good.elf -enable-kvm -cpu host); RC=$?
    expect "correct kernel boots under KVM (-cpu host)" 33 "$out" "F1 boot ok" "0 writable\+executable"
    p50=$(echo "$out" | tr -d '\000' | sed -n 's/.*MITIGATION LEVEL 0 (none): portal round trip net p50=\([0-9]*\).*/\1/p')
    RC=33; [ -n "$p50" ] && [ "$p50" -lt 3000 ] || RC=1
    ip50=$(echo "$out" | tr -d '\000' | sed -n 's/.*ipc: call+reply round trip.*p50=\([0-9]*\) .*/\1/p')
    RC=33; [ -n "$ip50" ] && [ "$ip50" -lt 5000 ] || RC=1
    expect "IPC under KVM: call+reply round trip p50 = ${ip50:-?} cycles, guard < 5000" 33 "$out"
    expect "fast path under KVM: portal round trip p50 (no mitigations) = ${p50:-?} cycles, guard < 3000" 33 "$out"
fi
bash build_kernel.sh /tmp/sotk-panic.elf -DSELFTEST_PANIC >/dev/null || fail=1
out=$(boot /tmp/sotk-panic.elf -cpu max); RC=$?
expect "boot_alloc after handoff is a panic, exit 35" 35 "$out" "PANIC: kassert failed: !ba_frozen"
bash build_kernel.sh /tmp/sotk-wx.elf -DSELFTEST_WX_BUG >/dev/null || fail=1
out=$(boot /tmp/sotk-wx.elf -cpu max); RC=$?
expect "a W+X .text is caught by the audit, exit 35" 35 "$out" "PANIC: kassert failed: now.leaves > 0 && now.writable_exec == 0"

# ---- SMP stress (F2's deadlock test, with real concurrency): CPU 0 watchdog, CPU 1 kills/creates arenas, the rest
# enter and leave the kernel on the BKL.  The correct designs must pass; the forbidden ones must FAIL.
stress() {  # desc rc-wanted pattern extra-flags...
    local desc=$1 want=$2 pat=$3; shift 3
    bash build_kernel.sh /tmp/sotk-st.elf -DSELFTEST_SMP "$@" >/dev/null 2>&1 || { echo "FAIL · build for: $desc"; fail=1; return; }
    out=$(boot /tmp/sotk-st.elf -cpu max -smp 4); RC=$?
    expect "$desc" "$want" "$out" "$pat"
}
stress "SMP stress: async kill, polling spin (the design)" 33 "smp-stress: ok"
stress "SMP stress: kill waits for acks but the spin polls (the other fix): passes" 33 "smp-stress: ok" -DSELFTEST_KILL_WAITS
stress "SMP stress: blind spin with async kill: passes (only the waiting kill deadlocks)" 33 "smp-stress: ok" -DSELFTEST_BLIND_SPIN
stress "SMP stress: kill waits + BLIND spin DEADLOCKS and the watchdog says so" 35 "PANIC: deadlock: cpu [0-9]+ made no progress" -DSELFTEST_KILL_WAITS -DSELFTEST_BLIND_SPIN
stress "SMP stress: no epoch check on entry -> use-after-free is caught" 35 "PANIC: use-after-free" -DSELFTEST_NO_EPOCH_CHECK
stress "SMP stress: reap ignores the acks -> use-after-free is caught" 35 "PANIC: use-after-free" -DMUT_REAP_NO_ACK
stress "SMP stress: reap keeps the dead arena's caps -> the leak is caught" 35 "kassert failed: k_retype" -DMUT_REAP_KEEP_CAPS
if [ "${QEMU_KVM:-0}" = 1 ]; then
    bash build_kernel.sh /tmp/sotk-soak.elf -DSELFTEST_SMP -DSTRESS_ITERS=1000000 >/dev/null || fail=1
    out=$(boot /tmp/sotk-soak.elf -enable-kvm -cpu host -smp 6); RC=$?
    expect "SMP soak under KVM: 10^6 kill/create cycles on 6 CPUs" 33 "$out" "smp-stress: 1000000 kills, 1000000 reaps" "smp-stress: ok"
fi
if [ "${SOAK:-0}" = 1 ]; then
    bash build_kernel.sh /tmp/sotk-soak7.elf -DSELFTEST_SMP -DSTRESS_ITERS=10000000 >/dev/null || fail=1
    out=$(timeout 900 qemu-system-x86_64 -kernel /tmp/sotk-soak7.elf -enable-kvm -cpu host -smp 8 -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 2>&1); RC=$?
    expect "SMP soak under KVM: 10^7 kill/create cycles on 8 CPUs (SOAK=1, ~1 min)" 33 "$out" "smp-stress: 10000000 kills, 10000000 reaps" "smp-stress: ok"
fi

# ---- the root task: a boot module loaded as an ELF, run in ring 3, handed the boot info
# (el root task ya se construyo arriba, antes de la etapa de KVM que lo arranca)
out=$(boot /tmp/sotk-good.elf -initrd /tmp/sotk-root.elf -cpu max -smp 2); RC=$?
expect "root task: loaded from the boot module, sees the boot info, exits" 33 "$out" \
    "root: module .* loaded, entry 8000400000, starting" "root: hello from the root task; 0x[0-9a-f]+ MiB" \
    "0x0000000000000002 CPU\(s\)" "root: kernel objects ok, 0x[0-9a-f]+ checks" "io: bytes written through an IOPort capability" "irq: I/O APIC at fec00000" "root: exited" "F1 boot ok"
python3 make_bad_elfs.py /tmp/sotk-root.elf /tmp/sotk-bad >/dev/null || fail=1
for f in /tmp/sotk-bad/*.elf; do
    out=$(boot /tmp/sotk-good.elf -initrd "$f" -cpu max); RC=$?
    expect "hostile boot module '$(basename "$f" .elf)' is refused and the kernel carries on" 33 "$out" \
        "root: the boot module is not a loadable ELF64 executable: refused" "F1 boot ok"
done
for m in "MUT_OBJ_NO_ZERO:zero on reuse" "MUT_OBJ_NO_SWEEP:the copy's mapping was torn down" "MUT_OBJ_NO_SPLICE:chain: C still valid" "MUT_OBJ_NO_WAKE:the caller blocked on B" "MUT_OBJ_NO_TCBKILL:...no thread of A is left" "MUT_OBJ_NO_RIPCHECK:a kernel rip is refused" "MUT_FAULT_REPLY_CLOBBER:...number 41 in rax" "MUT_SYSRET_NO_ADVANCE:...number 41 in rax" "MUT_VTSC_NO_COMPENSATE:two RDTSC in a row show native cost" "MUT_UT_RESET_FORGETS:...and was told the budget could not be emptied" "MUT_TCB_START_KEEPS_REGS:...at the entry TCB_START gave" "MUT_RECV_KEEPS_REPLY:caller A was told its call failed" "MUT_SYSRET_ANY_LABEL:the long-way answer arrived untouched" "MUT_FF_NO_WRITE_CHECK:a read-only frame is no fault frame" "MUT_FF_STALE_USE:...its frame is gone" "MUT_OBJ_KEEP_CNODE_CAPS:cnode create/copy/kill round" "MUT_IPC_NO_GRANT_CHECK:...the capability did not" "MUT_IO_NO_RANGE:...refuses the keyboard controller" "MUT_DEV_ALLOW_RAM:RAM is not device memory" "MUT_DEV_NO_SWEEP:K1: ...and its mapping went with it" "MUT_DEV_NO_REVOKE:K1: ...the copy can no longer map" "MUT_SUSPEND_NO_RESTART:...with the label we sent|still running after 5 s"; do
    bash build_kernel.sh /tmp/sotk-mut.elf -D"${m%%:*}" >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -cpu max -smp 2); RC=$?
    expect "broken objs (${m%%:*}) is caught by the root task" 33 "$out" "CHECK FAILED: ${m#*:}"
done
# ---- defects that used to stop the kernel (a panic, not a failed check): the root task must not reach them, and the broken kernels must
for m in "MUT_NO_BKL:PANIC: kassert failed: bkl_mine()" "MUT_WQ_NO_COMPACT:PANIC: kassert failed: w->len < MAX_THREADS" "MUT_SETPRIO_STALE:PANIC: kassert failed: rq_len\\[t->prio\\] < MAX_THREADS"; do
    bash build_kernel.sh /tmp/sotk-mut.elf -D"${m%%:*}" >/dev/null || fail=1
    out=$(boot /tmp/sotk-mut.elf -initrd /tmp/sotk-root.elf -cpu max -smp 2); RC=$?
    expect "broken kernel (${m%%:*}) stops with the old panic" 35 "$out" "${m#*:}"
done
bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_SLEEP_WRAP >/dev/null || fail=1
out=$(boot /tmp/sotk-mut.elf -cpu max); RC=$?
expect "a sleep deadline that wraps (MUT_SLEEP_WRAP) is caught by the scheduler test" 35 "$out" "PANIC: kassert failed: sched_deadline"
# ---- K-005 · the scheduler test's spinner used to spin 100M ticks of the TSC while its sleeper counted 20 ticks of the timer: two clocks.  A host
# that held the virtual CPU a dozen milliseconds made the test fail with the scheduler in order (seen once in a gate run on 2026-12-25; with six
# busy loops on QEMU's own core, 12 boots of 12 under KVM and 6 of 6 under TCG).  The spinner now waits for a mark the sleeper leaves, with the TSC
# only as a cap.  Three stages: the test still catches a sleeper that wakes late; a hole in the timer made on purpose does not fail it; and the
# spin as it was fails under that same hole.
bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_SLEEP_WAKES_LATE >/dev/null || fail=1
out=$(boot /tmp/sotk-mut.elf -cpu max); RC=$?
expect "a sleeper woken five seconds late (MUT_SLEEP_WAKES_LATE) is caught by the scheduler test: the spinner ran out its cap first" 35 "$out" "PANIC: kassert failed: pc < pa"
bash build_kernel.sh /tmp/sotk-hole.elf -DSELFTEST_SCHED_HOLE >/dev/null || fail=1
out=$(boot /tmp/sotk-hole.elf -cpu max); RC=$?
expect "scheduler test: a timer held for 200M TSC ticks in the middle of the spin (what a busy host does) does not fail it" 33 "$out" \
    "sched: the timer was held for [0-9]+ TSC ticks from timer tick 10" "sched: preemption, yield, sleep/wake and strict priority order verified"
bash build_kernel.sh /tmp/sotk-mut.elf -DSELFTEST_SCHED_HOLE -DMUT_SPIN_BY_TSC >/dev/null || fail=1
out=$(boot /tmp/sotk-mut.elf -cpu max); RC=$?
expect "the spin as it was, counted on the TSC (MUT_SPIN_BY_TSC), fails the scheduler test under that same hole" 35 "$out" "sched: the timer was held" "PANIC: kassert failed: pc < pa"
bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_NOSCHED_YIELD >/dev/null || fail=1
out=$(boot /tmp/sotk-mut.elf -cpu max -smp 1); RC=$?
expect "Yield with no scheduler (MUT_NOSCHED_YIELD) is a page fault in ring 0, as it was" 35 "$out" "PANIC: exception 14 \\(page fault\\)"
bash build_kernel.sh /tmp/sotk-sipi.elf -DSELFTEST_BAD_SIPI >/dev/null || fail=1
out=$(boot /tmp/sotk-sipi.elf -cpu max -smp 4); RC=$?
expect "a wrong SIPI vector: the AP never comes up and the kernel says so, exit 35" 35 "$out" "PANIC: kassert failed: cpus_online >= want"
# ---- the real-hardware boot path rehearsed under UEFI: GRUB -> Multiboot2 -> framebuffer console, result read off the screen
bash ./baremetal_boot_test.sh 2 || fail=1
for m in nox2apic notsc; do bash ./baremetal_boot_test.sh 1 $m || fail=1; done      # the ways a real machine can differ from QEMU: the kernel must say what is wrong, on the screen
rm -f /tmp/sotk-times.$$
exit $fail
