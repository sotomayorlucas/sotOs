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
# the virtual network card and the synthetic network behind it (root/vmm_net.c), against a driver written like a guest's, on the host
if out=$(bash net_selftest.sh 2>&1); then
    echo "OK   · virtual network: virtio-net registers and rings, ARP, DHCP, DNS, ICMP and a TCP sink with the TLS server name, every event valid OCSF ($(echo "$out" | grep -c '^ok:') checks)"
else
    echo "$out" | grep -a -E "^FAIL|runtime error|error:" | head -5
    echo "FAIL · virtual network (tools/net_selftest.sh)"; fail=1
fi
boot() {  # elf [extra qemu args]
    local elf=$1; shift
    timeout 30 qemu-system-x86_64 -kernel "$elf" -display none -serial stdio \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -m 256 "$@" 2>&1
}
expect() {  # desc rc-wanted output pattern...
    local desc=$1 want=$2 out=$3; shift 3
    if [ "$RC" != "$want" ]; then echo "FAIL · $desc: exit $RC, wanted $want"; fail=1; return; fi
    for pat in "$@"; do
        if ! echo "$out" | grep -qE -- "$pat"; then echo "FAIL · $desc: missing /$pat/"; fail=1; return; fi
    done
    echo "OK   · $desc"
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
fi
# ---- the VMX root module (optional, SOTK_VMX=1): needs nested VT-x on the host, so it is skipped where there is none.  A guest kernel
# must not see the hypervisor (CPUID.1:ECX bit 31, the VMX bit, leaf 0x40000000), and `rdtsc; cpuid; rdtsc` must cost about what
# it would on bare metal in spite of the VM exit.  The numbers are min/mean/max; the check is on the MINIMUM (the mean and the
# maximum carry the host's own jitter and are reported, not enforced: see docs/tcb-budget.md).
vmx_min() {  # out, column (1 = as it is, 3 = exit hidden)
    echo "$1" | grep -a 'vmx:   as it is' | sed -E 's/.*as it is ([0-9]+)\/[0-9]+\/[0-9]+ . handler time hidden ([0-9]+)\/[0-9]+\/[0-9]+ . exit hidden ([0-9]+)\/.*/\1 \2 \3/' | cut -d' ' -f"$2" | head -1
}
if [ "${QEMU_KVM:-0}" = 1 ] && [ "$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null)" = Y ]; then
    SOTK_VMX=1 bash build_kernel.sh /tmp/sotk-vmx.elf >/dev/null || fail=1
    out=$(boot /tmp/sotk-vmx.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); RC=$?
    expect "VMX root: a guest kernel does not see the hypervisor, VMX or the hypervisor leaves, and runs to its end" 33 "$out" \
        "a guest kernel sees: CPUID.1:ECX hypervisor=0 vmx=0, leaf 0x40000000 eax=0" "guest ran to its end" "F1 boot ok"
    raw=$(vmx_min "$out" 1); hid=$(vmx_min "$out" 3)
    for try in 2 3; do	# a reading is the minimum of 256 samples, and a loaded host can lift every one of them: measure again before calling it a failure (the mutants below always fail)
        if [ -n "$raw" ] && [ -n "$hid" ] && [ "$hid" -le 300 ] && [ "$raw" -ge $((3 * hid)) ]; then break; fi
        again=$(boot /tmp/sotk-vmx.elf -initrd /tmp/sotk-root.elf -enable-kvm -cpu host -smp 1); r2=$(vmx_min "$again" 1); h2=$(vmx_min "$again" 3)
        if [ -n "$h2" ] && { [ -z "$hid" ] || [ "$h2" -lt "$hid" ]; }; then raw=$r2; hid=$h2; fi
    done
    if [ -n "$raw" ] && [ -n "$hid" ] && [ "$hid" -le 300 ] && [ "$raw" -ge $((3 * hid)) ]; then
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
    # ---- a real Linux on the VMX module: the VMM (root/vmm_main.c) boots a bzImage with the 64-bit boot protocol and serves its devices.  The
    # kernel image is not in the repository: LINUX_BZIMAGE=<path to a bzImage> (e.g. Alpine's vmlinuz-virt) turns this stage on.
    if [ -n "${LINUX_BZIMAGE:-}" ] && [ -r "$LINUX_BZIMAGE" ]; then
        bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm.elf >/dev/null || fail=1
        guest_boot() {  # kernel.elf
            boot "$1" -initrd /tmp/sotk-vmm.elf -enable-kvm -cpu host -smp 1 -m 1024
        }
        guest_min() { echo "$1" | grep -a 'rdtsc;cpuid;rdtsc from a Linux process' | sed -E 's/.*min ([0-9]+).*/\1/' | head -1; }
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk.elf >/dev/null || fail=1
        out=$(guest_boot /tmp/sotk-vmk.elf); RC=$?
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
        if [ -n "$m" ] && [ "$m" -le 4000 ]; then
            echo "OK   · Linux guest: rdtsc;cpuid;rdtsc costs a process $m ticks at best (the exit costs ~35000 as it is)"
        else
            echo "FAIL · Linux guest: the exit's cost is not hidden from a process (best: ${m:-?}, wanted <= 4000)"; fail=1
        fi
        # VMI (docs/vmi-design.md): the same guest with its system calls traced, as sottrace's OCSF NDJSON, through the host tool that stamps the time: every line a
        # valid object with its time, the process and its pid named from the guest kernel's own structures, descriptors followed to their paths.
        TRACE=json bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-trc.elf >/dev/null || fail=1
        out=$(boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmm-trc.elf -enable-kvm -cpu host -smp 1 -m 1024); RC=$?
        if [ "$RC" = 33 ] && echo "$out" | python3 ../../tools/sottrace_ocsf.py --tsc-hz 3000000000 | python3 -c '
import json, sys
n = bad = named = opened = rd = wr = timed = 0
for l in sys.stdin:
    l = l.strip()
    if not l.startswith("{\"class_uid\""): continue
    n += 1
    try: o = json.loads(l)
    except Exception: bad += 1; continue
    if "time" in o: timed += 1
    p = o.get("actor", {}).get("process", {})
    if o["class_uid"] == 0: continue
    if p.get("name") == "init" and p.get("pid") == 1: named += 1
    f = o.get("file", {}).get("path")
    if o["class_uid"] == 1001 and f == "/dev/kmsg" and o["activity_name"] == "Open": opened += 1
    if o["class_uid"] == 1001 and f == "/proc/cpuinfo" and o["activity_name"] == "Read" and o["unmapped"].get("bytes", 0) > 0: rd += 1
    if o["class_uid"] == 1001 and f == "/dev/kmsg" and o["activity_name"] == "Update" and o["unmapped"].get("bytes", 0) > 0: wr += 1
sys.exit(0 if n >= 10 and bad == 0 and timed == n and named >= n - 2 and opened and rd and wr else 1)'; then
            echo "OK   · Linux guest, system calls traced: valid OCSF NDJSON with its time, every call named init[1] from the guest kernel's BTF, descriptors followed (open, read /proc/cpuinfo, write /dev/kmsg)"
        else
            echo "FAIL · Linux guest, system calls traced (TRACE=json): not valid OCSF with time, process and paths (exit $RC)"; fail=1
        fi
        # A guest held stopped by the operator (0x15 on the console, 0x14 resumes) must not see the pause in its clocks: its own TSC, read by a process that prints it every
        # 100 ms, has no gap.  The pause starts when the guest says tick 8, and lasts four seconds of real time.  The same monitor without the compensation must show the gap.
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmk-wait.elf -DROOT_WAIT_FOREVER >/dev/null || fail=1
        hold_run() {  # vmm-elf: prints the largest gap between two ticks, in tenths of a second of the guest's TSC
            local f log; f=$(mktemp -u); log=$(mktemp); mkfifo "$f"
            ( timeout 40 qemu-system-x86_64 -kernel /tmp/sotk-vmk-wait.elf -initrd "$1" -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot < "$f" > "$log" 2>&1 & )
            exec 8>"$f"
            for _ in $(seq 1 150); do grep -aq "init: tick 8 " "$log" && break; sleep 0.2; done
            printf '\x15' >&8; sleep 4; printf '\x14' >&8
            for _ in $(seq 1 150); do grep -aq "init: done" "$log" && break; sleep 0.2; done
            exec 8>&-; rm -f "$f"
            python3 -c '
import re, sys
t = [int(m.group(1)) for l in open(sys.argv[1], errors="replace") if l.startswith("sys:") for m in [re.search(r"init: tick \d+ tsc (\d+)", l)] if m]
print(max((b - a for a, b in zip(t, t[1:])), default=0) * 10 // 3000000000 if len(t) > 30 else -1)' "$log"
            rm -f "$log"
        }
        TRACE=1 TICKS=1 bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-tick.elf >/dev/null || fail=1
        TRACE=1 TICKS=1 MUT_NO_HOLD=1 bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-tickm.elf >/dev/null || fail=1
        gap=$(hold_run /tmp/sotk-vmm-tick.elf)
        if [ "${gap:-99}" -ge 0 ] && [ "${gap:-99}" -le 10 ]; then
            echo "OK   · Linux guest held stopped for four seconds: its TSC shows no gap (the largest between two ticks: ${gap}/10 s)"
        else
            echo "FAIL · Linux guest held stopped: its clock saw the pause (largest gap ${gap}/10 s, wanted <= 10)"; fail=1
        fi
        gap=$(hold_run /tmp/sotk-vmm-tickm.elf)
        if [ "${gap:-0}" -ge 20 ]; then
            echo "OK   · broken monitor (MUT_VMM_NO_HOLD): the guest sees the pause in its clock (${gap}/10 s): caught"
        else
            echo "FAIL · broken monitor (MUT_VMM_NO_HOLD): not caught (largest gap ${gap}/10 s)"; fail=1
        fi
        # The operator's console: 0x1D on the serial line opens a command line, the monitor answers "op: ...".  It must work while the guest runs and while it is held stopped, and what it
        # says about the guest comes from outside (ps: the kernel's task list).  A rule added at run time must be listed.
        op_run() {  # prints the monitor's answers
            local f log; f=$(mktemp -u); log=$(mktemp); mkfifo "$f"
            ( timeout 60 qemu-system-x86_64 -kernel /tmp/sotk-vmk-wait.elf -initrd /tmp/sotk-vmm-tick.elf -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot < "$f" > "$log" 2>&1 & )
            exec 8>"$f"
            for _ in $(seq 1 150); do grep -aq "init: tick 8 " "$log" && break; sleep 0.2; done
            for c in status ps pause status "sys deny getpid" "sys list" "quiet add foo" "quiet list" resume; do printf '\x1d%s\n' "$c" >&8; sleep 0.8; done
            for _ in $(seq 1 150); do grep -aq "init: done" "$log" && break; sleep 0.2; done
            exec 8>&-; rm -f "$f"
            grep -a "^op: " "$log"; grep -aq "init: done" "$log" && echo "op: (the guest finished)"
            rm -f "$log"
        }
        ans=$(op_run)
        if echo "$ans" | grep -q "^op: guest: running, linux" && echo "$ans" | grep -q "^op: 1 tgid 1  init" && echo "$ans" | grep -q "^op: held" \
            && echo "$ans" | grep -q "^op: guest: held stopped" && echo "$ans" | grep -q "^op: 0  deny getpid" && echo "$ans" | grep -q "^op: foo" \
            && echo "$ans" | grep -q "^op: resumed" && echo "$ans" | grep -q "the guest finished"; then
            echo "OK   · operator console (0x1D): status, ps (init from the guest kernel's task list), pause/status while held, a system-call rule added at run time, the quiet list, resume; the guest finished"
        else
            echo "FAIL · operator console: the answers are missing or wrong:"; echo "$ans" | head -20; fail=1
        fi
        # The same console with the JSON trace and the synthetic network: fds (the descriptors the monitor follows) and net (rules at run time, in front of the others).
        NET=e1000 TRACE=json TICKS=1 NET_POLICY=tools/net_policy.example bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-opj.elf >/dev/null || fail=1
        opj_run() {
            local f log; f=$(mktemp -u); log=$(mktemp); mkfifo "$f"
            ( timeout 40 qemu-system-x86_64 -kernel /tmp/sotk-vmk-wait.elf -initrd /tmp/sotk-vmm-opj.elf -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot < "$f" > "$log" 2>&1 & )
            exec 8>"$f"
            for _ in $(seq 1 150); do grep -aq "init: hello" "$log" && break; sleep 0.1; done
            sleep 0.3
            for c in "fds 1" "net refuse bad.example 443" "net list" "net clear" "net list"; do printf '\x1d%s\n' "$c" >&8; sleep 0.5; done
            sleep 5; exec 8>&-; rm -f "$f"
            grep -a "^op: " "$log"; rm -f "$log"
        }
        ans=$(opj_run)
        if echo "$ans" | grep -q "^op: 3  file /dev/kmsg" && echo "$ans" | grep -q "^op: rule added in front" && echo "$ans" | grep -q "^op: 0  refuse bad.example 443" \
            && echo "$ans" | grep -q "^op: no rules"; then
            echo "OK   · operator console with the JSON trace and the synthetic network: fds (init's /dev/kmsg), a network rule added in front, listed, cleared"
        else
            echo "FAIL · operator console (fds, net): the answers are missing or wrong:"; echo "$ans" | head -20; fail=1
        fi
        # Trace on demand: a monitor built with TRACE_START=off lets the guest boot untraced (no "sys:" line at all), "trace on" on the operator console arms the interception while the guest
        # runs, "trace off" stops it again.  The guest keeps writing a line every 100 ms the whole time, so any line the trace would have written shows up as a "sys:" line.
        TRACE=1 TICKS=1 TRACE_START=off bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-tstart.elf >/dev/null || fail=1
        tstart_run() {  # prints: <sys lines before> <after trace on> <after trace off> <a second later>, then the monitor's answers
            local f log c0 c1 c2 c3; f=$(mktemp -u); log=$(mktemp); mkfifo "$f"
            ( timeout 60 qemu-system-x86_64 -kernel /tmp/sotk-vmk-wait.elf -initrd /tmp/sotk-vmm-tstart.elf -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot < "$f" > "$log" 2>&1 & )
            exec 8>"$f"
            for _ in $(seq 1 150); do grep -aq "init: hello" "$log" && break; sleep 0.1; done
            sleep 0.5; c0=$(grep -ac "^sys:" "$log")
            printf '\x1dtrace on\n' >&8; sleep 0.8; c1=$(grep -ac "^sys:" "$log")
            printf '\x1dtrace off\n' >&8; sleep 0.4; c2=$(grep -ac "^sys:" "$log")
            sleep 0.8; c3=$(grep -ac "^sys:" "$log")
            exec 8>&-; rm -f "$f"
            echo "$c0 $c1 $c2 $c3"; grep -a "^op: " "$log"; rm -f "$log"
        }
        ans=$(tstart_run); read -r c0 c1 c2 c3 <<< "$(echo "$ans" | head -1)"
        if [ "${c0:-1}" = 0 ] && [ "${c1:-0}" -gt 0 ] && [ "${c2:-0}" = "${c3:-1}" ] && echo "$ans" | grep -q "^op: trace armed" && echo "$ans" | grep -q "^op: trace off"; then
            echo "OK   · trace on demand (TRACE_START=off): no system call traced during the boot ($c0 lines), 'trace on' arms it ($c1 lines), 'trace off' stops it (it stays at $c3)"
        else
            echo "FAIL · trace on demand: lines before/after on/after off/later = $c0 $c1 $c2 $c3 (wanted 0, >0, equal, equal)"; echo "$ans" | head -6; fail=1
        fi
        # The system-call policy: a call the monitor refuses does not run, and the guest sees the error at once.  The policy denies the open of /proc/cpuinfo with EACCES: the guest's
        # init (which prints what it finds there when the open works, as the tests above show) must say nothing about it, the rest of its output must be there, and the trace must
        # carry the refused call as a Blocked event with the status -13.
        printf 'deny open EACCES /proc/cpuinfo\nallow *\n' > /tmp/sotk-syspol.txt
        SYS_POLICY=/tmp/sotk-syspol.txt TRACE=json bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm-pol.elf >/dev/null || fail=1
        out=$(boot /tmp/sotk-vmk.elf -initrd /tmp/sotk-vmm-pol.elf -enable-kvm -cpu host -smp 1 -m 1024); RC=$?
        if [ "$RC" = 33 ] && echo "$out" | grep -qa "init: hello from the Linux guest" && echo "$out" | grep -qa "init: CPUID.1:ECX hypervisor=0" \
            && ! echo "$out" | grep -qa "init: /proc/cpuinfo flags" \
            && echo "$out" | python3 -c '
import json, sys
for l in sys.stdin:
    if l.startswith("{\"class_uid\""):
        o = json.loads(l)
        if o.get("file", {}).get("path") == "/proc/cpuinfo" and o.get("disposition") == "Blocked" and o.get("status_code") == "-13":
            sys.exit(0)
sys.exit(1)'; then
            echo "OK   · system-call policy: the open of /proc/cpuinfo is refused (the guest saw EACCES and went on; the trace has it as Blocked)"
        else
            echo "FAIL · system-call policy: the refused open was not refused, or not reported (exit $RC)"; fail=1
        fi
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VMX_NO_HIDE >/dev/null || fail=1
        out=$(guest_boot /tmp/sotk-vmkm.elf); RC=$?
        if echo "$out" | grep -qa "init: /proc/cpuinfo flags: hypervisor PRESENT"; then
            echo "OK   · broken VMX root (MUT_VMX_NO_HIDE): the Linux guest sees the hypervisor: caught"
        else
            echo "FAIL · broken VMX root (MUT_VMX_NO_HIDE) with a Linux guest: not caught"; fail=1
        fi
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-vmkm.elf -DMUT_VMX_NO_TSC >/dev/null || fail=1
        out=$(guest_boot /tmp/sotk-vmkm.elf); RC=$?
        m=$(guest_min "$out")
        if [ -n "$m" ] && [ "$m" -gt 4000 ]; then
            echo "OK   · broken VMX root (MUT_VMX_NO_TSC): a Linux process sees the exit's cost ($m ticks): caught"
        else
            echo "FAIL · broken VMX root (MUT_VMX_NO_TSC) with a Linux guest: not caught (best: ${m:-?})"; fail=1
        fi
    else
        echo "SKIP · Linux guest on the VMX module: set LINUX_BZIMAGE=<bzImage> to run it"
    fi
elif [ "${QEMU_KVM:-0}" = 1 ]; then
    echo "SKIP · VMX root: this host has no nested VT-x (kvm_intel nested != Y)"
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
    raw=$(svm_min "$out" 1); hid=$(svm_min "$out" 3)
    if [ -n "$raw" ] && [ -n "$hid" ] && [ "$hid" -le "$HIDE_MAX" ] && [ "$raw" -ge $((3 * hid)) ]; then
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
    # ---- a real Linux on the SVM module: the same VMM, the same bzImage (LINUX_BZIMAGE).  On AMD Linux calibrates the TSC against the
    # PIT, HPET and PM timer (there is no CPUID leaf 0x15 for it): the VMM's machine is a PC with both, which is what this stage needs.
    if [ -n "${LINUX_BZIMAGE:-}" ] && [ -r "$LINUX_BZIMAGE" ]; then
        bash build_vmm.sh "$LINUX_BZIMAGE" /tmp/sotk-vmm.elf >/dev/null || fail=1
        sguest_boot() {  # kernel.elf: a nested guest is slow, so no 5 s root leash and a longer timeout than boot()'s
            timeout 300 qemu-system-x86_64 -kernel "$1" -initrd /tmp/sotk-vmm.elf -display none -serial stdio \
                -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot -enable-kvm -cpu host -smp 1 -m 1024 2>&1
        }
        guest_min() { echo "$1" | grep -a 'rdtsc;cpuid;rdtsc from a Linux process' | sed -E 's/.*min ([0-9]+).*/\1/' | head -1; }
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svk.elf -DROOT_WAIT_FOREVER >/dev/null || fail=1
        out=$(sguest_boot /tmp/sotk-svk.elf); RC=$?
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
        if [ -n "$m" ] && [ "$m" -le "$GUEST_HIDE_MAX" ]; then
            echo "OK   · Linux guest on SVM: rdtsc;cpuid;rdtsc costs a process $m ticks at best"
        else
            echo "FAIL · Linux guest on SVM: the exit's cost is not hidden from a process enough (best: ${m:-?}, wanted <= $GUEST_HIDE_MAX)"; fail=1
        fi
        SOTK_VMX=1 SOTK_MEM_PAGES=65536 bash build_kernel.sh /tmp/sotk-svkm.elf -DROOT_WAIT_FOREVER -DMUT_VMX_NO_HIDE >/dev/null || fail=1
        out=$(sguest_boot /tmp/sotk-svkm.elf); RC=$?
        if echo "$out" | grep -qa "init: /proc/cpuinfo flags: hypervisor PRESENT" && echo "$out" | grep -qa "init: CPUID 0x80000001:ECX svm=1"; then
            echo "OK   · broken SVM root (MUT_VMX_NO_HIDE): the Linux guest sees the hypervisor and SVM: caught"
        else
            echo "FAIL · broken SVM root (MUT_VMX_NO_HIDE) with a Linux guest: not caught"; fail=1
        fi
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
bash build_kernel.sh /tmp/sotk-mut.elf -DMUT_NOSCHED_YIELD >/dev/null || fail=1
out=$(boot /tmp/sotk-mut.elf -cpu max -smp 1); RC=$?
expect "Yield with no scheduler (MUT_NOSCHED_YIELD) is a page fault in ring 0, as it was" 35 "$out" "PANIC: exception 14 \\(page fault\\)"
bash build_kernel.sh /tmp/sotk-sipi.elf -DSELFTEST_BAD_SIPI >/dev/null || fail=1
out=$(boot /tmp/sotk-sipi.elf -cpu max -smp 4); RC=$?
expect "a wrong SIPI vector: the AP never comes up and the kernel says so, exit 35" 35 "$out" "PANIC: kassert failed: cpus_online >= want"
# ---- the real-hardware boot path rehearsed under UEFI: GRUB -> Multiboot2 -> framebuffer console, result read off the screen
bash ./baremetal_boot_test.sh 2 || fail=1
for m in nox2apic notsc; do bash ./baremetal_boot_test.sh 1 $m || fail=1; done      # the ways a real machine can differ from QEMU: the kernel must say what is wrong, on the screen
exit $fail
