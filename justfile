# sotOs · top-level commands
# Run `just` to list all recipes.
#
# Linux  : runs natively under bash.
# Windows: recipes run inside WSL2 via `windows-shell` below. One-time setup:
#   1. Install a real distro (podman/docker machines won't do):
#        wsl --install -d Ubuntu
#   2. Make it the default so wsl.exe picks it up:
#        wsl --set-default Ubuntu
#   3. Inside the distro, install the toolchain + just, then bootstrap:
#        sudo apt install build-essential cmake ninja-build qemu-system-x86 python3 git
#        # just: https://just.systems (needed because recipes call `just` recursively)
#        just bootstrap
#   Notes:
#   - Without /dev/kvm (WSL2 nested virtualization), QEMU falls back to TCG
#     software emulation via KVM_FLAGS — boots still work, just slower.
#   - Builds under /mnt/c are slow (9p filesystem). For serious work clone the
#     repo inside the WSL filesystem (~/) and run just from there.
#   `just doctor` checks all of the above.

set shell := ["bash", "-uc"]
set windows-shell := ["wsl.exe", "-e", "bash", "-uc"]

# Relative on purpose: when invoked from Windows, WSL maps the justfile cwd to
# /mnt/c/... — an absolute C:\ path would break inside bash.
BUILD_DIR  := "build"

# Hardware accel when /dev/kvm is usable (Linux host, or WSL2 with nested
# virtualization); otherwise TCG software emulation so boots still work.
KVM_FLAGS  := `test -w /dev/kvm 2>/dev/null && echo "-enable-kvm -cpu host" || echo "-accel tcg -cpu max"`

# El testimonio (decision 5 del ADR 0013): la UART que solo `procd` puede escribir.  Cada cambio de tier sale por aca antes de hacerse.  Se suma al
# archivo de los arranques anteriores; se comprueba con `python3 tools/testimony-verify.py build/testimonio.log`.
TESTIGO    := "-chardev file,id=tst0,path=" + BUILD_DIR + "/testimonio.log,append=on -device isa-serial,chardev=tst0,iobase=0x2f0,irq=3"

# PCID needs the vCPU to expose CPUID.1:ECX.PCID; sotKernel's head.S pcid_check HANGS
# the boot ("PCIDs not supported by the processor") when it's absent. Two hosts
# lack it: (a) TCG software emulation (no /dev/kvm), and (b) WSL2 — Hyper-V
# nested virtualization does NOT pass PCID/INVPCID through to the L2 guest even
# with -enable-kvm -cpu host (the WSL2 /proc/cpuinfo shows pcid, the nested sotKernel
# vCPU does not). In both cases compile PCID out (slightly more TLB flushing,
# boots anywhere). Only native Linux + real KVM keeps PCID on.
KERNEL_ACCEL_OPTS := ""

default:
    @just --list

# Read-only repository classification; does not traverse dependency trees.
repo-inventory:
    python3 tools/repo/inventory.py

repo-check:
    python3 tools/repo/inventory.py --check

test-repo-inventory:
    python3 tests/host/repository/test_inventory.py

# Only files adopted in tools/repo/format-scope.txt; exact tool version required.
format-check:
    python3 tools/repo/format.py --check

format:
    python3 tools/repo/format.py --write

test-repo-format:
    python3 tests/host/repository/test_format.py

test-sotshell-unit:
    python3 tests/host/sotshell/run_tests.py

test-orch-unit:
    python3 tests/host/orch/run_tests.py

# H4 · arc4random: borrado rapido de la clave, reseed cada 1,6 MB, nada sin sembrar (con sus mutantes).
test-sotos-unit:
    python3 tests/host/sotos/run_tests.py
    python3 tests/host/sotguard/run_tests.py

test-gate-runtime:
    python3 tests/host/gate_runtime/run_tests.py
    python3 tests/host/gate_runtime/campaign_tests.py
    python3 tests/host/gate_runtime/combo_tests.py

# Named headless prefixes; select one with SOTOS_DEMO_SCENARIO=name just build.
demo-scenarios:
    python3 tools/build/demo_scenario.py list

# Full bootstrap: install deps, clone musl and lwIP, prepare external/
bootstrap:
    ./bootstrap.sh

# Configure CMake (idempotent).
configure:
    @test -d external/musllibc || (echo "Run 'just bootstrap' first"; exit 1)
    cmake -G Ninja -S . -B {{BUILD_DIR}} {{KERNEL_ACCEL_OPTS}}

# Build everything. Usage: just build [target]
# Command-local SOTOS_DEMO_SCENARIO selects a headless prefix; see demo-scenarios.
build target="all":
    @test -d {{BUILD_DIR}} || just configure
    @bash tools/dave-stage-windlls.sh
    @bash tools/dave-stage-winbins.sh
    @bash scripts/assert-image-not-in-use.sh {{BUILD_DIR}}/images/sotfs.img
    ninja -C {{BUILD_DIR}} {{target}}
    @# Stamp what produced these images. Without it a gate can only report the
    @# tree's HEAD, and HEAD drifts from the artefact the moment anyone syncs or
    @# commits without rebuilding -- then a run gets labelled with a commit that
    @# did not build it. Same family as the endurance run that was writing into
    @# build/images/sotfs.img: an artefact whose provenance nothing recorded.
    @# Compute dirty ONCE into a variable. The first version inlined
    @# `test -n \"$(git status --porcelain)\"` in the echo; the escaped quotes
    @# survived into sh as literal characters, so `test -n` always saw a
    @# non-empty argument and every build announced "(DIRTY)" -- including ones
    @# where the stamp file itself correctly recorded dirty=0. A status line that
    @# contradicts the file beside it is worse than no status line.
    @if [ -d {{BUILD_DIR}}/images ]; then \
        n=$(git status --porcelain | wc -l); \
        s=$(git rev-parse --short HEAD); \
        { echo "commit=$(git rev-parse HEAD)"; \
          echo "short=$s"; \
          echo "branch=$(git rev-parse --abbrev-ref HEAD)"; \
          echo "dirty=$n"; \
          echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
        } > {{BUILD_DIR}}/images/PROVENANCE; \
        if [ "$n" -eq 0 ]; then echo "[build] images stamped $s"; \
        else echo "[build] images stamped $s ($n file(s) dirty)"; fi; \
      fi

# Build with the FULL completed-arc demo battery at headless boot.
# Default builds are LEAN (the scripted demo_commands[] runs only the cheap
# deception/observability core + bbsh-auto, so apt/ssh/smoke gates boot fast).
# The arc-specific gates that grep a completed-arc demo's marker (doom, gtk,
# wayland, gnu/glibc/git, validate/soak/churn, tcc, …) build with this so the
# markers come back.  `just build-lean` restores the fast default.
build-full:
    @test -d {{BUILD_DIR}} || just configure
    @bash scripts/assert-image-not-in-use.sh {{BUILD_DIR}}/images/sotfs.img
    cd {{BUILD_DIR}} && cmake -DSOTOS_DEMO_FULL=ON .. >/dev/null
    ninja -C {{BUILD_DIR}}

# Restore the fast default (LEAN demo battery).
build-lean:
    @test -d {{BUILD_DIR}} || just configure
    @bash scripts/assert-image-not-in-use.sh {{BUILD_DIR}}/images/sotfs.img
    cd {{BUILD_DIR}} && cmake -DSOTOS_DEMO_FULL=OFF .. >/dev/null
    ninja -C {{BUILD_DIR}}

# Verification build with blanket -Werror over sotOs's own sources.
#
# The backlog this was waiting on is gone: a full rebuild reports zero warnings
# from src/, so this stays green, and running it is what keeps it that way. The
# default is still OFF because a different gcc can always invent a new cosmetic
# warning, and breaking someone's build over one is worse than the warning —
# the classes that can hide a real defect are already fatal unconditionally
# (see the -Werror= list in src/CMakeLists.txt).
#
# Toggling the option changes compile flags, so this is a FULL rebuild each way.
# The build dir is left with -Werror ON; `just build-werror-off` restores it.
build-werror:
    @test -d {{BUILD_DIR}} || just configure
    cd {{BUILD_DIR}} && cmake -DSotOsWerror=ON .. >/dev/null
    ninja -C {{BUILD_DIR}}
    @echo "-Werror build green · build dir keeps SotOsWerror=ON (just build-werror-off to restore)"

build-werror-off:
    cd {{BUILD_DIR}} && cmake -DSotOsWerror=OFF .. >/dev/null
    ninja -C {{BUILD_DIR}}

# Boot interactively in QEMU · drops to sotshell after demo phase.
# Ctrl-A then C → QEMU monitor; type 'quit' there to exit.
# Or type 'quit' at the sotos> prompt for clean shutdown.
# Usage: just run [memory_mb]
run mem="4096":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    qemu-system-x86_64 \
        -m {{mem}} -display none -serial mon:stdio -serial null \
        {{KVM_FLAGS}} {{TESTIGO}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -netdev user,id=net1 -device virtio-net-pci,netdev=net1,mac=52:54:00:12:34:57

# LA VENTANA DEL OPERADOR PARA LA DEMO · consola interactiva + los puertos
# reenviados, SIN ventana grafica.
#
# Existe porque ninguna receta daba las tres cosas juntas y en la mesa hacen
# falta las tres:
#   just run              interactivo, pero NO reenvia puertos · el atacante no llega
#   just run-honeypot     reenvia, pero manda el serial a un archivo · no se ve
#   just run-interactive  reenvia y es interactivo, pero abre una ventana GTK
#
# Y la ventana GTK es justamente lo que falla en WSL sin un socket X: QEMU
# arranca, el invitado inicializa el virtio-gpu y se queda ahi. El serial
# muestra hasta `[gpu] DISPLAY_INFO ... scanout0 640x480` y no llega al
# prompt. El puerto igual 'responde' porque SLIRP acepta la conexion aunque
# el invitado no escuche, asi que parece arriba y no lo esta.
#
# Para la demo la ventana grafica no hace falta: el operador vive en el
# serial. El F12 solo sirve para alternar el plano GRAFICO, que es otra
# demostracion.
#
# Ctrl-A C -> monitor de QEMU · Ctrl-A X -> salir.
run-demo mem="4096":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "consola del operador · :18022 -> :22 · Ctrl-A X para salir"
    qemu-system-x86_64 \
        -m {{mem}} -display none -serial mon:stdio -serial null \
        {{KVM_FLAGS}} {{TESTIGO}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56

# Boot with a real QEMU window + virtio-gpu (and virtio-keyboard for later input).
# NO pkill — never kill the operator's QEMU.  Ctrl-A C → monitor, Ctrl-A X → exit.
run-interactive mem="4096":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    qemu-system-x86_64 \
        -m {{mem}} -display gtk -vga none -serial mon:stdio \
        {{KVM_FLAGS}} {{TESTIGO}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -netdev user,id=net1 -device virtio-net-pci,netdev=net1,mac=52:54:00:12:34:57 \
        -device virtio-gpu-pci \
        -device virtio-keyboard-pci \
        -device virtio-tablet-pci

# 3-PANE parallel I/O · run the operator console, the attacker shell and the
# sottrace audit stream on THREE independent terminals at once (tmux):
#   pane 0 (left)        = OPERATOR trusted sotShell — COM1 (-serial mon:stdio)
#   pane 1 (top-right)   = ATTACKER shell — ssh into the honey SSH (Alpine/Debian)
#   pane 2 (bottom-right)= sottrace LIVE audit stream — COM2 (own UART → unix socket)
# COM2 is driven by orch in userspace (it holds the full-range IOPort cap); the
# 2nd -serial maps to it.  Needs tmux + socat.  Ctrl-b o = switch pane · Ctrl-b x
# = kill pane · in the operator pane Ctrl-a x = quit QEMU.
run-3pane mem="4096":
    @command -v tmux  >/dev/null || { echo "need tmux (apt install tmux)";   exit 1; }
    @command -v socat >/dev/null || { echo "need socat (apt install socat)"; exit 1; }
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || (echo "sotfs.img missing · run 'just build'"; exit 1)
    rm -f /tmp/sotos-trace.sock
    tmux kill-session -t sotos3 2>/dev/null || true
    tmux new-session -d -s sotos3 -x 230 -y 52 bash -c '\
        qemu-system-x86_64 -m {{mem}} -display none \
            -serial mon:stdio \
            -serial unix:/tmp/sotos-trace.sock,server,nowait \
            {{KVM_FLAGS}} {{TESTIGO}} \
            -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
            -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
            -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
            -device virtio-blk-pci,drive=sd0 \
            -netdev user,id=net0,hostfwd=tcp::18022-:22,hostfwd=tcp::18080-:80,hostfwd=tcp::18443-:443 \
            -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
            -netdev user,id=net1 -device virtio-net-pci,netdev=net1,mac=52:54:00:12:34:57; \
        echo "[run-3pane] QEMU exited · press enter"; read _'
    tmux set-option -t sotos3 mouse on
    tmux split-window -h -t sotos3 bash -c '\
        echo "[trace] waiting for COM2 socket /tmp/sotos-trace.sock ..."; \
        while [ ! -S /tmp/sotos-trace.sock ]; do sleep 0.3; done; \
        echo "[trace] sottrace LIVE on COM2 ↓↓↓"; \
        socat -,raw,echo=0 unix-connect:/tmp/sotos-trace.sock; \
        echo "[trace] socket closed · press enter"; read _'
    tmux split-window -v -t sotos3.0 bash -c '\
        echo "[attacker] waiting for honey-SSH on :18022 ..."; \
        until (exec 3<>/dev/tcp/127.0.0.1/18022) 2>/dev/null; do sleep 0.5; done; exec 3>&- 2>/dev/null; \
        echo "[attacker] connecting · ssh -p 18022 root@localhost"; \
        ssh -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost; \
        echo "[attacker] ssh ended · press enter"; read _'
    tmux select-pane -t sotos3.0
    tmux attach -t sotos3

# 4-PANE parallel I/O · like run-3pane but the OPERATOR console is CLEAN: the orch
# debug firehose ([orch]/[procd]/[wal]/[sotnet]/mmap churn) is redirected off COM1
# onto its OWN UART (COM3), so the sotShell pane shows only the operator prompt.
#   pane 0 = OPERATOR sotShell — COM1 (clean · no firehose, no trace)
#   pane 1 = ATTACKER shell    — ssh into the honey SSH
#   pane 2 = sottrace stream   — COM2 (own UART → unix socket)
#   pane 3 = orch firehose     — COM3 (own UART → unix socket · diagnostics)
# Both aux UARTs are presence-detected by orch, so this needs no special build.
# Needs tmux + socat.  Ctrl-b o = switch pane · Ctrl-b z = zoom · operator Ctrl-a x = quit.
run-4pane mem="4096":
    @command -v tmux  >/dev/null || { echo "need tmux (apt install tmux)";   exit 1; }
    @command -v socat >/dev/null || { echo "need socat (apt install socat)"; exit 1; }
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || (echo "sotfs.img missing · run 'just build'"; exit 1)
    rm -f /tmp/sotos-trace.sock /tmp/sotos-orch.sock
    tmux kill-session -t sotos4 2>/dev/null || true
    tmux new-session -d -s sotos4 -x 230 -y 56 bash -c '\
        qemu-system-x86_64 -m {{mem}} -display none \
            -chardev stdio,id=c1,mux=on,signal=off,logfile=/tmp/sotos-com1.log -mon chardev=c1 -serial chardev:c1 \
            -chardev socket,id=c2,path=/tmp/sotos-trace.sock,server=on,wait=off,logfile=/tmp/sotos-trace.log -serial chardev:c2 \
            -chardev socket,id=c3,path=/tmp/sotos-orch.sock,server=on,wait=off,logfile=/tmp/sotos-orch.log -serial chardev:c3 \
            {{KVM_FLAGS}} {{TESTIGO}} \
            -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
            -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
            -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
            -device virtio-blk-pci,drive=sd0 \
            -netdev user,id=net0,hostfwd=tcp::18022-:22,hostfwd=tcp::18080-:80,hostfwd=tcp::18443-:443 \
            -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
            -netdev user,id=net1 -device virtio-net-pci,netdev=net1,mac=52:54:00:12:34:57; \
        echo "[run-4pane] QEMU exited · press enter"; read _'
    tmux set-option -t sotos4 mouse on
    tmux split-window -t sotos4 bash -c '\
        echo "[attacker] waiting for honey-SSH on :18022 ..."; \
        until (exec 3<>/dev/tcp/127.0.0.1/18022) 2>/dev/null; do sleep 0.5; done; exec 3>&- 2>/dev/null; \
        echo "[attacker] connecting · ssh -p 18022 root@localhost"; \
        ssh -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost; \
        echo "[attacker] ssh ended · press enter"; read _'
    tmux split-window -t sotos4 bash -c '\
        echo "[trace] waiting for COM2 socket ..."; \
        while [ ! -S /tmp/sotos-trace.sock ]; do sleep 0.3; done; \
        echo "[trace] sottrace LIVE on COM2 ↓↓↓"; \
        socat -,raw,echo=0 unix-connect:/tmp/sotos-trace.sock; \
        echo "[trace] socket closed · press enter"; read _'
    tmux split-window -t sotos4 bash -c '\
        echo "[firehose] waiting for COM3 socket ..."; \
        while [ ! -S /tmp/sotos-orch.sock ]; do sleep 0.3; done; \
        echo "[firehose] orch debug on COM3 ↓↓↓"; \
        socat -,raw,echo=0 unix-connect:/tmp/sotos-orch.sock; \
        echo "[firehose] socket closed · press enter"; read _'
    tmux select-layout -t sotos4 tiled
    tmux select-pane -t sotos4.0
    tmux attach -t sotos4

# Boot with QEMU + software TPM 2.0 (swtpm).
# Install: apt install swtpm  |  pacman -S swtpm  |  dnf install swtpm
# Documentation: https://github.com/stefanberger/swtpm
#
# Boots interactively in QEMU with a tpm-tis device backed by a swtpm
# unix-socket emulator.  swtpm is started in the background and cleaned
# up on exit.  Foundation for TPM driver work (Unit T2).
# Usage: just run-tpm [memory_mb]
run-tpm mem="4096":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @command -v swtpm >/dev/null || \
        (echo "swtpm not installed."; \
         echo "Install: apt install swtpm  |  pacman -S swtpm  |  dnf install swtpm"; \
         echo "Docs:    https://github.com/stefanberger/swtpm"; exit 1)
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    SWTPM_DIR=$(mktemp -d /tmp/sotos-swtpm-XXXXXX); \
    trap 'kill $SWTPM_PID 2>/dev/null; rm -rf $SWTPM_DIR' EXIT; \
    swtpm socket --tpmstate dir=$SWTPM_DIR \
        --ctrl type=unixio,path=$SWTPM_DIR/swtpm-sock \
        --tpm2 --daemon --pid file=$SWTPM_DIR/swtpm.pid; \
    SWTPM_PID=$(cat $SWTPM_DIR/swtpm.pid); \
    echo "swtpm started · pid=$SWTPM_PID · state=$SWTPM_DIR"; \
    qemu-system-x86_64 \
        -m {{mem}} -display none -serial mon:stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -chardev socket,id=chrtpm,path=$SWTPM_DIR/swtpm-sock \
        -tpmdev emulator,id=tpm0,chardev=chrtpm \
        -device tpm-tis,tpmdev=tpm0

# Boot headless with QEMU + software TPM 2.0 (swtpm).
# Same swtpm setup as `run-tpm`, but captures log and prints a quick summary.
# Usage: just run-tpm-headless [timeout_s] [log_path]
run-tpm-headless timeout="240" log="/tmp/sotos-tpm-boot.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @command -v swtpm >/dev/null || \
        (echo "swtpm not installed."; \
         echo "Install: apt install swtpm  |  pacman -S swtpm  |  dnf install swtpm"; \
         echo "Docs:    https://github.com/stefanberger/swtpm"; exit 1)
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    @echo "Booting {{timeout}}s with swtpm · log → {{log}}"
    SWTPM_DIR=$(mktemp -d /tmp/sotos-swtpm-XXXXXX); \
    trap 'kill $SWTPM_PID 2>/dev/null; rm -rf $SWTPM_DIR' EXIT; \
    swtpm socket --tpmstate dir=$SWTPM_DIR \
        --ctrl type=unixio,path=$SWTPM_DIR/swtpm-sock \
        --tpm2 --daemon --pid file=$SWTPM_DIR/swtpm.pid; \
    SWTPM_PID=$(cat $SWTPM_DIR/swtpm.pid); \
    echo "swtpm started · pid=$SWTPM_PID · state=$SWTPM_DIR"; \
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -chardev socket,id=chrtpm,path=$SWTPM_DIR/swtpm-sock \
        -tpmdev emulator,id=tpm0,chardev=chrtpm \
        -device tpm-tis,tpmdev=tpm0 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "TPM|tpm|L11-.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Boot headless · captures full log, exits on timeout, prints quick summary.
# Usage: just run-headless [timeout_s] [log_path]
run-headless timeout="240" log="/tmp/sotos-boot.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    @echo "Booting {{timeout}}s · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "L11-.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Pillar-2 P2a · churn-harness boot · COPY of run-headless WITHOUT the
# `pkill -9 qemu-system-x86_64` (that would kill the operator's QEMU) and with a
# longer default timeout for the 1000-spawn loop.  The `churn` demo step runs
# LAST; the controller measures the per-spawn capability leak from {{log}}.
# Usage: just run-churn [timeout_s] [log_path]
run-churn timeout="400" log="/tmp/sotos-churn.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "L11-.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-honeypot [timeout_s] [log_path]
# Boots with QEMU hostfwd tcp::18080-:80 so a real HOST client can connect
# INBOUND to the guest canary-service (spawned by the `canary-service` demo step,
# parked on accept).  NO `pkill` here — that would kill the operator's QEMU.
# If the sotfs.img write-lock is held the boot just fails; report BLOCKED.
# Turnkey SSH DECEPTION DEMO.
#   just demo-ssh           · STANDALONE: boot a host, attack it, narrate BOTH views
#                             (the lie the attacker saw + the truth sotOs recorded:
#                              credential capture, canary reads, write containment).
#   just demo-ssh attack    · COMBO: drive the attacker against your ALREADY-RUNNING
#                             `just run-interactive` window (no boot, no kill) — watch
#                             the operator window (F12 → `watch`) for the live TRUTH feed.
demo-ssh mode="":
    bash tools/demo-ssh.sh {{mode}}

# LAS DOS FORMAS DE DAR LA DEMO DE ARSENAL · docs/operations/arsenal-demo.md
#
# Las dos abren la MISMA ventana y siguen el MISMO guion (tools/demo/script.py);
# lo unico que cambia es quien marca el ritmo. Ninguna reconstruye imagenes y
# ninguna mata un QEMU ajeno.
#
# Perfiles:
#   safe   (DEFECTO) ~5 min · acto 1 + `gnu` · VERIFICADO · sin red ni graficos
#   short            ~3 min · solo el acto 1 · VERIFICADO · para el bucle
#   full            ~26 min · los 3 actos    · corre entero, NO verificado
#
# `full` ya no esta bloqueado: los dos fallos del arbol que lo mataban estan
# arreglados (el handler de `wine-crt` no devolvia la consola; el socket wayland
# de doomwl cobraba DNS viejo). Corre los 3 actos de punta a punta.
#
# Pero no entra en la lista de verificados: medido sobre 6 corridas, 3 PASS y 3
# INCOMPLETE, siempre por a3.wine y siempre por carga del host, no por el arbol
# (ver tools/demo/script.py). Sumado a que dura media hora y depende de red real
# (pip contra PyPI), el defecto sigue siendo `safe`: que el comando obvio quede
# a merced del venue y de la maquina es justo lo que no puede pasar en la mesa.

# La demo se cuenta sola y se verifica sola · PASS/INCOMPLETE/FAIL + evidencia.
demo-auto profile="safe" *args:
    python3 tools/demo/auto.py --profile {{profile}} {{args}}

# Apuntador: avanzas con ENTER y la herramienta teclea por vos.
demo-live profile="safe" *args:
    python3 tools/demo/live.py --profile {{profile}} {{args}}

# Apuntador sin teclear: te dice que decir y tecleas vos en la ventana.
demo-live-cue profile="safe" *args:
    python3 tools/demo/live.py --profile {{profile}} --cue {{args}}

# Vuelve sotfs.img al estado limpio entre visitantes: cada corrida deja el
# `pwned` del atacante y su capa de sesion, y con eso a1.recheck falla.
# La copia limpia aporta el ESTADO del FS (rwbin, WAL y datos); las regiones de
# solo lectura que arma el build (stdlib, binstore y sysroot: todo lo que esta
# antes de SOTFS_RWBIN_OFFSET) se conservan de la imagen actual.  Antes salian
# tambien de la copia limpia: un demo-reset despues de `just build` devolvia los
# binarios del dia en que se guardo la copia, en silencio (en la rama seL4 la
# demo y los gates corrieron asi un sotshell viejo y un binstore sin las DLL de
# daVE; aca, ver el commit).
# `demo-reset save` sigue siendo la forma de cambiar el estado limpio.
demo-reset mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    img={{BUILD_DIR}}/images/sotfs.img
    clean={{BUILD_DIR}}/images/sotfs.img.clean-en
    if pgrep -f "^[^ ]*qemu-system[^ ]* .*sotfs.img" >/dev/null; then
        echo "hay un QEMU usando sotfs.img · cerralo primero (q en el apuntador, Ctrl-A X en la consola)"; exit 1
    fi
    if [[ "{{mode}}" == save ]]; then
        cp --sparse=always "$img" "$clean"; echo "copia limpia actualizada: $clean"; exit 0
    fi
    [[ -z "{{mode}}" ]] || { echo "uso: just demo-reset [save]"; exit 2; }
    [[ -f "$clean" ]] || { echo "falta $clean"; exit 1; }
    if [[ ! -f "$img" ]]; then
        cp --sparse=always "$clean" "$img"
        echo "sotfs.img limpia · OJO: no habia imagen armada, los binarios son los de la copia limpia (corre just build)"; exit 0
    fi
    mib=$(sed -n 's/^#define SOTFS_RWBIN_OFFSET *(\([0-9]*\)u \* 1024u \* 1024u).*/\1/p' include/sotfs/layout.h)
    [[ -n "$mib" ]] || { echo "no pude leer SOTFS_RWBIN_OFFSET de include/sotfs/layout.h"; exit 1; }
    cp --sparse=always "$clean" "$img.reset"
    # sin conv=sparse: un bloque en cero del build tiene que pisar lo que hubiera en la copia limpia
    dd if="$img" of="$img.reset" bs=1M count="$mib" conv=notrunc status=none
    mv "$img.reset" "$img"
    echo "sotfs.img limpia (binarios del ultimo build, primeros $mib MiB) · listo para just demo-live arsenal"

# Contratos del guion y del escenario · no arranca QEMU.
test-demo-script:
    python3 tests/host/demo/script_tests.py

run-honeypot timeout="150" log="/tmp/sottrace-honeypot.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd tcp::18080-:80 · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} {{TESTIGO}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "canary-svc\]|\[accept\] pid|INBOUND_ACCEPT|CONN_CLOSE|POWEROFF" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-honeypot-pcap [timeout_s] [log_path]
# Same as run-honeypot (hostfwd :80/:22/:443, NO pkill — the operator's QEMU
# holds the sotfs.img write lock) PLUS a filter-dump pcap of net0 to
# /tmp/honeypot.pcap, so the inbound :443 ServerHello can be parsed by
# tools/ja3s.py.  If the image lock is held the boot just fails; report BLOCKED.
run-honeypot-pcap timeout="150" log="/tmp/sottrace-honeypot-pcap.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd :80/:22/:443 · pcap → /tmp/honeypot.pcap · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} {{TESTIGO}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443,hostfwd=tcp::18099-:99 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/honeypot.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "canary-svc\]|\[accept\] pid|INBOUND_ACCEPT|CONN_CLOSE|POWEROFF" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "pcap: /tmp/honeypot.pcap · Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-validate [timeout_s] [log_path]
# Pillar-4 P4a · headless validation run.  Clone of run-honeypot-pcap (so the
# C2/synth responder + a filter-dump pcap are live for the infostealer leg)
# but WITHOUT the closed-port :18099 forward (P4a doesn't need it) and the pcap
# is written to /tmp/validate.pcap.  NO pkill — the operator's QEMU holds the
# sotfs.img write lock; if the lock is held the boot just fails, report BLOCKED.
run-validate timeout="180" log="/tmp/p4a.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd :80/:22/:443 · pcap → /tmp/validate.pcap · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/validate.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "\[validate\] (START|spawn|DONE)|POWEROFF" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "pcap: /tmp/validate.pcap · Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-soak [timeout_s] [log_path]
# Pillar-4 P4b · soak / stability-over-time run.  Clone of run-validate (so the
# C2/synth responder + a filter-dump pcap are live) but the pcap is written to
# /tmp/soak.pcap and the default log is /tmp/p4b.log.  Drives cmd_soak (the scaled
# 24h proxy); orch emits [stats] every STATS_EVERY spawns for scripts/soak.sh.
# NO pkill — the operator's QEMU holds the sotfs.img write lock; if the lock is
# held the boot just fails, report BLOCKED.
run-soak timeout="240" log="/tmp/p4b.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd :80/:22/:443 · pcap → /tmp/soak.pcap · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/soak.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "\[soak\] (start|iter|STOP)|\[soak\] [0-9]+/[0-9]+ survived|\[stats\]|POWEROFF" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "pcap: /tmp/soak.pcap · Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-doom [timeout_s] [log_path]
# Doom-on-sotOs phase 1 · boot and trigger doomgeneric via the sotshell `doom` command.
# doom.bin + doom1.wad are bundled in the binstore; /doom1.wad served by the doom-wad
# VFS backend.  The controller verifies [doom] handler START/DONE in the serial log.
# NO pkill — the operator's QEMU holds the sotfs.img write lock; if the lock is
# held the boot just fails, report BLOCKED.
run-doom timeout="240" log="/tmp/doom.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd :80/:22/:443 · pcap → /tmp/doom.pcap · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/doom.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "\[doom\] (handler START|handler DONE|doom\.bin|spawn)" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "pcap: /tmp/doom.pcap · Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-gitdemo [timeout_s] [log_path]
# compat-host · REAL Alpine git (musl-dynamic) at Tier-0.  The auto-demo runs
# `gitdemo` EARLY (before sdlspike): git init -> commit --allow-empty -> log in
# /tmp/gitrepo.  Use tools/git-gate.sh for the pass/fail assertions; this is the
# raw boot + a focused summary.  NO pkill — if the operator's QEMU holds the
# lock the boot just fails; report BLOCKED.
run-gitdemo timeout="150" log="/tmp/gitdemo.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @! ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 || \
        (echo "ABORT · a QEMU is already running — it holds the sotfs.img lock, so this boot would get an EMPTY log. Exit it first."; exit 1)
    @echo "Booting {{timeout}}s · real git init/commit/log at Tier-0 · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @test -s {{log}} || echo "EMPTY log — QEMU produced no output (image lock held? KVM busy?). Re-run."
    @LC_ALL=C grep -aE "Initialized empty Git repository|\(root-commit\)|first sotOs commit" {{log}} | head || echo "(no git markers)"
    @echo "real Tier-0 renames: $(LC_ALL=C grep -acE '\[mv\] .* · renamed' {{log}}) · object-write EINVAL: $(LC_ALL=C grep -ac 'unable to write file' {{log}}) · faults: $(LC_ALL=C grep -acE 'VMFault|CapFault' {{log}})"
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-doomwl [timeout_s] [log_path]
# v2.3-M5 · Doom over REAL Wayland (wl_shm, no EGL).  The auto-demo runs `doomwl`
# EARLY (after `sdlspike`): doomgeneric over the patched DYNAMIC SDL2 (wayland
# backend, SOFTWARE renderer) → wl_shm commits on the honest compositor.  Use
# tools/doomwl-gate.sh for the pass/fail assertions; this is the raw boot + a
# focused summary.  NO pkill — if the operator's QEMU holds the lock, the boot
# just fails; report BLOCKED.
run-doomwl timeout="160" log="/tmp/doomwl.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · doomgeneric over real wayland/wl_shm · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @LC_ALL=C grep -aE "\[doom-wl\] (spawned|SDL_Init|frames ticked|handler DONE)" {{log}} | head || echo "(no doom-wl markers)"
    @echo "640x400 wl_shm commits: $(LC_ALL=C grep -acE '\[wl-compositor\] commit .*640x400' {{log}})"
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-gtk [timeout_s] [log_path]
# v2.4 · GTK3 over REAL Wayland (cairo software / wl_shm, no EGL).  The auto-demo
# runs `gtkspike` early: a real GTK3 app renders a cairo window over wl_shm.  Use
# tools/gtk-gate.sh for pass/fail; this is the raw boot + a focused summary.
run-gtk timeout="170" log="/tmp/gtk.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @! ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 || \
        (echo "ABORT · a QEMU is already running — it holds the sotfs.img lock, so this boot would get an EMPTY log. Exit it first."; exit 1)
    @echo "Booting {{timeout}}s · GTK3 over real wayland/wl_shm · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @test -s {{log}} || echo "EMPTY log — QEMU produced no output (image lock held by another QEMU? KVM busy?). Re-run."
    @LC_ALL=C grep -aE "\[gtkspike\] (gtk_init OK|window shown)|\[gtk3-demo\] spawned|theme = Adwaita" {{log}} | head || echo "(no gtk markers)"
    @echo "gtkspike (our fixture) 412x383 commits: $(LC_ALL=C grep -acE '\[wl-compositor\] commit .*412x383' {{log}})"
    @echo "gtk3-demo (UNMODIFIED off-the-shelf app) 852x699 commits: $(LC_ALL=C grep -acE '\[wl-compositor\] commit .*852x699' {{log}})"
    @echo "faults: $(LC_ALL=C grep -acE 'VMFault|CapFault' {{log}}) · wl flush errors: $(LC_ALL=C grep -ac 'Error flushing display' {{log}})"
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Boot in a GRAPHICAL QEMU window and WATCH the wayland apps render live.
# Unlike run-gtk (headless · -display none · just a log), this opens a real GTK
# window backed by virtio-gpu: the honest compositor blits each client's surface
# into the visible scanout.  NO virtio-keyboard → the scripted demo runs and
# auto-spawns the wayland apps in sequence — sdlspike → doom → gtkspike → the
# UNMODIFIED off-the-shelf gtk3-demo (its 852x699 demo-browser window).  Boot
# logs stream to this terminal; Ctrl-A X quits QEMU.  (For an INTERACTIVE shell
# instead — F12 → operator console → type `gtk3-demo` on demand — use
# `just run-interactive`, which adds a keyboard.)
run-gtk-window mem="4096":
    @test -f {{BUILD_DIR}}/images/sotfs.img || (echo "run 'just build' first"; exit 1)
    @! ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 || \
        (echo "ABORT · a QEMU is already running (it holds the sotfs.img lock). Exit it first."; exit 1)
    @echo "INTERACTIVE graphical boot · real mouse + keyboard (virtio-tablet/keyboard)."
    @echo "  keyboard present → canary shell.  Press F12 → operator console, then type"
    @echo "  'gtk3-demo' (852x699, fits the screen) and click its demo list with the mouse."
    @echo "  (Move the mouse INTO the QEMU window first so the cursor sprite appears.)"
    qemu-system-x86_64 \
        -m {{mem}} -display gtk,show-cursor=on -vga none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci

# Build a TCG-compatible image (PCID compiled OUT — TCG cannot emulate PCID) into a
# SEPARATE build-tcg/ dir, so it never clobbers the KVM build/.  ~5 min.
build-tcg:
    @echo "Configuring + building a PCID-off (TCG) image in build-tcg/ …"
    rm -rf build-tcg && mkdir -p build-tcg
    cmake -G Ninja -S . -B build-tcg
    ninja -C build-tcg

# INTERACTIVE graphical boot under TCG software emulation (NOT KVM).  Why: with
# -enable-kvm the live display freezes when you move the mouse over a GTK app —
# orch's busy-poll loop never yields the host CPU, so QEMU's display iothread
# starves (the documented KVM iothread-starvation gotcha).  TCG schedules the
# iothread fairly, so the cursor/click/typing interaction is actually usable
# (just slower to boot).  Needs the PCID-off image: run `just build-tcg` first.
run-gtk-tcg mem="4096":
    @test -f build-tcg/images/sotfs.img || (echo "Run 'just build-tcg' first (TCG needs a PCID-off image)."; exit 1)
    @! ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 || \
        (echo "ABORT · a QEMU is already running (it holds the img lock). Exit it first."; exit 1)
    @echo "INTERACTIVE TCG boot (slow · NO KVM freeze) · real mouse + keyboard."
    @echo "  Wait for the canary shell → F12 → operator console → type 'gtk3-demo'"
    @echo "  (852x699, fits) → move the mouse in → click a demo-list row."
    qemu-system-x86_64 \
        -m {{mem}} -display gtk,show-cursor=on -vga none -serial stdio -accel tcg -cpu max \
        -kernel build-tcg/images/kernel-x86_64-pc99 \
        -initrd build-tcg/images/sotOs-root-image-x86_64-pc99 \
        -drive file=build-tcg/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci

# GRAPHICAL-path gate · gtk3-demo under the FULL interactive window stack
# (virtio-gpu + keyboard + tablet), driven HEADLESS via HMP `sendkey`: F12 →
# operator console → type `gtk3-demo`.  Catches the pointer-driven cursor wl_shm
# pool growth (ftruncate + wl_shm_pool.resize) that the headless gtk-gate cannot
# reach — the gap that hid the create_buffer out-of-pool-bounds EPROTO.
gate-gtk3-window:
    @bash tools/gtk3-demo-window-gate.sh

# §5 capability-graph gate · ¿llega entero el BOOTSTRAP de root a orch?
# La struct son 123 palabras y sot_MsgMaxLength es 120: el desborde no falla,
# entrega 120 y el receptor lee ceros. Ver la nota sobre ORCH_OP_BOOTSTRAP_TAIL
# en include/orch/proto.h por lo que costaron esos tres ceros.
#   cd build && cmake -DSotOsBootstrapNoTail=ON .. && cd .. && just build
# reinstala la truncacion: contra ese build el gate falla en sus cuatro
# aserciones. Un gate verde contra el mutante no esta midiendo el ancho.
gate-bootstrap-wire:
    @bash tools/bootstrap-wire-gate.sh

# §10 · durabilidad tras N arranques sobre la MISMA imagen.
# Hay ~15 gates en este arbol que arrancan con `rm -f build/images/sotfs.img`.
# Eso es correcto para lo que cada uno mide, y es tambien la razon por la que el
# WAL lleno sobrevivio tanto: la suite entera corre contra imagenes recien
# nacidas, o sea contra el unico estado en el que el defecto no existe. Este
# borra la imagen UNA vez y despues la reusa, que es lo que hace una maquina
# real. Lento a proposito: son 8 arranques de bateria completa.
gate-wal-compaction:
    @bash tools/wal-compaction-gate.sh

# De que depende, HOY, que el WAL sobreviva un corte de luz del host.
#
# Medido y no deducido, porque el arbol venia afirmando lo contrario: el
# invitado manda features=0, QEMU no negocia ni FLUSH ni CONFIG_WCE y en
# DRIVER_OK APAGA el write cache del BlockBackend. Cada escritura baja al
# plato. La durabilidad de hoy no viene de que alguien la haya pedido, viene
# de NO haber negociado nada · durabilidad por accidente, y por eso hace
# falta un gate: nada se enteraria si alguien agregara un feature bit
# "inofensivo" y convirtiera el WAL entero en una promesa vacia.
#
# wal-tear y wal-torn NO cubren esto: matan QEMU con kill -9, y una pagina
# sucia del host sobrevive un kill -9 y no sobrevive un corte de luz.
#
# Dos arranques a proposito: el segundo con cache=unsafe es el piso sin
# durabilidad, y el diferencial de tiempo por escritura (medido 10-11x) es lo
# unico que separa "el JSON dice writeback=false" de "se esta pagando un
# fsync por escritura".
gate-blk-durability:
    @bash tools/blk-durability-gate.sh

# §5 completo · las cuatro compuertas del grafo de capacidades, en el orden en
# que se rompen las cosas: el transporte primero (si el BOOTSTRAP llega cortado
# todo lo de abajo mide otra cosa), despues la autoridad de I/O, despues lo que
# recibe un sotbox, y al final el compositor. Cada una arranca su propia QEMU,
# asi que esto es lento a proposito · corren en serie porque comparten la maquina.
gate-cap-graph:
    @bash tools/bootstrap-wire-gate.sh
    @bash tools/io-authority-gate.sh
    @bash tools/sotbox-cap-gate.sh
    @bash tools/compositor-map-gate.sh

# Wine-prep gate · MAP_FIXED low-address reservation + commit semantics.
# Runs mapfixed.bin (the wine-preloader mmap PATTERN: reserve large PROT_NONE
# Windows ranges, commit sub-ranges via MAP_FIXED + mprotect, non-fixed mmaps
# skip reserved ranges).  De-risks the Wine loader's preloader before the swamp.
gate-mapfixed:
    @bash tools/mapfixed-gate.sh

# compat-host gate · REAL Alpine git (musl-dynamic) runs on sotOs.  The auto-demo
# drives git init/commit/log at Tier-0 in /tmp/gitrepo; the gate asserts a real
# commit is created + read back, the real rename() path fired, and 0 faults.
# Boots in the background and stops early once `[gitdemo] handler DONE` appears.
gate-git:
    @bash tools/git-gate.sh

# ADR 0008 · gVisor's syscall suite as a COMPATIBILITY ORACLE.
#
# Build the oracle once (fetches gtest/abseil · needs network), then `just build`
# bakes it into the binstore automatically:
#     just gvisor-oracle-build
#     just build
#     just gate-gvisor-oracle 'LseekTest.*'
#
# The gate does NOT assert "all green".  It runs the SAME static ELF on this
# Linux host and inside sotOs and reports the divergence case by case — on a
# young ABI the red cases ARE the deliverable.  What it does assert is that the
# measurement is honest: the oracle loaded, the suite ran, and sotOs did not
# fault while doing it.
gvisor-oracle-build:
    bash src/test/gvisor-syscalls/build.sh

# Medicion LIMPIA · regenera sotfs.img y despues corre el oraculo.
#
# sotfs.img es persistente y cada boot la muta.  Cuatro corridas completas de
# esta sesion midieron una imagen con 364 directorios de prueba acumulados y
# reportaron una regresion de codigo que no existia; regenerar la imagen sin
# tocar codigo llevo el resultado de 231/396 a 625 comparable con CERO casos
# sin ejecutar.  Esta recipe es la unica forma correcta de medir de nuevo.
oracle-fresh filter="":
    rm -f {{BUILD_DIR}}/images/sotfs.img
    just build-full
    # Presupuesto explicito · el default del gate son 420 s, que alcanzan para
    # un filtro angosto y NO para la suite entera.  fr36 se corto en el caso
    # 558 por esto y parecio un muro: era el presupuesto.  Se puede pisar con
    # SOTOS_ORACLE_BUDGET.
    @SOTOS_ORACLE_BUDGET="${SOTOS_ORACLE_BUDGET:-3000}" \
        bash tools/gvisor-oracle-gate.sh {{ if filter == "" { "" } else { quote(filter) } }}

# Usage: just gate-gvisor-oracle ['<gtest_filter>']
gate-gvisor-oracle filter="":
    @bash tools/gvisor-oracle-gate.sh {{ if filter == "" { "" } else { quote(filter) } }}

# internet-egress Phase 1 gate · Tier-0e real DNS forward + Tier-2 canary synth.
# The auto-demo (orch egress-dns) spawns `dnsprobe` early: Tier-0e resolves
# example.com (real forward to 1.1.1.1 · LIVE, opt-in EGRESS_LIVE=1) and a
# Tier-2 box resolves the canary malicious-c2.example (hermetic synth 10.0.2.15).
# The gate asserts the hermetic canary leg + 0 faults; stops at `[egress-dns]
# handler DONE`.  Run `EGRESS_LIVE=1 just gate-egress-dns` (with internet) to
# also assert the real forward.
gate-egress-dns:
    @bash tools/egress-dns-gate.sh

# install-arc P0.2 gate · `dpkg-deb -x /tmp/hello.deb /tmp/root` extracts a real
# tree.  The auto-demo runs `dpkg-install` early; the gate asserts dpkg-deb ran,
# /tmp/root/usr/bin/hello appears in the ls listing (the extracted ELF), 0 faults.
gate-install:
    @bash tools/install-gate.sh

# compat-host gate · a glibc-static binary (real GNU/glibc libc, NOT musl) runs
# on sotOs.  The auto-demo spawns glibc-probe at Tier-0; the gate asserts its
# stdio/malloc/uname/fopen output + 0 faults.  Guards the static-binary AT_PHNUM
# fix that glibc's TLS setup needs.  Stops early at `[glibc] handler DONE`.
gate-glibc:
    @bash tools/glibc-gate.sh

# compat-host gate · real GNU tools (musl-dynamic): GNU coreutils 9.5 (ls/cat/wc),
# grep, sed, gawk run at Tier-0 on the honey /etc/passwd + /tmp.  The GNU userland
# (not busybox) runs on sotOs.  Stops early at `[gnu] handler DONE`.
gate-gnu:
    @bash tools/gnu-gate.sh

# compat-host gate · a glibc-DYNAMIC binary runs via the REAL ld-linux-x86-64.so.2
# (the glibc dynamic linker, not ld-musl).  The auto-demo spawns an off-the-shelf
# glibc PIE at Tier-0; the gate asserts the ld-linux interp + glibc-stdio output +
# 0 faults.  off-the-shelf Debian/Fedora binaries.  Stops early at handler DONE.
gate-glibcdyn:
    @bash tools/glibcdyn-gate.sh

# compat-host gate · real TUI editors (vim/nano/less) over the SSH honey-shell.
# The auto-demo runs each editor's --version at boot; then a real `ssh -tt` pages
# `less /etc/passwd` and the gate asserts the canary content + terminfo screen
# escapes (less DRAWS, not cat-dumps) + 0 faults.  Needs the :22 hostfwd boot line.
gate-tui:
    @bash tools/tui-gate.sh

# Phase 1b gate · disk-backed fs scales + persists (single virtio-blk · data
# region).  Reconfigures with -DSOTOS_FS_GATE=ON so orch boots the 50 MiB
# write/readback + write→simreboot→read self-test (compiled out of every other
# build so it never slows the clock/git/glibcdyn/tui gates), then restores OFF.
gate-fs:
    @bash tools/fs-gate.sh

# compat-host gate · the clock advances + fs metadata believable (no 1970 tell).
# Boots headless off the glibcdyn suite; asserts `date -u` shows a 202x persona
# year (rewired clock_gettime), no guest line shows the 1970 epoch, a listed file
# carries a 202x mtime (sotfs inode timestamps), and 0 faults.
gate-clock:
    @bash tools/clock-gate.sh

# apk-fs P4 Task 8 gate · end-to-end apk install acid test.
# Asserts I1-I4 (fidelity/contained-runs/base-immutable/isolation) + IOC.
# `apk add --allow-untrusted /root/fixture.apk` (bc-1.07.1-r4); session B
# proves the base stays pristine.  Set APK_SIGN=verify for the signed path.
gate-apk-install:
    @bash tools/apk-install-gate.sh

# resource-exhaustion gate · the light-arena mmap-leak that OOMed `ls` after churn.
# Boots headless to the canary shell and drives ~50 `ls` runs over populated dirs,
# then asserts on the serial log: (a) no `cspace exhausted`, (b) every ls exits
# code=0, (c) per-fork `region MMAP` page-count stays bounded (not monotonic), and
# (d) the regular arena actually reclaims (light-box `reused>0` + `[munmap] reclaimed`).
# Exit 3 if a qemu-system already holds the sotfs.img lock.
gate-ls-churn:
    @bash tools/ls-churn-oom-gate.sh

# Wine M1 gate · headless console PE (`wine /usr/lib/wine/hello.exe`).
# Drives the operator console via HMP sendkey (F12 → type `wine`).  Portable:
# auto-detects /dev/kvm (KVM) else TCG.  Classifies Wine-level failures (missing
# DLL, no wineserver, unimplemented) as PROGRESS (gate stays green) and HOST faults
# (#GP / CapFault / EPROTO) as blockers.  Expected RED until the Phase-2 bootstrap
# #GP is cleared; GREEN+string when M1 completes.  See docs/wine-spike.md.
wine-gate:
    @bash tools/wine-gate.sh

# Usage: just run-egress [timeout_s] [log_path]
run-egress timeout="90" log="/tmp/n1a.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    @echo "Booting {{timeout}}s · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 4096 -display none -serial stdio \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -object filter-dump,id=f0,netdev=net0,file=/tmp/egress.pcap \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @grep -E "L11-.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# L11--2 / -2 · fetch the static CPython 3.12 (~24 MB) + seed the stdlib
# cache — one download serves the binstore python demo AND the stdlib zip
# packer. Idempotent. Run BEFORE `just build` so sotfs.img embeds python.
# Generate this installation's own TLS server identity (key + self-signed cert).
# Without it the build falls back to the committed fixture, whose key and CN are
# shared by every clone of the repo.
gen-tls-identity *ARGS:
    bash scripts/gen-tls-identity.sh {{ARGS}}

fetch-python:
    bash scripts/fetch-python.sh

# Run smoke test suite (L1-L11 milestones + PR 8 STRESS + WAL-UNIT).
# Budget bumped to ~300s for PR 8 · 10x simreboot stress.
# The smoke suite greps completed-arc markers (TCC/RWBIN/binstore/simreboot-
# stress/…), so it builds the FULL demo battery first, then restores the fast
# LEAN default (so subsequent apt/ssh gates boot fast).
smoke:
    @test -f scripts/smoke-l1-l8.sh || (echo "scripts/smoke-l1-l8.sh missing"; exit 1)
    just build-full
    pkill -9 -f '^qemu-system-x86_64 ' 2>/dev/null || true
    sleep 1
    # ${PIPESTATUS[0]}, not $?: `$?` after a pipeline is `tail`'s status, which
    # is 0 whether or not the smoke script failed — this recipe could not
    # report a failure.
    # EL `tail -5` TAPABA CUAL CHECK FALLO, dos veces.
    #
    # Cuando el smoke falla, el script imprime su linea FAIL y despues 50
    # lineas del log de arranque para diagnostico. Con `tail -5` lo unico que
    # sobrevivia eran las ultimas 5 de ESE volcado -- WAL checkpoint, POWEROFF
    # -- y el veredicto quedaba afuera. Un rojo que no dice que fallo obliga a
    # re-arrancar la maquina entera para volver a verlo, que es exactamente lo
    # que SMOKE_KEEP_LOG venia a evitar.
    #
    # Ahora la salida completa va a un archivo, y de ahi se muestra lo que
    # importa: el resumen siempre, y las lineas FAIL cuando las hay.
    bash scripts/smoke-l1-l8.sh > /tmp/sotos-smoke-out.log 2>&1; rc=$?; \
        grep -aE '^(FAIL|PASS|Summary|All L1-L8)' /tmp/sotos-smoke-out.log | tail -20; \
        [ $rc -eq 0 ] || echo "(salida completa en /tmp/sotos-smoke-out.log)"; \
        just build-lean; exit $rc

# Aggregate host suite · every deterministic test that needs neither QEMU nor
# KVM, so CI can gate on it.  Before this recipe existed there was no way to
# run "the tests": ~46 `test-*` recipes had to be invoked by hand one at a
# time, and CI ran none of them — it built three artifacts, checked they
# existed, and stopped.
#
# Runs the whole list even when one fails, then reports.  A pre-existing
# failure surfacing here is the POINT: these suites have been failing
# unobserved, and the fix is to look, not to trim the list.
#
# Scope, stated so it is not over-read: this is the self-contained C and
# stdlib-Python set.  It deliberately omits suites with external
# prerequisites — test-tls13-unit (needs a built libbearssl.a plus the Python
# `cryptography` package), test-sntrup761-unit (-lcrypto), the KVM preflight,
# and the tests/host/evidence/test_*_artifact.py doc-linters, which the gate inventory
# should reconsider on their own merits.  Grow the list as those are wired.
test:
    set +e; failed=""; pass=0; total=0; \
    for t in test-repo-inventory test-repo-format test-console test-guest-kernel-id test-vmm-pm-unit test-vmm-gpa-unit test-vmm-fwcfg-unit test-vmm-ahci-unit test-vmm-ide-unit test-vmm-blk-unit test-vmm-acpi-unit test-vmm-mmio-decode-unit test-vmm-smbios-unit test-dave-smbios test-vmm-hpet-unit test-vmm-pic-pit test-vmm-pit2-unit test-procd-spawn-unit test-page-cache-unit test-sotshell-unit test-orch-unit test-gate-runtime test-entropy-unit test-elf-validate-unit test-curvature-unit test-sotfs-free-inode-unit \
             test-path-matcher-unit \
             test-inbound-http-unit \
             test-persona-kernel-unit test-persona-invariants-unit test-dpkg-pkgdb-unit test-pledge-unit \
             test-doc-gate-refs \
             test-doc-syscall-count \
             test-gate-markers test-decoys-sigma test-doc-code-lines test-siem-offline test-case-view \
             test-serial-absent test-serial-frames test-blk-wait-repro test-serial-normalize test-serial-positive test-demo-ssh-evidence test-ls-churn-workload test-wait4-reap \
             test-mmap-watermark test-virtio-blk-completion test-virtio-net-rx-ring test-udp-fixture \
             test-sottrace-chain \
             test-sotlibc-unit \
             test-sotnet-fp-unit test-ssh-kex-unit test-sottrace-unit test-sothostd \
             test-console-fb-unit test-virtio-input-unit test-virtio-modern-unit \
             test-fb-blit-unit test-virtio-mouse-unit test-tty-termios-unit test-tty-ldisc-unit \
             test-tty-session-unit test-tty-fg-unit test-clock-unit \
             test-cow-overlay-unit test-testimony-unit test-file-view-unit test-tier-hold-unit test-witness-unit test-sotfs-session-unit test-persona-session-unit \
             test-sotabi-wire-unit test-symlink-table-unit test-rtc-unit test-dns-meter-unit test-anomaly-score-unit test-egress-policy-unit test-egress-default-policy test-egress-wire test-blkdev-unit test-vmm-apic-unit test-vmm-rtc-unit test-vm-prot-unit test-vmm-introspect test-vmm-winsym test-vmm-net \
             test-union-unit test-execve-resolve-unit test-apk-ioc-unit \
             test-sysroot-lnk-unit test-sotfs-session-route-unit \
             test-sysroot-pack test-tcp-retx-unit test-tcp-hangup-unit; do \
        total=$((total+1)); \
        printf '\n\033[1;34m=== %s ===\033[0m\n' "$t"; \
        if just "$t"; then pass=$((pass+1)); else failed="$failed $t"; fi; \
    done; \
    printf '\n────────── host suite ──────────\n'; \
    printf '%d/%d passed\n' "$pass" "$total"; \
    if [ -n "$failed" ]; then \
        printf '\033[1;31mFAILED:\033[0m%s\n' "$failed"; exit 1; \
    fi; \
    printf '\033[1;32mALL HOST TESTS PASS\033[0m\n'

# Deception gate · kernel identity coherence per persona.  Asserts that
# /proc/version CONTAINS the release and version uname reports — the check that
# would have caught a Debian session answering `uname -r` with 6.12 and
# `cat /proc/version` with the Alpine banner.
test-persona-kernel-unit:
    cc -std=c11 -Wall -Wextra -I include src/lucas/persona_kernel.c \
       src/test/persona_kernel_host/test_persona_kernel.c -o /tmp/test_persona_kernel
    /tmp/test_persona_kernel

# Deception gate · the Debian-persona dpkg facade's package set.  `dpkg -l <pkg>`
# used to parse the package argument and then print the whole ten-row table, so a
# recon `dpkg -l nginx` answered like no real Debian box does.  gcc had flagged it
# for as long as it existed ("variable 'qpkg' set but not used") and nothing was
# reading that warning; this pins the matching so it cannot silently go back to
# listing everything.
test-dpkg-pkgdb-unit:
    cc -std=c11 -Wall -Wextra -I include src/orch/dpkg_pkgdb.c \
       src/test/dpkg_pkgdb_host/test_dpkg_pkgdb.c -o /tmp/test_dpkg_pkgdb
    /tmp/test_dpkg_pkgdb

# Security gate · the pledge classification map.
#
# pledge_category() had no test and had rotted into near-uselessness: it
# categorised 55 of the 210 syscalls dispatch.c handles, and the gate treats an
# uncategorised syscall as none of its business, so ptrace / mount / chroot /
# init_module / bpf / keyctl / the whole setresuid family passed under ANY mask.
# Four of the thirteen documented bits were never returned at all.
#
# The totality check reads include/lucas/syscalls.h and src/lucas/dispatch.c
# rather than carrying its own list, so adding a syscall to the dispatch table
# without categorising it fails here instead of silently widening the hole.
test-pledge-unit:
    cc -std=c11 -Wall -Wextra -I include src/lucas/pledge_classify.c \
       src/test/pledge_host/test_pledge.c -o /tmp/test_pledge
    /tmp/test_pledge .

# Deception gate · the :80 honeypot face.  Asserts nginx fidelity (byte-exact
# index, HEAD without a body, 404 on unknown paths) rather than merely valid
# HTTP, and pins the deliberate /admin bait so it stays deliberate.
test-inbound-http-unit:
    cc -std=c11 -Wall -Wextra -I include src/net-synth/inbound_http.c \
       src/test/inbound_http_unit/inbound_http_unit.c -o /tmp/test_inbound_http
    /tmp/test_inbound_http

# Detector gate · Forman-Ricci curvature.  Pins the values against an
# INDEPENDENT naive reference implemented inside the test, which is what makes
# the algorithm safe to tune: the oracle does not move when production does.
# There was no test for this at all, and the curvature score is what the
# ransomware / lateral-movement detector fires on.
# El clasificador de paths sensibles, en host. No tenia NINGUN test, y su
# propio header dice "Helpers exposed for testing".
#
# Importa mas que un test cualquiera: este clasificador decide si leer un
# archivo produce una senal, asi que un agujero no rompe nada visible · deja
# de haber evidencia, que en un honeypot es la peor forma de fallar. Habia
# uno: un comentario afirmaba que la regla /canary-* cubria /honey-aws-creds,
# y no lo cubre. Cero eventos cred-access por arranque, con la credencial
# trampa instalada y legible sin producir senal alguna.
#
# El caso de la carnada esta escrito para caer si alguien deshace el arreglo:
# verificado contra el mutante (revertir el fix da 2 fallas, no 0).
test-path-matcher-unit:
    cc -std=c11 -Wall -Wextra -I include src/lucas/path_matcher.c \
       src/test/path_matcher_host/test_path_matcher.c -o /tmp/test_path_matcher
    /tmp/test_path_matcher

# sotFS · liberar un inodo que no existe no toca nada (S-001: la limpieza se había salido de su guarda y ponía a cero 72 bytes delante del grafo). Un mutante.
test-sotfs-free-inode-unit:
    cc -std=c11 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -I include src/sotfs/graph.c src/sotfs/graph_curvature.c \
       src/sotfs/blkdev.c src/sotos/string.c src/sotfs/op_log.c \
       src/test/sotfs_free_inode_host/test_free_inode.c -o /tmp/test_sotfs_free_inode
    /tmp/test_sotfs_free_inode
    @cc -std=c11 -DMUT_SOTFS_FREE_INODE_UNGUARDED -I include src/sotfs/graph.c src/sotfs/graph_curvature.c \
       src/sotfs/blkdev.c src/sotos/string.c src/sotfs/op_log.c \
       src/test/sotfs_free_inode_host/test_free_inode.c -o /tmp/test_sotfs_free_inode_mut 2>/dev/null
    @if /tmp/test_sotfs_free_inode_mut >/dev/null 2>&1; then echo "[sotfs-free-inode] FAIL · el mutante MUT_SOTFS_FREE_INODE_UNGUARDED no fue detectado"; exit 1; fi
    @echo "[sotfs-free-inode] mutante MUT_SOTFS_FREE_INODE_UNGUARDED detectado"

# Persona · sus invariantes, la pureza y los señuelos (tests/persona_build.sh, que hasta S-012 no corría `just test`), y el campo de `uname`: un nombre de máquina
# de más de 64 bytes se rechaza con su veredicto y no se escribe fuera de un campo de utsname. Dos mutantes.
test-persona-invariants-unit:
    bash tests/persona_build.sh
    cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I include src/test/uname_field_host/test_uname_field.c -o /tmp/test_uname_field
    /tmp/test_uname_field
    @cc -std=c99 -DMUT_PERSONA_HOSTNAME_UNBOUNDED -o /tmp/persona_invariants_mut tests/persona_invariants.c persona/persona.c persona/invariants.c 2>/dev/null
    @if /tmp/persona_invariants_mut >/dev/null 2>&1; then echo "[persona-invariants] FAIL · el mutante MUT_PERSONA_HOSTNAME_UNBOUNDED no fue detectado"; exit 1; fi
    @echo "[persona-invariants] mutante MUT_PERSONA_HOSTNAME_UNBOUNDED detectado"
    @cc -std=c11 -DMUT_UNAME_FIELD_UNBOUNDED -I include src/test/uname_field_host/test_uname_field.c -o /tmp/test_uname_field_mut 2>/dev/null
    @if /tmp/test_uname_field_mut >/dev/null 2>&1; then echo "[persona-invariants] FAIL · el mutante MUT_UNAME_FIELD_UNBOUNDED no fue detectado"; exit 1; fi
    @echo "[persona-invariants] mutante MUT_UNAME_FIELD_UNBOUNDED detectado"

test-curvature-unit:
    cc -std=c11 -Wall -Wextra -I include src/sotfs/graph.c src/sotfs/graph_curvature.c \
       src/sotfs/blkdev.c src/sotos/string.c src/sotfs/op_log.c \
       src/test/curvature_host/test_curvature.c -o /tmp/test_curvature
    /tmp/test_curvature

# Key-material gate · host suite for the orch entropy service's fail-closed
# contract: orch_entropy_fill() must refuse rather than hand out bytes it
# cannot vouch for, because a honeypot keyed from a predictable stream is
# fingerprintable.  Stubs the TPM so the chip-absent / chip-failing branches
# are reachable on the host.
test-entropy-unit:
    cc -std=c11 -Wall -Wextra -I include src/orch/entropy.c src/sotos/sha256.c \
       src/test/entropy_host/test_entropy.c -o /tmp/test_entropy
    /tmp/test_entropy

# Attacker-input gate · host bounds battery for lucas_elf_validate(), the ONLY
# place the file bound on program headers is established before the raw
# memcpy loaders (lucas_elf_load_at_base / _reload_data / _walk_pt_load).
# Crafted images reach that path from an unauthenticated SSH session, so these
# are attacker inputs.  Asserts the well-formed shapes still load AND that each
# out-of-bounds shape is rejected — it fails 9 cases against the pre-hardening
# loader, so it is not a vacuous gate.
test-elf-validate-unit:
    cc -std=c11 -Wall -Wextra -I src/lucas src/lucas/elf_loader.c \
       src/test/elf_validate_host/test_elf_validate.c -o /tmp/test_elf_validate
    /tmp/test_elf_validate

# world-#3 native runtime · host unit test for sotlibc's freestanding C core
# (mem/str/strtoul/printf engine).  The engine is platform-free, so this IS the
# code that runs in the native sotctl binary.
test-sotlibc-unit:
    cc -I include src/test/sotlibc_unit/sotlibc_unit.c src/sotlibc/sotlibc.c -o /tmp/sotlibc_unit
    /tmp/sotlibc_unit

# Las DOS pruebas del detector de atascos del oraculo · dispara cuando tiene
# que disparar, y NO dispara cuando no.  Las dos versiones anteriores fallaron
# una de las dos y las dos se veian bien hasta que se midieron: v1 contaba
# bytes y no disparaba nunca (fr32 durmio 50 min), v2 contaba veredictos de
# gtest y cortaba corridas sanas (fr33 corto en el caso 175).
test-stall-detector:
    @bash tools/stall-detector-test.sh

# Tabla de VMAs · que proteccion tiene cada rango.  Logica de rangos con
# particion, probada en el host en un segundo.  El caso que importa es el
# mprotect de una pagina en el medio de un mapeo: tiene que dejar TRES rangos.
# Verificado con filo: rompiendo la particion fallan 4 de los 8 grupos.
test-vma-unit:
    cc -I include -o /tmp/vma_unit src/test/vma_unit/vma_unit.c src/lucas/vma_table.c
    /tmp/vma_unit

# Tabla de locks de registro (fcntl) · logica pura, sin QEMU, en un segundo.
#
# Existe porque la tabla vieja no guardaba ni el tipo ni el rango del lock, y
# con eso contestaba mal dos preguntas distintas: "¿choca?" y "¿que hay
# puesto?".  Verificado con filo: si la lectura no convive con la lectura
# fallan 6 de los 9 grupos; si se ignora el rango, 4.
test-reclock-unit:
    cc -Wall -Wextra -Werror -I include -o /tmp/reclock_unit src/test/reclock_unit/reclock_unit.c src/lucas/reclock_table.c
    /tmp/reclock_unit
    cc -w -DMUT_VIEWS_MEET -I include -o /tmp/reclock_mut src/test/reclock_unit/reclock_unit.c src/lucas/reclock_table.c
    @if /tmp/reclock_mut >/dev/null; then echo "[reclock] FAIL · el mutante MUT_VIEWS_MEET no fue detectado"; exit 1; else echo "[reclock] mutante MUT_VIEWS_MEET detectado"; fi

# Aritmetica de invalidacion de mapeos de archivo · logica pura, sin QEMU.
#
# Existe porque el defecto que cubre — un write(2) que no se ve en un
# MAP_SHARED del mismo archivo — no se manifiesta como un ERROR sino como un
# DATO VIEJO, y en el oraculo eso cuesta ~50 minutos por intento.  Verificado
# con filo: redondeando al byte en vez de a la pagina caen 6 comprobaciones,
# ignorando file_off caen 13, devolviendo un parcial en vez de -1 cae la 10.
test-fmap-unit:
    cc -I include -o /tmp/fmap_unit src/test/fmap_unit/fmap_unit.c src/lucas/fmap_invalidate.c
    /tmp/fmap_unit

# daVE · lector de PE32+ · logica pura, sin QEMU · Hito 1a.
#
# Dos mitades: PEs REALES del arbol (valores sacados de `objdump -p`, no del
# propio parser) y ENTRADAS HOSTILES construidas a mano.  La segunda no es
# ceremonia: daVE existe para detonar malware, el PE lo elige el atacante y el
# parser corre ANTES de que exista la caja que lo contiene.
#
# Verificado con filo · cada mutacion tira comprobaciones:
#   sin la cota inferior de SizeOfBlock      2   (y sin el test, CUELGA)
#   sin exigir que el rango entre en seccion 3
#   sin validar que la seccion este en archivo 3
#   relocations que no escriben (no-op)      2
#   rebasar sin .reloc permitido             2
#   sin cerar la imagen                      3
#   copiar raw_size entero                   2
#
# Las dos ultimas necesitaron PEs a medida.  El relleno de FileAlignment que
# emite el linker es CERO, asi que sobre binarios reales copiar de mas copia
# ceros y el defecto es invisible; y el test usaba calloc, asi que no cerar
# tampoco se veia.  Un corpus real no cubre esos casos por casualidad.
test-dave-pe:
    bash tools/dave-stage-winbins.sh
    cc -O1 -Wall -o /tmp/dave_pe_unit src/test/dave_pe_unit/dave_pe_unit.c dave/pe/pe.c
    /tmp/dave_pe_unit

# daVE · tabla de handles · la propiedad, no la API.
#
# "NtDuplicateObject solo reduce derechos" es lo unico que hace que la tabla
# sea una particion de capabilities y no una tabla de punteros con nombre
# elegante.  Una propiedad que no se ataca no esta probada, asi que la mitad
# del test son intentos de escalar, incluida una busqueda sobre miles de
# mascaras.  Verificado con filo: quitar el recorte de derechos tira 9
# comprobaciones; aflojar check_access, 4; SAME_ACCESS como puerta trasera, 2.
test-dave-handle:
    cc -O1 -Wall -o /tmp/dave_handle_unit src/test/dave_handle_unit/dave_handle_unit.c dave/handle/handle_table.c
    /tmp/dave_handle_unit

# daVE · el modelo formal de la tabla de handles.
#
# Encontro un defecto de diseño real, no de sintaxis: un valor de handle se
# recicla al liberarse la ranura, y usarlo como referencia duradera crea
# CICLOS en la cadena de derivacion.  Ver docs/dave-tla/TLC-STATUS.md.
tlc-dave:
    @TLA_DIR=docs/dave-tla bash tools/tlc.sh HandleTable.cfg HandleTable.tla

# daVE · la tabla Nt* y su despachador · las TRES reglas del goal, ejecutables.
#
#   1. cero stubs silenciosos · lo no implementado NO devuelve exito
#   2. todo Nt* traza · y la ENTRADA se emite ANTES de ejecutar, porque un
#      grafo que solo registra lo que TERMINO pierde justo las llamadas que
#      mas dicen: la que colgo, la que mato al proceso, la que evadio
#   3. todo Nt* tiene hook F_n, aplicado tambien sobre NOT_IMPLEMENTED
#
# Imprime la cobertura, que es el numero que contesta "cuanto falta" sin que
# nadie lo cuente a mano.  Verificado con filo: un stub que devuelve exito tira
# 3 comprobaciones; no trazar la entrada, 3; no aplicar el hook, 4.
test-dave-nt:
    cc -O1 -Wall -o /tmp/dave_nt_unit src/test/dave_nt_unit/dave_nt_unit.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_nt_unit

# daVE · la cadena de deception · F_0 tiene que ser IDENTIDAD EXACTA.
#
# De eso depende que la cadena exista desde el dia uno en las 103 Nt* sin
# cambiar el comportamiento — y por lo tanto que el Hito 5 sea "escribir
# politicas" y no "instrumentar 103 funciones".  El test barre la tabla ENTERA
# comparando con y sin politica: la propiedad vale para las 103 o no vale.
#
# Verificado con filo: que F_0 deje de ser identidad tira 2 comprobaciones;
# invertir el orden de composicion, 2; contar "mintio" sin haber cambiado
# nada, 2; congelar el reloj, 3.
test-dave-policy:
    cc -O1 -Wall -o /tmp/dave_policy_unit src/test/dave_policy_unit/dave_policy_unit.c dave/deception/policy.c dave/deception/features.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/handle/handle_table.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_policy_unit

# daVE · la consola de armado de sesion · la maquina de estados pura.
#
# El operador entra por la puerta (login), arma el checklist modular de la
# deception y elige la persona (linux/windows) de la sesion.  Toda esa maquina
# de estados corre en el host sin UART ni sotKernel: el fixture empuja teclas y mira
# el estado.  Ataca la exclusion por grupo (ocultar XOR mostrar depurador), el
# filtro de familia, y que compilar CERO features siga siendo la identidad F_0.
test-dave-console:
    cc -O1 -Wall -Iinclude -o /tmp/dave_console_unit src/test/dave_console_unit/dave_console_unit.c dave/deception/console.c dave/deception/features.c dave/deception/opcred.c src/sotos/sha256.c dave/deception/policy.c src/lucas/persona_session.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/handle/handle_table.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_console_unit

# daVE · el exportador de procedencia · que el grafo NO MIENTA.
#
# Un grafo incompleto es manejable: el consumidor lo sabe y lo declara.  Un
# grafo que AFIRMA una relacion que nunca ocurrio es peor que no tener grafo,
# porque alimenta al detector con una causa falsa.
#
# Las dos formas de mentir que el modulo hace imposibles: perder eventos en
# silencio, y resolver un cap_set_id RECICLADO al conjunto que hoy ocupa esa
# ranura.  Verificado con filo: quitar la generacion tira 2 comprobaciones, no
# contar los descartes 2, no marcar un conjunto truncado 2, no asignar seq 6.
test-dave-prov:
    cc -O1 -Wall -o /tmp/dave_prov_unit src/test/dave_prov_unit/dave_prov_unit.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_prov_unit

# Los cinco tests de host de daVE, de una.
# daVE · plan de mapeo · la PARTICION de [base, base+SizeOfImage).
#
# Un hueco dentro de la imagen es una huella (VirtualQuery devuelve MEM_FREE
# donde NT tiene memoria) y una cobertura doble deja que la segunda corrida
# decida los derechos de la primera en silencio.  El invariante es ejecutable
# y el test lo rompe a mano para comprobar que tiene dientes.
test-dave-map:
    cc -O1 -Wall -o /tmp/dave_map_unit src/test/dave_map_unit/dave_map_unit.c dave/vm/map_plan.c dave/pe/pe.c
    /tmp/dave_map_unit

# daVE · Hito 1a · NtWriteFile minimo sobre la consola.
#
# Lo que se prueba no es "imprime".  Es que el HANDLE se comporte como una
# capability: sin FILE_WRITE_DATA no escribe NADA, un handle cerrado no vuelve,
# un duplicado recortado no recupera los derechos del origen, y lo que no esta
# implementado (Event, APC) lo DICE en vez de ignorarlo y devolver exito.
test-dave-io:
    cc -O1 -Wall -o /tmp/dave_io_unit src/test/dave_io_unit/dave_io_unit.c dave/nt/io.c dave/vm/vad.c dave/nt/proc.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_io_unit

# daVE · ORACULO de la columna argc · compara la tabla Nt* contra los
# prototipos de Microsoft (ddk/ntifs.h y um/winternl.h).  Un argc equivocado
# hace que el despachador lea basura del stack y el fallo aparece adentro de
# la Nt*, lejos de la causa.
#
# Usa `external/wine-tests/include/winternl.h` como oraculo in-tree (la misma
# cabecera contra la que compilan las suites), asi que CORRE en cualquier
# maquina; si ademas estan montadas las Windows Kits las usa tambien.  Tambien
# verifica los NTSTATUS de daVE contra ntstatus.h (atrapo STATUS_NOT_SAME_OBJECT
# con un valor equivocado).  Sigue fuera de `test-dave`: una prueba que pasa
# porque no encontro contra que comparar no es una prueba.
check-dave-argc:
    @python3 tools/dave-argc-check.py

# daVE · del frame de una syscall CRUDA a los argumentos.
#
# Las dos formas de equivocarse aqui no fallan, producen argumentos con forma
# de dato: leer rcx en vez de r10 da como primer argumento el RIP de retorno
# (`syscall` pisa rcx, por eso todo stub de ntdll hace `mov r10,rcx`), y
# rellenar con ceros lo que no se pudo leer de la pila convierte una escritura
# de 4 KiB en un exito vacio.
#
# El grupo 8 es el camino entero menos sotKernel: un `syscall` con rax=8 imprime
# por la consola, por la MISMA implementacion que alcanzaria ntdll.
test-dave-frame:
    cc -O1 -Wall -o /tmp/dave_frame_unit src/test/dave_frame_unit/dave_frame_unit.c dave/nt/frame.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_frame_unit

# daVE · aplicar el plan sobre un backend falso.
#
# Los dos defectos reales de lucAs en este terreno no fueron de aritmetica:
# mapear todo con sot_AllRights (el binario arranca igual · por eso nadie
# noto que NO HABIA DEP) y liberar antes de reservar un rango ya reservado.
# Los dos son de SECUENCIA y DERECHOS, y contra un backend que registra lo
# que le piden se prueban sin arrancar una maquina.
test-dave-mapper:
    cc -O1 -Wall -o /tmp/dave_mapper_unit src/test/dave_mapper_unit/dave_mapper_unit.c dave/vm/mapper.c dave/vm/map_plan.c dave/pe/pe.c
    /tmp/dave_mapper_unit

# daVE · regenera el PE32+ minimo del Hito 1a.
#
# No importa nada: ejecuta `syscall` directamente, que es la tecnica que usa el
# malware para saltear los hooks de userland.  Probarlo primero no es un
# atajo — es el caso dificil, y ademas el Hito 1a no tiene ntdll todavia.
dave-pe:
    @python3 tools/dave-make-hello-pe.py src/test/dave-pe/hello_syscall.exe
    @python3 tools/dave-make-wow32-pe.py src/test/dave-pe/wow32.exe
    @python3 tools/dave-make-wow32-imp-pe.py src/test/dave-pe/wow32i.exe

# daVE · HITO 1a · la prueba de aceptacion del hito, menos la capa de sotKernel.
#
# PE real -> parse -> materializar -> plan -> mapear -> el frame que el propio
# codigo del PE deja en la pila -> despacho por numero de syscall -> el texto
# sale por la consola -> el proceso termina -> el grafo lo vio entero.
#
# Ata el generador del .exe con el decodificador de frames: el test LEE los
# numeros de syscall del binario y los resuelve contra la tabla extraida del
# ntdll real.  Si uno de los dos se mueve, esto falla.
test-dave-hito1a:
    cc -O1 -Wall -o /tmp/dave_hito1a src/test/dave_hito1a/dave_hito1a.c dave/pe/pe.c dave/vm/mapper.c dave/vm/map_plan.c dave/nt/frame.c dave/nt/io.c dave/vm/vad.c dave/nt/proc.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_hito1a

# daVE · Hito 2 · objetos de sincronizacion (Event/Mutant/Semaphore + Wait).
#
# Las propiedades que se atacan, rotas, NO fallan aqui: fallan dentro del
# programa invitado, mucho despues, con forma de "se cuelga a veces".
#   · un WaitAll que no se satisface no consume NADA;
#   · el estado señalado se DERIVA · una segunda copia se separa de la primera;
#   · un mutex con nombre que ya existe devuelve el MISMO objeto — es como una
#     muestra sabe que ya hay otra copia suya en la maquina;
#   · un mutant cuyo dueño murio queda ABANDONADO, no bloqueado para siempre.
#
# EVENT_TYPE y WAIT_TYPE se decodificaron de KernelBase.dll · no estan en las
# cabeceras publicas de Microsoft de este disco.
test-dave-sync:
    cc -O1 -Wall -o /tmp/dave_sync_unit src/test/dave_sync_unit/dave_sync_unit.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_sync_unit

# daVE · Hito 2 · memoria virtual NT (reserve/commit/protect/query).
#
#   · RESERVAR y COMPROMETER son dos hechos distintos · fundirlos hace que
#     VirtualQuery mienta;
#   · MEM_RELEASE exige base exacta y tamaño 0 · aceptar otra cosa deja media
#     reserva viva con el programa creyendo que la solto entera;
#   · un hueco se reporta con su TAMAÑO · devolver 0 deja en bucle a quien
#     recorre el espacio;
#   · W→X se CUENTA · es literalmente el final de un unpacker;
#   · sobre OTRO proceso se dice NOT_IMPLEMENTED · decir que si sin escribir
#     nada haria que el analisis reporte una inyeccion que nunca ocurrio.
test-dave-vmem:
    cc -O1 -Wall -o /tmp/dave_vmem_unit src/test/dave_vmem_unit/dave_vmem_unit.c dave/nt/vmem.c dave/nt/section.c dave/vm/vad.c dave/nt/io.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_vmem_unit

# daVE · archivos + DETECCION sobre el grafo · el criterio global del goal.
#
# Lo que se ataca del detector es que NO marque cosas normales: un log que
# reescribe el mismo archivo, un instalador que escribe sin leer, y actividad
# repartida en el tiempo.  Un detector que marca todo es tan inutil como uno
# que no marca nada, y mas caro.
test-dave-fs:
    python3 tools/dave-nt-names-table.py /tmp/dave_nt_names_table.h
    cc -O1 -Wall -Wno-trigraphs -DNT_NAMES_TABLE='"/tmp/dave_nt_names_table.h"' -o /tmp/dave_fs_unit src/test/dave_fs_unit/dave_fs_unit.c dave/nt/file.c dave/nt/io.c dave/vm/vad.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/telemetry/detect.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c
    /tmp/dave_fs_unit

# daVE · el ntdll que daVE le PRESENTA a la caja.
#
# Lo pidio el oraculo: la suite de Wine no importa las Nt*, las resuelve con
# GetModuleHandleA + GetProcAddress · los 18 binarios, sin excepcion.  Sin una
# tabla de exportaciones de verdad en la memoria de la caja, ni uno empieza.
#
# El modulo se comprueba PARSEANDOLO con el lector de daVE —el mismo camino
# que recorreran GetProcAddress y una muestra que camina la tabla a mano— y
# cada stub se coteja contra los numeros del ntdll REAL.
test-dave-module:
    cc -O1 -Wall -o /tmp/dave_module_unit src/test/dave_module_unit/dave_module_unit.c dave/nt/module.c dave/pe/pe.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_module_unit

# maCH · HITO 9 · el reconocedor de Mach-O.
#
# Los artefactos son REALES: dos dylibs de macOS (x86_64 y arm64) que Visual
# Studio trae en este disco, recortados a su cabecera y sus comandos de carga
# porque es lo unico que el reconocedor lee.  Una cabecera fabricada a mano
# probaria el parser contra mi propia idea del formato.
test-dave-macho:
    cc -O1 -Wall -o /tmp/dave_macho_unit src/test/dave_macho_unit/dave_macho_unit.c dave/mach/macho.c
    /tmp/dave_macho_unit

# HITO 7 · regenera la TABLA DE THUNKS POR PARAMETRO.
#
# Los prototipos salen de `external/wine-tests/include/winternl.h`, LA MISMA
# cabecera contra la que compilan las suites que daVE usa de oraculo.  Hay que
# correrla cada vez que se agrega o se reordena una entrada de `nt_table.c`:
# el orden es un acuerdo implicito entre los dos archivos, y `test-dave-frame`
# lo comprueba (grupo 10) para que romperlo falle EN EL BUILD.
# Regenera la lista de nombres que el ORACULO resuelve por GetProcAddress.
#
# Las suites llaman al puntero SIN comprobarlo, asi que un nombre que el ntdll
# sintetizado no exporte es un salto a la DIRECCION 0 y la corrida entera
# perdida.  Paso tres veces.  Hay que correrla al actualizar `external/wine-
# tests`; `test-dave-module` (grupo 17) comprueba que todas esten.
gen-dave-resolved:
    tools/dave-gen-resolved.py > src/test/dave_module_unit/oracle_resolved.h
    @echo "regenerado · corre 'just test-dave-module' para comprobar la cobertura"

gen-dave-thunks:
    tools/dave-gen-thunks.py > dave/nt_thunks.c
    @echo "regenerado · corre 'just test-dave-frame' para comprobar el orden"

# .NET · HITO 8 · el lector de ensamblados (COR20 + metadatos).
#
# Los artefactos son REALES y son DOS: las dos copias de `InstallUtil.exe` del
# .NET Framework de este disco, enteras — la de 64 bits (PE32+) y la de 32
# (PE32).  El directorio COM vive en un desplazamiento distinto en cada ancho,
# asi que un solo artefacto no probaria nada sobre el otro: leeria otra cosa y
# la informaria con toda confianza.
test-dave-clr:
    bash tools/dave-stage-winbins.sh
    cc -O1 -Wall -o /tmp/dave_clr_unit src/test/dave_clr_unit/dave_clr_unit.c dave/pe/clr.c dave/pe/pe.c
    /tmp/dave_clr_unit

# EL PEB · la estructura que una muestra lee MAS, y que no tenia NI UNA prueba.
#
# `PEB->BeingDebugged` es el anti-depurador mas comun que hay, y recorrer
# `PEB->Ldr` es como un binario encuentra `ntdll` sin importar nada.  Sin
# pruebas, `FullDllName` estuvo OCHO BYTES antes de donde va durante toda la
# vida del modulo — y no lo cazo nadie porque el ARNES copiaba el mismo error.
test-dave-peb:
    cc -O1 -Wall -I . -o /tmp/dave_peb_unit src/test/dave_peb_unit/dave_peb_unit.c dave/nt/peb.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/reg/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c persona/persona.c persona/invariants.c persona/catalog.c
    /tmp/dave_peb_unit

test-dave-om:
    cc -O1 -Wall -o /tmp/dave_om_unit src/test/dave_om_unit/dave_om_unit.c dave/nt/om.c dave/nt/object.c dave/reg/store.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_om_unit

test-dave-win:
    cc -O1 -Wall -o /tmp/dave_win_unit src/test/dave_win_unit/dave_win_unit.c dave/nt/win.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_win_unit

test-dave-except:
    cc -O1 -Wall -o /tmp/dave_except_unit src/test/dave_except_unit/dave_except_unit.c dave/nt/except.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_except_unit

test-dave-thread:
    cc -O1 -Wall -o /tmp/dave_thread_unit src/test/dave_thread_unit/dave_thread_unit.c dave/nt/thread.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_thread_unit

test-dave-reg:
    cc -O1 -Wall -o /tmp/dave_reg_unit src/test/dave_reg_unit/dave_reg_unit.c dave/nt/reg.c dave/reg/store.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_reg_unit

test-dave-section:
    cc -O1 -Wall -o /tmp/dave_section_unit src/test/dave_section_unit/dave_section_unit.c dave/nt/section.c dave/nt/io.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/nt/vmem.c dave/vm/vad.c dave/fs/store.c dave/fs/wintree.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_section_unit

# daVE · las funciones de CADENA del ntdll nativo (tabla de mayusculas/minusculas de NT, la asimetria de Windows, comparaciones que devuelven la
# DIFERENCIA): compila el MISMO ntdll_native.c para el host y corre las formulas de string.c y rtlstr.c de Wine (3,7 millones de comprobaciones).
test-dave-strings:
    cc -std=gnu11 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c dave/nt/native/ntdll_native.c -o /tmp/ntdll_native_host.o
    python3 tools/dave_wine_tables.py external/wine-tests/dlls/ntdll/tests/string.c /tmp/wine_ctype_tables.h
    python3 tools/dave_wine_tables.py external/wine-tests/dlls/ntdll/tests/string.c /tmp/wine_printf_tables.h printf
    cc -std=gnu11 -O1 -Wall -Wextra -fno-builtin -DHAVE_WINE_TABLES -o /tmp/dave_strings_unit src/test/dave_strings_unit/dave_strings_unit.c /tmp/ntdll_native_host.o
    /tmp/dave_strings_unit
    python3 tools/dave_wine_tables.py external/wine-tests/dlls/ntdll/tests/rtlstr.c /tmp/wine_rtlstr_tables.h rtlstr
    cc -std=gnu11 -O1 -Wall -Wextra -fno-builtin -DWINE_RTLSTR_TABLES='"/tmp/wine_rtlstr_tables.h"' -o /tmp/dave_rtlstr_unit src/test/dave_rtlstr_unit/dave_rtlstr_unit.c /tmp/ntdll_native_host.o
    /tmp/dave_rtlstr_unit
    python3 tools/dave-fmt-diff.py check

# daVE · el MONTON del ntdll nativo (RtlAllocateHeap/RtlFreeHeap/RtlReAllocateHeap/RtlSizeHeap): reciclado de millones de reservas, tamaños, ceros, grandes, ajenos.
test-dave-heap:
    cc -std=gnu11 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c dave/nt/native/ntdll_native.c -o /tmp/ntdll_native_host.o
    cc -std=gnu11 -O1 -Wall -Wextra -fno-builtin -o /tmp/dave_heap_unit src/test/dave_heap_unit/dave_heap_unit.c /tmp/ntdll_native_host.o
    /tmp/dave_heap_unit

# daVE · las funciones de RUTA del ntdll nativo (RtlGetFullPathName_U, RtlDosPathNameToNtPathName_U, RtlDetermineDosPathNameType_U...): el oraculo es la tabla de
# casos de path.c de Wine corrida contra el MISMO ntdll_native.c compilado para el host; el techo (2) son los dos hallazgos conocidos de 'C:\\nonexistent\\nul' (Windows
# falla con OBJECT_NAME_INVALID porque el directorio no existe; para decidirlo la conversion necesita ver el arbol de archivos, que el ntdll nativo no tiene).
test-dave-path:
    python3 tools/dave-path-oracle.py --max 2

# daVE · el ARBOL de archivos de Windows (dave/fs/wintree.c): resolucion de rutas, orden de enumeracion, contenido sintetizado y la regla de comodines.  El dato de
# esta prueba es un fixture con resultados conocidos de antemano; los comodines se comparan contra el corpus que Wine contesto (4680 patrones × 130 nombres; sin Wine).
test-dave-wintree:
    python3 tools/dave-gen-wintree.py src/test/dave_wintree_unit/fixture.tsv /tmp/dave_wt_fixture.h
    cc -O1 -Wall -Wextra -I dave/fs -DDAVE_WT_DATA_H='"/tmp/dave_wt_fixture.h"' -o /tmp/dave_wintree_unit src/test/dave_wintree_unit/dave_wintree_unit.c dave/fs/wintree.c
    /tmp/dave_wintree_unit
    cc -O1 -Wall -Wextra -Wno-trigraphs -I dave/fs -DDAVE_WT_DATA_H='"/tmp/dave_wt_fixture.h"' -o /tmp/dave_fstree_unit src/test/dave_fstree_unit/dave_fstree_unit.c dave/fs/store.c dave/fs/wintree.c
    /tmp/dave_fstree_unit
    python3 tools/dave-wildcard-diff.py check
    python3 tools/dave-wildcard-diff.py windows

# daVE · el ENTORNO del ntdll nativo (consulta, expansion con el buffer envenenado, RtlCreateProcessParameters, poner/borrar) contra lo que mide env.c
# en Windows.  El blob llega al bloque por gs:[0x30]; la prueba arma un TEB falso y fija la base de GS con arch_prctl.
# K1 · el cargador de DLL (src/orch/dave_dll.c) contra las DLL PE de Wine de verdad (build/dave-windlls, tools/dave-stage-windlls.sh):
# la clausura de whoami.exe carga, en orden, sin colgarse (alarma de 20 s), y lo que whoami pide resuelve.  Sin Wine: SKIP.
test-dave-dll:
    bash tools/dave-stage-windlls.sh
    bash tools/dave-stage-winbins.sh
    cc -std=gnu11 -O1 -Wall -I include -I . -o /tmp/dave_dll_unit src/test/dave_dll_unit/dave_dll_unit.c src/orch/dave_dll.c dave/pe/pe.c dave/vm/map_plan.c dave/vm/mapper.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_dll_unit

test-dave-env:
    cc -std=gnu11 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c dave/nt/native/ntdll_native.c -o /tmp/ntdll_native_host.o
    cc -std=gnu11 -O1 -Wall -Wextra -fno-builtin -o /tmp/dave_env_unit src/test/dave_env_unit/dave_env_unit.c /tmp/ntdll_native_host.o
    /tmp/dave_env_unit

test-dave-info:
    cc -O1 -Wall -o /tmp/dave_info_unit src/test/dave_info_unit/dave_info_unit.c dave/nt/info.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/fs/wintree.c dave/deception/smbios.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_info_unit

test-dave: test-dave-strings test-dave-heap test-dave-path test-dave-wintree test-dave-env test-dave-dll test-dave-pe test-dave-map test-dave-mapper test-dave-handle test-dave-nt test-dave-policy test-dave-prov test-dave-io test-dave-frame test-dave-sync test-dave-vmem test-dave-fs test-dave-module test-dave-info test-dave-section test-dave-reg test-dave-thread test-dave-except test-dave-win test-dave-om test-dave-peb test-dave-clr test-dave-macho test-dave-hito1a

# Tabla de registros fasync · logica pura, sin QEMU, en un segundo.
#
# Existe porque el defecto que cubre — la clave indexada por descriptor en vez
# de por archivo — tardo DOS corridas de oraculo de ~50 minutos en aparecer.
# Verificado con filo: con la clave vieja, 3 de los 9 grupos fallan.
test-fasync-unit:
    cc -I include -o /tmp/fasync_unit src/test/fasync_unit/fasync_unit.c src/lucas/fasync_table.c
    /tmp/fasync_unit

# arc  · host unit test for the pure TCP/IP fingerprint logic (the primary  gate).
test-sotnet-fp-unit:
    cc -I include src/test/sotnet_fp_unit/sotnet_fp_unit.c src/sotnet/tcp_fp.c -o /tmp/sotnet_fp_unit
    /tmp/sotnet_fp_unit

# TCP retransmission: a lost segment with later data in flight is resent from snd_una.
test-tcp-retx-unit:
    cc -I include -Wall src/test/tcp_retx_unit/tcp_retx_unit.c src/sotnet/tcp.c src/sotnet/tcp_data.c src/sotnet/tcp_fp.c -o /tmp/tcp_retx_unit
    /tmp/tcp_retx_unit

# host unit · un cliente SSH que se cae termina su shell, y toda conexion que se anuncio se cierra una vez en la telemetria, con dos mutantes
test-tcp-hangup-unit:
    #!/usr/bin/env bash
    set -eu
    b() { cc -I include -Wall -Werror "$@" src/test/tcp_hangup_unit/tcp_hangup_unit.c src/sotnet/tcp.c src/sotnet/tcp_data.c src/sotnet/tcp_fp.c src/sotnet/tcp_close.c src/sotnet/tcp_timer.c -o /tmp/tcp_hangup_unit; }
    b; /tmp/tcp_hangup_unit
    for m in MUT_TCP_SHELL_OUTLIVES_CLIENT MUT_TCP_CLOSE_UNTOLD; do
        b -D$m; if /tmp/tcp_hangup_unit >/dev/null; then echo "[tcp-hangup] FAIL · el mutante $m no fue detectado"; exit 1; fi
        echo "[tcp-hangup] mutante $m detectado"
    done

# arc 1 · host unit test for the pure SSH wire encoders (byte-exact mpint/string/framer).
test-ssh-kex-unit:
    cc -I include src/test/ssh_kex_unit/ssh_kex_unit.c src/net-synth/ssh_wire.c -o /tmp/ssh_kex_unit
    /tmp/ssh_kex_unit

# Pillar 3 · host unit test for the sottrace ring + the v2.8 deception-monitor formatter.
# sothostd · el daemon del host del plano de gestion (Fase 1): pruebas unitarias y de ciclo de vida contra un QEMU de
# mentira.  La prueba contra la VM REAL y la del navegador son tools/sothostd-gate.sh y tools/sothostd-ui-gate.py.
test-sothostd:
    command -v cargo >/dev/null || { echo "SKIP · no hay cargo"; exit 0; }
    cd host/sothostd && cargo test --offline

# Protocolo del canal de control (Fase 2): el parser en C bajo ASan+UBSan sobre los vectores de una implementacion
# independiente en Python.  `tools/mgmt-fuzz-gate.sh` agrega el fuzzer; el lado Rust consume los mismos vectores (test-sothostd).
test-mgmt-unit:
    python3 tools/mgmt_vectors.py --check
    mkdir -p /tmp/mgmt-unit
    clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude src/mgmtd/mgmt_core.c src/test/mgmt_unit/mgmt_unit.c -o /tmp/mgmt-unit/mgmt_unit
    /tmp/mgmt-unit/mgmt_unit
    clang -std=c11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/mgmtd src/mgmtd/mgmt_core.c src/mgmtd/cfg_parse.c src/test/cfg_parse_unit/cfg_parse_unit.c -o /tmp/mgmt-unit/cfg_parse_unit
    /tmp/mgmt-unit/cfg_parse_unit
    rm -rf /tmp/mgmt-unit

# Fase 2 · el parser del canal de control bajo libFuzzer (+ vectores de Python, test unitario en C, regresiones).  Solo host.
# Usage: just test-mgmt-fuzz [segundos]
test-mgmt-fuzz secs="60":
    tools/mgmt-fuzz-gate.sh {{secs}}

# Fase 2 · mgmtd contra la VM real: UART COM4, solo lectura (DENIED en 9..16), robustez del canal, sesion de atacante viva.
test-mgmt:
    tools/mgmt-gate.sh

# Fase 2 · R1 · el canal de control es invisible para lucAs y daVE (la VM arranca dos veces, con y sin la UART, y las sondas dan lo mismo).
test-mgmt-invisibility:
    tools/mgmt-invisibility-gate.sh

# Fase 6 · el plano de DATOS del STO (v4): contenido en etapa, todo-o-nada, versiones, UNDO.  Test unitario + 9 mutantes + modelo TLA+ (TLC).  Solo host.
test-sto-data:
    tools/sto-data-gate.sh

# Fase 6 · el motor de transacciones de configuracion (validar -> aplicar -> commit/rollback) contra el STO real y un backend falso.  Test + aleatoria + 10 mutantes.  Solo host.
test-mgmt-cfg:
    tools/mgmt-cfg-gate.sh

# Fase 6 · el criterio de salida en vivo: cambiar un parametro del engano en caliente, revertirlo y ver ambas acciones en la auditoria (VM real + sothostd + SSH).
test-mgmt-write:
    tools/mgmt-write-gate.sh

# Fase 6 · lo mismo desde el navegador (Chrome real): el panel «Engano» con la escritura habilitada.
test-mgmt-write-ui:
    tools/sothostd-ui-gate.sh --write

# Fase 7 · la autenticacion (mTLS) y los roles de sothostd SIN VM: pruebas + listener TLS real + 22 mutantes + escaner de secretos.  `just test-sothostd-auth --quick` salta los mutantes.
test-sothostd-auth *args:
    tools/sothostd-auth-gate.sh {{args}}

# Fase 7 · el engano NO alcanza el panel (VM real, atacante SSH dentro del senuelo), con y sin `[net] restrict`.
test-mgmt-exposure:
    tools/mgmt-exposure-gate.sh

# Fase 7 · el criterio de salida: otra persona con rol de solo lectura, en vivo (VM real + mTLS).
test-mgmt-roles:
    tools/mgmt-roles-gate.sh

# Fase 7 · secretos fuera del repositorio: escaner con autoprueba, y los almacenes locales (0600).
test-secrets:
    python3 tools/secrets-gate.py

# Fase 8 · la flota de sothostd SIN VM: pruebas contra un QEMU de mentira + el instalador del host.  `just test-sothostd-fleet --mutants` agrega los mutantes de la flota (~35 min).
test-sothostd-fleet *args:
    tools/sothostd-fleet-gate.sh {{args}}

# Fase 8 · el instalador del host en un prefijo temporal (sin VM): disposicion, permisos, el daemon instalado arranca, idempotencia, KillMode=process con systemd de verdad.
test-install-host:
    tools/install-host-gate.sh

# Fase 8 · el criterio de salida EN VIVO: tres instancias desde una plantilla en UNA accion, vistas en un panel comun (VM real, ~9 GiB de RAM libre).
test-fleet-live:
    tools/fleet-live-gate.sh

# Fase 8 · los señuelos de CADA persona emiten el evento de lectura (sot_kind 12) y la regla Sigma «lee credenciales» los ve (VM real; 4 personas).  `CANARY_PERSONAS="debian"` limita a una.
test-canary-personas:
    tools/canary-personas-gate.sh

# El diseñador de personas de punta a punta: una persona nueva por la API → lanzar con ella → el atacante SSH la ve entera (VM real + daemon).
test-persona-designer:
    tools/persona-designer-gate.sh

# lucAs · las syscalls chicas que faltaban (src/lucas/handlers_misc.c): nice/renice, sync -f, times, posix_fadvise sobre un fd cerrado,
# por las herramientas reales de la distro y sin un ENOSYS en el log.  VM real; una a la vez; usa el ssh del host (no bajo bwrap).
test-lucas-misc-syscalls:
    python3 tools/lucas-misc-syscalls-gate.py

# lucAs · sonda diferencial de la ABI (señales entre procesos, sigsuspend/pause, timers POSIX, timerfd, pidfd/waitid,
# inotify, signalfd, timeouts de poll/epoll/select): el MISMO binario sin libc corre en este Linux y en el señuelo por SSH
# y cada `CHECK` tiene que ser identico.  ~3 min, una VM a la vez.
test-lucas-abi-probe:
    python3 tools/lucas-abi-probe-gate.py

# lucAs · una sesion de pentest como puerta (recon, persistencia, huellas) y un SEGUNDO arranque que comprueba que
# nada de la sesion sobrevivio al reinicio (contencion).  ~4 min, una VM a la vez; usa el ssh del host (no bajo bwrap).
test-lucas-pentest:
    python3 tools/lucas-pentest-gate.py

# Fuzzing de la superficie de syscalls desde la sesion del atacante (ver tools/sysfuzz-gate.py).
test-sysfuzz:
    python3 tools/sysfuzz-gate.py

# Fase 8 · instala el plano de gestion en el usuario actual (sin root): `just install-host --dry-run` muestra que haria.  Ver docs/operations.md.
install-host *args:
    tools/install-host.sh {{args}}

# Fase 4 · el SIEM del lab (OpenSearch + Dashboards + Security Analytics, en contenedores; solo loopback).  Las credenciales se generan en ~/.local/state/sotos-siem.
siem-up:
    python3 host/siem/siemctl.py up

# Carga lo de sotOs en el SIEM (idempotente): plantilla estricta, pipeline, tipo de log, reglas Sigma, detector y dashboard.
siem-setup interval="10":
    python3 host/siem/siemctl.py setup --interval {{interval}}

# El shipper (Fluent Bit): lee el NDJSON que exporta sothostd y lo manda al SIEM.  Usage: just siem-ship ~/.local/state/sothostd/lab-01/export
siem-ship export_dir:
    python3 host/siem/siemctl.py ship {{export_dir}}

siem-down *ARGS:
    python3 host/siem/siemctl.py down {{ARGS}}

# Fase 4 · CI de las reglas Sigma con Zircolite sobre sesiones grabadas de la VM real.  Sin VM, sin Docker.
test-siem-rules:
    tools/siem-rules-gate.sh

# Fase 4 · el criterio de salida EN VIVO: actividad del engano -> hallazgo en OpenSearch, con la latencia medida.  VM real + Docker + Chrome (~15 min); NO entra en el barrido paralelo.
test-siem:
    tools/siem-gate.sh

# Fase 4 · regraba las sesiones de host/siem/fixtures desde la VM real (la unica forma sana de actualizarlas).
siem-record:
    python3 tools/siem-record.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml --out host/siem/fixtures

# Fase 5 · la plataforma de inteligencia (MISP, en contenedores; solo loopback).  Las credenciales se generan en ~/.local/state/sotos-intel (0600, fuera del repositorio).
intel-up:
    python3 host/intel/mispctl.py up

intel-down *ARGS:
    python3 host/intel/mispctl.py down {{ARGS}}

# Fase 5 · de las sesiones de atacante de una instancia a STIX 2.1 (+ MISP con --misp), reglas Sigma generadas y grafo de procedencia.  Usage: just intel-process ~/.local/state/sothostd/lab-01/export /tmp/intel-out --misp
intel-process export_dir out_dir *ARGS:
    python3 host/intel/intelctl.py process --export {{export_dir}} --out {{out_dir}} {{ARGS}}

# Fase 5 · carga en Security Analytics las reglas generadas (la de logsource sotos al detector; la de network, como regla del tipo `network`).
siem-setup-extra rules_dir interval="10":
    python3 host/siem/siemctl.py setup --interval {{interval}} --extra-rules {{rules_dir}}

# Fase 5 · el gate OFFLINE de la cadena engano -> inteligencia -> deteccion (STIX 2.1 validado, ATT&CK oficial, reglas generadas con Zircolite, Graph Hunter).  Sin VM ni Docker.
test-intel:
    tools/intel-gate.sh

# Fase 5 · el criterio de salida EN VIVO: atacante por SSH -> hallazgo -> IoC en MISP -> regla Sigma generada -> Graph Hunter.  VM real + OpenSearch + MISP (~10 min); NO entra en el barrido paralelo.
test-intel-live:
    tools/intel-live-gate.sh

# Fase 3 · la telemetria en vivo contra la VM real: base, archivos NDJSON, syslog y WebSocket son el MISMO flujo, aun matando al daemon.
test-telemetry:
    tools/telemetry-gate.sh

# Fase 3 · EXPERIMENTO (~6 min, no entra en la linea de base): ritmo sostenido del canal de auditoria, costo para el atacante y cierre de la cuenta.
telemetry-flood *ARGS:
    tools/telemetry-flood.sh {{ARGS}}

test-sottrace-unit:
    # `-I sotkernel/include` hace falta desde que la migracion le puso <sot/io.h> a trace.c (325f8ab2): ese header
    # vive en sotkernel/include y la receta solo pasaba `-I include`, asi que este test NO COMPILABA -- o sea que el
    # unico L0 del formateador NDJSON estuvo apagado todo ese tiempo y nadie lo noto porque falla al compilar, no al
    # comprobar.  Si vuelve a romperse, el error es «sot/io.h: No such file or directory».
    cc -I include -I sotkernel/include src/sottrace/trace.c src/test/sottrace_unit/sottrace_unit.c -o /tmp/sottrace_unit
    /tmp/sottrace_unit
    # Hito 1 · the structured export is validated by a real JSON parser, not by
    # string matching: every sample line must round-trip and carry its OCSF keys.
    python3 -c "import json,sys; \
      ls=[l for l in open('/tmp/sottrace_json_sample.ndjson') if l.strip()]; \
      os=[json.loads(l) for l in ls]; \
      assert len(os)==6, f'expected 6 events, got {len(os)}'; \
      assert all(o['class_uid']*100+o['activity_id']==o['type_uid'] for o in os), 'type_uid != class_uid*100+activity_id'; \
      assert all('tsc' in o['unmapped'] for o in os), 'missing unmapped.tsc'; \
      assert all('time' not in o for o in os), 'OCSF time must stay absent (TSC is not wall-clock)'; \
      assert os[0]['file']['path']=='/home/ops/\"weird\"\\\\path\x01/id_rsa', 'path did not round-trip'; \
      assert os[1]['dst_endpoint']=={'ip':'38.145.32.48','port':443}, os[1]['dst_endpoint']; \
      assert os[2]['query']['hostname']=='mirrors.fedoraproject.org'; \
      assert os[4]['action_id']==2, 'contained write must report Denied'; \
      print(f'sottrace_json OK ({len(os)} events round-tripped through json.loads)')"
    # EL CONTRATO (docs/management-plane.md, Fase 0).  Tres cosas, y las tres leen BYTES con UTF-8 estricto:
    #   1. la tabla del contrato y el enum SG_EV_* de event.h coinciden, y el schema commiteado es el generado;
    #   2. todos los tipos de la tabla x 5 contenidos hostiles (control, 0xFF, comillas, UTF-8 valido y cortado) cumplen el schema;
    #   3. el drenaje en modo JSON con perdida es NDJSON PURO -- el aviso de perdida tambien es un evento.
    python3 tools/sottrace_schema.py sync
    python3 tools/sottrace_schema.py selftest
    python3 tools/sottrace_schema.py check /tmp/sottrace_json_sample.ndjson
    python3 tools/sottrace_schema.py check /tmp/sottrace_json_all.ndjson --require-kinds all
    python3 tools/sottrace_schema.py check /tmp/sottrace_drain_json.txt --strict-stream --require-kinds 0,15

# Hito 1 · typing-cadence aggregator + the host classifier that runs on it.
# Asserts the real chain: C aggregator → C JSON formatter → Python classifier,
# and that the two synthetic populations actually come out on opposite sides.
test-sottrace-cadence:
    cc -I include src/sottrace/trace.c src/sottrace/cadence.c \
       src/test/sottrace_cadence_unit/sottrace_cadence_unit.c -o /tmp/sottrace_cadence_unit
    /tmp/sottrace_cadence_unit
    python3 tools/agent_classify.py --json /tmp/sottrace_cadence_sample.ndjson > /tmp/cadence_report.json
    python3 -c "import json; \
      r=json.load(open('/tmp/cadence_report.json')); \
      h=r['11']; a=r['22']; \
      assert h['verdict']=='human-like', f\"conn 11 → {h['verdict']} (expected human-like)\"; \
      assert a['verdict']=='agent-like', f\"conn 22 → {a['verdict']} (expected agent-like)\"; \
      assert h['keystroke_ratio'] > 3*a['keystroke_ratio'], \
        f\"populations too close: {h['keystroke_ratio']:.2f} vs {a['keystroke_ratio']:.2f}\"; \
      assert h['correction_rate']>0 and a['correction_rate']==0, 'corrections did not separate'; \
      print(f\"agent_classify OK · human {h['keystroke_ratio']:.2f} seg/byte · agent {a['keystroke_ratio']:.2f} · {h['keystroke_ratio']/a['keystroke_ratio']:.0f}x apart\")"

# ── DEPLOY · run sotOS as a SENSOR, the way it is meant to be deployed ───────
# No operator, no demo battery, no tmux: boot it, let it serve, keep the evidence.
# The audit UART (COM2) is what makes the structured export turn itself on, and
# it is written straight to a file — the NDJSON is the primary evidence now, and
# a stream nobody is reading is a stream that does not exist.
#
# In-RAM limits that still apply (see docs): the forensic transcript store keeps
# 64 KiB per direction for the last 8 sessions, so a long engagement loses the
# oldest raw keystrokes. The OCSF event stream below does NOT have that limit.
#
# EGRESS is chosen HERE, in the deploy command, and printed at boot:
#     just sensor 60 on         real wire to ANY destination (lab)
#     just sensor 60 guarded    allowlist + DNS, everything else sinkholed
#     just sensor 60 off        synth-only, no real wire
#     just sensor 60            no fw_cfg key: the tree's default stands
# Containment belongs OUTSIDE the sensor (host firewall, VLAN, the egress rules of
# the network it is deployed on); this only states what the sensor should do, so a
# half-applied in-guest policy cannot leave seams (ICMP out while TCP is not).
#
# Usage: just sensor [minutes] [on|off|guarded] [evidence_dir]
sensor minutes="60" egress="" dir="/var/tmp/sotos-evidence":
    @case "{{egress}}" in ""|on|off|guarded) ;; *) echo "egress must be on|off|guarded (got '{{egress}}')"; exit 1;; esac
    @test -f {{BUILD_DIR}}/images/sotfs.img || (echo "build first: just build"; exit 1)
    @mkdir -p {{dir}}
    @echo "[sensor] honey-SSH on :18022 · HTTP :18080 · HTTPS :18443"
    @echo "[sensor] egress    → {{ if egress == "" { "tree default" } else { egress } }}"
    @echo "[sensor] evidence  → {{dir}}/audit-<stamp>.ndjson (OCSF) + console-<stamp>.log + testimonio-<stamp>.log"
    @echo "[sensor] check it:    tools/testimony-verify.py testimonio-<stamp>.log audit-<stamp>.ndjson"
    @echo "[sensor] stamp it with wall-clock:  tools/sottrace_ocsf.py < audit-<stamp>.ndjson"
    stamp=$(date +%Y%m%d-%H%M%S); \
    timeout $(({{minutes}} * 60)) qemu-system-x86_64 \
        -m 4096 -display none \
        -serial file:{{dir}}/console-$stamp.log \
        -serial file:{{dir}}/audit-$stamp.ndjson \
        -chardev file,id=tst0,path={{dir}}/testimonio-$stamp.log -device isa-serial,chardev=tst0,iobase=0x2f0,irq=3 \
        {{ if egress == "" { "" } else { "-fw_cfg name=opt/sotos/egress,string=" + egress } }} \
        {{ if egress == "on" { "-fw_cfg name=opt/sotos/epoch,string=$(date +%s)" } else if egress == "guarded" { "-fw_cfg name=opt/sotos/epoch,string=$(date +%s)" } else { "" } }} \
        {{KVM_FLAGS}} \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18022-:22,hostfwd=tcp::18080-:80,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        < /dev/null || true; \
    echo ""; \
    echo "[sensor] stopped · $(grep -ac '^{"class_uid"' {{dir}}/audit-$stamp.ndjson 2>/dev/null || echo 0) OCSF events kept"; \
    echo "[sensor] classify the sessions:  tools/agent_classify.py {{dir}}/audit-$stamp.ndjson"

# Egress is a deployment decision (fw_cfg) and every mode must tell ONE story:
# ICMP and TCP contained together, a rejected value never attributed to fw_cfg.
# Sends no traffic to the internet unless SOTOS_GATE_REAL_WIRE=1.
# Usage: just test-egress-config
test-egress-config:
    tools/egress-config-gate.sh

# Fidelity tells found by a person typing into the honeypot, kept fixed: ping ends
# (SIGALRM), the prompt returns AFTER apk/apt output with the tool's real exit code, no
# "fixture" file in root's home. The TTL check sends real ICMP so it is opt-in:
#   SOTOS_GATE_REAL_WIRE=1 just test-fidelity-tells
# Usage: just test-fidelity-tells
test-fidelity-tells:
    tools/fidelity-tells-gate.sh

# MVP gate · the sensor must serve AND report with nobody at the console.
# Usage: just test-unattended [timeout_s]
test-unattended timeout="115":
    tools/unattended-gate.sh {{timeout}}

# Lateral pivot · the decoy second host must be coherent in both directions
# (prompt, hostname, uname nodename+release, /etc) and must restore on exit.
# Usage: just test-lateral-pivot [timeout_s]
test-lateral-pivot timeout="180":
    tools/lateral-pivot-gate.sh {{timeout}}

# Hito 1 · capture a LABELLED attacker dataset and score the classifier on it.
# Boots, turns the export on, runs tools/attacker-harness.py, joins the labels
# to the telemetry and prints a confusion matrix.
# Every 'human' row is human-sim (a program imitating a typist) unless you add
# the human-real profile, which pauses so a PERSON can connect and type — the
# only profile that produces ground truth for the human class.
#   just dataset                                        # 3 synthetic profiles
#   SOTOS_LLM_KEY=... just dataset agent-pipe,agent-expect,agent-llm,human-sim 3
#   just dataset agent-pipe,human-real 1                # with a real operator
dataset profiles="agent-pipe,agent-expect,human-sim" repeat="2":
    tools/dataset-capture.sh {{profiles}} {{repeat}}

# Hito 1 · human vs agent over TWO REAL honey-SSH sessions (one scripted, one
# typed a keystroke at a time), classified from the NDJSON off the audit UART.
# This is the gate that matters: the synthetic unit test above passed on a
# mechanism that misclassified real sessions.
# Usage: just test-agent-cadence [timeout_s]
test-agent-cadence timeout="240":
    tools/agent-cadence-gate.sh {{timeout}}

# Hito 1 · end-to-end gate for the structured export: boots, drives the operator
# console (`sottrace json on` + `sottrace on`), has the attacker touch honeytokens,
# and parses what reached the serial with a real JSON parser.
# Usage: just test-sottrace-json [timeout_s]
test-sottrace-json timeout="150":
    tools/sottrace-json-gate.sh {{timeout}}

# host unit test for the pure framebuffer text-console renderer.
test-console-fb-unit:
    cc -DCONSOLE_FB_HOST_TEST -I include src/test/console_fb_unit/console_fb_unit.c src/orch/console_fb.c -o /tmp/cfb
    /tmp/cfb

# host unit test for the pure keycode->ASCII translation.
test-virtio-input-unit:
    cc -DVIRTIO_INPUT_HOST_TEST -I include src/test/virtio_input_unit/virtio_input_unit.c src/orch/virtio_input.c -o /tmp/viu
    /tmp/viu

# host unit test for the pure virtio modern cap-chain parser.
test-virtio-modern-unit:
    cc -DVIRTIO_MODERN_HOST_TEST -I include src/test/virtio_modern_unit/virtio_modern_unit.c src/sotfs/virtio_pci_modern.c -o /tmp/vmu
    /tmp/vmu

# host unit test for the pure framebuffer scale-fill blit.
test-fb-blit-unit:
    cc -I include src/test/fb_blit_unit/fb_blit_unit.c src/orch/fb_blit.c -o /tmp/fbb
    /tmp/fbb

# host unit test for the pure tablet abs->screen mapping.
test-virtio-mouse-unit:
    cc -DVIRTIO_MOUSE_HOST_TEST -I include src/test/virtio_mouse_unit/virtio_mouse_unit.c src/orch/virtio_mouse.c -o /tmp/vmo
    /tmp/vmo

# host unit · per-session termios round-trip (TCSETS then TCGETS returns it)
test-tty-termios-unit:
    cc -I include src/test/tty_termios_unit/tty_termios_unit.c -o /tmp/ttu && /tmp/ttu

# host unit · disciplina de linea: ^C/^\\/^Z → señal con ISIG, ^D → EOF con ICANON
test-tty-ldisc-unit:
    cc -I include src/test/tty_ldisc_unit/tty_ldisc_unit.c -o /tmp/tlu && /tmp/tlu

# host unit · SSH pty-req/window-change winsize decoders
test-tty-session-unit:
    cc -I include src/test/tty_session_unit/tty_session_unit.c src/lucas/tty_session.c -o /tmp/tsu && /tmp/tsu

# host unit · the SSH-session foreground console-reader predicate
test-tty-fg-unit:
    cc -I include src/test/tty_fg_unit/tty_fg_unit.c -o /tmp/tfu && /tmp/tfu

# 1 · host unit test for the TLS 1.3 wire helpers (big-endian read/write).
test-tls13-unit:
    cd src/test/tls13_host && make clean && make CC=gcc

# v2-vfs · host round-trip gate for the recursive sysroot packer: files +
# subdirs + symlink LNK targets + determinism.  Pure host (scratch image in
# a tempdir) — no boot, no QEMU, never touches build/images/sotfs.img.
test-sysroot-pack:
    python3 tests/host/packaging/test_sysroot_pack.py

# v2-vfs · host unit test for the sysroot LNK runtime: bounded symlink follow
# (-ELOOP at the bound), relative/absolute target join, O_NOFOLLOW link
# handle, readlink semantics.  Compiles the REAL backends_sysroot.c against a
# synthetic in-memory image (virtio-blk stubbed) — no boot, no QEMU.
test-sysroot-lnk-unit:
    # + clock.c: backends_sysroot.c's fill_stat() calls lucas_now_realtime(),
    # which lives there.  Without it this recipe has never linked — it failed
    # with "undefined reference to lucas_now_realtime" every time it was run,
    # which was approximately never, because nothing aggregated the host suites.
    cc -I include src/test/sysroot_lnk_unit/sysroot_lnk_unit.c src/lucas/backends_sysroot.c src/lucas/clock.c persona/persona.c persona/invariants.c persona/catalog.c -o /tmp/srlnk
    /tmp/srlnk

# procd · SPAWN anota al padre por su pid, no por su ranura (src/procd/handlers_lifecycle.c); un mutante.
test-procd-spawn-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I include -I sotkernel/include -I sotkernel/libsot src/test/procd_spawn_unit/procd_spawn_unit.c src/procd/handlers_lifecycle.c src/procd/witness.c src/procd/table.c -o /tmp/procd_spawn_unit && /tmp/procd_spawn_unit
    @clang -fsanitize=address,undefined -fno-sanitize-recover=all -DMUT_SPAWN_PPID_IS_SLOT -I include -I sotkernel/include -I sotkernel/libsot src/test/procd_spawn_unit/procd_spawn_unit.c src/procd/handlers_lifecycle.c src/procd/witness.c src/procd/table.c -o /tmp/procd_spawn_unit_mut || exit 1; \
        if /tmp/procd_spawn_unit_mut >/dev/null 2>&1; then echo "[procd-spawn-unit] FAIL · el mutante MUT_SPAWN_PPID_IS_SLOT no fue detectado"; exit 1; fi; \
        echo "[procd-spawn-unit] mutante MUT_SPAWN_PPID_IS_SLOT detectado"

# M1 de mmap compartido · la caché de páginas como tabla pura (include/lucas/page_cache.h); dos mutantes.
test-page-cache-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I include src/test/page_cache_unit/page_cache_unit.c -o /tmp/page_cache_unit && /tmp/page_cache_unit
    @for m in MUT_PC_PUT_NO_DEC MUT_PC_TRUNC_KEEPS; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I include src/test/page_cache_unit/page_cache_unit.c -o /tmp/page_cache_unit_mut || exit 1; \
        if /tmp/page_cache_unit_mut >/dev/null 2>&1; then echo "[page-cache-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[page-cache-unit] mutante $m detectado"; \
    done

# host unit · lucas_clock TSC->walltime conversion (no sotKernel)
test-clock-unit:
    cc -I include src/test/clock_unit/clock_unit.c src/lucas/clock.c persona/persona.c persona/invariants.c persona/catalog.c -o /tmp/clock_unit && /tmp/clock_unit

# host unit · apk-fs P4 PACKAGE_INSTALL path predicate
test-apk-ioc-unit:
    cc -I include -I src/lucas src/test/audit_ipc_unit/apk_ioc_unit.c src/lucas/apk_ioc.c -o /tmp/aiu && /tmp/aiu

# host unit · per-session COW-lite overlay (Tier-2 :w read-back)
test-cow-overlay-unit:
    cc -I include src/test/cow_overlay_unit/cow_overlay_unit.c src/lucas/cow_overlay.c -o /tmp/cou && /tmp/cou
    @# Ley 1 del ADR 0013 · todas las historias cortas contra un archivo honesto; los tres mutantes son los tres defectos que habia.
    cc -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I include src/test/cow_overlay_unit/cow_honest_unit.c src/lucas/cow_overlay.c -o /tmp/cow_honest && /tmp/cow_honest
    @for m in MUT_COW_PATH_CUT MUT_COW_BASE_CUT MUT_COW_TRUNCATE_FORGETS; do \
        cc -std=c11 -O1 -D$m -I include src/test/cow_overlay_unit/cow_honest_unit.c src/lucas/cow_overlay.c -o /tmp/cow_honest_mut || exit 1; \
        if /tmp/cow_honest_mut >/dev/null 2>&1; then echo "[cow-honest] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[cow-honest] mutante $m detectado"; \
    done
    @cc -DMUT_COW_NO_RESERVE -I include src/test/cow_overlay_unit/cow_overlay_unit.c src/lucas/cow_overlay.c -o /tmp/cou_mut || exit 1; \
        if /tmp/cou_mut >/dev/null 2>&1; then echo "[cow-overlay] FAIL · el mutante MUT_COW_NO_RESERVE no fue detectado"; exit 1; fi; \
        echo "[cow-overlay] mutante MUT_COW_NO_RESERVE detectado"

# Decision 4 del ADR 0013 · procd registra y despues cambia el tier; sin acuse la caja se detiene.  Historias al azar y dos mutantes.
test-tier-hold-unit:
    cc -std=gnu11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I include -I sotkernel/include -I sotkernel/libsot -I src src/test/tier_hold_unit/tier_hold_unit.c src/lucas/functor.c src/lucas/tier_hold.c -o /tmp/tier_hold_unit && /tmp/tier_hold_unit
    @for m in MUT_TIER_FIRST MUT_TIER_NO_HOLD; do \
        cc -std=gnu11 -O1 -w -D$m -I include -I sotkernel/include -I sotkernel/libsot -I src src/test/tier_hold_unit/tier_hold_unit.c src/lucas/functor.c src/lucas/tier_hold.c -o /tmp/tier_hold_mut || exit 1; \
        if /tmp/tier_hold_mut >/dev/null 2>&1; then echo "[tier-hold] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[tier-hold] mutante $m detectado"; \
    done

# Leyes 2 y 3 del ADR 0013 · quien se encuentra con quien (el file_view.c real, mundos al azar contra la definicion): sesiones, arboles que
# caen y la caja del operador; puertos que escuchan y puntas de canales.  Cinco mutantes.
test-file-view-unit:
    cc -std=gnu11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I include -I sotkernel/include -I sotkernel/libsot -I src src/test/file_view_unit/file_view_unit.c src/lucas/file_view.c -o /tmp/file_view_unit
    /tmp/file_view_unit > /tmp/file_view_unit.log && tail -n 1 /tmp/file_view_unit.log
    @for m in MUT_VIEWS_MEET MUT_SESSION_SEES_TRUTH MUT_LOCAL_SOCKET_LEAKS MUT_BEYOND_NOTHING MUT_VIEW_ALONE; do \
        cc -std=gnu11 -O1 -w -D$m -I include -I sotkernel/include -I sotkernel/libsot -I src src/test/file_view_unit/file_view_unit.c src/lucas/file_view.c -o /tmp/file_view_mut || exit 1; \
        if /tmp/file_view_mut >/dev/null 2>&1; then echo "[file-view] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[file-view] mutante $m detectado"; \
    done

# Decision 5 del ADR 0013 · procd saca cada cambio de tier por su UART antes de acusarlo, y el resumen encadenado del detalle de orch.  UART que se
# atasca al azar, el verificador de afuera sobre lo que salio, archivos alterados, y siete mutantes.
test-witness-unit:
    @bash src/test/witness_unit/run.sh

# El indice de testimonio (ADR 0013) contra un oraculo que guarda todos los archivos posibles: ningun señuelo que el indice deje pasar
# se queda sin una maquina honesta que lo explique, y ninguna maquina honesta queda acusada.  La segunda linea lo prueba con SHA-256 real.
test-testimony-unit:
    cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=all -I include src/test/testimony_unit/testimony_unit.c -o /tmp/testimony_unit && /tmp/testimony_unit
    cc -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -DREAL_DIGEST -I include src/test/testimony_unit/testimony_unit.c src/sotos/sha256.c -o /tmp/testimony_real && /tmp/testimony_real
    @for m in MUT_TESTIMONY_LOST_IS_FREE MUT_TESTIMONY_SPLIT_FORGETS MUT_TESTIMONY_HOLE_IS_UNKNOWN MUT_TESTIMONY_SIZE_FREE; do \
        cc -std=c11 -O2 -D$m -I include src/test/testimony_unit/testimony_unit.c -o /tmp/testimony_mut || exit 1; \
        if /tmp/testimony_mut >/dev/null 2>&1; then echo "[testimony] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[testimony] mutante $m detectado"; \
    done

# host unit · per-session sotfs-upper ownership map + reap (apk-fs Phase 1)
test-sotfs-session-unit:
    cc -I include src/test/sotfs_session_unit/sotfs_session_unit.c src/lucas/sotfs_session.c -o /tmp/ssu && /tmp/ssu
    @for m in MUT_MODE_NO_RESERVE MUT_MODE_OUTLIVES_INODE MUT_MODE_OUTLIVES_VIEW; do \
        cc -w -D$m -I include src/test/sotfs_session_unit/sotfs_session_unit.c src/lucas/sotfs_session.c -o /tmp/ssu_mut || exit 1; \
        if /tmp/ssu_mut >/dev/null 2>&1; then echo "[sotfs-session] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[sotfs-session] mutante $m detectado"; \
    done

# host unit · M3 per-session persona context (set/get/clear keyed by cow_session)
test-persona-session-unit:
    cc -I include src/test/persona_session_unit/persona_session_unit.c src/lucas/persona_session.c -o /tmp/psu && /tmp/psu

# host unit · M4 sotabi render-stream wire codec (pack/unpack byte chunks ↔ words)
test-sotabi-wire-unit:
    cc -I include src/test/sotabi_wire_unit/sotabi_wire_unit.c -o /tmp/saw && /tmp/saw

# boot gate · 2nd-persona round-robin: session1=Alpine, session2=Ubuntu, coherent + diverging
test-second-persona:
    bash tools/second-persona-gate.sh

# apt arc · Phase 0 · real apt staged + loads (no network).
apt-version-gate:
    bash tools/apt-version-gate.sh

# apt arc · Phase 1 · `apt-get update` from the real Debian archive (network-gated).
apt-update-gate:
    bash tools/apt-update-gate.sh

# host unit · apk-fs P3 resolve_path VFS-read fallback (session-gate + upper-before-base)
test-execve-resolve-unit:
    cc -I src/test/execve_resolve_unit src/test/execve_resolve_unit/execve_resolve_unit.c -o /tmp/eru && /tmp/eru

# host unit · apk-fs P2 cross-mount tier-gate + I1/I2 visibility decision
test-sotfs-session-route-unit:
    cc -I include src/test/sotfs_session_route_unit/sotfs_session_route_unit.c src/lucas/sotfs_session.c src/lucas/backends_union.c -o /tmp/ssr && /tmp/ssr

# host unit · the WAL stays in its region, and a full log compacts instead of dying
test-sotfs-wal-compact-unit:
    cc -I include -o /tmp/swc src/test/sotfs_wal_compact_unit/sotfs_wal_compact_unit.c \
        src/sotfs/wal.c src/sotfs/graph.c src/sotfs/rewrite.c src/sotfs/io.c \
        src/sotfs/blkdev.c src/sotfs/crc64.c src/sotos/string.c src/sotfs/op_log.c && /tmp/swc

# host unit · the monitor's IDE channels and their CD-ROM (sotkernel/root/vmm_ide.c), with six mutants
test-vmm-ide-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -Wno-unused-variable -I sotkernel/root -I sotkernel/include src/test/vmm_ide_unit/vmm_ide_unit.c -o /tmp/vmm_ide_unit && /tmp/vmm_ide_unit
    @for m in MUT_IDE_SENSE_LOST MUT_IDE_ALLOC_IGNORED MUT_IDE_ODD_LIMIT MUT_IDE_COUNT_WRAPS MUT_IDE_NO_LBA_BOUND MUT_IDE_WINDOW_STALE; do \
        clang -w -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/root -I sotkernel/include src/test/vmm_ide_unit/vmm_ide_unit.c -o /tmp/vmm_ide_unit_mut || exit 1; \
        if /tmp/vmm_ide_unit_mut >/dev/null 2>&1; then echo "[vmm-ide-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-ide-unit] mutante $m detectado"; \
    done

# host unit · the monitor's own disks (sotkernel/root/vmm_blk.c) against a legacy virtio-blk device made here, with four mutants
test-vmm-blk-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/root -I sotkernel/include src/test/vmm_blk_unit/vmm_blk_unit.c -o /tmp/vmm_blk_unit && /tmp/vmm_blk_unit
    @for m in MUT_BLK_NO_BOUND MUT_BLK_ONE_CHUNK MUT_BLK_STATUS_IGNORED MUT_BLK_LBA_32BIT; do \
        clang -w -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/root -I sotkernel/include src/test/vmm_blk_unit/vmm_blk_unit.c -o /tmp/vmm_blk_unit_mut || exit 1; \
        if /tmp/vmm_blk_unit_mut >/dev/null 2>&1; then echo "[vmm-blk-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-blk-unit] mutante $m detectado"; \
    done

# host unit · el tope de consultas DNS con la salida guardada: la gente pasa, un tunel no (dns_meter.c), con dos mutantes
test-dns-meter-unit:
    cc -Wall -Wextra -Werror -I include src/test/dns_meter_unit/dns_meter_unit.c src/lucas/dns_meter.c -o /tmp/dnsm && /tmp/dnsm
    @for m in MUT_DNS_METER_OFF MUT_DNS_METER_NO_LATCH; do \
        cc -w -D$m -I include src/test/dns_meter_unit/dns_meter_unit.c src/lucas/dns_meter.c -o /tmp/dnsm_mut || exit 1; \
        if /tmp/dnsm_mut >/dev/null 2>&1; then echo "[dns-meter] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[dns-meter] mutante $m detectado"; \
    done

# host unit · la hora de la placa: los registros del RTC contra timegm, dia por dia de 2000 a 2099, con dos mutantes
test-rtc-unit:
    cc -Wall -Wextra -Werror -I include src/test/rtc_unit/rtc_unit.c src/lucas/rtc.c -o /tmp/rtcu && /tmp/rtcu
    @for m in MUT_RTC_NO_BCD MUT_RTC_NO_PM; do \
        cc -w -D$m -I include src/test/rtc_unit/rtc_unit.c src/lucas/rtc.c -o /tmp/rtcu_mut || exit 1; \
        if /tmp/rtcu_mut >/dev/null 2>&1; then echo "[rtc] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[rtc] mutante $m detectado"; \
    done

# host unit · el puntaje de anomalia de cada caja, tambien el de la ultima ranura (src/anomaly/score.c), con dos mutantes
test-anomaly-score-unit:
    cc -Wall -Wextra -Werror -I include -I sotkernel/include src/test/anomaly_score_unit/anomaly_score_unit.c src/anomaly/score.c -o /tmp/ascore
    @/tmp/ascore > /tmp/ascore.txt || { grep FAIL /tmp/ascore.txt | head; exit 1; }; tail -1 /tmp/ascore.txt
    @for m in MUT_ANOMALY_LAST_BOX MUT_ANOMALY_KEEPS_BYTES; do \
        cc -w -D$m -I include -I sotkernel/include src/test/anomaly_score_unit/anomaly_score_unit.c src/anomaly/score.c -o /tmp/ascore_mut || exit 1; \
        if /tmp/ascore_mut >/dev/null 2>&1; then echo "[anomaly-score] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[anomaly-score] mutante $m detectado"; \
    done

# TODOS los gates de arranque desde cero, y la cuenta de los cuatro veredictos (KVM, bwrap; mas de una hora)
gates *args:
    bash tools/gates.sh {{args}}

# el operador ve TODAS las cajas aunque sean mas de ocho (KVM, ssh, ~1 min)
gate-all-boxes:
    python3 tools/all-boxes-gate.py

# cortar la red del atacante corta tambien la descarga que ya estaba en curso, segun la captura (KVM, ssh, ~1 min)
gate-egress-cut:
    python3 tools/egress-cut-gate.py

# el programa static-pie que baja un visitante corre igual que en Linux, hilos incluidos (KVM, ssh, ~1 min)
gate-static-pie:
    python3 tools/static-pie-gate.py

# al que se le cae la conexion se le termina el shell, y el señuelo sigue atendiendo (KVM, ssh, ~1 min)
gate-ssh-hangup:
    python3 tools/ssh-hangup-gate.py

# con la salida guardada, un archivo sacado en nombres de DNS se corta al tope y queda el hallazgo (KVM, ssh, ~1 min)
gate-egress-dns-cap:
    python3 tools/egress-dns-cap-gate.py

# host unit · que puede salir a la red segun la politica de salida (egress_policy.c), con siete mutantes
test-egress-policy-unit:
    cc -Wall -Wextra -Werror -I include src/test/egress_policy_unit/egress_policy_unit.c src/lucas/egress_policy.c -o /tmp/egp && /tmp/egp
    @for m in MUT_EGRESS_OFF_LEAKS MUT_EGRESS_OFF_HOST MUT_EGRESS_OPERATOR_GUARDED MUT_EGRESS_NEAR_DNS MUT_EGRESS_NEAR_RAW MUT_EGRESS_ANY_RESOLVER MUT_EGRESS_INSIDE; do \
        cc -w -D$m -I include src/test/egress_policy_unit/egress_policy_unit.c src/lucas/egress_policy.c -o /tmp/egp_mut || exit 1; \
        if /tmp/egp_mut >/dev/null 2>&1; then echo "[egress-policy] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[egress-policy] mutante $m detectado"; \
    done

# el juez del gate de abajo contra capturas armadas a mano: lo que sale, lo que no, y la captura vacia
test-egress-wire:
    python3 tools/egress_wire.py --selftest

# con la salida apagada no sale nada, ni por el 53 ni al loopback del host, segun la captura de red y no el registro (KVM, ssh, ~2 min)
gate-egress-wire *modes:
    bash tools/egress-wire-gate.sh {{modes}}

# host unit · contained per-session symlink table (Tier-2 `ln -s` in /tmp)
test-symlink-table-unit:
    cc -I include src/test/symlink_table_unit/symlink_table_unit.c src/lucas/symlink_table.c -o /tmp/slt && /tmp/slt
    @for m in MUT_SLINK_NO_RESERVE MUT_SLINK_DEL_TRUTH; do \
        cc -w -D$m -I include src/test/symlink_table_unit/symlink_table_unit.c src/lucas/symlink_table.c -o /tmp/slt_mut || exit 1; \
        if /tmp/slt_mut >/dev/null 2>&1; then echo "[symlink-table] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[symlink-table] mutante $m detectado"; \
    done

# host gate · BB-003 readlinkat must not regress to proc-exe-only stub behavior
test-lucas-readlinkat:
    python3 tests/host/source/test_lucas_readlinkat.py

# host gate · leak gates must classify missing KVM as BLOCKED, not FAIL
test-leak-gates-kvm-preflight:
    python3 tests/host/source/test_leak_gates_kvm_preflight.py

# host gate · parked SaveCaller reply caps must use one cleanup helper
test-sotbox-reply-cap-cleanup:
    python3 tests/host/source/test_sotbox_reply_cap_cleanup.py

# host gate · operator lifecycle status must name every sotbox_state_t value
test-sotbox-state-labels:
    python3 tests/host/source/test_sotbox_state_labels.py

# host gate · ORCH_OP_QUERY_STATUS replies must be compact and centralized
test-sotbox-status-snapshot:
    python3 tests/host/source/test_sotbox_status_snapshot.py

# host gate · operator status must include minimal per-sotbox resource counters
test-sotbox-resource-status:
    python3 tests/host/source/test_sotbox_resource_status.py

# host gate · critical orch lifecycle transitions must emit sottrace state events
test-sotbox-lifecycle-trace:
    python3 tests/host/source/test_sotbox_lifecycle_trace.py

# host gate · LucAs wait/resume lifecycle paths must use sotbox_set_state
test-sotbox-lifecycle-coverage:
    python3 tests/host/source/test_sotbox_lifecycle_coverage.py

# host gate · Operability Phase A slice 1 containment/resource source checks
test-operability-phase-a-source:
    python3 tests/host/source/test_operability_phase_a_source.py

# host gate · Operability Phase A IPC dependency audit is present and structured
test-ipc-dependency-audit:
    python3 tests/host/source/test_ipc_dependency_audit.py

# host gate · hostile attacker egress is opt-in and self-tests restore default deny
test-egress-default-policy:
    python3 tests/host/source/test_egress_default_policy.py

# host gate · Tier-2 /etc/shadow bait must be classifiable as canary evidence
test-canary-shadow-classification:
    python3 tests/host/source/test_canary_shadow_classification.py

# host gate · retained SSH attacker-path escape-deny evidence is present
# Doc gate · every gate a CURRENT document cites must exist.
#
# docs/v1.0-release-cert.md carried a PASS row whose evidence was
# `python-honey-gate.sh`, and no such file existed: the gate had been renamed to
# python-canary-gate.sh by the honey→canary rename and the pointer was never
# updated.  In a cert whose own framing is that it states "exactly what was
# verified, where, and what was NOT", a verdict a reader cannot reproduce
# undermines the rows that ARE sound.  CHANGELOG.md is excluded by design (see
# docs/terminology.md: historical docs keep the names things shipped under).
# How much of a serial log actually arrived.
#
# The gate suite reads verdicts out of the serial console, and 193 of its
# assertions are of the form "the bad string is absent" -- which a lost line
# satisfies just as well as a clean run does.  Found while chasing an
# [anomaly-ext] event that appeared in seven boots and not an eighth: one boot
# had the capture without the event, another had the event without the capture,
# from the same unconditional code path.  Only a lossy transport does that.
# Measured: ~0.5% damaged lines on a short boot, 1.44% over a two-hour run.
#
# Usage: just serial-integrity /path/to/serial.log [...]
serial-integrity +LOGS:
    bash tools/serial-log-integrity.sh {{LOGS}}

# Prove a string is ABSENT from a serial log rather than merely un-matched.
# Components write the UART one char at a time, so another writer can tear a
# line in half: the string is present, `grep -c` returns 0, and an absence
# check passes when it should not.  This answers the question grep cannot:
#   rc=0 ABSENT (proven) · rc=1 PRESENT · rc=2 INCONCLUSIVE (a tear could hide it)
#
# Usage: just serial-absent /path/to/serial.log 'SIGSEGV' 'cspace exhausted'
serial-absent LOG +NEEDLES:
    python3 tools/serial-absent.py {{LOG}} {{NEEDLES}}

# Host regressions for serial reconstruction and process exit delivery.
test-serial-normalize:
    python3 tests/host/serial/test_serial_normalize.py

test-serial-positive:
    python3 tests/host/serial/test_serial_positive.py

test-demo-ssh-evidence:
    python3 tests/host/serial/test_demo_ssh_evidence.py

test-ls-churn-workload:
    python3 tests/host/source/test_ls_churn_workload.py

test-wait4-reap:
    python3 tests/host/source/test_wait4_reap.py

test-mmap-watermark:
    python3 tests/host/source/test_mmap_watermark.py

test-virtio-blk-completion:
    python3 tests/host/source/test_virtio_blk_completion.py

# virtio-net RX · el anillo `used` (include/sotfs/virtio_ring.h) contra un modelo de dispositivo: orden, longitud,
# reciclado mas alla del wrap de 16 bits y entradas que el dispositivo no debio escribir; con su mutante.
test-virtio-net-rx-ring:
    python3 tests/host/source/test_virtio_net_rx_ring.py

# sotHyper · la biblioteca de introspeccion del VMM (sotkernel/root/vmm_vmi.c): recorrido de las tablas de paginas del invitado,
# lectura acotada de su memoria y las estructuras de Windows que una trampa necesita leer.  Invitado sintetico y una pasada de fuzz.
test-vmm-introspect:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -I sotkernel/root src/test/vmm_vmi_unit/vmm_vmi_unit.c -o /tmp/vmm_vmi_unit && /tmp/vmm_vmi_unit
    @for m in MUT_VMI_NO_PRESENT MUT_VMI_NO_CANONICAL MUT_VMI_NO_PAGE_CROSS MUT_VMI_NO_LEN_CHECK; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/root src/test/vmm_vmi_unit/vmm_vmi_unit.c -o /tmp/vmm_vmi_unit_mut || exit 1; \
        if /tmp/vmm_vmi_unit_mut >/dev/null 2>&1; then echo "[vmm-vmi-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-vmi-unit] mutante $m detectado"; \
    done

# sotHyper · tablas de simbolos por build de Windows (tools/winsym/winsym.py las arma en el host; sotkernel/root/vmm_winsym.c decide en
# el VMM cual corresponde a la imagen que hay en el invitado, o ninguna).  Formato cerrado, C generado al dia, dos builds, PE alterado.
# Con WINSYM_IMAGE=<ntoskrnl.exe> compara ademas la tabla generada con la imagen real; sin ella ese caso da SKIP.
test-vmm-winsym:
    python3 tools/winsym/test_winsym.py
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -I sotkernel/root src/test/vmm_winsym_unit/vmm_winsym_unit.c -o /tmp/vmm_winsym_unit && /tmp/vmm_winsym_unit
    @for m in MUT_WINSYM_STAMP_ONLY MUT_WINSYM_FIND_ANY_BASE; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/root src/test/vmm_winsym_unit/vmm_winsym_unit.c -o /tmp/vmm_winsym_unit_mut || exit 1; \
        if /tmp/vmm_winsym_unit_mut >/dev/null 2>&1; then echo "[vmm-winsym-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-winsym-unit] mutante $m detectado"; \
    done

# sotHyper · la tarjeta de red del invitado (sotkernel/root/vmm_net.c, una Intel 82574L) y la puerta de enlace sintetica del otro
# extremo (vmm_netsyn.c: ARP, DHCP, eco ICMP).  Manejada como la maneja un controlador y atacada como un invitado hostil; fuzz.
test-vmm-net:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -I sotkernel/root src/test/vmm_net_unit/vmm_net_unit.c -o /tmp/vmm_net_unit && /tmp/vmm_net_unit
    @for m in MUT_NET_NO_INDEX_CHECK MUT_NET_TX_NO_CAP MUT_NET_RX_NO_ROOM_CHECK MUT_NETSYN_TRUST_IPLEN; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/root src/test/vmm_net_unit/vmm_net_unit.c -o /tmp/vmm_net_unit_mut || exit 1; \
        if /tmp/vmm_net_unit_mut >/dev/null 2>&1; then echo "[vmm-net-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-net-unit] mutante $m detectado"; \
    done

# sotHyper · SOT_OBJ_VM_PROT: el recorrido de tablas de segundo nivel del kernel (sotkernel/core/arch/x86_64/vm.c) sobre tablas en
# memoria del host, en los dos formatos: EPT y el de AMD, que una maquina Intel nunca ejecuta.
test-vm-prot-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -I sotkernel/include src/test/vm_prot_unit/vm_prot_unit.c -o /tmp/vm_prot_unit && /tmp/vm_prot_unit
    @for m in MUT_VM_PROT_IGNORED MUT_VM_PROT_NO_HOLE_CHECK; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/include src/test/vm_prot_unit/vm_prot_unit.c -o /tmp/vm_prot_unit_mut || exit 1; \
        if /tmp/vm_prot_unit_mut >/dev/null 2>&1; then echo "[vm-prot-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vm-prot-unit] mutante $m detectado"; \
    done

# sotHyper · que kernel Linux arrancan las etapas: su suma tiene que estar en sotkernel/tools/guest-kernel.lock (ADR 0012), y la tanda
# lo dice y falla si no esta. Host, sin imagen de kernel, segundos. Mutantes dentro: la imagen con un byte mas, un lock vacio, sin lock,
# un papel que nadie definio, dos kernels para las etapas, una suma de 63 digitos.
test-guest-kernel-id:
    bash sotkernel/tools/test_guest_kernel_id.sh

# sotHyper · una persona en la consola del invitado: arranca Linux sobre el modulo de VM, teclea y mide cuanto tarda la respuesta.
# Necesita LINUX_BZIMAGE (o tools/night/night.env) y virtualizacion anidada; sin ellos dice SKIP (rc 77), que NO es un OK.
# No esta en `test`: arranca dos invitados (el bueno y el mutante con el ritmo viejo de la consola), unos 3 minutos.
test-vmm-console:
    python3 sotkernel/tools/guest_console_check.py
    @if VMM_DEFS=-DMUT_RX_ONE_IN_64 python3 sotkernel/tools/guest_console_check.py --fail-fast >/dev/null 2>&1; then \
        echo "[vmm-console] FAIL · el mutante MUT_RX_ONE_IN_64 no fue detectado"; exit 1; fi
    @echo "[vmm-console] mutante MUT_RX_ONE_IN_64 detectado"
    @if EPOCH=$(( $(date +%s) - 60 )) python3 sotkernel/tools/guest_console_check.py >/dev/null 2>&1; then \
        echo "[vmm-console] FAIL · un reloj del invitado un minuto atrasado no fue detectado"; exit 1; fi
    @echo "[vmm-console] reloj del invitado un minuto atrasado: detectado"

# sotHyper · un Linux invitado con un interprete en esta terminal (Ctrl-A X sale).  LINUX= y BUSYBOX= lo cambian.
linux-guest:
    bash sotkernel/tools/run_linux.sh

# El decodificador de instrucciones MMIO del monitor (sotkernel/root/vmm_mmio_decode.c), función pura, en el host bajo ASan+UBSan: tabla de codificaciones
# (MOV 8/16/32/64 con y sin REX, MOVZX/MOVSX, imm, moffs, las formas rechazadas) y una familia pseudoaleatoria fija; tres decodificadores rotos
# (-DMUT_MMIO_DECODE_*) deben ser detectados. Después, el manejador entero (vmm_mmio.c) como estaba antes de separar el decodificador (H-001; se
# saca de git por su blob) y como está, sobre la misma familia: deben decir lo mismo, y los tres rotos deben decir otra cosa. Sin ese blob en el
# repositorio (una copia sin historia) la comparación dice SKIP, que no es un OK.
test-vmm-mmio-decode-unit:
    clang -std=c11 -Wall -Wextra -Werror -Wvla -fsanitize=address,undefined -fno-sanitize-recover=all -g -I sotkernel/root -I src/test/vmm_mmio_decode_unit \
        src/test/vmm_mmio_decode_unit/vmm_mmio_decode_unit.c sotkernel/root/vmm_mmio_decode.c -o /tmp/vmm_mmio_decode_unit
    /tmp/vmm_mmio_decode_unit
    @F="-std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -g -I sotkernel/include -I sotkernel/root -I src/test/vmm_mmio_decode_unit"; \
    for m in NO_REXR NO_SIB NO_IMMCHECK; do \
        clang -std=c11 -Wall -Wextra -Werror -Wvla -fsanitize=address,undefined -fno-sanitize-recover=all -g -I sotkernel/root -I src/test/vmm_mmio_decode_unit \
            -DMUT_MMIO_DECODE_$m src/test/vmm_mmio_decode_unit/vmm_mmio_decode_unit.c sotkernel/root/vmm_mmio_decode.c -o /tmp/vmm_mmio_decode_mut || exit 1; \
        if /tmp/vmm_mmio_decode_mut >/tmp/vmm_mmio_decode_mut.log 2>&1; then echo "[vmm-mmio-decode-unit] FAIL · el mutante MUT_MMIO_DECODE_$m no fue detectado por la tabla"; exit 1; fi; \
        echo "[vmm-mmio-decode-unit] mutante MUT_MMIO_DECODE_$m detectado por la tabla"; \
    done; \
    clang $F -DMMIO_C='"../../../sotkernel/root/vmm_mmio.c"' src/test/vmm_mmio_decode_unit/mmio_exit_drive.c sotkernel/root/vmm_mmio_decode.c -o /tmp/mmio_exit_after || exit 1; \
    /tmp/mmio_exit_after > /tmp/mmio_exit_after.txt || { cat /tmp/mmio_exit_after.txt; echo "[vmm-mmio-decode-unit] FAIL · el manejador de hoy"; exit 1; }; \
    OLD=b03d1a774bb1bc3ebc1801932e84e0c91960e70b; \
    if ! git cat-file -e $OLD 2>/dev/null; then \
        echo "[vmm-mmio-decode-unit] SKIP · la comparación con el manejador de antes de H-001: este repositorio no tiene el blob $OLD (vmm_mmio.c en 754cecc4)"; exit 0; fi; \
    git cat-file blob $OLD > /tmp/vmm_mmio_before_h001.c || exit 1; \
    clang $F -DBEFORE_SPLIT -DMMIO_C='"/tmp/vmm_mmio_before_h001.c"' src/test/vmm_mmio_decode_unit/mmio_exit_drive.c -o /tmp/mmio_exit_before || exit 1; \
    /tmp/mmio_exit_before > /tmp/mmio_exit_before.txt || { cat /tmp/mmio_exit_before.txt; echo "[vmm-mmio-decode-unit] FAIL · el manejador de antes"; exit 1; }; \
    cmp /tmp/mmio_exit_before.txt /tmp/mmio_exit_after.txt || { echo "[vmm-mmio-decode-unit] FAIL · el manejador de hoy no dice lo mismo que el de antes de H-001"; exit 1; }; \
    echo "[vmm-mmio-decode-unit] el manejador de antes de H-001 y el de hoy dicen lo mismo: $(tail -1 /tmp/mmio_exit_after.txt | sed 's/^after *//')"; \
    for m in NO_REXR NO_SIB NO_IMMCHECK; do \
        clang $F -DMUT_MMIO_DECODE_$m -DMMIO_C='"../../../sotkernel/root/vmm_mmio.c"' src/test/vmm_mmio_decode_unit/mmio_exit_drive.c sotkernel/root/vmm_mmio_decode.c -o /tmp/mmio_exit_mut || exit 1; \
        if /tmp/mmio_exit_mut > /tmp/mmio_exit_mut.txt 2>/dev/null && cmp -s /tmp/mmio_exit_before.txt /tmp/mmio_exit_mut.txt; then \
            echo "[vmm-mmio-decode-unit] FAIL · el mutante MUT_MMIO_DECODE_$m no fue detectado por la comparación"; exit 1; fi; \
        echo "[vmm-mmio-decode-unit] mutante MUT_MMIO_DECODE_$m detectado por la comparación"; \
    done

# El HPET del monitor (sotkernel/root/vmm_mmio.c): contador, comparadores, periódico, modo de 32 bits; un mutante.
test-vmm-hpet-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/include -I sotkernel/root src/test/vmm_hpet_unit/vmm_hpet_unit.c sotkernel/root/vmm_mmio_decode.c -o /tmp/vmm_hpet_unit && /tmp/vmm_hpet_unit
    @clang -fsanitize=address,undefined -fno-sanitize-recover=all -DMUT_HPET_32BIT_AS_64 -I sotkernel/include -I sotkernel/root src/test/vmm_hpet_unit/vmm_hpet_unit.c sotkernel/root/vmm_mmio_decode.c -o /tmp/vmm_hpet_unit_mut || exit 1; \
        if /tmp/vmm_hpet_unit_mut >/dev/null 2>&1; then echo "[vmm-hpet-unit] FAIL · el mutante MUT_HPET_32BIT_AS_64 no fue detectado"; exit 1; fi; \
        echo "[vmm-hpet-unit] mutante MUT_HPET_32BIT_AS_64 detectado"

# sotHyper · la validación de un rango que nombra el invitado (sotkernel/root/vmm_gpa.h, lo que hay detrás de gpa_ptr): sin sumas que den la vuelta.
test-vmm-gpa-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/root src/test/vmm_gpa_unit/vmm_gpa_unit.c -o /tmp/vmm_gpa_unit && /tmp/vmm_gpa_unit
    @clang -fsanitize=address,undefined -fno-sanitize-recover=all -DMUT_GPA_SUM_WRAPS -I sotkernel/root src/test/vmm_gpa_unit/vmm_gpa_unit.c -o /tmp/vmm_gpa_unit_mut || exit 1; \
        if /tmp/vmm_gpa_unit_mut >/dev/null 2>&1; then echo "[vmm-gpa-unit] FAIL · el mutante MUT_GPA_SUM_WRAPS no fue detectado"; exit 1; fi; \
        echo "[vmm-gpa-unit] mutante MUT_GPA_SUM_WRAPS detectado"

# sotHyper · el fw_cfg del monitor (sotkernel/root/vmm_pc.c) sin invitado: lo que hace un firmware y lo que hace un invitado hostil; dos mutantes.
# El archivo del monitor escribe campos sin alinear, como permite x86: la comprobación de alineación va apagada.
test-vmm-fwcfg-unit:
    clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/root -I sotkernel/include src/test/vmm_fwcfg_unit/vmm_fwcfg_unit.c -o /tmp/vmm_fwcfg_unit && /tmp/vmm_fwcfg_unit
    @for m in MUT_FWCFG_WRITE_WRAPS MUT_GPA_SUM_WRAPS; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -D$m -I sotkernel/root -I sotkernel/include src/test/vmm_fwcfg_unit/vmm_fwcfg_unit.c -o /tmp/vmm_fwcfg_unit_mut || exit 1; \
        if /tmp/vmm_fwcfg_unit_mut >/dev/null 2>&1; then echo "[vmm-fwcfg-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-fwcfg-unit] mutante $m detectado"; \
    done

# sotHyper · el controlador AHCI del monitor (sotkernel/root/vmm_ahci.c) sin invitado: lo que hace un controlador de disco, el final del disco, y
# cada dirección que el invitado le da (lista de órdenes, tabla, PRDT, FIS recibidas) fuera de la RAM, en su borde o en 2^64; después 60000 órdenes
# al azar. Cuatro mutantes.
test-vmm-ahci-unit:
    clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/root -I sotkernel/include src/test/vmm_ahci_unit/vmm_ahci_unit.c -o /tmp/vmm_ahci_unit && /tmp/vmm_ahci_unit
    @for m in MUT_GPA_SUM_WRAPS MUT_AHCI_NO_LBA_BOUND MUT_AHCI_LOG_REPEATS MUT_AHCI_BAD_POINTER_SILENT; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -D$m -I sotkernel/root -I sotkernel/include src/test/vmm_ahci_unit/vmm_ahci_unit.c -o /tmp/vmm_ahci_unit_mut || exit 1; \
        if /tmp/vmm_ahci_unit_mut >/dev/null 2>&1; then echo "[vmm-ahci-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-ahci-unit] mutante $m detectado"; \
    done

# sotHyper · el canal 2 del PIT y su puerta en el puerto 0x61 (sotkernel/root/vmm_pc.c) sin invitado: la secuencia de la calibración rápida de
# Linux (el contador leído de dos en dos bytes), la lenta, el «latch», la puerta, los dos modos periódicos y seis horas de cuenta, con tres
# frecuencias de TSC. Cuatro mutantes.
test-vmm-pit2-unit:
    clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -Wall -Wextra -Werror -I sotkernel/root -I sotkernel/include src/test/vmm_pit2_unit/vmm_pit2_unit.c -o /tmp/vmm_pit2_unit && /tmp/vmm_pit2_unit
    @for m in MUT_PIT2_READ_LOW_ONLY MUT_PIT2_LATCH_REPROGRAMS MUT_PIT2_GATE_IGNORED MUT_PIT2_TICKS_OVERFLOW; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -D$m -I sotkernel/root -I sotkernel/include src/test/vmm_pit2_unit/vmm_pit2_unit.c -o /tmp/vmm_pit2_unit_mut || exit 1; \
        if /tmp/vmm_pit2_unit_mut >/dev/null 2>&1; then echo "[vmm-pit2-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-pit2-unit] mutante $m detectado"; \
    done

# sotHyper · las tablas ACPI del monitor (sotkernel/root/vmm_acpi.c) sin invitado: lo que mira un SO antes de fiarse de una tabla, por el camino directo
# y por el del firmware (se ejecuta el guion del cargador, con la aritmética de SeaBIOS y con la de OVMF). Tres configuraciones y siete mutantes.
test-vmm-acpi-unit:
    @for cfg in "" "-DRAM_MIB_=2560" "-DBIOS_BYTES=0x400000"; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -Wall -Wextra -Werror $cfg -I sotkernel/root src/test/vmm_acpi_unit/vmm_acpi_unit.c -o /tmp/vmm_acpi_unit || exit 1; \
        /tmp/vmm_acpi_unit || exit 1; \
    done
    @for m in MUT_ACPI_RSDP_NO_SUM MUT_ACPI_SUM_NOT_ZEROED MUT_ACPI_BAD_PKGLEN MUT_ACPI_PCI_WINDOW MUT_ACPI_FADT_NO_DSDT MUT_ACPI_DSDT_UNREACHED MUT_ACPI_COM1_AT_ROOT; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -D$m -I sotkernel/root src/test/vmm_acpi_unit/vmm_acpi_unit.c -o /tmp/vmm_acpi_unit_mut || exit 1; \
        if /tmp/vmm_acpi_unit_mut >/dev/null 2>&1; then echo "[vmm-acpi-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-acpi-unit] mutante $m detectado"; \
    done

# sotHyper · la tabla SMBIOS del invitado (sotkernel/root/vmm_smbios.c sobre dave/deception/smbios.c) sin invitado: cuatro procesadores, las dos formas
# de entregarla (fw_cfg y segmento F) y la comprobación del monitor tras un firmware, con entradas hostiles. Tres configuraciones y seis mutantes.
test-vmm-smbios-unit:
    @for cfg in "" "-DRAM_MIB_=2560" "-DRAM_MIB_=65536"; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -Wall -Wextra -Werror $cfg -I sotkernel/root src/test/vmm_smbios_unit/vmm_smbios_unit.c dave/deception/smbios.c -o /tmp/vmm_smbios_unit || exit 1; \
        /tmp/vmm_smbios_unit || exit 1; \
    done
    @for m in MUT_SMBIOS_ANCHOR_LEN MUT_SMBIOS_COUNT MUT_SMBIOS_RAM_FIXED MUT_SMBIOS_NOT_PLACED MUT_SMBIOS_BRAND_RAW MUT_SMBIOS_ADDR_TRUSTED; do \
        clang -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -D$m -I sotkernel/root src/test/vmm_smbios_unit/vmm_smbios_unit.c dave/deception/smbios.c -o /tmp/vmm_smbios_unit_mut || exit 1; \
        if /tmp/vmm_smbios_unit_mut >/dev/null 2>&1; then echo "[vmm-smbios-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-smbios-unit] mutante $m detectado"; \
    done

# El par de 8259 y el canal 0 del 8254 del monitor (sotkernel/root/vmm_pic.h); tres mutantes.
test-vmm-pic-pit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror src/test/vmm_pic_unit/vmm_pic_unit.c -o /tmp/vmm_pic_unit && /tmp/vmm_pic_unit
    @for m in MUT_PIC_NO_PRIORITY MUT_PIC_LEVEL MUT_PIT_ONESHOT_REPEATS MUT_PIT_READ_LOW_ONLY MUT_PIT_LATCH_REPROGRAMS MUT_PIT_LATE_WRAPS; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m src/test/vmm_pic_unit/vmm_pic_unit.c -o /tmp/vmm_pic_unit_mut || exit 1; \
        if /tmp/vmm_pic_unit_mut >/dev/null 2>&1; then echo "[vmm-pic-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-pic-unit] mutante $m detectado"; \
    done

# El apagado ACPI del invitado: el paquete \_S5 y la regla de PM1a_CNT (sotkernel/root/vmm_pm.h); dos mutantes.
test-vmm-pm-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror src/test/vmm_pm_unit/vmm_pm_unit.c -o /tmp/vmm_pm_unit && /tmp/vmm_pm_unit
    @for m in MUT_PM_NO_SLP_EN MUT_PM_ANY_TYP; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m src/test/vmm_pm_unit/vmm_pm_unit.c -o /tmp/vmm_pm_unit_mut; \
        if /tmp/vmm_pm_unit_mut >/dev/null 2>&1; then echo "[vmm-pm-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-pm-unit] mutante $m detectado"; \
    done

# sotHyper · la aritmetica del reloj CMOS del VMM (sotkernel/root/vmm_rtc.h) contra gmtime, dia por dia de 1970 a 2099.
test-vmm-rtc-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra src/test/vmm_rtc_unit/vmm_rtc_unit.c -o /tmp/vmm_rtc_unit && /tmp/vmm_rtc_unit
    @clang -fsanitize=address,undefined -fno-sanitize-recover=all -DMUT_RTC_NO_LEAP src/test/vmm_rtc_unit/vmm_rtc_unit.c -o /tmp/vmm_rtc_unit_mut
    @if /tmp/vmm_rtc_unit_mut >/dev/null 2>&1; then echo "[vmm-rtc-unit] FAIL · el mutante MUT_RTC_NO_LEAP no fue detectado"; exit 1; fi
    @echo "[vmm-rtc-unit] mutante MUT_RTC_NO_LEAP detectado"

# sotHyper · el LAPIC y el I/O APIC del VMM (sotkernel/root/vmm_apic.c) sin invitado: prioridad, TPR, temporizador, pines de flanco
# y de nivel, y la lectura fuera de los registros que devolvia memoria del monitor (el mutante la trae de vuelta y DEBE morir).
test-vmm-apic-unit:
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -I sotkernel/include src/test/vmm_apic_unit/vmm_apic_unit.c -o /tmp/vmm_apic_unit && /tmp/vmm_apic_unit
    @for m in MUT_LAPIC_READ_NO_BOUND MUT_IOAPIC_UNMASK_IGNORES_RIRR; do \
        clang -fsanitize=address,undefined -fno-sanitize-recover=all -D$m -I sotkernel/include src/test/vmm_apic_unit/vmm_apic_unit.c -o /tmp/vmm_apic_unit_mut || exit 1; \
        if /tmp/vmm_apic_unit_mut >/dev/null 2>&1; then echo "[vmm-apic-unit] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[vmm-apic-unit] mutante $m detectado"; \
    done

test-udp-fixture:
    python3 tests/host/source/test_udp_fixture.py

# host gate · the absence checks must stay sound against a torn serial log
test-serial-absent:
    python3 tests/host/serial/test_serial_absent.py

# M-BLK · el lector de tools/blk-wait-repro.py contra las lineas que imprime el driver (armadas desde sus cadenas de formato).
test-blk-wait-repro:
    python3 tests/host/serial/test_blk_wait_repro.py

# M-BLK · provoca una espera larga de virtio-blk de dos maneras (dispositivo lento, vCPU detenida) y comprueba que el
# diagnostico del driver las distingue; ademas mide arranques sobre imagenes nuevas.  ~12 min, QEMU/KVM.
blk-wait-repro out="evidence/blk-wait":
    python3 tools/blk-wait-repro.py --out {{out}}

# M-SERIAL · el canal enmarcado: el emisor del kernel (serial.c, compilado para el host) contra su lector
# (tools/serial-frames.py): escritores, intercalado, perdida, truncado, corrupcion y veredictos; con su mutante.
test-serial-frames:
    python3 tests/host/serial/test_serial_frames.py

# host gate · the forensic ring's integrity chain must detect alteration,
# reordering and loss -- not merely be a checksum of the bytes it saw
test-sottrace-chain:
    python3 tests/host/source/test_sottrace_chain.py

test-doc-gate-refs:
    python3 tests/host/repository/test_doc_gate_refs.py

test-doc-syscall-count:
    python3 tests/host/repository/test_doc_syscall_count.py

test-gate-markers:
    python3 tests/host/repository/test_gate_markers.py

# los señuelos que declara cada persona son los que lista la regla Sigma y los que cuenta el oraculo
test-decoys-sigma:
    python3 tests/host/repository/test_decoys_sigma.py

# la referencia de codigo (sotOs/13 …) apunta a los renglones de hoy.  Se corrige con: python3 sotkernel/tools/doc_lines.py --fix
test-doc-code-lines:
    python3 tests/host/repository/test_doc_code_lines.py

# la vista «Casos» del panel (web/case.js) sobre las sesiones grabadas de host/siem/fixtures (node)
test-case-view:
    python3 tests/host/repository/test_case_view.py

# el SIEM sin levantarlo: reglas, oraculo, mapping y las sesiones grabadas contra el contrato (pyyaml y jsonschema)
test-siem-offline:
    python3 tests/host/repository/test_siem.py

# Los dos gates de SSH estaban citados como evidencia en
# docs/v1.0-compatibility-matrix.md ("Supported") y en docs/gate-inventory.md,
# pero NINGUN runner los invocaba: ni receta de just, ni script, ni suite. Un
# gate que nadie corre envejece contra el producto sin que nada lo note, que es
# justo lo que les paso a estos dos.
gate-ssh-shell:
    bash tools/ssh-shell-gate.sh

# Corre CONTRA un sotOs ya booteado (no arranca uno) y necesita sshpass.
# Sale con 2 si falta cualquiera de las dos cosas, para no confundir "no pude
# evaluar" con "el producto fallo".
gate-ssh-auth:
    bash tools/ssh-auth-gate.sh

# Verificados contra un arranque vivo el 2026-08-27: los dos en PASS. Fallaban
# antes por falta de preflight, no por el producto -- ver tools/gate-preflight.sh.
gate-ssh-kex:
    bash tools/ssh-kex-gate.sh

# Host-only, sin QEMU. Verificado: PASS 10/0.
gate-vdso-elf:
    bash tools/vdso-elf-gate.sh

# Necesita el log de un arranque que haya corrido `real-vfs`; se le pasa por
# argumento. Sin el sale 2 (no evaluable), no 1.
gate-real-vfs LOG="/tmp/real-vfs.log":
    bash tools/real-vfs-gate.sh "{{LOG}}"

# Cuantos gates puede correr alguien y por que camino. Recalcula en vez de
# confiar en el conteo a mano que quedo escrito en docs/known-gaps.md.
gate-reachability:
    python3 tools/gate-reachability.py

test-escape-deny-artifact:
    python3 tests/host/evidence/test_escape_deny_artifact.py

# host gate · retained real busybox-over-SSH evidence is present
test-ssh-busybox-artifact:
    python3 tests/host/evidence/test_ssh_busybox_artifact.py

# host gate · retained attacker CPython canary evidence is present
test-python-canary-artifact:
    python3 tests/host/evidence/test_python_canary_artifact.py

# host gate · focused single-operation reclaim evidence is retained
test-reap-resource-artifact:
    python3 tests/host/evidence/test_reap_resource_artifact.py

# host gate · T2 same-path TCP/IP SYN-ACK concordance (sotOs vs real Alpine 3.20) is retained
test-tcpfp-concordance-artifact:
    python3 tests/host/evidence/test_tcpfp_concordance_artifact.py

# host gate · T3 shell-recon divergence map (sotOs honey vs real Alpine 3.20) is retained
test-t3-recon-artifact:
    python3 tools/test_t3_recon_artifact.py

# host KAT · vendored OpenSSH sntrup761 KEM self-consistency (SSH HASSH arc · phase A)
test-sntrup761-unit:
    cc -O2 -DUSE_SNTRUP761X25519 -DSNTRUP_HOST_KAT -I src/net-synth/sntrup761 src/net-synth/sntrup761/sntrup761.c src/test/sntrup761_unit/sntrup761_unit.c -lcrypto -o /tmp/sntrup && /tmp/sntrup

# host unit · sotfs_blkdev bitmap allocator + LRU buffer cache (no sotKernel)
test-blkdev-unit:
    cc -fsanitize=address,undefined -fno-sanitize-recover=all -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit && /tmp/blkdev_unit
    @# el mutante: una auditoria que no mira los reclamos cuenta todo bloque usado como huerfano, y la prueba DEBE caerse
    @cc -DMUT_BLK_AUDIT_IGNORES_CLAIMS -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit_mut
    @if /tmp/blkdev_unit_mut >/dev/null 2>&1; then echo "[blkdev-unit] FAIL · el mutante MUT_BLK_AUDIT_IGNORES_CLAIMS no fue detectado"; exit 1; else echo "[blkdev-unit] mutante MUT_BLK_AUDIT_IGNORES_CLAIMS detectado"; fi
    @# el segundo: una auditoria que no mira los nombres del WAL da todo huerfano como «de nadie»
    @cc -DMUT_BLK_AUDIT_IGNORES_NAMES -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit_mut
    @if /tmp/blkdev_unit_mut >/dev/null 2>&1; then echo "[blkdev-unit] FAIL · el mutante MUT_BLK_AUDIT_IGNORES_NAMES no fue detectado"; exit 1; else echo "[blkdev-unit] mutante MUT_BLK_AUDIT_IGNORES_NAMES detectado"; fi

# host unit · pure /usr union resolution + whiteout + getdents-merge (no sotKernel)
test-union-unit:
    cc -I include src/test/union_unit/union_unit.c src/lucas/backends_union.c -o /tmp/uu && /tmp/uu

# 1 · live-interop gate · openssl s_client -tls1_3 completes the hand-rolled
# TLS 1.3 handshake against the honeypot :443 (hostfwd :18443) + returns the
# nginx response_profile body, AND a -tls1_2 client falls back to mine2g.  Boots the
# full system headless; NO pkill (operator QEMU holds the sotfs.img write lock).
tls13-gate:
    bash tools/tls13-gate.sh

# Adversarial deception probe · the gate that plays the attacker rather than
# checking the honeypot's own logs.  Credential discipline, advertised-vs-real
# limits, identity coherence across surfaces, no self-naming in guest-visible
# output, EPERM-not-ENOSYS refusals.  Boots headless; NO pkill.
#
# GOOD_USER / GOOD_PASS override the credential for an installation that ran
# scripts/gen-ssh-creds.sh:  just deception-probe   ·   GOOD_PASS=s3cret just deception-probe
deception-probe:
    bash tools/deception-probe-gate.sh

# Tidy gate · keeps docs/known-gaps.md honest in BOTH directions: a new
# dangling docs/*.md reference fails it, and so does an entry for a document
# that now exists.  A gap list that only grows is a to-do list; one that must
# also shrink is a statement about the tree that stays true.  Pure host, no
# build, no QEMU -- seconds, not minutes.
#   just tidy   ·   just tidy-selftest   (provokes each failure on purpose)
tidy:
    bash tools/tidy-gate.sh

# Does the tidy gate actually fail when it should?  Provokes every failure
# direction and restores the tree.  Needs a clean working tree.
tidy-selftest:
    bash tools/test_tidy_gate.sh

# Endurance on ONE boot · what a relaunch loop cannot see.
# scripts/v1.5-endurance-run.sh sustains the host by RELAUNCHING, so anything
# that accumulates WITHIN a boot is invisible to it -- net-synth's SSH session
# pool stopped handing out slots after eight per boot, and a relaunch loop
# would have scored that clean forever.  This holds one boot and drives it.
# The verdict is not "it did not crash": no failed sessions, no faults, slots
# returning, no latency trend, and the timer/futex paths still working at the
# END of the window rather than only at the start.
#   just endurance   ·   DURATION=3600 just endurance
endurance:
    bash tools/endurance-singleboot.sh

# Futex-timeout gate · does a timed futex wait actually time out?  The handler
# opened with `(void)timeout;` for a long time, so pthread_cond_timedwait,
# sem_timedwait and threading.Event().wait(t) all waited forever.  Asserts the
# BEHAVIOUR (wait returns False at the requested interval) AND the MECHANISM
# (a [futex] TIMED OUT line), because either alone can be satisfied by
# something other than the code under test.
#   just futex-timeout   ·   WAIT_S=5.0 just futex-timeout
futex-timeout:
    bash tools/futex-timeout-gate.sh

# vfork use-after-free gate · known-gaps §5d.  A vfork child borrows its
# parent's address space; on _exit (no execve) its teardown used to free the
# PARENT's reservation list, which vfork has by then already resumed.  Driven
# through os.posix_spawn to a path that cannot exist -- both musl and glibc
# implement posix_spawn as clone(CLONE_VM|CLONE_VFORK), and a failed exec
# _exit()s, which is the exact shape.  vfork appears 0 times in a full endurance
# run, so this needed a probe built to reach it.  Asserts REACHED (a
# VFORK-RESUME line, else the run is vacuous), BEHAVIOUR (the parent survives a
# 48 MiB mmap afterwards) and MECHANISM (the ownership test declined to free).
#   just vfork-uaf   ·   SPAWNS=32 MIB=96 just vfork-uaf
vfork-uaf:
    bash tools/vfork-uaf-gate.sh

# Test the vfork gate's probe rather than the product: it ships as a single
# `python3 -c` line folded with `tr '\n' ';'`, and that fold is valid only for
# simple statements. Compiles the folded result and asserts no top-level
# compound statement survived the fold -- a one-line `for x: stmt` compiles and
# then silently swallows everything after it into the loop body.
test-vfork-gate:
    bash tools/test_vfork_gate.sh

# Badge gate · known-gaps §5b.  net-synth is the first process an attacker
# reaches and it holds a badged cap to orch's main dispatcher; nothing compared
# the badge, because the badge's only definition lived inside root's main.c.
# Static by nature: a badge is an authorisation mechanism only if both sides can
# name it, which is a property of the source.  The load-bearing assertion is
# that orch's whitelist matches, exactly, the ops net-synth actually sends --
# too narrow does not fail safe, it breaks SSH on the next boot.
badge:
    bash tools/badge-gate.sh

# mmap gate · known-gaps §5j.  The anonymous path tested for MAP_PRIVATE when
# Linux's rule is "exactly one of MAP_PRIVATE/MAP_SHARED", so every
# MAP_SHARED|MAP_ANONYMOUS mapping was EINVAL -- and that is the DEFAULT for
# CPython's mmap module.  DIFFERENTIAL: the guest's own interpreter also runs on
# the host, so the gate measures Linux's answer on every run and asserts sotOs
# agrees, rather than hardcoding what Linux is supposed to say.  Asserts the
# positive (a write round-trips) AND the negative (flags==0 still EINVAL), which
# is the half a careless fix breaks by deleting the check instead of widening it.
mmap-anon:
    bash tools/mmap-anon-gate.sh

# Concurrency gate · how many simultaneous sessions are actually served, and
# what happens to the one that does not fit.  Every client gets its own
# stdout, stderr and exit status, so "my launcher failed" and "the product
# refused" can never look the same -- which they did in the measurement this
# replaces.  Evidence lands in ~/sotOs-gate-logs/concurrency (NOT /tmp, which
# this host clears between shell invocations).
#   just concurrency   ·   ROUNDS="4 4 4 4" just concurrency
concurrency:
    bash tools/concurrency-gate.sh

# TCP retransmit gate · does the retransmit path execute when an ACK is lost,
# and does it pace at the 1 s the code documents?  A loopback QEMU link never
# loses a packet, so this needs the ACK-drop instrument compiled in.  The gate
# timestamps the serial stream on the HOST -- the guest clock is what is under
# test, so it cannot also be the reference.
#   cd build && cmake -DSotOsTcpDropAckNth=3000 .. && cd .. && just build
#   just tcp-retx
#   cd build && cmake -USotOsTcpDropAckNth .. && cd .. && just build   # restore
tcp-retx:
    bash tools/tcp-retx-gate.sh

# WAL tear gate · se corta la escritura de un record a la mitad y se mira si el
# replay descarta el frame roto en vez de creerle.  Igual que tcp-retx, esto
# necesita un instrumento compilado adentro: un QEMU sano nunca parte un
# record al medio.  SotOsWalTearNth existe en src/CMakeLists.txt:135 desde
# hace tiempo y NINGUNA receta lo activaba, asi que el gate no se podia
# correr: contra un build normal reporta INCONCLUSIVE y dice por que
# ("el build no lleva -DSotOsWalTearNth").  Eso esta bien hecho -- no miente
# llamandolo FAIL -- pero dejaba un gate y un instrumento que no se podian
# juntar.
#   cd build && cmake -DSotOsWalTearNth=20 .. && cd .. && just build
#   just gate-wal-tear
#   cd build && cmake -USotOsWalTearNth .. && cd .. && just build   # restaurar
# El build instrumentado NO es deployable: CMake lo avisa con un WARNING.
gate-wal-tear:
    bash tools/wal-tear-gate.sh

# Corta la energia a mitad de escritura en cuatro puntos y rearranca sobre la
# misma imagen.  Trabaja sobre una COPIA, no toca build/images/sotfs.img.
# Tarda ~6 min (cuatro cortes con rearranque cada uno).
gate-wal-torn:
    bash tools/wal-torn-gate.sh

# ======================================================================
# Gates que estaban huerfanos y se CORRIERON el 2026-08-27 (known-gaps 9k).
# El estado de cada uno es lo que se midio, no lo que se supone.
# ======================================================================

# --- Verdes, verificados corriendo ---
# PASS · PROT_NONE significa lo mismo por las dos vias, y sobrevive al fork.
gate-protnone:
    bash tools/protnone-gate.sh

# PASS · fork le da al invitado un pid, no un indice de slot.
gate-pid-unify:
    bash tools/pid-unify-gate.sh

# PASS · libc ruteado por el vDSO · clock_gettime min=116 ciclos.
gate-vdso:
    bash tools/vdso-gate.sh

# PASS · el maps del invitado ubica el vDSO dentro de su region.
gate-vdso-deception:
    bash tools/vdso-deception-gate.sh

# PASS · HASSHServer e42184b06d45385a906f0803d04c83da == OpenSSH 9.7, exacto.
gate-hassh:
    bash tools/hassh-gate.sh

# PASS · 0 faults.
gate-tools-fs:
    bash tools/tools-fs-gate.sh

# PASS · el servidor dice por que corta y las sesiones sanas siguen.
gate-ssh-disconnect:
    bash tools/ssh-disconnect-gate.sh

# PASS · 0 faults.
gate-python-repl:
    bash tools/python-repl-gate.sh

# PASS · la salida larga llega entera y sin huecos.
gate-shell-output-hole:
    bash tools/shell-output-hole-gate.sh

# PASS · /proc/self/maps derivado del estado real del sotbox.
gate-procfs-live:
    bash tools/procfs-live-gate.sh

# --- Rojo de producto: el unico de los 16 ---
# FAIL reproducible. sched_yield mide 15898 / 15824 / 16230 ciclos en tres
# corridas (dispersion 1.3%) contra un umbral de 12000. El umbral esta bien
# fundado: el piso CON fast-path es ~9000 y SIN el ~17000, y lo medido cae
# pegado al segundo. El fast-path depende de st->n_threads == 0 en
# lucas_sys_sched_yield (handlers_proc.c:381); no se determino si el probe
# tiene hilos o si no se toma el atajo de registros. Sin diagnosticar.
gate-fastpath:
    bash tools/fastpath-gate.sh

# --- Rojo del arnes ---
# SKIP (2). Sus cuatro asserts eran inalcanzables por construccion: el gate
# creia que el demo execve-lanzaba el binario nativo y no es asi, y el spawn
# nativo de arranque se removio a proposito (orch/main.c:4226). Ahora prueba
# la via formal y saltea las patas del binario, que necesitan la ruta execve
# o una sesion SSH viva. Ver docs/known-gaps.md 9k.
gate-sotctl-native:
    bash tools/sotctl-native-gate.sh

# --- Inconclusos, y los tres lo dicen bien ---
# Ninguno miente llamandose FAIL: cada uno explica que precondicion falto.
# heap-leak incluso documenta que su PRIMERA version daba PASS sin medir nada.
# INCONCLUSIVE · el arranque 1 no apago limpio (sin checkpoint+flush).
gate-heap-leak:
    bash tools/heap-leak-gate.sh

# INCONCLUSIVE · ningun record de WAL con len=2567 en el serial.
gate-wal-blob-truncate:
    bash tools/wal-blob-truncate-gate.sh

# ======================================================================
# Gates de la tanda de red, corridos el 2026-08-27 (known-gaps 9m).
# ======================================================================

# PASS · la cara HTTP tiene un reloj y es coherente consigo misma
gate-http-date:
    bash tools/http-date-gate.sh

# Ley 1 del ADR 0013 en la imagen real · una sesion SSH escribe, relee, mide, trunca, mueve y borra, y otra mira que quedo; despues dos a la vez, y ninguna
# ve, oye ni mata lo de la otra (ley 2), ni la encuentra por 127.0.0.1 (ley 3) (KVM, ~60 s).  `just gate-coherence reread`
# exige 0 respuestas desmentidas a una caja sin sesion en Tier 1 y Tier 2, y que ella y una sesion no se encuentren por 127.0.0.1 (ley 3); pide antes SOTOS_DEMO_SCENARIO=tier-reread just build.
# `acuse` pide ademas un procd que se niega (`just build-tier-nack`): la caja se detiene y despues contesta lo mismo (decision 4).
# `atascado` usa la imagen de reread, con el canal de procd lleno (decision 5).
gate-coherence mode="session":
    bash tools/coherence-gate.sh {{mode}}

# Decision 5 del ADR 0013 en la imagen real · lo que sale por la UART de procd alcanza para comprobar desde afuera lo que orch exporta por COM2 (KVM, ~40 s).
# `atascado`: la sesion llega con ese canal lleno y no se la contesta hasta que drena.
gate-testimony mode="detalle":
    bash tools/testimony-gate.sh {{mode}}

# PASS · una sola historia Alpine, sin mezcla de Ubuntu
gate-persona-coherence:
    bash tools/persona-coherence-gate.sh

# PASS · coherencia en sesion + aislamiento I2
gate-apk-union:
    bash tools/apk-union-gate.sh

# PASS · un .so NEEDED resuelve desde el upper de la sesion
gate-apk-upper-so:
    bash tools/apk-upper-so-gate.sh

# PASS · guarda de re-entrancia (assercion de codigo, sin arranque)
gate-pool-reentry:
    bash tools/pool-reentry-gate.sh

# ROJO REAL DE PRODUCTO, reproducible en dos corridas identicas: 5 VMFault
# ifetch=1 en 0x11f3858 justo despues de un fork grande, mas 3 code=139.
# Las siete patas funcionales pasan, incluido un `pip install six` real por
# el cable. Sin diagnosticar. Ver docs/known-gaps.md 9m.
gate-shell-trusted:
    bash tools/shell-trusted-gate.sh

# SKIP (2) · necesita la persona Debian; sin apt-get en el invitado no hay
# nada que evaluar. Antes imprimia un PASS incondicional por un bug de $? .
gate-apt-install:
    bash tools/apt-install-gate.sh

# SKIP (2) · necesita el tap: sudo tools/net-tap-setup.sh
gate-vhost-speed:
    bash tools/vhost-speed-gate.sh

# Clock-rate gate · does a second inside the box last a second?  Boots, times
# four `sleep N` intervals over SSH from the host, and separates a proportional
# rate error (the TSC is miscalibrated · every duration in the box is wrong by
# the same percentage) from a fixed wake latency (nanosleep parks and the wake
# lands one fault-loop pass late · bounded, and shrinks against the interval).
#   just clock-rate   ·   MAX_RATE_ERR=0.005 just clock-rate
clock-rate:
    bash tools/clock-rate-gate.sh

# Determinism gate · the same seed must produce the same run, twice.  Needs a
# build with the seed compiled in; a stock build has none and will report drift.
#   just build-deterministic run-42   ·   just determinism
# SEED_EXPECTED=0 measures a stock build's drift on purpose.
determinism:
    bash tools/determinism-gate.sh

# Rebuild with a fixed entropy seed · reproducible boots for fault injection.
# NEVER deploy a build made this way: it has no entropy guarantee and says so
# on the serial console at every boot.
build-deterministic SEED:
    cd {{BUILD_DIR}} && cmake -DSotOsDeterminismSeed={{SEED}} .. >/dev/null
    @just build
    @echo "built with a FIXED SEED ({{SEED}}) · not deployable · 'just build-nondeterministic' to restore"

# Rebuild with a procd that refuses every promotion N times before it records it, in the scenario `just gate-coherence acuse` needs:
# promoted boxes are HELD on purpose.  NEVER deploy it.  N=0 restores.
build-tier-nack N="20":
    cd {{BUILD_DIR}} && cmake -DSotOsProcdTierNack={{ if N == "0" { "" } else { N } }} .. >/dev/null
    @SOTOS_DEMO_SCENARIO={{ if N == "0" { "default" } else { "tier-reread" } }} just build

# Compile a fault matrix into the image · see tools/faults.example.txt for the
# format and scripts/gen-fault-matrix.sh for what each field means.  A build
# carrying one INJECTS syscall failures into every guest, says so at boot, and
# must not be deployed.
#   just fault-matrix tools/faults.example.txt
fault-matrix FILE:
    bash scripts/gen-fault-matrix.sh {{FILE}}
    @just build
    @echo "matrix active · 'just fault-matrix-off' to remove"

fault-matrix-off:
    rm -f external/sotos_faults.h
    cd {{BUILD_DIR}} && cmake .. >/dev/null
    @just build
    @echo "matrix removed"

build-nondeterministic:
    cd {{BUILD_DIR}} && cmake -DSotOsDeterminismSeed= .. >/dev/null
    @just build
    @echo "entropy restored"

# v1.0.0-rc1 · validate the whole deception host (v0.84→v0.99 composes, no regress).
v1-rc1:
    bash scripts/v1.0-rc1-validate.sh

# v1.4.0-labyrinth · adversarial campaign: deceives / contains / endures (5 gates).
labyrinth-validate:
    bash scripts/labyrinth-validate.sh

# v1.5.0-24h-real-KVM · literal endurance run (default 24h) on real KVM.  Builds
# fresh, then relaunches the soak boot across a wall-clock window, archiving the
# evidence bundle (build-manifest · serial logs · memory/cslot timeseries · fault
# scan · restart rate · final state) under evidence/.  Needs /dev/kvm.
#   just v15-endurance                      # the real 24h run
#   DURATION=400 SKIP_BUILD=1 just v15-endurance     # a fast 2-boot smoke
v15-endurance:
    bash scripts/v1.5-endurance-run.sh

# Enable diagnostic traces (kernel + fs).  Rebuilds.
# Output prefixes: [k:mrs-fault] [k:iretq] [k:sysrt] [fs] ...
trace-on:
    @test -d {{BUILD_DIR}} || just configure
    cd {{BUILD_DIR}} && cmake -DKernelLucAsTrace=ON -DKernelLucAsFsTrace=ON ..
    ninja -C {{BUILD_DIR}} all
    @echo "Trace ON · 'just run' or 'just run-headless' to capture."

# Disable diagnostic traces (default · silent for STAR deception fidelity).
trace-off:
    @test -d {{BUILD_DIR}} || just configure
    cd {{BUILD_DIR}} && cmake -DKernelLucAsTrace=OFF -DKernelLucAsFsTrace=OFF ..
    ninja -C {{BUILD_DIR}} all
    @echo "Trace OFF · default operational state restored."

# Run TLA+ model checker on STO spec. -deadlock disables terminal-state
# detection: our spec has finite MaxTx so committing all txs is a natural
# end-of-trace, not a bug.
verify:
    @test -f formal/tla/STO.tla || (echo "Missing STO.tla"; exit 1)
    @bash tools/tlc.sh STO.cfg STO.tla

# Teorema 1 · ciclo de vida de los cslots de reply dentro de una sotBox.
# Modelo: formal/tla/CSpaceLifecycle.tla · espejo ejecutable en C:
# include/orch/cap_invariants.h.  Corre las dos configuraciones: la chica
# (2 hilos, exhaustiva en <1s) y la grande (3 hilos, ~2s, 230k estados).
verify-cspace:
    @bash tools/tlc.sh CSpaceLifecycle.cfg  CSpaceLifecycle.tla
    @bash tools/tlc.sh CSpaceLifecycle3.cfg CSpaceLifecycle.tla
    @echo ""
    @echo "Teorema 1a-1f verificado.  Para que eso signifique algo, los mismos"
    @echo "invariantes tienen que FALLAR contra el mecanismo viejo:"
    @echo "  just verify-cspace-regression"

# La FAMILIA de defectos, no un subsistema · formal/tla/ThreadFacts.tla.
#
# Modela el patron "un hecho de un nivel guardado en un campo de otro", que
# aparecio cinco veces en un dia: state + waiting_reply_cap, console_reply_cslot,
# signal_mask, la clave de fasync, y el flag `exited` con dos significados.  Las
# dos primeras las encontro TLC en segundos; las tres siguientes costaron
# corridas de oraculo de ~50 minutos cada una.  Este modelo existe para que la
# sexta salga de una corrida de dos segundos.
verify-threadfacts:
    @bash tools/tlc.sh ThreadFacts.cfg ThreadFacts.tla
    @echo ""
    @echo "Y con el campo compartido tiene que FALLAR en 3 estados:"
    @bash tools/tlc.sh ThreadFacts-defect.cfg ThreadFacts.tla 2>&1 \
        | tee /tmp/sotos-tlc-tf.log | grep -E "Error: Invariant|^State" || true
    @grep -q "Error: Invariant" /tmp/sotos-tlc-tf.log \
        && echo "OK · el invariante distingue el patron roto del arreglado" \
        || (echo "FALLO · el invariante no detecta el campo compartido"; exit 1)

# Prueba de que los invariantes tienen filo.  Corre el MISMO modelo con
# WakeGuardIsPerThread = FALSE, que reconstruye el mecanismo anterior (guarda
# por `state`, cap desde `waiting_reply_cap`), y exige que TLC encuentre el
# contraejemplo.  Si no lo encuentra, los invariantes son vacios y el gate
# verde no prueba nada — por eso esto falla cuando NO hay violacion.
verify-cspace-regression:
    @bash tools/tlc.sh CSpaceLifecycle-regression.cfg CSpaceLifecycle.tla 2>&1 \
        | tee /tmp/sotos-tlc-regression.log | tail -5 || true
    @grep -q "Error: Invariant" /tmp/sotos-tlc-regression.log \
        && echo "OK · los invariantes distinguen el codigo roto del arreglado" \
        || (echo "FALLO · los invariantes NO detectan el mecanismo viejo · perdieron filo"; exit 1)

# Clean build artifacts (does not touch external/).
clean:
    rm -rf {{BUILD_DIR}}

# Wipe external/ too. Use with care.
clean-deps:
    # Wipe EVERYTHING bootstrap.sh creates.  This used to remove 5 of the 9
    # trees, leaving an already-patched bearssl, plus lwip, sotruntime and
    # python behind — so a "clean" rebuild silently reused them, and re-running
    # bootstrap skipped them because clone_if_missing only checked for .git.
    rm -rf \
        external/musllibc \
        external/lwip external/bearssl external/python
    # projects/musllibc is a real directory (see bootstrap.sh), not a symlink
    # like its siblings, so it survives an external/ wipe and would otherwise
    # be reused stale.  .sot_cache short-circuits the musllibc build entirely,
    # which is what let a broken from-clean path go unnoticed — drop it too.
    rm -rf projects/musllibc projects/.musllibc.rev .sot_cache
    @echo "external/ wiped (9 trees) + projects/musllibc + .sot_cache. Run 'just bootstrap' to repopulate."

# Check host prerequisites. On Windows this runs inside WSL — if it fails to
# even start, the default WSL distro is wrong (see the header of this file).
doctor:
    @echo "=== sotOs doctor · $(uname -srm) ==="
    @for c in bash git cmake ninja qemu-system-x86_64 python3 cc clang just xxd; do \
        command -v $c >/dev/null 2>&1 && echo "✓ $c" || echo "✗ $c missing"; done
    @test -w /dev/kvm 2>/dev/null && echo "✓ /dev/kvm (hardware accel)" || \
        echo "△ /dev/kvm absent → QEMU will use TCG software emulation (slow)"
    @# Lo que no impide compilar pero deja comprobaciones sin evaluar: se dice aqui para que un SKIP no sorprenda despues.
    @command -v java >/dev/null 2>&1 && echo "✓ java" || echo "△ java absent → los modelos TLA+ no se evaluan"
    @j=""; for c in "${TLA2TOOLS:-}" "$HOME/.local/share/tla2tools.jar" /usr/local/share/tla/tla2tools.jar /usr/share/java/tla2tools.jar; do \
        if [ -n "$c" ] && [ -f "$c" ]; then j="$c"; break; fi; done; \
        if [ -n "$j" ]; then echo "✓ tla2tools.jar ($j)"; else echo "△ tla2tools.jar absent → just verify*, test-sotkernel-tla no evaluan (ver tools/tlc.sh)"; fi
    @if [ -n "${LINUX_BZIMAGE:-}" ] && [ -r "${LINUX_BZIMAGE:-}" ]; then echo "✓ LINUX_BZIMAGE ($LINUX_BZIMAGE)"; \
        else echo "△ LINUX_BZIMAGE sin definir → la etapa «Linux sobre el hipervisor» de test-sotkernel-boot dice SKIP"; fi
    @python3 -c "import PIL" 2>/dev/null && echo "✓ python PIL" || echo "△ python PIL absent → las etapas UEFI de test-sotkernel-boot dicen SKIP"
    @case "$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null)$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null)" in \
        *Y*|*1*) echo "✓ virtualizacion anidada (hipervisor ejecutable en esta maquina)";; \
        *) echo "△ sin virtualizacion anidada → las etapas del hipervisor dicen SKIP";; esac
    @case "$(pwd)" in /mnt/*) echo "△ repo under /mnt/* (9p) — builds will be slow; consider cloning into ~/";; \
        *) echo "✓ repo on native filesystem";; esac

# Show project status.
status:
    @echo "=== sotOs status ==="
    @test -d sotkernel/vendor/kernel && echo "✓ seL4 kernel cloned" || echo "✗ kernel missing"
    @test -d sotkernel/vendor/sot_libs && echo "✓ sot_libs present"  || echo "✗ sot_libs missing"
    @test -d sotkernel/vendor/util_libs && echo "✓ util_libs present"  || echo "✗ util_libs missing"
    @test -d external/musllibc && echo "✓ musllibc present"   || echo "✗ musllibc missing"
    @test -d {{BUILD_DIR}}     && echo "✓ Build dir present"  || echo "✗ Build dir absent"
    @git status --short

# ── daVE · el ORACULO de conformidad ───────────────────────────────────────
#
# La suite ntdll de Wine, compilada como PE32+ x64.  Es la misma decision que
# ADR 0008 tomo para lucAs con gVisor: el primer 80% de un ABI es facil, el
# coste son los casos raros, y esta suite es donde alguien ya los pago — 25
# años de ingenieria inversa de NT, escritos para correr sobre Windows REAL.
#
# El oraculo de verdad es Windows.  `dave-ntdll-ref` corre contra wine, que NO
# es el oraculo: es una segunda implementacion, util para comprobar que los
# binarios se construyeron y para tener una referencia a mano.
dave-ntdll-build:
    @bash src/test/dave-ntdll/build.sh

dave-ntdll-ref:
    @bash tools/dave-ntdll-oracle.sh

# Lo que la suite le PIDE a daVE, ordenado por cuantos archivos lo necesitan.
# Es la hoja de ruta que el oraculo da antes de poder correr uno solo de sus
# binarios: la lista sale de la demanda real, no de lo que a uno le parezca
# que sigue.
dave-ntdll-survey:
    cc -O1 -Wall -o /tmp/dave_ntdll_survey src/test/dave_ntdll_survey/dave_ntdll_survey.c dave/pe/pe.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    @/tmp/dave_ntdll_survey build/dave-ntdll/*.exe

# argv-length gate · known-gaps 5k.  orch held spawn argv in a 512-byte pool
# and dropped silently on overflow, so any `python3 -c` program over ~497 bytes
# was spawned as a bare `python3 -u -c` and CPython errored on stderr, which
# does not reach the console.  The attacker asked for one command and the
# honeypot ran another, with no error anywhere visible.  Ladder of lengths with
# a marker at BOTH ends, stderr redirected, and a deliberate ZeroDivision first
# so a run where stderr is invisible reports INCONCLUSIVE instead of lying.
argv-length:
    bash tools/argv-length-gate.sh

# SSH input-routing gate.  net-synth allocates a shell ring slot per connection
# but the CHANNEL_DATA handler pushes to the UNINDEXED BYTEPIPE_SHELL_IN_VADDR,
# which bytepipe.h defines as _N(0).  If every session lands in slot 0, one
# attackers commands run in anothers shell and the transcript attributes them to
# the wrong session.  The concurrency gate cannot catch it: it measures that
# sessions are SERVED, not that typed input reaches the shell that typed it.
ssh-input-routing:
    bash tools/ssh-input-routing-gate.sh

# Host unit test for the bytepipe frame codec.  No QEMU, no build -- seconds.
# Covers the 5m wedge: a header we cannot use must RESYNCHRONISE the cursor,
# not return 0 without moving it, which re-read the same header forever and
# stalled the ring for the rest of the boot in total silence.
bytepipe-frame-unit:
    cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf

# Host unit test for the forensic capture table.  No QEMU, no build -- seconds.
#
# It existed and was wired to NOTHING: no justfile recipe, no CMake target, no
# gate script referenced it, so it had never run against either defect it now
# covers.  A test nobody invokes is documentation with a compiler.
#
# Covers two: a zero-length append used to claim a slot (memset 128 KiB and
# evict a live transcript without recording a byte), and the eviction called
# itself an LRU while selecting by bind order -- which put the SSH session,
# the connection that stays bound longest because it lasts, first in line.
# Host unit test for the bytepipe RING itself.  No QEMU, no build -- seconds.
#
# Dos propiedades que el test del deframer no cubre: que los dos memcpy que
# reemplazaron al bucle byte-a-byte entreguen lo mismo (incluida la escritura
# que cruza el final del buffer), y que el cursor uint32 sobreviva el cruce de
# 2^32 con datos EN VUELO -- con el tamano viejo de 65472 eso corrompia 4080
# bytes, porque 2^32 mod 65472 = 4096 y dos posiciones a 4096 de distancia
# compartian offset.
bytepipe-ring-unit:
    cc -I include src/test/bytepipe_ring_unit/bytepipe_ring_unit.c -o /tmp/bpr && /tmp/bpr

sottrace-capture-unit:
    cc -I include src/sottrace/capture.c src/test/sottrace_capture_unit/sottrace_capture_unit.c -o /tmp/scu && /tmp/scu

# SSH abort-log gate · known-gaps 5n.  48 sites set c->aborted and none said
# why, so a killed session was indistinguishable from a client disconnect.
# Asserts BOTH halves: a malformed connection names a reason AND a source line,
# and a healthy session logs nothing at all -- 48 new prints on the hot path is
# a fine way to make every good session noisy, and serial output here is a real
# VM-exit this project already treats as a timing tell.
ssh-abort-log:
    bash tools/ssh-abort-log-gate.sh

# Compila los nueve artículos de componentes/verificación a PDF (dos pasadas).
# Falla si quedan referencias sin resolver: un \ref roto deja "??" en el PDF y
# NO hace fallar la compilacion, que es la clase de defecto silencioso que los
# papers documentan.
papers:
    bash docs/papers/build.sh

# Gate de desalojo de ranuras SSH.  Nada libera una ranura, asi que tras las
# primeras ocho sesiones de un boot CADA conexion nueva desaloja una viva. Que
# la victima sea un handshake COMPLETO es inocuo; que este a mitad lo mata.
# Afirma el MECANISMO (ningun desalojo en IDSENT/KEXED) y el EFECTO (ninguna
# saluda sin llegar a shell), porque el efecto es raro y una corrida corta lo
# puede perder por suerte.
ssh-slot-eviction:
    bash tools/ssh-slot-eviction-gate.sh

# ── Turno nocturno (tools/night/README.md) ──────────────────────────────────
# Una sesion desatendida trabaja tools/night/backlog.md en la rama night/<fecha>, en un arbol aparte.  No toca main ni hace push.
night:
    bash tools/night/night-shift.sh

# Prepara la rama y el arbol del turno y muestra la orden, sin lanzar la sesion.
night-dry:
    bash tools/night/night-shift.sh --dry-run

# La consola web: lo que rechaza (sin clave, otro Host, accion fuera de la lista, ruta fuera de results, campo de varias lineas) y lo que lee y escribe; cinco mutantes.
test-console:
    python3 tools/console/test_console.py
    @for m in no-token any-host any-action any-path multiline health-all-good gates-any campaign-stops metrics-stopped-counts metrics-unstable-none metrics-new-is-unstable guest-none guest-reference-is-pinned; do \
        if MUT_CONSOLE=$m python3 tools/console/test_console.py >/dev/null 2>&1; then echo "[console] FAIL · el mutante $m no fue detectado"; exit 1; fi; \
        echo "[console] mutante $m detectado"; \
    done

# La consola web local: estado del repositorio, recetas, lista de trabajo e invitados (solo 127.0.0.1).
console port="8765":
    python3 tools/console/server.py --port {{port}}

# El ultimo turno: rama, commits, informe.
night-status:
    @bash tools/night/night-shift.sh --status

# Instala (sin activar) el temporizador de usuario de systemd que lanza el turno a las 23:30.
night-install:
    mkdir -p ~/.config/systemd/user
    sed "s#@REPO@#$(pwd)#g" tools/night/systemd/sotos-night.service > ~/.config/systemd/user/sotos-night.service
    cp tools/night/systemd/sotos-night.timer ~/.config/systemd/user/sotos-night.timer
    systemctl --user daemon-reload
    @echo "instalado. Para activarlo: systemctl --user enable --now sotos-night.timer"
    @echo "para que corra sin sesion abierta: loginctl enable-linger $USER"

# ── sotKernel (F0) ──────────────────────────────────────────────────────────
# Spec ejecutable + fuzzer + mutaciones (cada defecto reconstruido DEBE ser detectado).
test-sotkernel-spec:
    python3 sotkernel/spec/test_arena_spec.py

# Protocolo BKL/IPI/ack en TLA+: los dos diseños correctos pasan y los tres defectos fallan.
test-sotkernel-tla:
    bash sotkernel/tools/check_tla.sh

# El núcleo en C compilado como librería hosted, bajo ASan+UBSan y con -Werror -Wvla.
test-sotkernel-core:
    clang -std=c11 -Wall -Wextra -Werror -Wvla -fsanitize=address,undefined -fno-sanitize-recover=all -g \
        sotkernel/core/test_arena.c sotkernel/core/arena.c -o /tmp/sotk_test_arena
    /tmp/sotk_test_arena
    bash sotkernel/tools/check_core.sh

# F2 · el núcleo en C y la spec Python deben coincidir en CADA paso (resultado y estado completo);
# y cuatro variantes rotas del C (-DMUT_*) DEBEN ser detectadas: sin eso "coincide" no significa nada.
test-sotkernel-diff:
    python3 sotkernel/spec/difftest.py --ncpu 2
    python3 sotkernel/spec/difftest.py --ncpu 4 --seeds 100
    for m in RETYPE_NO_ZERO REVOKE_SKIP KILL_NO_EPOCH REAP_NO_ACK REAP_KEEP_CAPS DELETE_ORPHANS; do python3 sotkernel/spec/difftest.py --mutant $m --seeds 100 || exit 1; done

# L2 con Frama-C/WP sobre core/arena.c: 262 objetivos demostrados + 5 variantes rotas que NO deben demostrarse (~3 min).
test-sotkernel-l2:
    bash sotkernel/tools/prove_l2.sh

# L1 con CBMC: paso inductivo de las 13 operaciones + 4 nucleos rotos que deben rechazarse (~20 min, opt-in).
test-sotkernel-cbmc:
    bash sotkernel/tools/check_cbmc.sh

# F1 · el kernel arranca en QEMU (TCG, y KVM si QEMU_KVM=1): modo largo, IDT, paginacion W^X auditada, TSC; y dos
# kernels rotos (allocator tras el handoff, .text W+X) DEBEN morir con codigo 35 y el diagnostico correcto.
test-sotkernel-boot:
    QEMU_KVM=1 bash sotkernel/tools/qemu_test.sh

# Cuántas líneas de TCB hay hoy (regla fija en sotkernel/tools/loc.py); falla si pasa de 10000 o si un módulo pasa de su tope (K3).
sotkernel-loc:
    python3 sotkernel/tools/loc.py -v --budget 10000
    python3 sotkernel/tools/loc.py --modules --budget 10000

test-sotkernel: test-sotkernel-spec test-sotkernel-tla test-sotkernel-core test-sotkernel-diff sotkernel-loc

# daVE · el constructor de SMBIOS (la tabla DMI que sirven las personas Linux y daVE) · host, sin QEMU.
test-dave-smbios:
    cc -O1 -Wall -Werror -o /tmp/dave_smbios_unit src/test/dave_smbios_unit/dave_smbios_unit.c dave/deception/smbios.c
    /tmp/dave_smbios_unit
