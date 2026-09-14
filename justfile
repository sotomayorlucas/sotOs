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

# PCID needs the vCPU to expose CPUID.1:ECX.PCID; seL4's head.S pcid_check HANGS
# the boot ("PCIDs not supported by the processor") when it's absent. Two hosts
# lack it: (a) TCG software emulation (no /dev/kvm), and (b) WSL2 — Hyper-V
# nested virtualization does NOT pass PCID/INVPCID through to the L2 guest even
# with -enable-kvm -cpu host (the WSL2 /proc/cpuinfo shows pcid, the nested seL4
# vCPU does not). In both cases compile PCID out (slightly more TLB flushing,
# boots anywhere). Only native Linux + real KVM keeps PCID on.
KERNEL_ACCEL_OPTS := `if test -w /dev/kvm 2>/dev/null && ! grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then echo ""; else echo "-DKernelSupportPCID=OFF"; fi`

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

test-gate-runtime:
    python3 tests/host/gate_runtime/run_tests.py
    python3 tests/host/gate_runtime/campaign_tests.py
    python3 tests/host/gate_runtime/combo_tests.py

# Named headless prefixes; select one with SOTOS_DEMO_SCENARIO=name just build.
demo-scenarios:
    python3 tools/build/demo_scenario.py list

# Full bootstrap: install deps, clone seL4 stack, prepare external/
bootstrap:
    ./bootstrap.sh

# Configure CMake (idempotent). Uses the seL4 init-build.sh helper which
# sets the toolchain, generator, and -C settings.cmake correctly.
configure:
    @test -d external/kernel || (echo "Run 'just bootstrap' first"; exit 1)
    @test -L init-build.sh || (echo "Layout symlinks missing — re-run 'just bootstrap'"; exit 1)
    mkdir -p {{BUILD_DIR}}
    cd {{BUILD_DIR}} && ../init-build.sh {{KERNEL_ACCEL_OPTS}}

# Build everything. Usage: just build [target]
# Command-local SOTOS_DEMO_SCENARIO selects a headless prefix; see demo-scenarios.
build target="all":
    @test -d {{BUILD_DIR}} || just configure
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
    cd {{BUILD_DIR}} && cmake -DSOTOS_DEMO_FULL=ON .. >/dev/null
    ninja -C {{BUILD_DIR}}

# Restore the fast default (LEAN demo battery).
build-lean:
    @test -d {{BUILD_DIR}} || just configure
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
        {{KVM_FLAGS}} \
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
        {{KVM_FLAGS}} \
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
        {{KVM_FLAGS}} \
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
            {{KVM_FLAGS}} \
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
            {{KVM_FLAGS}} \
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
    @grep -E "TPM|tpm|L11-γ.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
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
    @grep -E "L11-γ.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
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
    @grep -E "L11-γ.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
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
#   full            ~26 min · los 3 actos    · NO USABLE hoy
#
# El defecto es `safe` y no `full` a proposito. `full` termina en FAIL por dos
# fallos del arbol, no del guion: el acto 2 no completa su TLS, y en el acto 3
# el reclamo de un sotBox suspendido aborta el root server. Que el comando
# obvio corra 26 minutos para fallar es justo lo que no puede pasar en la mesa.

# La demo se cuenta sola y se verifica sola · PASS/INCOMPLETE/FAIL + evidencia.
demo-auto profile="safe" *args:
    python3 tools/demo/auto.py --profile {{profile}} {{args}}

# Apuntador: avanzas con ENTER y la herramienta teclea por vos.
demo-live profile="safe" *args:
    python3 tools/demo/live.py --profile {{profile}} {{args}}

# Apuntador sin teclear: te dice que decir y tecleas vos en la ventana.
demo-live-cue profile="safe" *args:
    python3 tools/demo/live.py --profile {{profile}} --cue {{args}}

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
        {{KVM_FLAGS}} \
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
        {{KVM_FLAGS}} \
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
    cd build-tcg && ../init-build.sh -DKernelSupportPCID=OFF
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
# La struct son 123 palabras y seL4_MsgMaxLength es 120: el desborde no falla,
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
    @grep -E "L11-γ.*stdlib loaded|hello from python|RANSOMWARE|LATERAL|tier2-auto|VMFault|Fatal Python" {{log}} | head -10 || echo "(no markers matched)"
    @echo ""
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# L11-β-2 / δ-2 · fetch the static CPython 3.12 (~24 MB) + seed the stdlib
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
    for t in test-repo-inventory test-repo-format test-sotshell-unit test-orch-unit test-gate-runtime test-entropy-unit test-elf-validate-unit test-curvature-unit \
             test-path-matcher-unit \
             test-inbound-http-unit \
             test-persona-kernel-unit test-dpkg-pkgdb-unit test-pledge-unit \
             test-doc-gate-refs \
             test-doc-syscall-count \
             test-gate-markers \
             test-serial-absent test-serial-normalize test-serial-positive test-demo-ssh-evidence test-demo-script test-ls-churn-workload test-wait4-reap \
             test-mmap-watermark test-virtio-blk-completion test-udp-fixture \
             test-sottrace-chain \
             test-sotlibc-unit \
             test-sotnet-fp-unit test-ssh-kex-unit test-sottrace-unit \
             test-console-fb-unit test-virtio-input-unit test-virtio-modern-unit \
             test-fb-blit-unit test-virtio-mouse-unit test-tty-termios-unit \
             test-tty-session-unit test-tty-fg-unit test-clock-unit \
             test-cow-overlay-unit test-sotfs-session-unit test-persona-session-unit \
             test-sotabi-wire-unit test-symlink-table-unit test-blkdev-unit \
             test-union-unit test-execve-resolve-unit test-apk-ioc-unit \
             test-sysroot-lnk-unit test-sotfs-session-route-unit \
             test-sysroot-pack; do \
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

test-curvature-unit:
    cc -std=c11 -Wall -Wextra -I include src/sotfs/graph.c src/sotfs/graph_curvature.c \
       src/sotfs/blkdev.c src/sotos/string.c \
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

# arc β · host unit test for the pure TCP/IP fingerprint logic (the primary β gate).
test-sotnet-fp-unit:
    cc -I include src/test/sotnet_fp_unit/sotnet_fp_unit.c src/sotnet/tcp_fp.c -o /tmp/sotnet_fp_unit
    /tmp/sotnet_fp_unit

# arc ζ1 · host unit test for the pure SSH wire encoders (byte-exact mpint/string/framer).
test-ssh-kex-unit:
    cc -I include src/test/ssh_kex_unit/ssh_kex_unit.c src/net-synth/ssh_wire.c -o /tmp/ssh_kex_unit
    /tmp/ssh_kex_unit

# Pillar 3 · host unit test for the sottrace ring + the v2.8 deception-monitor formatter.
test-sottrace-unit:
    cc -I include src/sottrace/trace.c src/test/sottrace_unit/sottrace_unit.c -o /tmp/sottrace_unit
    /tmp/sottrace_unit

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

# host unit · SSH pty-req/window-change winsize decoders
test-tty-session-unit:
    cc -I include src/test/tty_session_unit/tty_session_unit.c src/lucas/tty_session.c -o /tmp/tsu && /tmp/tsu

# host unit · the SSH-session foreground console-reader predicate
test-tty-fg-unit:
    cc -I include src/test/tty_fg_unit/tty_fg_unit.c -o /tmp/tfu && /tmp/tfu

# ε1 · host unit test for the TLS 1.3 wire helpers (big-endian read/write).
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
    cc -I include src/test/sysroot_lnk_unit/sysroot_lnk_unit.c src/lucas/backends_sysroot.c src/lucas/clock.c -o /tmp/srlnk
    /tmp/srlnk

# host unit · lucas_clock TSC->walltime conversion (no seL4)
test-clock-unit:
    cc -I include src/test/clock_unit/clock_unit.c src/lucas/clock.c -o /tmp/clock_unit && /tmp/clock_unit

# host unit · apk-fs P4 PACKAGE_INSTALL path predicate
test-apk-ioc-unit:
    cc -I include -I src/lucas src/test/audit_ipc_unit/apk_ioc_unit.c src/lucas/apk_ioc.c -o /tmp/aiu && /tmp/aiu

# host unit · per-session COW-lite overlay (Tier-2 :w read-back)
test-cow-overlay-unit:
    cc -I include src/test/cow_overlay_unit/cow_overlay_unit.c src/lucas/cow_overlay.c -o /tmp/cou && /tmp/cou

# host unit · per-session sotfs-upper ownership map + reap (apk-fs Phase 1)
test-sotfs-session-unit:
    cc -I include src/test/sotfs_session_unit/sotfs_session_unit.c src/lucas/sotfs_session.c -o /tmp/ssu && /tmp/ssu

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

# host unit · contained per-session symlink table (Tier-2 `ln -s` in /tmp)
test-symlink-table-unit:
    cc -I include src/test/symlink_table_unit/symlink_table_unit.c src/lucas/symlink_table.c -o /tmp/slt && /tmp/slt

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

test-udp-fixture:
    python3 tests/host/source/test_udp_fixture.py

# host gate · the absence checks must stay sound against a torn serial log
test-serial-absent:
    python3 tests/host/serial/test_serial_absent.py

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
    python3 tests/host/evidence/test_t3_recon_artifact.py

# host KAT · vendored OpenSSH sntrup761 KEM self-consistency (SSH HASSH arc · phase A)
test-sntrup761-unit:
    cc -O2 -DUSE_SNTRUP761X25519 -DSNTRUP_HOST_KAT -I src/net-synth/sntrup761 src/net-synth/sntrup761/sntrup761.c src/test/sntrup761_unit/sntrup761_unit.c -lcrypto -o /tmp/sntrup && /tmp/sntrup

# host unit · sotfs_blkdev bitmap allocator + LRU buffer cache (no seL4)
test-blkdev-unit:
    cc -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit && /tmp/blkdev_unit

# host unit · pure /usr union resolution + whiteout + getdents-merge (no seL4)
test-union-unit:
    cc -I include src/test/union_unit/union_unit.c src/lucas/backends_union.c -o /tmp/uu && /tmp/uu

# ε1 · live-interop gate · openssl s_client -tls1_3 completes the hand-rolled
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
    @command -v java >/dev/null || (echo "java not installed"; exit 1)
    @test -f ~/.local/share/tla2tools.jar || \
        (echo "Download tla2tools.jar to ~/.local/share/ from https://github.com/tlaplus/tlaplus/releases"; exit 1)
    cd formal/tla && java -jar ~/.local/share/tla2tools.jar -deadlock -config STO.cfg STO.tla

# Clean build artifacts (does not touch external/).
clean:
    rm -rf {{BUILD_DIR}}

# Wipe external/ too. Use with care.
clean-deps:
    # Wipe EVERYTHING bootstrap.sh creates.  This used to remove 5 of the 9
    # trees, leaving an already-patched bearssl, plus lwip, sel4runtime and
    # python behind — so a "clean" rebuild silently reused them, and re-running
    # bootstrap skipped them because clone_if_missing only checked for .git.
    rm -rf external/kernel external/seL4_libs external/util_libs \
        external/musllibc external/seL4_tools external/sel4runtime \
        external/lwip external/bearssl external/python
    # projects/musllibc is a real directory (see bootstrap.sh), not a symlink
    # like its siblings, so it survives an external/ wipe and would otherwise
    # be reused stale.  .sel4_cache short-circuits the musllibc build entirely,
    # which is what let a broken from-clean path go unnoticed — drop it too.
    rm -rf projects/musllibc projects/.musllibc.rev .sel4_cache
    @echo "external/ wiped (9 trees) + projects/musllibc + .sel4_cache. Run 'just bootstrap' to repopulate."

# Check host prerequisites. On Windows this runs inside WSL — if it fails to
# even start, the default WSL distro is wrong (see the header of this file).
doctor:
    @echo "=== sotOs doctor · $(uname -srm) ==="
    @for c in bash git cmake ninja qemu-system-x86_64 python3 cc just; do \
        command -v $c >/dev/null 2>&1 && echo "✓ $c" || echo "✗ $c missing"; done
    @test -w /dev/kvm 2>/dev/null && echo "✓ /dev/kvm (hardware accel)" || \
        echo "△ /dev/kvm absent → QEMU will use TCG software emulation (slow)"
    @case "$(pwd)" in /mnt/*) echo "△ repo under /mnt/* (9p) — builds will be slow; consider cloning into ~/";; \
        *) echo "✓ repo on native filesystem";; esac

# Show project status.
status:
    @echo "=== sotOs status ==="
    @test -d external/kernel && echo "✓ seL4 kernel cloned" || echo "✗ kernel missing"
    @test -d external/seL4_libs && echo "✓ seL4_libs present"  || echo "✗ seL4_libs missing"
    @test -d external/util_libs && echo "✓ util_libs present"  || echo "✗ util_libs missing"
    @test -d external/musllibc && echo "✓ musllibc present"   || echo "✗ musllibc missing"
    @test -d {{BUILD_DIR}}     && echo "✓ Build dir present"  || echo "✗ Build dir absent"
    @git status --short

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
