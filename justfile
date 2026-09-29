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
build target="all":
    @test -d {{BUILD_DIR}} || just configure
    @bash scripts/assert-image-not-in-use.sh {{BUILD_DIR}}/images/sotfs.img
    ninja -C {{BUILD_DIR}} {{target}}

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
    # No pipe into tail: `rc=$?` after a pipeline reads tail's status, so the
    # gate could never fail — and -5 cut off the PASS/FAIL summary anyway.
    bash scripts/smoke-l1-l8.sh 2>&1; rc=$?; just build-lean; exit $rc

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
    cc -I include -o /tmp/reclock_unit src/test/reclock_unit/reclock_unit.c src/lucas/reclock_table.c
    /tmp/reclock_unit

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
    cc -O1 -Wall -o /tmp/dave_policy_unit src/test/dave_policy_unit/dave_policy_unit.c dave/deception/policy.c dave/deception/features.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/handle/handle_table.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
    /tmp/dave_policy_unit

# daVE · la consola de armado de sesion · la maquina de estados pura.
#
# El operador entra por la puerta (login), arma el checklist modular de la
# deception y elige la persona (linux/windows) de la sesion.  Toda esa maquina
# de estados corre en el host sin UART ni seL4: el fixture empuja teclas y mira
# el estado.  Ataca la exclusion por grupo (ocultar XOR mostrar depurador), el
# filtro de familia, y que compilar CERO features siga siendo la identidad F_0.
test-dave-console:
    cc -O1 -Wall -Iinclude -o /tmp/dave_console_unit src/test/dave_console_unit/dave_console_unit.c dave/deception/console.c dave/deception/features.c dave/deception/opcred.c src/sotos/sha256.c dave/deception/policy.c src/lucas/persona_session.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/handle/handle_table.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c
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
    cc -O1 -Wall -o /tmp/dave_io_unit src/test/dave_io_unit/dave_io_unit.c dave/nt/io.c dave/vm/vad.c dave/nt/proc.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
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
# El grupo 8 es el camino entero menos seL4: un `syscall` con rax=8 imprime
# por la consola, por la MISMA implementacion que alcanzaria ntdll.
test-dave-frame:
    cc -O1 -Wall -o /tmp/dave_frame_unit src/test/dave_frame_unit/dave_frame_unit.c dave/nt/frame.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_frame_unit

# daVE · aplicar el plan sobre un backend falso.
#
# Los dos defectos reales de lucAs en este terreno no fueron de aritmetica:
# mapear todo con seL4_AllRights (el binario arranca igual · por eso nadie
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

# daVE · HITO 1a · la prueba de aceptacion del hito, menos la capa de seL4.
#
# PE real -> parse -> materializar -> plan -> mapear -> el frame que el propio
# codigo del PE deja en la pila -> despacho por numero de syscall -> el texto
# sale por la consola -> el proceso termina -> el grafo lo vio entero.
#
# Ata el generador del .exe con el decodificador de frames: el test LEE los
# numeros de syscall del binario y los resuelve contra la tabla extraida del
# ntdll real.  Si uno de los dos se mueve, esto falla.
test-dave-hito1a:
    cc -O1 -Wall -o /tmp/dave_hito1a src/test/dave_hito1a/dave_hito1a.c dave/pe/pe.c dave/vm/mapper.c dave/vm/map_plan.c dave/nt/frame.c dave/nt/io.c dave/vm/vad.c dave/nt/proc.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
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
    cc -O1 -Wall -o /tmp/dave_sync_unit src/test/dave_sync_unit/dave_sync_unit.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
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
    cc -O1 -Wall -o /tmp/dave_vmem_unit src/test/dave_vmem_unit/dave_vmem_unit.c dave/nt/vmem.c dave/nt/section.c dave/vm/vad.c dave/nt/io.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_vmem_unit

# daVE · archivos + DETECCION sobre el grafo · el criterio global del goal.
#
# Lo que se ataca del detector es que NO marque cosas normales: un log que
# reescribe el mismo archivo, un instalador que escribe sin leer, y actividad
# repartida en el tiempo.  Un detector que marca todo es tan inutil como uno
# que no marca nada, y mas caro.
test-dave-fs:
    cc -O1 -Wall -o /tmp/dave_fs_unit src/test/dave_fs_unit/dave_fs_unit.c dave/nt/file.c dave/nt/io.c dave/vm/vad.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/telemetry/detect.c dave/telemetry/prov.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c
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
    cc -O1 -Wall -o /tmp/dave_clr_unit src/test/dave_clr_unit/dave_clr_unit.c dave/pe/clr.c dave/pe/pe.c
    /tmp/dave_clr_unit

# EL PEB · la estructura que una muestra lee MAS, y que no tenia NI UNA prueba.
#
# `PEB->BeingDebugged` es el anti-depurador mas comun que hay, y recorrer
# `PEB->Ldr` es como un binario encuentra `ntdll` sin importar nada.  Sin
# pruebas, `FullDllName` estuvo OCHO BYTES antes de donde va durante toda la
# vida del modulo — y no lo cazo nadie porque el ARNES copiaba el mismo error.
test-dave-peb:
    cc -O1 -Wall -I . -o /tmp/dave_peb_unit src/test/dave_peb_unit/dave_peb_unit.c dave/nt/peb.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/nt/om.c dave/fs/store.c dave/reg/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c persona/persona.c persona/invariants.c persona/catalog.c
    /tmp/dave_peb_unit

test-dave-om:
    cc -O1 -Wall -o /tmp/dave_om_unit src/test/dave_om_unit/dave_om_unit.c dave/nt/om.c dave/nt/object.c dave/reg/store.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_om_unit

test-dave-win:
    cc -O1 -Wall -o /tmp/dave_win_unit src/test/dave_win_unit/dave_win_unit.c dave/nt/win.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_win_unit

test-dave-except:
    cc -O1 -Wall -o /tmp/dave_except_unit src/test/dave_except_unit/dave_except_unit.c dave/nt/except.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_except_unit

test-dave-thread:
    cc -O1 -Wall -o /tmp/dave_thread_unit src/test/dave_thread_unit/dave_thread_unit.c dave/nt/thread.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_thread_unit

test-dave-reg:
    cc -O1 -Wall -o /tmp/dave_reg_unit src/test/dave_reg_unit/dave_reg_unit.c dave/nt/reg.c dave/reg/store.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_reg_unit

test-dave-section:
    cc -O1 -Wall -o /tmp/dave_section_unit src/test/dave_section_unit/dave_section_unit.c dave/nt/section.c dave/nt/io.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/nt/vmem.c dave/vm/vad.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_section_unit

test-dave-info:
    cc -O1 -Wall -o /tmp/dave_info_unit src/test/dave_info_unit/dave_info_unit.c dave/nt/info.c dave/nt/io.c dave/vm/vad.c dave/nt/file.c dave/nt/sync.c dave/nt/kuser.c dave/nt/except.c dave/nt/object.c dave/reg/store.c dave/nt/om.c dave/fs/store.c dave/nt_table.c dave/nt_thunks.c dave/nt_syscalls.c dave/nt_syscalls_26100.c dave/nt_syscalls_win32k.c dave/handle/handle_table.c dave/telemetry/prov.c
    /tmp/dave_info_unit

test-dave: test-dave-pe test-dave-map test-dave-mapper test-dave-handle test-dave-nt test-dave-policy test-dave-prov test-dave-io test-dave-frame test-dave-sync test-dave-vmem test-dave-fs test-dave-module test-dave-info test-dave-section test-dave-reg test-dave-thread test-dave-except test-dave-win test-dave-om test-dave-peb test-dave-clr test-dave-macho test-dave-hito1a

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

# arc 1 · host unit test for the pure SSH wire encoders (byte-exact mpint/string/framer).
test-ssh-kex-unit:
    cc -I include src/test/ssh_kex_unit/ssh_kex_unit.c src/net-synth/ssh_wire.c -o /tmp/ssh_kex_unit
    /tmp/ssh_kex_unit

# Pillar 3 · host unit test for the sottrace ring + the v2.8 deception-monitor formatter.
test-sottrace-unit:
    cc -I include src/sottrace/trace.c src/test/sottrace_unit/sottrace_unit.c -o /tmp/sottrace_unit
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
    @echo "[sensor] evidence  → {{dir}}/audit-<stamp>.ndjson (OCSF) + console-<stamp>.log"
    @echo "[sensor] stamp it with wall-clock:  tools/sottrace_ocsf.py < audit-<stamp>.ndjson"
    stamp=$(date +%Y%m%d-%H%M%S); \
    timeout $(({{minutes}} * 60)) qemu-system-x86_64 \
        -m 4096 -display none \
        -serial file:{{dir}}/console-$stamp.log \
        -serial file:{{dir}}/audit-$stamp.ndjson \
        {{ if egress == "" { "" } else { "-fw_cfg name=opt/sotos/egress,string=" + egress } }} \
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
test-lateral-pivot timeout="130":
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
    python3 tools/sysroot-pack-test.py

# v2-vfs · host unit test for the sysroot LNK runtime: bounded symlink follow
# (-ELOOP at the bound), relative/absolute target join, O_NOFOLLOW link
# handle, readlink semantics.  Compiles the REAL backends_sysroot.c against a
# synthetic in-memory image (virtio-blk stubbed) — no boot, no QEMU.
test-sysroot-lnk-unit:
    cc -I include src/test/sysroot_lnk_unit/sysroot_lnk_unit.c src/lucas/backends_sysroot.c src/lucas/clock.c persona/persona.c persona/invariants.c persona/catalog.c -o /tmp/srlnk
    /tmp/srlnk

# host unit · lucas_clock TSC->walltime conversion (no seL4)
test-clock-unit:
    cc -I include src/test/clock_unit/clock_unit.c src/lucas/clock.c persona/persona.c persona/invariants.c persona/catalog.c -o /tmp/clock_unit && /tmp/clock_unit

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

# host unit · the WAL stays in its region, and a full log compacts instead of dying
test-sotfs-wal-compact-unit:
    cc -I include -o /tmp/swc src/test/sotfs_wal_compact_unit/sotfs_wal_compact_unit.c \
        src/sotfs/wal.c src/sotfs/graph.c src/sotfs/rewrite.c src/sotfs/io.c \
        src/sotfs/blkdev.c src/sotfs/crc64.c src/sotos/string.c src/sotfs/op_log.c && /tmp/swc

# host unit · contained per-session symlink table (Tier-2 `ln -s` in /tmp)
test-symlink-table-unit:
    cc -I include src/test/symlink_table_unit/symlink_table_unit.c src/lucas/symlink_table.c -o /tmp/slt && /tmp/slt

# host gate · BB-003 readlinkat must not regress to proc-exe-only stub behavior
test-lucas-readlinkat:
    python3 tools/test_lucas_readlinkat.py

# host gate · leak gates must classify missing KVM as BLOCKED, not FAIL
test-leak-gates-kvm-preflight:
    python3 tools/test_leak_gates_kvm_preflight.py

# host gate · parked SaveCaller reply caps must use one cleanup helper
test-sotbox-reply-cap-cleanup:
    python3 tools/test_sotbox_reply_cap_cleanup.py

# host gate · operator lifecycle status must name every sotbox_state_t value
test-sotbox-state-labels:
    python3 tools/test_sotbox_state_labels.py

# host gate · ORCH_OP_QUERY_STATUS replies must be compact and centralized
test-sotbox-status-snapshot:
    python3 tools/test_sotbox_status_snapshot.py

# host gate · operator status must include minimal per-sotbox resource counters
test-sotbox-resource-status:
    python3 tools/test_sotbox_resource_status.py

# host gate · critical orch lifecycle transitions must emit sottrace state events
test-sotbox-lifecycle-trace:
    python3 tools/test_sotbox_lifecycle_trace.py

# host gate · LucAs wait/resume lifecycle paths must use sotbox_set_state
test-sotbox-lifecycle-coverage:
    python3 tools/test_sotbox_lifecycle_coverage.py

# host gate · Operability Phase A slice 1 containment/resource source checks
test-operability-phase-a-source:
    python3 tools/test_operability_phase_a_source.py

# host gate · Operability Phase A IPC dependency audit is present and structured
test-ipc-dependency-audit:
    python3 tools/test_ipc_dependency_audit.py

# host gate · hostile attacker egress is opt-in and self-tests restore default deny
test-egress-default-policy:
    python3 tools/test_egress_default_policy.py

# host gate · Tier-2 /etc/shadow bait must be classifiable as canary evidence
test-canary-shadow-classification:
    python3 tools/test_canary_shadow_classification.py

# host gate · retained SSH attacker-path escape-deny evidence is present
test-escape-deny-artifact:
    python3 tools/test_escape_deny_artifact.py

# host gate · retained real busybox-over-SSH evidence is present
test-ssh-busybox-artifact:
    python3 tools/test_ssh_busybox_artifact.py

# host gate · retained attacker CPython canary evidence is present
test-python-canary-artifact:
    python3 tools/test_python_canary_artifact.py

# host gate · focused single-operation reclaim evidence is retained
test-reap-resource-artifact:
    python3 tools/test_reap_resource_artifact.py

# host gate · T2 same-path TCP/IP SYN-ACK concordance (sotOs vs real Alpine 3.20) is retained
test-tcpfp-concordance-artifact:
    python3 tools/test_tcpfp_concordance_artifact.py

# host gate · T3 shell-recon divergence map (sotOs honey vs real Alpine 3.20) is retained
test-t3-recon-artifact:
    python3 tools/test_t3_recon_artifact.py

# host KAT · vendored OpenSSH sntrup761 KEM self-consistency (SSH HASSH arc · phase A)
test-sntrup761-unit:
    cc -O2 -DUSE_SNTRUP761X25519 -DSNTRUP_HOST_KAT -I src/net-synth/sntrup761 src/net-synth/sntrup761/sntrup761.c src/test/sntrup761_unit/sntrup761_unit.c -lcrypto -o /tmp/sntrup && /tmp/sntrup

# host unit · sotfs_blkdev bitmap allocator + LRU buffer cache (no seL4)
test-blkdev-unit:
    cc -I include src/test/blkdev_unit/blkdev_unit.c src/sotfs/blkdev.c -o /tmp/blkdev_unit && /tmp/blkdev_unit

# host unit · pure /usr union resolution + whiteout + getdents-merge (no seL4)
test-union-unit:
    cc -I include src/test/union_unit/union_unit.c src/lucas/backends_union.c -o /tmp/uu && /tmp/uu

# 1 · live-interop gate · openssl s_client -tls1_3 completes the hand-rolled
# TLS 1.3 handshake against the honeypot :443 (hostfwd :18443) + returns the
# nginx response_profile body, AND a -tls1_2 client falls back to mine2g.  Boots the
# full system headless; NO pkill (operator QEMU holds the sotfs.img write lock).
tls13-gate:
    bash tools/tls13-gate.sh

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
    rm -rf external/kernel external/seL4_libs external/util_libs \
        external/musllibc external/seL4_tools
    @echo "external/ wiped. Run 'just bootstrap' to repopulate."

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
