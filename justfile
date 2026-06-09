# sotOs · top-level commands
# Run `just` to list all recipes.

set shell := ["bash", "-uc"]

ROOT       := justfile_directory()
BUILD_DIR  := ROOT + "/build"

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
    cd {{BUILD_DIR}} && ../init-build.sh

# Build everything. Usage: just build [target]
build target="all":
    @test -d {{BUILD_DIR}} || just configure
    ninja -C {{BUILD_DIR}} {{target}}

# Boot interactively in QEMU · drops to sotshell after demo phase.
# Ctrl-A then C → QEMU monitor; type 'quit' there to exit.
# Or type 'quit' at the sotos> prompt for clean shutdown.
# Usage: just run [memory_mb]
run mem="2048":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    pkill -9 qemu-system-x86_64 2>/dev/null || true
    sleep 1
    qemu-system-x86_64 \
        -m {{mem}} -display none -serial mon:stdio \
        -enable-kvm -cpu host \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56

# Boot with a real QEMU window + virtio-gpu (and virtio-keyboard for later input).
# NO pkill — never kill the operator's QEMU.  Ctrl-A C → monitor, Ctrl-A X → exit.
run-interactive mem="2048":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    qemu-system-x86_64 \
        -m {{mem}} -display gtk -vga none -serial mon:stdio \
        -enable-kvm -cpu host \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
        -device virtio-gpu-pci \
        -device virtio-keyboard-pci \
        -device virtio-tablet-pci

# Boot with QEMU + software TPM 2.0 (swtpm).
# Install: apt install swtpm  |  pacman -S swtpm  |  dnf install swtpm
# Documentation: https://github.com/stefanberger/swtpm
#
# Boots interactively in QEMU with a tpm-tis device backed by a swtpm
# unix-socket emulator.  swtpm is started in the background and cleaned
# up on exit.  Foundation for TPM driver work (Unit T2).
# Usage: just run-tpm [memory_mb]
run-tpm mem="2048":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @command -v swtpm >/dev/null || \
        (echo "swtpm not installed."; \
         echo "Install: apt install swtpm  |  pacman -S swtpm  |  dnf install swtpm"; \
         echo "Docs:    https://github.com/stefanberger/swtpm"; exit 1)
    pkill -9 qemu-system-x86_64 2>/dev/null || true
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
        -enable-kvm -cpu host \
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
    pkill -9 qemu-system-x86_64 2>/dev/null || true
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
    pkill -9 qemu-system-x86_64 2>/dev/null || true
    sleep 1
    @echo "Booting {{timeout}}s · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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

run-honeypot timeout="150" log="/tmp/sottrace-honeypot.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    @echo "Booting {{timeout}}s · hostfwd tcp::18080-:80 · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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
    @echo "Booting {{timeout}}s · GTK3 over real wayland/wl_shm · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        > {{log}} 2>&1 || true
    @echo ""
    @echo "=== Quick summary ==="
    @LC_ALL=C grep -aE "\[gtkspike\] (gtk_init OK|display|window shown)|draw callback fired" {{log}} | head || echo "(no gtk markers)"
    @echo "320x240 GTK wl_shm commits: $(LC_ALL=C grep -acE '\[wl-compositor\] commit .*320x240' {{log}})"
    @echo "Full log: {{log}} ($(wc -l < {{log}}) lines)"

# Usage: just run-egress [timeout_s] [log_path]
run-egress timeout="90" log="/tmp/n1a.log":
    @test -f {{BUILD_DIR}}/images/sotOs-root-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    pkill -9 qemu-system-x86_64 2>/dev/null || true
    sleep 1
    @echo "Booting {{timeout}}s · log → {{log}}"
    timeout {{timeout}} qemu-system-x86_64 \
        -m 2048 -display none -serial stdio \
        -enable-kvm -cpu host \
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

# Run smoke test suite (L1-L11 milestones + PR 8 STRESS + WAL-UNIT).
# Budget bumped to ~300s for PR 8 · 10x simreboot stress.
smoke:
    @test -f scripts/smoke-l1-l8.sh || (echo "scripts/smoke-l1-l8.sh missing"; exit 1)
    pkill -9 qemu-system-x86_64 2>/dev/null || true
    sleep 1
    bash scripts/smoke-l1-l8.sh 2>&1 | tail -5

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

# ε1 · host unit test for the TLS 1.3 wire helpers (big-endian read/write).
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
    cc -I include src/test/sysroot_lnk_unit/sysroot_lnk_unit.c src/lucas/backends_sysroot.c -o /tmp/srlnk
    /tmp/srlnk

# ε1 · live-interop gate · openssl s_client -tls1_3 completes the hand-rolled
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
    cd {{BUILD_DIR}} && cmake -DKernelLucasTrace=ON -DKernelLucasFsTrace=ON ..
    ninja -C {{BUILD_DIR}} all
    @echo "Trace ON · 'just run' or 'just run-headless' to capture."

# Disable diagnostic traces (default · silent for STAR deception fidelity).
trace-off:
    @test -d {{BUILD_DIR}} || just configure
    cd {{BUILD_DIR}} && cmake -DKernelLucasTrace=OFF -DKernelLucasFsTrace=OFF ..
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
    rm -rf external/kernel external/seL4_libs external/util_libs \
        external/musllibc external/seL4_tools
    @echo "external/ wiped. Run 'just bootstrap' to repopulate."

# Show project status.
status:
    @echo "=== sotOs status ==="
    @test -d external/kernel && echo "✓ seL4 kernel cloned" || echo "✗ kernel missing"
    @test -d external/seL4_libs && echo "✓ seL4_libs present"  || echo "✗ seL4_libs missing"
    @test -d external/util_libs && echo "✓ util_libs present"  || echo "✗ util_libs missing"
    @test -d external/musllibc && echo "✓ musllibc present"   || echo "✗ musllibc missing"
    @test -d {{BUILD_DIR}}     && echo "✓ Build dir present"  || echo "✗ Build dir absent"
    @git status --short
