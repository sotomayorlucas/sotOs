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

# Run the boot image in QEMU.
run:
    @test -f {{BUILD_DIR}}/images/sotOs-image-x86_64-pc99 || \
        (echo "Build first with 'just build'"; exit 1)
    @test -f {{BUILD_DIR}}/images/sotfs.img || \
        (echo "sotfs.img missing · run 'just build' to generate it"; exit 1)
    qemu-system-x86_64 \
        -m 1024 -nographic -serial mon:stdio \
        -cpu Nehalem,+vme,+pdpe1gb,-xsave,-xsaveopt,-xsavec,-fsgsbase,-invpcid,enforce \
        -kernel {{BUILD_DIR}}/images/kernel-x86_64-pc99 \
        -initrd {{BUILD_DIR}}/images/sotOs-image-x86_64-pc99 \
        -drive file={{BUILD_DIR}}/images/sotfs.img,format=raw,if=none,id=sd0 \
        -device virtio-blk-pci,drive=sd0 \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56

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

# Nuke external/ too. Use with care.
nuke:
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
