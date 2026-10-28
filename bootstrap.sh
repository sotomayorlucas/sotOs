#!/usr/bin/env bash
# sotOs bootstrap · zero-to-buildable en Fedora o Ubuntu/Debian (incl. WSL2)
# Idempotente: corrible varias veces sin romper nada.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT_DIR="$SCRIPT_DIR/external"

log()  { printf '\033[1;34m[sotOs]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[err]\033[0m %s\n' "$*" >&2; exit 1; }

# Non-interactive mode · set SOTOS_ASSUME_YES=1 (or pass --yes) to install
# missing packages without prompting.  CI needs this: the package prompt below
# reads from stdin, which is why the workflow used to re-implement this script
# by hand instead of calling it.
ASSUME_YES="${SOTOS_ASSUME_YES:-0}"
for arg in "$@"; do
    case "$arg" in
        --yes|-y) ASSUME_YES=1 ;;
        *) die "argumento desconocido: $arg (uso: bootstrap.sh [--yes])" ;;
    esac
done

# --- 0. deps.lock · single source of truth for external revisions ----------
# bootstrap.sh and .github/workflows/smoke.yml both read this file, so the two
# cannot drift apart.  See deps.lock for the provenance note.
LOCKFILE="$SCRIPT_DIR/deps.lock"
[[ -f "$LOCKFILE" ]] || die "falta deps.lock · no se puede fijar ninguna dependencia."

# dep_field <kind> <name> <column>  → prints the field, dies if the record is absent.
dep_field() {
    local kind="$1" name="$2" col="$3" out
    out="$(awk -v k="$kind" -v n="$name" -v c="$col" \
        '$1 == k && $2 == n { print $c; found = 1; exit } END { exit !found }' \
        "$LOCKFILE")" \
        || die "deps.lock: no hay registro '$kind $name'"
    [[ -n "$out" ]] || die "deps.lock: registro '$kind $name' incompleto"
    printf '%s' "$out"
}
dep_url() { dep_field "$1" "$2" 3; }
dep_rev() { dep_field "$1" "$2" 4; }

# --- 1. Detectar distro / package manager ---
. /etc/os-release
case "${ID:-} ${ID_LIKE:-}" in
    *fedora*|*rhel*)   PKG=dnf ;;
    *ubuntu*|*debian*) PKG=apt ;;
    *) die "Distro no soportada (${ID:-?}): se esperaba Fedora o Ubuntu/Debian." ;;
esac
log "Distro: ${PRETTY_NAME:-$ID} · package manager: $PKG"

# --- 2. Dependencies ---
# Algunas son obligatorias para CMake/Ninja/QEMU; otras son para el build
# de musllibc y libsel4 (libxml2 para tools, etc).
if [[ "$PKG" == dnf ]]; then
    DEPS=(
        git make cmake ninja-build
        gcc gcc-c++ binutils-devel
        # Host C module tests use AddressSanitizer and UndefinedBehaviorSanitizer.
        libasan libubsan
        python3 python3-pip
        libxml2-devel
        qemu-system-x86 xorriso syslinux
        findutils which procps-ng
        # Para parsers y elfloader
        bison flex
        # Para extraer ISOs y firmar
        cpio
        # Packers de sotfs.img (stdlib zip + tarball python-build-standalone)
        # unzip: build-python-stdlib-zip.sh unpacks the stdlib wheel cache with it.
        zip unzip zstd
        # KAT host del sntrup761 vendorizado (just test-sntrup761-unit · -lcrypto)
        openssl-devel
        # sshpass: tools/ssh-auth-gate.sh lo usa para la auth por password.
        # Sin el, ese gate terminaba en `|| true` y reportaba "curve25519-sha256
        # not negotiated" -- acusando al KEX del producto por una herramienta
        # ausente en el host. Ahora el gate hace preflight, pero la cura de fondo
        # es que este.
        sshpass
        # Útiles
        util-linux
    )
    pkg_installed() { rpm -q "$1" >/dev/null 2>&1; }
    pkg_install()   { sudo dnf install -y "$@"; }
else
    # Mismos deps con nombres Debian/Ubuntu. Extras que Fedora trae de base
    # pero Ubuntu (sobre todo WSL minimal) no: curl, patch, libxml2-utils (xmllint).
    DEPS=(
        git make cmake ninja-build
        gcc g++ binutils-dev
        python3 python3-pip python3-venv
        libxml2-dev libxml2-utils
        qemu-system-x86 xorriso syslinux
        findutils procps
        bison flex
        cpio
        util-linux
        curl patch
        # Packers de sotfs.img (stdlib zip + tarball python-build-standalone)
        # unzip: build-python-stdlib-zip.sh unpacks the stdlib wheel cache with it.
        zip unzip zstd
        # KAT host del sntrup761 vendorizado (just test-sntrup761-unit · -lcrypto)
        libssl-dev
        # sshpass: tools/ssh-auth-gate.sh lo usa para la auth por password.
        # Sin el, ese gate terminaba en `|| true` y reportaba "curve25519-sha256
        # not negotiated" -- acusando al KEX del producto por una herramienta
        # ausente en el host. Ahora el gate hace preflight, pero la cura de fondo
        # es que este.
        sshpass
    )
    pkg_installed() { dpkg -s "$1" >/dev/null 2>&1; }
    pkg_install()   { sudo apt-get update && sudo apt-get install -y "$@"; }
fi

log "Verificando dependencies del sistema..."
MISSING=()
for pkg in "${DEPS[@]}"; do
    pkg_installed "$pkg" || MISSING+=("$pkg")
done

if [[ ${#MISSING[@]} -gt 0 ]]; then
    warn "Faltan paquetes: ${MISSING[*]}"
    if [[ "$ASSUME_YES" == 1 ]]; then
        log "--yes · instalando sin preguntar"
    else
        read -rp "¿Instalar con sudo $PKG? [y/N] " ans
        [[ "$ans" =~ ^[Yy]$ ]] || die "Instalá manualmente y volvé."
    fi
    pkg_install "${MISSING[@]}"
fi

# --- 3. Carpeta external/ ---
mkdir -p "$EXT_DIR"

# --- 4. Clonar los repos seL4, FIJADOS a los SHAs de deps.lock ---
#
# The old clone_if_missing() took only (url, path) and ran `git clone --depth 1`
# with no ref, so it tracked whatever the default branch pointed at that day and
# left no record of what it got.  clone_pinned() checks out an exact commit and
# MOVES an existing clone that sits on the wrong one, so a lock bump propagates
# to developers who already have external/ populated.
clone_pinned() {
    local name="$1" path="$EXT_DIR/$1" url rev have
    url="$(dep_url git "$name")"
    rev="$(dep_rev git "$name")"

    if [[ -d "$path/.git" ]]; then
        have="$(git -C "$path" rev-parse HEAD 2>/dev/null || echo unknown)"
        if [[ "$have" == "$rev" ]]; then
            log "$name ya en ${rev:0:12}, omitiendo."
            return 0
        fi
        warn "$name está en ${have:0:12}, deps.lock pide ${rev:0:12} · moviendo"
        git -C "$path" fetch -q --depth 1 origin "$rev" 2>/dev/null \
            || git -C "$path" fetch -q origin \
            || die "$name: no se pudo traer $rev"
        git -C "$path" checkout -q --detach "$rev" \
            || die "$name: no se pudo checkoutear $rev"
        log "$name → ${rev:0:12}"
        return 0
    fi

    log "Clonando $name @ ${rev:0:12}..."
    mkdir -p "$path"
    git -C "$path" init -q
    git -C "$path" remote add origin "$url"
    # Fetch the exact object.  GitHub allows fetch-by-SHA; if a mirror does not,
    # fall back to a full fetch rather than silently taking the branch tip.
    if ! git -C "$path" fetch -q --depth 1 origin "$rev" 2>/dev/null; then
        warn "$name: fetch por SHA no soportado por el remoto · fetch completo"
        git -C "$path" fetch -q origin || die "$name: fetch falló"
    fi
    git -C "$path" checkout -q --detach "$rev" \
        || die "$name: no se pudo checkoutear $rev"
}

for dep in kernel seL4_libs util_libs musllibc seL4_tools sel4runtime lwip; do
    clone_pinned "$dep"
done

# sotOs lwIP config · external/ is gitignored (cloned above), so drop our
# tracked lwipopts.h into the cloned liblwip include dir (liblwip's CMake puts
# that dir on the lwip target's include path).  Source of truth: src/sotnet/lwip.
[[ -d "$EXT_DIR/util_libs/liblwip/include" ]] \
    || die "liblwip/include ausente tras clonar util_libs · layout inesperado."
cp "$SCRIPT_DIR/src/sotnet/lwip/lwipopts.h" \
   "$EXT_DIR/util_libs/liblwip/include/lwipopts.h" \
    || die "no se pudo instalar lwipopts.h"
log "lwIP egress config installed (lwipopts.h → liblwip/include)"
# liblwip glue references a config target `liblwip_config`, but seL4's
# add_config_library(lwip) creates `lwip_Config` → fix the name so a
# direct link of the `lwip` target resolves (else ld: -lliblwip_config).
#
# Fail-closed.  This used to be `2>/dev/null || true` behind an `if -d` guard,
# so an upstream rename, a moved file or a changed line silently produced a
# tree that configures and then fails at link with an error naming a library
# nobody searches for.
LWIP_CM="$EXT_DIR/util_libs/liblwip/CMakeLists.txt"
[[ -f "$LWIP_CM" ]] || die "falta $LWIP_CM"
if grep -q 'target_link_libraries(lwip muslc lwip_Config)' "$LWIP_CM"; then
    log "liblwip config-target ya corregido, omitiendo."
elif grep -q 'target_link_libraries(lwip muslc liblwip_config)' "$LWIP_CM"; then
    sed -i 's/target_link_libraries(lwip muslc liblwip_config)/target_link_libraries(lwip muslc lwip_Config)/' \
        "$LWIP_CM" || die "sed sobre liblwip/CMakeLists.txt falló"
    grep -q 'target_link_libraries(lwip muslc lwip_Config)' "$LWIP_CM" \
        || die "el fix de liblwip_config no quedó aplicado"
    log "liblwip config-target corregido (liblwip_config → lwip_Config)"
else
    die "liblwip/CMakeLists.txt no matchea ninguna forma conocida de target_link_libraries(lwip …) · upstream cambió, revisá el pin de util_libs en deps.lock"
fi

# --- 4b. BearSSL 0.6 · vendored TLS lib (sotNet γ-3-γ-2) ---
# Not a git repo upstream · fetched as the release tarball (sha256-pinned).
# The seL4/musl build glue is tracked at src/bearssl/CMakeLists.txt, which
# globs external/bearssl/src — so only the upstream source is fetched here.
BEARSSL_VER="0.6"
BEARSSL_URL="$(dep_url sha256 bearssl)"
BEARSSL_SHA="$(dep_rev sha256 bearssl)"
if [[ -f "$EXT_DIR/bearssl/inc/bearssl.h" ]]; then
    log "BearSSL ya presente, omitiendo."
else
    log "Fetching BearSSL $BEARSSL_VER..."
    tmp="$(mktemp -d)"
    curl -sSL -o "$tmp/bearssl.tgz" "$BEARSSL_URL"
    echo "$BEARSSL_SHA  $tmp/bearssl.tgz" | sha256sum -c - \
        || die "BearSSL tarball sha256 mismatch (supply-chain)."
    tar xzf "$tmp/bearssl.tgz" -C "$tmp"
    mkdir -p "$EXT_DIR/bearssl"
    cp -r "$tmp/bearssl-$BEARSSL_VER"/{src,inc,tools,T0,mk,conf,Makefile,LICENSE.txt} \
          "$EXT_DIR/bearssl/"
    rm -rf "$tmp"

    # sotOs customizations on top of pristine BearSSL 0.6 (arc-gamma byte-exact
    # JA3S: native ServerHello ec_point_formats/session_ticket/EMS extensions +
    # real RFC 7627 EMS key derivation). Tracked under patches/bearssl/, mirroring
    # patches/kernel/. The patch includes the regenerated ssl_hs_server.c, so the
    # T0 compiler is NOT needed here (only when re-editing the .t0; see
    # tools/bearssl-regen-t0.sh). --forward = idempotent (skips already-applied).
    for p in "$SCRIPT_DIR"/patches/bearssl/*.patch; do
        [ -e "$p" ] || continue
        log "Applying BearSSL patch $(basename "$p")..."
        ( cd "$EXT_DIR/bearssl" && patch -p1 --forward --silent < "$p" ) \
            || die "BearSSL patch $(basename "$p") failed to apply."
    done
fi

# sotOs kernel customizations (ADR-005 RSP-save, ADR-006 Linux-ABI syscall route,
# 0003 = NX/W^X · ver docs/gvisor-oracle-findings.md, 0005 = FPU en CopyRegisters,
# 0006 = TCB_SetTLSBase rechaza una base no canonica,
# 0007 = un hilo linuxABI nunca llega a las syscalls de depuracion,
# 0008 = sin SKIM, una Intel que no dice RDCL_NO no arranca).
# Tracked under patches/kernel/ (external/kernel is gitignored).
#
# FAIL-CLOSED.  This loop used to end in `|| true`.  ADR-006 fails loudly if it
# does not land (seL4_TCBFlag_linuxABI is referenced from three sotOs sources,
# so the build breaks), but ADR-005 defines only x64KS_user_rsp_save, a symbol
# no sotOs source names — with `|| true` a rejected 0001 produced a build that
# SUCCEEDED and booted a kernel that never restores the user RSP on a syscall
# trap.  That is the single worst failure mode in this script: a silently
# wrong kernel under a green build.
#
# --forward keeps it idempotent (an already-applied patch is skipped, and
# `patch` exits non-zero for that case, which --dry-run below distinguishes).
# Idempotency is decided by a MARKER SYMBOL, not by `patch -R --dry-run`.
# Reverse-dry-run looks like the obvious "is it already applied?" test and it is
# wrong: `patch` applies hunks with an offset when upstream context has shifted,
# and afterwards the pristine patch no longer reverses cleanly either — so a
# fully-applied patch reports "neither applies nor is applied" and a fail-closed
# script kills a perfectly good tree on its second run.  Observed exactly that
# with 0002 on seL4 @1326364b.  The marker is also what the post-condition needs
# anyway, so this collapses two checks into one.
apply_kernel_patch() {
    local p="$1" file="$2" sym="$3" base; base="$(basename "$p")"
    if grep -q "$sym" "$EXT_DIR/kernel/$file" 2>/dev/null; then
        log "kernel patch $base ya aplicado ($sym presente), omitiendo."
        return 0
    fi
    ( cd "$EXT_DIR/kernel" && patch -p1 --forward --silent < "$p" ) \
        || die "kernel patch $base falló al aplicar · el pin de kernel en deps.lock quedó desalineado con patches/kernel/."
    grep -q "$sym" "$EXT_DIR/kernel/$file" \
        || die "kernel patch $base aplicó pero $sym no quedó en $file."
    log "kernel patch $base aplicado ($sym verificado en $file)."
}
for p in "$SCRIPT_DIR"/patches/kernel/*.patch; do
    [ -e "$p" ] || continue
    case "$(basename "$p")" in
        0001-*) apply_kernel_patch "$p" "src/arch/x86/64/traps.S" \
                                   "x64KS_user_rsp_save" ;;      # ADR-005
        0002-*) apply_kernel_patch "$p" "libsel4/include/sel4/constants.h" \
                                   "seL4_TCBFlag_linuxABI" ;;    # ADR-006
        0003-*) apply_kernel_patch "$p" "libsel4/arch_include/x86/sel4/arch/types.h" \
                                   "seL4_X86_ExecuteNever" ;;    # 0003 · NX/W^X
        0004-*) apply_kernel_patch "$p" "libsel4/include/sel4/constants.h" \
                                   "seL4_TCBFlag_compat32" ;;    # 0004 · compat32 (daVE Hito 7)
        0005-*) apply_kernel_patch "$p" "libsel4/arch_include/x86/sel4/arch/constants.h" \
                                   "seL4_X86_CopyFPU" ;;         # 0005 · FPU en CopyRegisters (fork/execve/señales)
        0006-*) apply_kernel_patch "$p" "src/object/tcb.c" \
                                   "sotOs 0006" ;;               # 0006 · TCB_SetTLSBase sanea la base (FS no canonica = #GP del kernel)
        0007-*) apply_kernel_patch "$p" "src/arch/x86/c_traps.c" \
                                   "sotOs 0007" ;;               # 0007 · un hilo linuxABI nunca llega a las syscalls de depuracion (rdx = 3er argumento)
        0008-*) apply_kernel_patch "$p" "src/arch/x86/kernel/boot_sys.c" \
                                   "sotOs 0008" ;;               # 0008 · H8 · Meltdown: sin SKIM, fail-closed y lo dice en cada arranque
        # A new kernel patch with no marker registered here is a hard error,
        # not a silent skip: ADR-005 taught us that a kernel patch with no
        # build-time consumer can vanish without anything noticing.
        *) die "patches/kernel/$(basename "$p") no tiene marcador registrado en bootstrap.sh · agregá uno antes de shipearlo." ;;
    esac
done
log "ADR-005 + ADR-006 + 0003 (NX/W^X) + 0004 (compat32) + 0005 (FPU en CopyRegisters) + 0006 (SetTLSBase saneado) + 0007 (linuxABI sin selectores de depuracion) + 0008 (Meltdown fail-closed) verificados en el árbol del kernel."

# sotOs seL4_libs customization · make the top of the userspace vspace
# available to guests (prerequisite for the Wine preloader's low reservations).
#
# This patch was tracked but NEVER applied by anything: its paths are
# a/external/seL4_libs/... so it needs -p1 from the REPO ROOT, not from inside
# external/seL4_libs like the kernel patches.  Grepping the tree for
# "userspace-top-available" returned hits only in the patch file itself.
# Marker-driven for the same reason as the kernel patches above.
SEL4LIBS_VSPACE="$EXT_DIR/seL4_libs/libsel4utils/src/vspace/bootstrap.c"
for p in "$SCRIPT_DIR"/patches/seL4_libs/*.patch; do
    [ -e "$p" ] || continue
    base="$(basename "$p")"
    if grep -q 'Wine M1 (Phase 5j)' "$SEL4LIBS_VSPACE" 2>/dev/null; then
        log "seL4_libs patch $base ya aplicado, omitiendo."
        continue
    fi
    ( cd "$SCRIPT_DIR" && patch -p1 --forward --silent < "$p" ) \
        || die "seL4_libs patch $base falló al aplicar · revisá el pin de seL4_libs en deps.lock."
    grep -q 'Wine M1 (Phase 5j)' "$SEL4LIBS_VSPACE" \
        || die "seL4_libs patch $base aplicó pero el marcador no quedó en $SEL4LIBS_VSPACE."
    log "seL4_libs patch $base aplicado."
done

# --- 5. Python dependencies para el build de seL4 ---
# `future` no está empaquetado en Fedora 44 como rpm; sel4-deps lo trae
# como transitive dep. Si pip mete un PEP 668 break, usamos --break-system-packages
# explícito porque estamos en --user y no en system site-packages.
log "Verificando Python deps de seL4..."
pip3 install --user --upgrade --break-system-packages \
    future \
    sel4-deps \
    camkes-deps \
    || pip3 install --user --upgrade future sel4-deps camkes-deps \
    || warn "Algunos pip packages fallaron; el build puede igualmente funcionar."

# --- 6. Sanity ---
test -f "$EXT_DIR/kernel/CMakeLists.txt" || die "kernel clone parece roto."
test -f "$EXT_DIR/seL4_libs/CMakeLists.txt" || die "seL4_libs clone parece roto."

# --- 7. Canonical seL4 layout via symlinks ---
# The seL4 cmake-tool expects kernel/, tools/cmake-tool/, projects/<lib>/
# and projects/<app>/ as path-literal subdirs of the source root. We keep
# the upstream clones isolated in external/ and surface them under the
# canonical names via relative symlinks. Idempotent.
log "Materializando layout canónico de seL4 (symlinks)..."
cd "$SCRIPT_DIR"
mkdir -p tools projects
ln -snf external/kernel                           kernel
ln -snf external/seL4_tools/cmake-tool/init-build.sh init-build.sh
ln -snf ../external/seL4_tools/cmake-tool         tools/cmake-tool
ln -snf ../external/util_libs                     projects/util_libs
ln -snf ../external/seL4_libs                     projects/seL4_libs
ln -snf ../external/sel4runtime                   projects/sel4runtime
ln -snf ../src                                    projects/sotOs

# projects/musllibc must be a REAL directory, not a symlink like its siblings.
#
# seL4's musllibc build glue runs `cp -a ${MUSLLIBC_PATH} src/`, and `cp -a`
# implies -d (preserve links).  With MUSLLIBC_PATH pointing at a symlink, cp
# tries to RECREATE the symlink under the name `src/` and dies with
#
#     cp: cannot create symbolic link 'src/': No such file or directory
#
# so `just build` cannot get past target 4 of 791 on any tree where musllibc is
# not already populated in .sel4_cache/ — i.e. on every clean checkout.  A tree
# that has built before hides this completely, because the cache short-circuits
# the musllibc build entirely.  Every other projects/* entry is consumed as a
# CMake subdirectory and is fine as a symlink; only this one is copied.
#
# 15 MB, re-copied only when the pin moves.
musl_rev="$(git -C "$EXT_DIR/musllibc" rev-parse HEAD)"
if [[ -L projects/musllibc || ! -f projects/.musllibc.rev ]] ||
   [[ "$(cat projects/.musllibc.rev 2>/dev/null)" != "$musl_rev" ]]; then
    rm -rf projects/musllibc
    cp -a "$EXT_DIR/musllibc" projects/musllibc \
        || die "no se pudo materializar projects/musllibc"
    # Drop .git as well.  The same glue then runs `rm -f src/.git`, which
    # assumes .git is a FILE — true under Google's `repo` tool (where it is a
    # pointer into .repo/) and false for an ordinary clone, where it is a
    # directory and `rm -f` fails with "Is a directory".  The musllibc build
    # needs the source, not the history.
    rm -rf projects/musllibc/.git
    printf '%s' "$musl_rev" > projects/.musllibc.rev
    log "projects/musllibc materializado como directorio real (${musl_rev:0:12})"
else
    log "projects/musllibc ya materializado en ${musl_rev:0:12}, omitiendo."
fi

# --- 8. Static CPython 3.12 para el binstore ---
# El runtime intercepta `python` y spawnea python3.12-static desde el binstore
# embebido en sotfs.img. Sin este fetch el build omite python silenciosamente y
# la shell responde "[python] (canary) python3.12-static not found". Idempotente
# (~24 MB; se salta si ya está presente). Necesita red — igual que los clones.
# --- 8b. Identidad TLS por instalacion ---
# Sin esto el build cae al fixture commiteado: misma clave publica y mismo
# CN=sotos-phantom en cada clon, o sea un identificador global unico servido
# por un sistema cuyo valor entero es no llamar la atencion.
log "Generando identidad TLS por instalacion..."
bash "$SCRIPT_DIR/scripts/gen-tls-identity.sh" \
    || warn "gen-tls-identity fallo; el build usara el fixture commiteado (clave compartida)."

log "Fetcheando static CPython 3.12 para el binstore..."
# rc 3 = tarball digest mismatch → fatal (supply chain).  Any other non-zero is
# tolerated so a developer without network can still bootstrap the rest; the
# build then simply ships without python.
set +e
bash "$SCRIPT_DIR/scripts/fetch-python.sh"
fetch_rc=$?
set -e
if [[ $fetch_rc -eq 3 ]]; then
    die "fetch-python: el tarball no matchea deps.lock · abortando (supply-chain)."
elif [[ $fetch_rc -ne 0 ]]; then
    warn "fetch-python falló (rc=$fetch_rc · ¿sin red?); corré 'just fetch-python' antes de 'just build' o python no andará."
fi

log "Bootstrap completo."
log "Próximo paso: 'just configure && just build'  (python ya quedó fetcheado)."
