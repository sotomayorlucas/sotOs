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
# de musllibc (libxml2 para tools, etc).
if [[ "$PKG" == dnf ]]; then
    DEPS=(
        git make cmake ninja-build
        # clang: sotkernel/tools/build_kernel.sh compila el kernel con el (-target x86_64-unknown-none-elf).
        clang
        # `just test`: test-udp-fixture corre el ELF bajo strace, test-sothostd es
        # un crate de Rust y test-sottrace-unit valida contra un JSON Schema.
        strace cargo python3-jsonschema python3-pyyaml nodejs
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
        # xxd: src/lucas/CMakeLists.txt embebe fixtures con `xxd -i`; sin el,
        # `just build` falla con codigo 127 en una instalacion limpia.
        xxd
    )
    pkg_installed() { rpm -q "$1" >/dev/null 2>&1; }
    pkg_install()   { sudo dnf install -y "$@"; }
else
    # Mismos deps con nombres Debian/Ubuntu. Extras que Fedora trae de base
    # pero Ubuntu (sobre todo WSL minimal) no: curl, patch, libxml2-utils (xmllint).
    DEPS=(
        git make cmake ninja-build
        # clang: sotkernel/tools/build_kernel.sh compila el kernel con el (-target x86_64-unknown-none-elf).
        clang
        # `just test`: test-udp-fixture corre el ELF bajo strace, test-sothostd es
        # un crate de Rust y test-sottrace-unit valida contra un JSON Schema.
        strace cargo python3-jsonschema python3-yaml nodejs
        gcc g++ binutils-dev
        python3 python3-pip python3-venv
        libxml2-dev libxml2-utils
        qemu-system-x86 xorriso syslinux
        findutils procps
        bison flex
        cpio
        util-linux
        curl patch
        # xxd: src/lucas/CMakeLists.txt embebe fixtures con `xxd -i`; sin el,
        # `just build` falla con codigo 127 en una instalacion limpia (Debian
        # no lo trae de base; en Fedora venia con vim).
        xxd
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

# --- 4. Clonar musl y lwIP, FIJADOS a los SHAs de deps.lock ---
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

for dep in musllibc lwip; do
    clone_pinned "$dep"
done

# lwIP's configuration (lwipopts.h) is src/lwip/include/lwipopts.h.

# --- 4b. BearSSL 0.6 · vendored TLS lib (sotNet γ-3-γ-2) ---
# Not a git repo upstream · fetched as the release tarball (sha256-pinned).
# The musl build glue is tracked at src/bearssl/CMakeLists.txt, which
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

# musl is built by cmake/musl.cmake straight from external/musllibc; the one change sotOs makes to it (the system-call hook) is
# sotkernel/rt/musl/syscall_arch.h, tracked in this repository.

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

# --- Crates de sothostd · `just test-sothostd` corre `cargo test --offline`, asi
# que las dependencias de Cargo.lock tienen que estar descargadas de antemano.
if command -v cargo >/dev/null 2>&1; then
    log "Descargando los crates fijados de host/sothostd (Cargo.lock)..."
    (cd "$SCRIPT_DIR/host/sothostd" && cargo fetch --locked) \
        || warn "cargo fetch falló (¿sin red?); 'just test-sothostd' va a fallar hasta que corra."
fi

log "Bootstrap completo."
log "Próximo paso: 'just configure && just build'  (python ya quedó fetcheado)."
