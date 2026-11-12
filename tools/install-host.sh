#!/usr/bin/env bash
# sotOs · Fase 8 · instalador del HOST del plano de gestion (sothostd + plantillas + PKI + unidad de systemd de usuario).  Sin root: todo bajo el HOME del usuario.
#
#   tools/install-host.sh [--prefix DIR] [--state-dir DIR] [--images DIR] [--admin NOMBRE] [--no-build] [--no-systemd] [--enable] [--dry-run]
#   tools/install-host.sh --uninstall [--prefix DIR] [--state-dir DIR] [--purge]
#
# QUE HACE (en este orden, y se detiene en el primer error):
#   1. comprueba lo que hace falta (qemu-system-x86_64, qemu-img, openssl, python3 3.11+, cargo salvo --no-build, /dev/kvm) y dice COMO arreglar lo que falta;
#   2. compila el daemon (`cargo build --release --offline`, o sin --offline si no hay cache);
#   3. instala bajo PREFIX (por omision ~/.local/share/sotos-lab): bin/sothostd, bin/sothostd-pki, share/templates/*.toml, etc/lab.toml (el perfil de la instancia por defecto) e images/ (las imagenes del
#      invitado que dejo `just build`, o las de --images; sotfs.img se copia con reflink si el sistema de archivos lo admite);
#   4. crea la PKI en <estado>/auth (CA, certificado del servidor) y emite el certificado del ADMIN (por omision el usuario actual); el `.p12` y su contrasena se muestran UNA vez;
#   5. escribe la unidad `~/.config/systemd/user/sothostd.service` (y con --enable la habilita y la arranca).
# NO instala servicios de sistema, no abre puertos fuera de loopback y no toca la imagen dorada.  Es idempotente: volver a correrlo actualiza binario, plantillas y unidad y NO reemplaza la PKI ni el estado.
#
# LA UNIDAD usa KillMode=process: las VM son procesos hijos del daemon (en su propio grupo) y a proposito SOBREVIVEN a un reinicio del daemon (se readoptan).  Con el KillMode por omision (control-group),
# `systemctl --user restart sothostd` mataria a todas las VM.
set -euo pipefail

PREFIX="${HOME}/.local/share/sotos-lab"; STATE="${XDG_STATE_HOME:-$HOME/.local/state}/sothostd"; IMAGES=""; ADMIN="$(id -un | tr 'A-Z.' 'a-z-' | tr -cd 'a-z0-9._-' | cut -c1-32)"
BUILD=1; SYSTEMD=1; ENABLE=0; DRY=0; UNINSTALL=0; PURGE=0
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2;; --state-dir) STATE="$2"; shift 2;; --images) IMAGES="$2"; shift 2;; --admin) ADMIN="$2"; shift 2;;
        --no-build) BUILD=0; shift;; --no-systemd) SYSTEMD=0; shift;; --enable) ENABLE=1; shift;; --dry-run) DRY=1; shift;;
        --uninstall) UNINSTALL=1; shift;; --purge) PURGE=1; shift;;
        -h|--help) sed -n 2,22p "$0"; exit 0;;
        *) echo "argumento desconocido: $1 (ver --help)" >&2; exit 2;;
    esac
done
IMAGES="${IMAGES:-$REPO/build/images}"
run() { if [ $DRY -eq 1 ]; then echo "  [dry-run] $*"; else "$@"; fi; }
say() { echo "== $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

if ! [[ "$ADMIN" =~ ^[a-z0-9][a-z0-9._-]{0,31}$ ]] || [ "$ADMIN" = local ] || [ "$ADMIN" = unknown ]; then
    die "--admin '$ADMIN': [a-z0-9][a-z0-9._-]{0,31}, y no 'local' ni 'unknown' (son los actores del propio daemon en la auditoria)"
fi

if [ $UNINSTALL -eq 1 ]; then
    say "desinstalando (el estado, con la PKI, la auditoria y las instancias, SE CONSERVA salvo --purge)"
    if [ $SYSTEMD -eq 1 ] && command -v systemctl >/dev/null; then
        run systemctl --user disable --now sothostd.service 2>/dev/null || true
    fi
    run rm -f "$UNIT_DIR/sothostd.service"
    run rm -rf "$PREFIX/bin" "$PREFIX/share" "$PREFIX/etc"
    if [ $PURGE -eq 1 ]; then
        echo "  --purge: se BORRA $STATE (PKI, auditoria, overlays, snapshots, telemetria) y las imagenes de $PREFIX/images"
        run rm -rf "$STATE" "$PREFIX/images"
        rmdir "$PREFIX" 2>/dev/null || true
    fi
    say "listo"; exit 0
fi

# ── 1 · requisitos ──
say "requisitos"
falta=0
need() { command -v "$1" >/dev/null 2>&1 || { echo "  FALTA $1 · $2"; falta=1; }; }
need qemu-system-x86_64 "sudo apt install qemu-system-x86"
need qemu-img "sudo apt install qemu-utils"
need openssl "sudo apt install openssl"
need python3 "sudo apt install python3"
[ $BUILD -eq 1 ] && need cargo "https://rustup.rs (o usa --no-build con un binario ya compilado)"
if command -v python3 >/dev/null && ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then echo "  FALTA Python 3.11+ (tomllib) para leer el roster"; falta=1; fi
[ -r "$IMAGES/kernel-x86_64-pc99" ] && [ -r "$IMAGES/sotOs-root-image-x86_64-pc99" ] && [ -r "$IMAGES/sotfs.img" ] || { echo "  FALTAN las imagenes del invitado en $IMAGES (kernel-x86_64-pc99, sotOs-root-image-x86_64-pc99, sotfs.img): corre \`just build\` o pasa --images"; falta=1; }
if [ ! -w /dev/kvm ]; then echo "  AVISO /dev/kvm no es escribible por $(id -un): las VM no arrancaran (grupo kvm: sudo usermod -aG kvm $(id -un) y volver a entrar)"; fi
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo); av_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
fit=0; a=$av_mb; while [ "$a" -ge 5120 ]; do fit=$((fit + 1)); a=$((a - 2250)); done      # la guarda por omision: 4096 MiB del invitado + 1024 de margen; cada VM arrancada ocupa ~2250 reales
echo "  RAM del host: ${mem_mb} MiB, ${av_mb} MiB disponibles AHORA · cada VM pide 4096 MiB y ocupa ~2,2 GiB reales (medido): con la guarda por omision arrancan ~${fit} a la vez en este momento"
[ $falta -eq 0 ] || die "faltan requisitos (arriba)"

# ── 2 · compilar ──
BIN="$REPO/host/sothostd/target/release/sothostd"
if [ $BUILD -eq 1 ]; then
    say "compilando sothostd"
    if [ $DRY -eq 1 ]; then echo "  [dry-run] cargo build --release (en host/sothostd)"; else
        ( cd "$REPO/host/sothostd" && { cargo build --release --offline 2>&1 || cargo build --release 2>&1; } | tail -3 )
    fi
fi
[ $DRY -eq 1 ] || [ -x "$BIN" ] || die "no hay $BIN (compila con cargo o corre sin --no-build)"

# ── 3 · instalar ──
say "instalando en $PREFIX"
run install -d -m 0755 "$PREFIX/bin" "$PREFIX/share/templates" "$PREFIX/etc" "$PREFIX/images"
[ $DRY -eq 1 ] || install -m 0755 "$BIN" "$PREFIX/bin/sothostd"
run install -m 0755 "$REPO/tools/sothostd-pki.py" "$PREFIX/bin/sothostd-pki"
for t in "$REPO"/host/templates/*.toml; do
    # las plantillas del repositorio apuntan a ../../build/images; instaladas, las imagenes estan en <prefijo>/images (= ../../images respecto de share/templates)
    if [ $DRY -eq 1 ]; then echo "  [dry-run] plantilla $(basename "$t")"; else sed 's|\.\./\.\./build/images|../../images|g' "$t" > "$PREFIX/share/templates/$(basename "$t")"; chmod 0644 "$PREFIX/share/templates/$(basename "$t")"; fi
done
if [ $DRY -eq 1 ]; then echo "  [dry-run] etc/lab.toml (la instancia por defecto)"; else
    sed -e 's|\.\./\.\./build/images|../images|g' -e 's|templates = "../templates"|templates = "../share/templates"|' "$REPO/host/profiles/lab.toml" > "$PREFIX/etc/lab.toml"
    chmod 0644 "$PREFIX/etc/lab.toml"
fi
for f in kernel-x86_64-pc99 sotOs-root-image-x86_64-pc99 sotfs.img; do
    [ -e "$PREFIX/images/$f" ] && cmp -s "$IMAGES/$f" "$PREFIX/images/$f" && continue
    run cp --reflink=auto "$IMAGES/$f" "$PREFIX/images/$f"
done

# ── 4 · PKI ──
say "PKI en $STATE/auth"
run install -d -m 0700 "$STATE"
if [ -f "$STATE/auth/ca.crt" ]; then
    echo "  ya existe: no se toca (la CA, el certificado del servidor y el roster se conservan)"
else
    run python3 "$PREFIX/bin/sothostd-pki" init --dir "$STATE/auth"
    run python3 "$PREFIX/bin/sothostd-pki" issue --dir "$STATE/auth" --name "$ADMIN" --role admin
    echo "  >> el .p12 del admin y su contrasena se mostraron ARRIBA, una sola vez: importalo en el navegador y borra la clave privada del host."
    echo "  >> mueve $STATE/auth/ca/ca.key fuera de este host cuando termines de emitir certificados (\`sothostd-pki check\` te lo recuerda)."
fi

# ── 5 · systemd (usuario) ──
if [ $SYSTEMD -eq 1 ]; then
    say "unidad de systemd de usuario: $UNIT_DIR/sothostd.service"
    run install -d -m 0755 "$UNIT_DIR"
    UNIT="[Unit]
Description=sotOs lab management daemon (sothostd)
After=network.target

[Service]
Type=simple
ExecStart=$PREFIX/bin/sothostd serve --profile $PREFIX/etc/lab.toml --state-dir $STATE
# Las VM son procesos hijos del daemon, en su propio grupo, y deben SOBREVIVIR a un reinicio del daemon (se readoptan).  Con KillMode=control-group systemd las mataria.
KillMode=process
Restart=on-failure
RestartSec=3
# El daemon solo escucha en 127.0.0.1; esto endurece el resto
NoNewPrivileges=yes
PrivateTmp=no

[Install]
WantedBy=default.target
"
    if [ $DRY -eq 1 ]; then echo "$UNIT" | sed 's/^/  [dry-run] | /'; else printf '%s' "$UNIT" > "$UNIT_DIR/sothostd.service"; chmod 0644 "$UNIT_DIR/sothostd.service"; fi
    if [ $ENABLE -eq 1 ]; then
        run systemctl --user daemon-reload
        run systemctl --user enable --now sothostd.service
        echo "  para que arranque sin sesion abierta: loginctl enable-linger $(id -un)"
    else
        echo "  no se habilito (usa --enable, o: systemctl --user daemon-reload && systemctl --user enable --now sothostd)"
    fi
fi
say "listo · panel: https://127.0.0.1:8480/ (con el certificado de $ADMIN) · guia de operacion: docs/operations.md"
