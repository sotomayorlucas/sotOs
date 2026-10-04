#!/usr/bin/env bash
# sotOs · Fase 8 · el instalador del host (tools/install-host.sh), SIN VM: instala en un prefijo temporal y comprueba que lo instalado FUNCIONA, no solo que los archivos estan.
#
#   1. `--dry-run` no toca el disco; 2. la instalacion deja la disposicion esperada, con permisos y rutas reinstaladas;
#   3. el daemon instalado ARRANCA con el perfil instalado y ve las cuatro plantillas (por mTLS, con el certificado que emitio el instalador);
#   4. es idempotente: reinstalar NO reemplaza la PKI ni el roster; 5. la unidad de systemd tiene KillMode=process y la verifica `systemd-analyze`;
#   6. la PROPIEDAD que importa de esa unidad, probada con systemd de verdad: con KillMode=process un reinicio del servicio NO mata a los hijos (las VM); con el modo por omision SI;
#   7. desinstalar conserva el estado; con --purge lo borra.
# Necesita python3, openssl, systemd de usuario (los pasos 5 y 6 se saltean sin el) y el daemon compilado (host/sothostd/target/release/sothostd).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
BIN=host/sothostd/target/release/sothostd
[ -x "$BIN" ] || ( cd host/sothostd && cargo build --release --offline 2>&1 | tail -1 ) || exit 2
for t in python3 openssl curl; do command -v "$t" >/dev/null || { echo "[install-gate] falta $t"; exit 2; }; done
W="$(mktemp -d "${HOME}/.cache/install-gate.XXXXXX")"; trap 'rm -rf "$W"' EXIT
fail=0
ok()  { echo "PASS · $1"; }
bad() { echo "FAIL · $1${2:+ · $2}"; fail=1; }
chk() { if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }

P="$W/prefix"; S="$W/state"; IMG="$W/img"; mkdir -p "$IMG"
for f in kernel-x86_64-pc99 sotOs-root-image-x86_64-pc99 sotfs.img; do head -c 1048576 /dev/zero > "$IMG/$f"; done
export XDG_CONFIG_HOME="$W/config"
INS="tools/install-host.sh --no-build --no-systemd --prefix $P --state-dir $S --images $IMG --admin tester"

# ── 1 · dry-run ──
out=$(bash tools/install-host.sh --no-build --prefix "$P" --state-dir "$S" --images "$IMG" --admin tester --dry-run 2>&1)
chk "1 · --dry-run no crea nada (ni el prefijo, ni el estado, ni la unidad)" '[ ! -e "$P" ] && [ ! -e "$S" ] && [ ! -e "$W/config" ]'
chk "1 · y cuenta lo que haria (instalar, PKI, unidad con KillMode=process)" 'echo "$out" | grep -q "dry-run" && echo "$out" | grep -q "KillMode=process"'

# ── 2 · instalar ──
out=$(bash $INS 2>&1); rc=$?
chk "2 · la instalacion termina bien" '[ $rc -eq 0 ]' "$out"
chk "2 · deja el daemon, la herramienta de PKI, el perfil y las cuatro plantillas" '[ -x "$P/bin/sothostd" ] && [ -x "$P/bin/sothostd-pki" ] && [ -f "$P/etc/lab.toml" ] && [ "$(ls $P/share/templates/*.toml | wc -l)" -eq 4 ]'
chk "2 · las plantillas y el perfil apuntan a las imagenes INSTALADAS (no a build/images del repositorio)" '! grep -rq "build/images" "$P/share" "$P/etc" && grep -q "../../images" "$P/share/templates/decoy-debian.toml" && grep -q "../images" "$P/etc/lab.toml" && grep -q "../share/templates" "$P/etc/lab.toml"'
chk "2 · el estado es privado (0700) y la clave del servidor 0600" '[ "$(stat -c %a "$S")" = 700 ] && [ "$(stat -c %a "$S/auth/server.key")" = 600 ] && [ "$(stat -c %a "$S/auth/roster.toml")" = 600 ]'
chk "2 · el roster tiene al admin pedido, con rol admin" 'grep -q "name = \"tester\"" "$S/auth/roster.toml" && grep -q "role = \"admin\"" "$S/auth/roster.toml"'
chk "2 · el .p12 del admin y su contrasena se mostraron (una vez)" 'echo "$out" | grep -q "contrasena del .p12"'
chk "2 · la imagen dorada instalada es la que se pidio" 'cmp -s "$IMG/sotfs.img" "$P/images/sotfs.img"'
out=$(bash tools/install-host.sh --no-build --no-systemd --prefix "$P" --state-dir "$S" --images "$IMG" --admin "../x" 2>&1); rc=$?
chk "2 · un nombre de admin invalido se rechaza antes de tocar nada" '[ $rc -ne 0 ]'
out=$(bash tools/install-host.sh --no-build --no-systemd --prefix "$P" --state-dir "$S" --images "$IMG" --admin local 2>&1); rc=$?
chk "2 · y los nombres que usa el propio daemon en la auditoria (local) tambien" '[ $rc -ne 0 ]'

# ── 3 · lo instalado FUNCIONA ──
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"$P/bin/sothostd" serve --profile "$P/etc/lab.toml" --state-dir "$S" --listen 127.0.0.1:$PORT > "$W/d.log" 2>&1 &
DP=$!
for i in $(seq 1 50); do curl -sk --max-time 1 "https://127.0.0.1:$PORT/" >/dev/null 2>&1 && break; sleep 0.2; kill -0 $DP 2>/dev/null || break; done
C="$S/auth/issued/tester"
tpl=$(curl -s --max-time 10 --cacert "$S/auth/ca.crt" --cert "$C/client.crt" --key "$C/client.key" "https://127.0.0.1:$PORT/api/v1/fleet/templates")
chk "3 · el daemon instalado arranca con el perfil instalado y contesta por mTLS" 'echo "$tpl" | grep -q "\"templates\""' "$(tail -3 "$W/d.log")"
chk "3 · ve las CUATRO plantillas, todas validas" '[ "$(echo "$tpl" | python3 -c "import json,sys; t=json.load(sys.stdin)[\"templates\"]; print(sum(1 for x in t if x[\"error\"] is None))")" = 4 ]' "$tpl"
chk "3 · la flota de arranque es la instancia por defecto, detenida" '[ "$(curl -s --max-time 10 --cacert "$S/auth/ca.crt" --cert "$C/client.crt" --key "$C/client.key" "https://127.0.0.1:$PORT/api/v1/fleet" | python3 -c "import json,sys; j=json.load(sys.stdin); print(len(j[\"instances\"]), j[\"instances\"][0][\"state\"])")" = "1 stopped" ]'
chk "3 · y la linea de QEMU usa las imagenes instaladas" '"$P/bin/sothostd" qemu-args --profile "$P/etc/lab.toml" --state-dir "$S" | grep -q "$P/images/kernel-x86_64-pc99"'
kill $DP 2>/dev/null; wait $DP 2>/dev/null

# ── 4 · idempotencia ──
h1=$(sha256sum "$S/auth/ca.crt" "$S/auth/roster.toml" | awk '{print $1}' | tr -d '\n'); echo "# local" >> "$P/share/templates/decoy-debian.toml"
out=$(bash $INS 2>&1); rc=$?
h2=$(sha256sum "$S/auth/ca.crt" "$S/auth/roster.toml" | awk '{print $1}' | tr -d '\n')
chk "4 · reinstalar NO reemplaza la CA ni el roster (y lo dice)" '[ $rc -eq 0 ] && [ "$h1" = "$h2" ] && echo "$out" | grep -q "ya existe: no se toca"' "$out"
chk "4 · pero SI actualiza las plantillas (se pierde la edicion local: las cura el repositorio)" '! grep -q "# local" "$P/share/templates/decoy-debian.toml"'

# ── 5 · la unidad ──
out=$(XDG_CONFIG_HOME="$W/config" bash tools/install-host.sh --no-build --prefix "$P" --state-dir "$S" --images "$IMG" --admin tester 2>&1)
U="$W/config/systemd/user/sothostd.service"
chk "5 · la unidad existe y usa KillMode=process (las VM sobreviven a un reinicio del daemon)" '[ -f "$U" ] && grep -q "^KillMode=process" "$U" && grep -q "ExecStart=$P/bin/sothostd serve --profile $P/etc/lab.toml --state-dir $S" "$U"'
if command -v systemd-analyze >/dev/null; then
    # `verify` tambien comenta las unidades AJENAS del sistema (p. ej. spice-vdagent): solo cuentan las lineas de la nuestra
    v=$(systemd-analyze --user verify "$U" 2>&1 | grep -F "sothostd" || true)
    chk "5 · systemd-analyze la verifica sin observaciones sobre ella" '[ -z "$v" ]' "$v"
else echo "SKIP · 5 · no hay systemd-analyze"; fi

# ── 6 · la propiedad de KillMode, con systemd de verdad ──
if command -v systemd-run >/dev/null && systemctl --user list-units --no-pager >/dev/null 2>&1; then
    for mode in process control-group; do
        U2="sotos-killmode-$mode-$$"
        systemd-run --user --quiet --collect --unit="$U2" -p KillMode=$mode bash -c "setsid sleep 600 & echo \$! > $W/child-$mode.pid; exec sleep 600" >/dev/null 2>&1
        for i in $(seq 1 25); do [ -s "$W/child-$mode.pid" ] && break; sleep 0.2; done
        CH=$(cat "$W/child-$mode.pid" 2>/dev/null)
        systemctl --user stop "$U2" >/dev/null 2>&1; sleep 0.5
        if [ "$mode" = process ]; then
            chk "6 · KillMode=process: parar el servicio NO mata al hijo (asi sobreviven las VM)" '[ -n "$CH" ] && kill -0 "$CH" 2>/dev/null'
            kill "$CH" 2>/dev/null
        else
            chk "6 · (control) con el modo por omision el hijo SI muere: por eso la unidad no lo usa" '[ -n "$CH" ] && ! kill -0 "$CH" 2>/dev/null'
        fi
    done
else echo "SKIP · 6 · no hay systemd de usuario operativo"; fi

# ── 7 · desinstalar ──
out=$(bash tools/install-host.sh --uninstall --no-systemd --prefix "$P" --state-dir "$S" 2>&1)
chk "7 · desinstalar quita binario, plantillas y perfil y CONSERVA el estado (PKI, auditoria)" '[ ! -e "$P/bin" ] && [ ! -e "$P/share" ] && [ ! -e "$P/etc" ] && [ -f "$S/auth/ca.crt" ] && [ -d "$P/images" ]'
out=$(bash tools/install-host.sh --uninstall --purge --no-systemd --prefix "$P" --state-dir "$S" 2>&1)
chk "7 · con --purge se borra tambien el estado y las imagenes copiadas" '[ ! -e "$S" ] && [ ! -e "$P/images" ]'

echo; [ $fail -eq 0 ] && echo "=== INSTALADOR: PASS ===" || echo "=== INSTALADOR: FAIL ==="
exit $fail
