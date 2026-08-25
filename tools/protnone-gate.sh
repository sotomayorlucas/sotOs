#!/usr/bin/env bash
# sotOs · ¿mmap(PROT_NONE) y mprotect(PROT_NONE) significan lo mismo?
#
# EL DELATOR.  Las dos rutas computaban derechos distintos para la misma
# petición del invitado:
#
#   mmap(PROT_NONE)      -> seL4_CanRead   · la página quedaba LEGIBLE
#   mprotect(prot=0)     -> seL4_NoRights  · el kernel la vuelve VMKernelOnly,
#                                            o sea inaccesible de verdad
#
# La justificación escrita en el árbol era "seL4 fuerza al menos CanRead". Es
# falsa: maskVMRights(VMReadWrite, NoRights) cae a VMKernelOnly
# (external/kernel/src/arch/x86/kernel/vspace.c:673-690) y
# SuperUserFromVMRights(VMKernelOnly) = 0, o sea el PTE queda sin bit de
# usuario. Es PROT_NONE en hardware.
#
# Un invitado mide la divergencia sin privilegio: pide PROT_NONE por las dos
# vías y lee. En Linux las dos lo matan. Acá una lo mataba y la otra le
# devolvía un byte.
#
# QUÉ AFIRMA
#   SIMETRÍA · las dos sondas terminan IGUAL. Es la aserción, y no depende de
#              qué código de salida elija sotOs para un fault: sólo pide que la
#              respuesta a la misma pregunta sea la misma.
#   MUERTE   · las dos mueren, en vez de las dos sobrevivir. Sin esto,
#              "arreglar" la divergencia aflojando mprotect también pasaría.
#   REFERENCIA · las mismas dos sondas corren en el Linux anfitrión y se mide
#              qué hace. La respuesta esperada se MIDE, no se escribe a mano.
#
# POR QUÉ NO HAY FIXTURE NUEVO: sotOs no entrega SIGSEGV a un handler del
# invitado (el fault loop suspende el sotbox), así que una sonda que lee la
# página MUERE y no puede reportar nada. Hacen falta dos procesos separados, y
# python3 ya está en la imagen — un binario estático nuevo pediría un
# toolchain musl que este entorno de build no tiene.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT="${PORT:-18078}"
OUT="${OUT:-$HOME/sotOs-gate-logs/protnone}"
SLOG="$OUT/serial.log"
ALOG="$OUT/session.log"
PASSWD="${PASSWD:-hunter2}"

# --- las dos sondas, idénticas salvo por CÓMO se pide PROT_NONE -------------
# Compartidas entre la referencia del anfitrión y la corrida en el invitado, a
# propósito: si el texto divergiera, la referencia dejaría de ser referencia.
read -r -d '' PROBE_COMMON <<'PYEOF'
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.restype = ctypes.c_int
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
NONE, READ, WRITE = 0, 1, 2
PRIVATE, ANON = 0x02, 0x20
# El marcador se ARMA en tiempo de ejecucion, y no es cosmetica.
#
# El codigo de la sonda viaja por el pty linea por linea y el pty lo ECHOA, asi
# que un marcador literal en el fuente aparece en el transcripto aunque la sonda
# no haya impreso nada. Eso ya paso: el chequeo de ctypes buscaba "CTYPES_OK",
# el comando que lo buscaba contenia esa cadena, y el grep se satisfizo con su
# propio eco -- entre CT_BEGIN y CT_END no habia una sola linea de salida.
TAG = 'PROT' + 'NONE'
PYEOF

PROBE_A="$PROBE_COMMON
p = libc.mmap(None, 4096, NONE, PRIVATE|ANON, -1, 0)
if not p: print(TAG + '_A_MMAPFAIL'); sys.exit(3)
print(TAG + '_A_MAPPED', flush=True)
v = ctypes.cast(p, ctypes.POINTER(ctypes.c_ubyte))[0]
print(TAG + '_A_READ_OK=%d' % v, flush=True)"

PROBE_B="$PROBE_COMMON
p = libc.mmap(None, 4096, READ|WRITE, PRIVATE|ANON, -1, 0)
if not p: print(TAG + '_B_MMAPFAIL'); sys.exit(3)
if libc.mprotect(ctypes.c_void_p(p), 4096, NONE) != 0:
    print(TAG + '_B_MPROTECTFAIL'); sys.exit(3)
print(TAG + '_B_MAPPED', flush=True)
v = ctypes.cast(p, ctypes.POINTER(ctypes.c_ubyte))[0]
print(TAG + '_B_READ_OK=%d' % v, flush=True)"

# --- 0 · REFERENCIA EN EL ANFITRIÓN ----------------------------------------
# Sin esto el gate afirmaría contra una expectativa escrita de memoria. Se mide.
command -v python3 >/dev/null 2>&1 || { echo "[protnone] INCONCLUSIVE · no hay python3 en el anfitrión para la referencia"; exit 2; }
python3 -c "import ctypes" 2>/dev/null || { echo "[protnone] INCONCLUSIVE · el python3 del anfitrión no tiene ctypes"; exit 2; }
python3 -c "$PROBE_A" >/dev/null 2>&1; HA=$?
python3 -c "$PROBE_B" >/dev/null 2>&1; HB=$?
echo "[protnone] referencia Linux · A(mmap)=$HA  B(mprotect)=$HB"
if [ "$HA" -eq 0 ] || [ "$HB" -eq 0 ]; then
  echo "[protnone] INCONCLUSIVE · en el anfitrión una de las sondas SOBREVIVIÓ a"
  echo "           una lectura de PROT_NONE. La sonda no mide lo que dice medir."
  exit 2
fi
[ "$HA" -eq "$HB" ] || {
  echo "[protnone] INCONCLUSIVE · en el anfitrión las dos sondas terminan distinto"
  echo "           ($HA vs $HB) · no hay simetría que exigirle a sotOs."; exit 2; }
echo "[protnone] referencia OK · en Linux las dos mueren igual (rc=$HA)"

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[protnone] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[protnone] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[protnone] images built from ${short:-?} (dirty=${dirty:-?})"
fi
if test -w /dev/kvm 2>/dev/null; then QEMU_ACCEL=(-enable-kvm -cpu host)
else QEMU_ACCEL=(-accel tcg -cpu max); fi

echo "[protnone] booting..."
timeout 300 qemu-system-x86_64 -m 4096 -display none -serial stdio "${QEMU_ACCEL[@]}" \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT

for i in $(seq 1 120); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[protnone] FAIL · :22 never LISTENed"; exit 1; }
sleep 3

ASK=/tmp/sotos-protnone-ask.sh
printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"
send(){ printf '%s\n' "$1"; sleep "${2:-2}"; }

session(){
    sleep 3
    send 'true' 2                       # warm-up sacrificial · el primer comando se pierde
    send 'echo PN_START' 1
    # ¿Existe la herramienta con la que voy a medir? Si no, el gate no puede
    # afirmar nada, y eso es distinto de "no hay defecto". El token se CONSTRUYE
    # en el invitado por la razón explicada arriba.
    send 'echo CT_BEGIN; python3 -c "import ctypes; print(\"CTY\"+\"PES_OK\")" 2>&1 | tail -3; echo CT_END' 10
    send 'echo TOOLS_BEGIN; python3 -V 2>&1; echo TOOLS_END' 6
    # Las sondas se escriben LÍNEA POR LÍNEA. La primera versión mandaba ~700
    # caracteres de base64 en un solo comando y al invitado le llegaba un archivo
    # VACÍO: python salía 0 sin imprimir nada, que es exactamente lo que hace con
    # un script vacío, y el gate leyó A_RC=0 sin un solo marcador. Líneas cortas,
    # sin codificar, sin depender de que el invitado tenga base64.
    local ln
    send 'echo A_BEGIN; rm -f /tmp/pa.py' 1
    while IFS= read -r ln; do send "printf '%s\\n' ${ln@Q} >> /tmp/pa.py" 1; done <<< "$PROBE_A"
    send 'python3 /tmp/pa.py; echo "A_RC=$?"; echo A_END' 12
    send 'echo B_BEGIN; rm -f /tmp/pb.py' 1
    while IFS= read -r ln; do send "printf '%s\\n' ${ln@Q} >> /tmp/pb.py" 1; done <<< "$PROBE_B"
    send 'python3 /tmp/pb.py; echo "B_RC=$?"; echo B_END' 12
    send 'echo PN_END' 1
    send 'exit' 3
}
echo "[protnone] sesión..."
session | timeout 240 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
    ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
    root@127.0.0.1 >"$ALOG" 2>&1 || true

clean(){ LC_ALL=C sed 's/\r//g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$ALOG"; }

[ "$(clean | grep -ac 'PN_END')" -ge 1 ] || {
  echo "INCONCLUSIVE · la sonda no llegó al final"
  clean | tail -25 | sed 's/^/    /'; exit 2; }

clean | grep -qa '^CTYPES_OK$' || {
  echo "INCONCLUSIVE · el python3 del invitado no tiene ctypes · esta sonda no"
  echo "               puede pedir mmap(PROT_NONE) y por lo tanto no mide nada."
  echo "               Camino alternativo: fixture estático (necesita musl-cross)."
  clean | sed -n '/CT_BEGIN/,/CT_END/p' | sed 's/^/    /'; exit 2; }

# Todo anclado a principio de línea: la salida de la sonda ocupa su propia
# línea, el eco del comando que la produce nunca empieza con el marcador.
AR=$(clean | sed -n 's/^A_RC=\([0-9]*\)$/\1/p' | head -1)
BR=$(clean | sed -n 's/^B_RC=\([0-9]*\)$/\1/p' | head -1)
AOK=$(clean | grep -ac '^PROTNONE_A_READ_OK=')
BOK=$(clean | grep -ac '^PROTNONE_B_READ_OK=')
AMAP=$(clean | grep -ac '^PROTNONE_A_MAPPED$')
BMAP=$(clean | grep -ac '^PROTNONE_B_MAPPED$')
echo "  observado · A_RC=${AR:-<none>} B_RC=${BR:-<none>} · leyó-A=$AOK leyó-B=$BOK · mapeó-A=$AMAP mapeó-B=$BMAP"

# Si una sonda no llegó siquiera a mapear, murió antes del punto medido y no
# afirma nada sobre PROT_NONE.
[ "$AMAP" -ge 1 ] && [ "$BMAP" -ge 1 ] || {
  echo "INCONCLUSIVE · alguna sonda no llegó a mapear · murió antes de lo medido"
  clean | sed -n '/A_BEGIN/,/B_END/p' | sed 's/^/    /'; exit 2; }
[ -n "$AR" ] && [ -n "$BR" ] || {
  echo "INCONCLUSIVE · no se pudo extraer el código de salida de las sondas"
  clean | sed -n '/A_BEGIN/,/B_END/p' | sed 's/^/    /'; exit 2; }

fail=0
if [ "$AOK" -eq 0 ] && [ "$BOK" -eq 0 ]; then
  echo "  MUERTE  · ninguna sonda logró leer su página PROT_NONE"
else
  echo "FAIL · MUERTE · leyó-A=$AOK leyó-B=$BOK · una lectura de PROT_NONE tuvo éxito."
  [ "$AOK" -gt 0 ] && echo "       A es mmap(PROT_NONE): la página quedó legible (seL4_CanRead)."
  [ "$BOK" -gt 0 ] && echo "       B es mprotect(0): si esto pasa, se aflojó el lado que estaba bien."
  fail=1
fi

if [ "$AR" = "$BR" ]; then
  echo "  SIMETRÍA· las dos vías a PROT_NONE terminan igual (rc=$AR)"
else
  echo "FAIL · SIMETRÍA · mmap(PROT_NONE) termina $AR y mprotect(0) termina $BR."
  echo "       Es la misma petición por dos syscalls y el invitado obtiene dos"
  echo "       respuestas. Ningún Linux hace eso, y se mide en dos líneas."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · PROT_NONE significa lo mismo por las dos vías"; exit 0; }
exit 1
