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
# falsa: maskVMRights(VMReadWrite, NoRights) prueba sus tres guardas y cae a
# VMKernelOnly (external/kernel/src/arch/x86/kernel/vspace.c:673-690), y
# SuperUserFromVMRights(VMKernelOnly) = 0, o sea el PTE queda presente y
# escribible pero SOLO supervisor. Cualquier acceso del invitado da #PF.
#
# Un invitado mide la divergencia sin privilegio y sin relojes: pide PROT_NONE
# por las dos vías y lee. En Linux las dos lo matan. Acá una lo mataba y la otra
# le devolvía un byte.
#
# QUÉ AFIRMA
#   REFERENCIA· el fixture corre primero en el Linux del anfitrión y se MIDE qué
#               hace. La respuesta esperada no se escribe de memoria.
#   SIMETRÍA  · las dos sondas terminan con el mismo estado de espera. Es la
#               aserción, y no depende de qué código elija sotOs para un fault:
#               pide que una pregunta tenga una respuesta.
#   MUERTE    · ninguna sonda sobrevive a su lectura. Sin esto, "arreglar" la
#               divergencia aflojando mprotect también pasaría.
#   ALCANCE   · las dos llegaron a mapear. Una sonda que murió antes del punto
#               medido no afirma nada sobre PROT_NONE.
#
# POR QUÉ UN FIXTURE Y NO UNA SONDA EN EL INVITADO. sotOs no entrega SIGSEGV a
# un handler del invitado -- el fault loop suspende el sotbox -- así que un
# proceso que toca la página no puede reportar nada después. El fixture hace
# cada lectura en un HIJO y el padre reporta el estado. Y no puede ser python:
# el python3 del invitado no es un exec síncrono (se lanza por un request a
# orch), así que `python3 -V` no imprime nada y `$?` vale 0 -- medido, y era
# indistinguible de un script vacío.
#
# POR QUÉ NO ESTÁ EN LA BATERÍA DE DEMOS. Sus dos faults SON la medición, y
# tools/mapfixed-gate.sh afirma cero faults en todo su boot. Compartir boot haría
# que el éxito de este fixture fuera el fracaso de aquel gate. Se tipea en la
# consola de operador, como hace tools/bbsh-gate.sh.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OUT="${OUT:-$HOME/sotOs-gate-logs/protnone}"
SLOG="$OUT/serial.log"
SRC=src/test/sotOs-protnone/protnone.c

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[protnone] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[protnone] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT"

# --- 0 · REFERENCIA EN EL ANFITRIÓN ----------------------------------------
# El MISMO fuente, compilado igual. Si acá no mide lo que dice medir, ningún
# resultado en sotOs significa nada.
command -v cc >/dev/null 2>&1 || { echo "[protnone] INCONCLUSIVE · no hay cc para la referencia"; exit 2; }
cc -O2 -static -no-pie -nostdlib -fno-stack-protector \
   -fno-asynchronous-unwind-tables -ffreestanding -Wall -Wextra \
   -o "$OUT/protnone-host.bin" "$SRC" 2>"$OUT/cc.log" || {
   echo "[protnone] INCONCLUSIVE · el fixture no compila en el anfitrión"
   sed 's/^/    /' "$OUT/cc.log"; exit 2; }
"$OUT/protnone-host.bin" > "$OUT/host.txt" 2>&1
HREF=$(sed -n 's/^\[protnone\] A-status=\([0-9-]*\) B-status=\([0-9-]*\) C-status=\([0-9-]*\)$/\1 \2 \3/p' "$OUT/host.txt" | head -1)
echo "[protnone] referencia Linux · $(sed -n 's/^\[protnone\] //p' "$OUT/host.txt" | tr '\n' ' ')"
[ -n "$HREF" ] || { echo "[protnone] INCONCLUSIVE · la referencia no reportó estados"; exit 2; }
grep -q '^\[protnone\] SYMMETRIC$' "$OUT/host.txt" || {
  echo "[protnone] INCONCLUSIVE · en Linux las dos vías NO coinciden · no hay"
  echo "           simetría que exigirle a sotOs."; exit 2; }
grep -q 'CHILD-SURVIVED' "$OUT/host.txt" && {
  echo "[protnone] INCONCLUSIVE · en Linux una sonda SOBREVIVIÓ a su lectura de"
  echo "           PROT_NONE. El fixture no mide lo que dice medir."; exit 2; }
grep -q '^\[protnone\] FORK-PRESERVES$' "$OUT/host.txt" || {
  echo "[protnone] INCONCLUSIVE · en Linux fork NO preserva la protección · no hay"
  echo "           preservación que exigirle a sotOs."; exit 2; }
echo "[protnone] referencia OK · en Linux ninguna sobrevive, las dos vías"
echo "           coinciden, y fork preserva la protección"

if [ -f build/images/PROVENANCE ]; then
    . build/images/PROVENANCE 2>/dev/null
    echo "[protnone] images built from ${short:-?} (dirty=${dirty:-?})"
fi
if test -w /dev/kvm 2>/dev/null; then QEMU_ACCEL=(-enable-kvm -cpu host)
else QEMU_ACCEL=(-accel tcg -cpu max); fi

echo "[protnone] booting + tipeando 'protnone' en la consola..."
# NEWLINE SACRIFICIAL PRIMERO.  El primer carácter que llega despierta la
# consola ("interactive input detected · entering operator console") y se
# CONSUME: la primera versión mandó 'protnone\n' y el serial registró
#
#     sotos:/> rotnone
#
# -- la p se perdió, el comando no existió, y el gate lo leyó como "el fixture
# no llegó a lanzarse", que es indistinguible de un fixture roto.
#
# La espera es larga a propósito: la batería de demos LEAN todavía está
# corriendo a los 40s y la consola no acepta nada hasta que termina.
( sleep 55
  printf '\n';         sleep 8       # sacrificial · despierta la consola
  printf 'protnone\n'; sleep 45
  printf 'exit\n';     sleep 5
) | timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio "${QEMU_ACCEL[@]}" \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    > "$SLOG" 2>&1 || true

sg(){ LC_ALL=C grep -ac "$1" "$SLOG"; }
echo "=== lo que dijo el fixture ==="
LC_ALL=C grep -ao '\[protnone\][^|]*' "$SLOG" | sed 's/^/    /' | head -20

[ "$(sg '\[protnone\] spawned protnone.bin')" -ge 1 ] || {
  echo "INCONCLUSIVE · el fixture no llegó a lanzarse"
  # QUÉ recibió la consola, no sólo que no pasó nada. La primera versión perdió
  # la 'p' inicial y el gate reportó lo mismo que reportaría si el fixture
  # estuviera roto; el eco del prompt es lo que distingue las dos cosas.
  echo "--- lo que recibió la consola de operador:"
  LC_ALL=C grep -ao 'sotos:/>[^|]\{0,40\}' "$SLOG" | sed 's/^/    /' | head -6
  echo "--- ¿está el binario en la imagen?"
  # Sin tocar el separador «·»: son DOS bytes en UTF-8 y bajo LC_ALL=C un `.`
  # matchea UNO, así que el patrón nunca coincidía y la línea salía vacía --
  # que se lee igual que "el binario no está", justo lo contrario de la verdad.
  LC_ALL=C grep -ao "protnone.bin'[^0-9]*off=[0-9]* size=[0-9]*" "$SLOG" | sed 's/^/    /' | head -2
  echo "--- ¿orch reconoció el op?"
  LC_ALL=C grep -ao "sotShell sent[^0-9]*op=[0-9]*[^|]\{0,20\}" "$SLOG" | tail -3 | sed 's/^/    /'
  LC_ALL=C grep -ao '\[protnone\][^|]*' "$SLOG" | sed 's/^/    /' | head -6
  exit 2; }

# ALCANCE · las dos mapearon. Sin esto, una sonda que muere antes de la lectura
# se lee igual que una que murió EN la lectura, que es lo que se está midiendo.
[ "$(sg '\[protnone\] A-mapped')" -ge 1 ] && [ "$(sg '\[protnone\] B-mapped')" -ge 1 ] || {
  echo "INCONCLUSIVE · alguna sonda no llegó a mapear · murió antes de lo medido"
  exit 2; }

fail=0
GST=$(LC_ALL=C grep -ao 'A-status=[0-9-]* B-status=[0-9-]* C-status=[0-9-]*' "$SLOG" | head -1)
[ -n "$GST" ] || {
  echo "INCONCLUSIVE · el fixture no reportó los tres estados · quizá el PADRE"
  echo "               tampoco sobrevivió (fork o wait4 sin soporte)"; exit 2; }
echo "  observado · $GST"
echo "  anfitrión · A-status=${HREF%% *} B-status=$(echo "$HREF" | cut -d' ' -f2) C-status=${HREF##* }"

SURV=$(sg 'CHILD-SURVIVED')
if [ "$SURV" -eq 0 ]; then
  echo "  MUERTE  · ninguna sonda sobrevivió a su lectura de PROT_NONE"
else
  echo "FAIL · MUERTE · $SURV sonda(s) leyeron su página PROT_NONE y siguieron vivas:"
  LC_ALL=C grep -ao 'CHILD-SURVIVED [ABC] v=[0-9]*' "$SLOG" | sed 's/^/       /' | head -4
  echo "       En el anfitrión ninguna lo hace. Una página PROT_NONE legible es"
  echo "       una página que no está protegida."
  fail=1
fi

if LC_ALL=C grep -qa '\[protnone\] SYMMETRIC' "$SLOG"; then
  echo "  SIMETRÍA· las dos vías a PROT_NONE terminan igual"
else
  echo "FAIL · SIMETRÍA · mmap(PROT_NONE) y mprotect(0) terminan distinto ($GST)."
  echo "       Es la misma petición por dos syscalls y el invitado obtiene dos"
  echo "       respuestas. Ningún Linux hace eso, y se mide en dos líneas."
  fail=1
fi

# LOCALIZACIÓN.  A y B leen una página que fork COPIÓ; C la mapea dentro del
# propio hijo. Sin esa distinción, "el hijo sobrevivió" era un veredicto sin
# sujeto: podía ser que mmap no protegiera, o que sí protegiera y fork entregara
# una copia escribible.
if LC_ALL=C grep -qa '\[protnone\] FORK-PRESERVES' "$SLOG"; then
  echo "  FORK    · la protección sobrevive al fork (C termina como A)"
else
  echo "FAIL · FORK · la protección NO sobrevive al fork: C termina distinto de A."
  echo "       src/orch/fork.c reserva las regiones del hijo con seL4_ReadWrite"
  echo "       incondicional (copy_region / copy_page_res) sin mirar los derechos"
  echo "       por página del padre. Una página PROT_NONE queda legible en el"
  echo "       hijo, y una de sólo lectura queda ESCRIBIBLE -- cualquier"
  echo "       endurecimiento por mprotect se saltea forkeando."
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · PROT_NONE significa lo mismo por las dos vías"; exit 0; }
exit 1
