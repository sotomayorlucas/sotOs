#!/usr/bin/env bash
# daVE · Hito 5 · la politica que el operador arma en la consola LLEGA a las cajas Windows.
#
# La consola `deception` calcula una mascara de features y antes la registraba en el shell sin mandarla a ninguna parte
# («install-en-box: pendiente»).  Ahora viaja por `sotctl policy dave <mascara>` (SOTABI_OP_POLICY_DAVE) y la toma toda caja
# Windows que se lance sin politica explicita: la que el operador corre con `dave <exe>`.  Este gate lo mide de punta a punta:
# login, asistente, y tres corridas de hwident.exe con tres mascaras, leyendo procesadores y memoria por todas sus puertas.
#
#   0xF5  sin-depurador + maquina-normal + relojes + sin-VM  → la persona Windows: 8 CPU, su RAM
#   0x0A  con-depurador + maquina-analista                  → 1 CPU, la RAM de la maquina
#   0     ninguna                                           → la verdad: 1 CPU, la RAM de la maquina
#
# Usage: tools/dave-session-policy-gate.sh [timeout_s]     SOTOS_OP_PW=... si la contrasena del operador no es la del repo
set -u
cd "$(dirname "$0")/.."
TIMEOUT="${1:-300}"
OP_PW="${SOTOS_OP_PW:-sotdeception}"
LOG=/tmp/dave-session-policy.log
COM2LOG=/tmp/dave-session-policy.com2.log

test -f build/images/sotfs.img || { echo "[session-policy] falta sotfs.img · just build"; exit 2; }
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then echo "[session-policy] BLOCKED: otro QEMU vivo"; exit 3; fi
rm -f "$LOG" "$COM2LOG"

( sleep 32
  printf '%s\r' "$OP_PW"; sleep 3                                   # login
  for _ in 1 2 3 4 5 6; do printf '\r'; sleep 2; done              # el asistente, con lo que trae por defecto
  printf 'sotctl policy dave 0xf5\r'; sleep 5
  printf 'dave hwident.exe\r';        sleep 22
  printf 'sotctl policy dave 0xa\r';  sleep 5
  printf 'dave hwident.exe\r';        sleep 22
  printf 'sotctl policy dave 0\r';    sleep 5
  printf 'dave hwident.exe\r';        sleep 22
  printf 'sotctl policy dave query\r'; sleep 5
) | timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$COM2LOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$LOG" 2>&1

T=$(LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$LOG")
fail=0; ok() { echo "PASS · $1"; }; no() { echo "FAIL · $1"; fail=1; }
nth() { echo "$T" | grep -a "$1" | sed -n "$2p"; }
echo "$T" | grep -a 'POLICY dave\|politica · \|hwident: CPU\|hwident: MEM' | sed 's/^/    /'

echo "$T" | grep -aq 'sin acceso' && no "el login del operador fue rechazado (SOTOS_OP_PW)"
echo "$T" | grep -aq 'POLICY dave = 0xf5 (set by operator)' && ok "sotctl fija la mascara 0xf5 en orch" || no "orch no recibio policy dave 0xf5"
[ "$(echo "$T" | grep -ac 'politica · sesion-operador')" -ge 2 ] && ok "las dos cajas con mascara corren con la politica de la sesion" || no "las cajas no tomaron la politica de la sesion"
echo "$T" | grep -aq 'politica · ninguna' && ok "con mascara 0 la caja dice la verdad" || no "con mascara 0 la caja no quedo sin politica"
wcpu="$(sed -n 's/^ncpu *= *\([0-9]*\).*/\1/p' $(grep -l '^os *= *"windows"' persona/*.toml | head -1) 2>/dev/null)"
wram="$(sed -n 's/^ram_bytes *= *\([0-9]*\).*/\1/p' $(grep -l '^os *= *"windows"' persona/*.toml | head -1) 2>/dev/null)"
nth 'hwident: CPU' 1 | grep -aq "sbi=${wcpu:-8} .*coherente$" && ok "0xf5 (maquina-normal): ${wcpu:-8} procesadores por las cinco puertas" || no "0xf5 no presenta ${wcpu:-8} procesadores coherentes · $(nth 'hwident: CPU' 1)"
nth 'hwident: MEM' 1 | grep -aq "pages=$(( ${wram:-17179869184} / 4096 )) .*coherente$" && ok "0xf5: la RAM de la persona Windows por las cuatro puertas" || no "0xf5 no presenta la RAM de la persona · $(nth 'hwident: MEM' 1)"
nth 'hwident: CPU' 2 | grep -aq 'sbi=1 .*coherente$' && ok "0x0a (maquina-analista): 1 procesador" || no "0x0a no presenta 1 procesador · $(nth 'hwident: CPU' 2)"
nth 'hwident: CPU' 3 | grep -aq 'sbi=1 .*coherente$' && ok "0 (ninguna): 1 procesador, la verdad" || no "mascara 0 no dice la verdad · $(nth 'hwident: CPU' 3)"
m2="$(nth 'hwident: MEM' 2 | sed -n 's/.*pages=\([0-9]*\).*/\1/p')"; m3="$(nth 'hwident: MEM' 3 | sed -n 's/.*pages=\([0-9]*\).*/\1/p')"
[ -n "$m3" ] && [ "${m2:-x}" = "$m3" ] && ok "la analista y la verdad presentan la misma RAM (la de la maquina)" || no "la RAM de la analista (${m2:-?}) no es la de la verdad (${m3:-?})"
echo "$T" | grep -aq 'POLICY dave = 0x0 (query)' && ok "la consulta devuelve la ultima mascara (0)" || no "la consulta no devolvio la mascara vigente"
rm -f "$LOG" "$COM2LOG"
[ $fail -eq 0 ] && echo "=== DAVE SESSION POLICY: PASS ===" || echo "=== DAVE SESSION POLICY: FAIL ==="
exit $fail
