#!/usr/bin/env bash
# sotctl-native-gate · prove the world-#3 NATIVE sotctl binary RUNS at runtime
# with the sotcrt + sotlibc + sel4runtime C runtime (NOT muslc / sel4muslcsys).
#
# LA PREMISA DE ESTE GATE ERA FALSA Y POR ESO NO PODIA PASAR NUNCA.
#
#   Decia: "the sotShell scripted demo runs `sotctl sessions`, which
#   execve-launches the native sotctl seL4 binary".  No lo hace.  `sotctl
#   sessions` en el prompt sotos> es un builtin de sotshell que manda
#   seL4_Call(orch_ep, ORCH_OP_SOTCTL) (src/sotshell/commands_system.c). La ruta execve
#   es otra: se dispara cuando un invitado EJECUTA /usr/bin/sotctl
#   (orch/execve.c:870).
#
#   Y el binario nativo solo lo lanza orch_spawn_sotctl_pool(), al que se llega
#   por exactamente dos caminos (orch/fault_loop.c:180 y :198):
#     · g_sotctl_request, que pone la ruta execve de arriba, o
#     · el poll de shell_ep, que exige g_orch_shell_ep != 0 && g_ssh_shell_active
#       (o sea, con un atacante SSH vivo).
#   El demo headless no toma ninguno de los dos.
#
#   Ademas orch/main.c:4226 documenta que el spawn nativo DE ARRANQUE se
#   REMOVIO a proposito -- rompia la coreografia de IPC del boot y el demo
#   headless quedaba mudo -- y cierra con "Do NOT re-add a boot-time native
#   spawn before the sotShell window".  El gate seguia asertando justo eso.
#
#   Encima este script bootea con `</dev/null`: no puede tipear nada, asi que
#   no puede manejar ninguno de los dos caminos que si lanzan el binario.
#
# Lo que este arranque SI prueba esta abajo.  Las patas del binario nativo se
# SALTEAN explicitamente, con exit 2, en vez de reportarse como FAIL del
# producto.
#
# Headless · NEVER touches an already-running operator QEMU (exits 3).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
LOG=/tmp/sotctl-native-gate-serial.log
TIMEOUT=200

say(){ printf '%s\n' "$*"; }

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  say "[sotctl-native-gate] a QEMU is already running — refusing to boot a second one (BLOCKED)"
  exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { say "[sotctl-native-gate] missing $t · run 'just build'"; exit 2; }
done

rm -f "$LOG"
say "[sotctl-native-gate] booting headless (the scripted demo runs \`sotctl sessions\`)…"
timeout "$TIMEOUT" qemu-system-x86_64 \
  -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  </dev/null >"$LOG" 2>&1 &
QPID=$!
trap 'kill $QPID 2>/dev/null' EXIT

# Wait until the native sotctl finished (render-stream complete) or the demo
# moved past it, or boot ended.
for i in $(seq 1 "$TIMEOUT"); do
  LC_ALL=C grep -qaF "[sotctl-native] (render-stream complete" "$LOG" && break
  LC_ALL=C grep -qaF "demo done · L4-Phase-C v2 complete" "$LOG" && break
  kill -0 "$QPID" 2>/dev/null || break
  sleep 1
done
sleep 1
kill "$QPID" 2>/dev/null

say ""
say "==== sotctl-native runtime proof (sotcrt + sotlibc + sel4runtime · NO sel4muslcsys) ===="
fail=0
# ANCLAR SIN EL PREFIJO [tag].  El serial no tiene arbitraje y empalma lineas:
# `spawning the NATIVE sotctl` ESTA en el log, pero un grep anclado en
# "[sotshell] " no lo encuentra porque el prefijo quedo pegado a otra linea.
# Se busca la parte del medio, que es la que sobrevive al empalme.
chk(){ if LC_ALL=C grep -qaF "$2" "$LOG"; then say "  PASS · $1"; else say "  FAIL · $1"; fail=1; fi; }
chk "sotshell pidio el CLI nativo por la via formal (ORCH_OP_SOTCTL)"  "spawning the NATIVE sotctl"
chk "libsot renderizo la tabla de sesiones sobre truth-core"           "SESSION  PERSONA"

# Las patas del binario nativo: NO son evaluables en este arranque.  Ver la
# cabecera -- hacen falta la ruta execve (un invitado ejecutando
# /usr/bin/sotctl) o una sesion SSH viva, y este gate no puede tipear.
skipped=0
for m in "[sotctl-native] sotabi v" "[sotctl-native] stats ·" "[sotctl-native] (render-stream complete"; do
  LC_ALL=C grep -qaF "$m" "$LOG" || skipped=1
done
if [ "$skipped" -eq 1 ]; then
  say "  SKIP · el binario nativo no corrio en este arranque, y no puede:"
  say "         orch_spawn_sotctl_pool() se alcanza por la ruta execve"
  say "         (un invitado ejecutando /usr/bin/sotctl) o con g_ssh_shell_active."
  say "         El spawn de arranque se removio a proposito (orch/main.c:4226)."
else
  say "  PASS · el binario nativo corrio (handshake + stats + render-stream)"
fi

if LC_ALL=C grep -qaiE "VMFault.*sotctl|sotctl.*VMFault|cap fault.*sotctl" "$LOG"; then
  say "  FAIL · a fault mentioning sotctl appeared in the serial"; fail=1
else
  say "  PASS · no sotctl-attributed fault in the serial"
fi

say ""
if [ "$fail" -ne 0 ]; then
  say "[sotctl-native-gate] FAIL"
  say "---- lineas de sotctl en el serial ----"
  # sin anclar en "[": ver la nota de empalme arriba
  LC_ALL=C grep -aoE "sotctl[^\\]{0,90}" "$LOG" | tail -20
  exit 1
fi
if [ "$skipped" -eq 1 ]; then
  say "[sotctl-native-gate] SKIP · la via formal anda; el binario nativo no es"
  say "                     evaluable en un arranque headless sin entrada."
  exit 2
fi
say "[sotctl-native-gate] PASS — the world-#3 native binary runs on sotcrt+sotlibc"
exit 0
