#!/usr/bin/env bash
# sotOs · LA CADENA CAUSAL en una sesion de verdad.
#
# Cada evento de sottrace lleva su id (`metadata.uid`) y el del ULTIMO EVENTO DE SU MISMA CONEXION
# (`unmapped.parent_uid`).  La conexion es el hilo de la historia de un atacante: se conecta, teclea, lee archivos.
# Por eso la cadena se arma por conexion y no por hilo ni por pid -- un fork hereda la sesion y sigue siendo la
# misma conversacion.
#
# Por que este gate y no una asercion en sottrace-json-gate.sh: ese prueba que la cadena es SANA, pero su escenario
# es la consola del operador mas unos knocks TCP, asi que casi no hay conexion que encadenar (medido: 3 enlaces de
# 337 eventos).  La cobertura solo se ve con una SESION, y una sesion necesita SSH.  Medido aca: 159 enlaces de los
# 160 eventos de la sesion -- todos menos el primero, que por definicion no tiene padre.
#
# Lo que NO se exige es una cantidad exacta de eventos: depende de lo que tarde la sesion.  Se exige la FORMA: que
# la mayoria de los eventos de la conexion esten encadenados, que ningun enlace cruce conexiones, que ninguno
# apunte hacia adelante, y que los eventos de ARCHIVO entren en la cadena -- si solo encadenara los de red, el
# grafo no diria nada de lo que el atacante hizo.
#
# Necesita KVM.  Tarda ~4 min (una sesion SSH completa con el export encendido).
#   SOTOS_OP_PW=... la contraseña del operador · SOTOS_SSH_PW=... la del señuelo
# Usage: tools/causal-chain-gate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
[ -w /dev/kvm ] || { echo "SKIP · no hay /dev/kvm"; exit 0; }
if ps -C qemu-system-x86 --no-headers >/dev/null 2>&1; then echo "[causal-gate] BLOCKED: otro QEMU vivo"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img build/images/sotOs-root-image-x86_64-pc99; do
  [ -f "$t" ] || { echo "[causal-gate] falta $t · corre 'just build'"; exit 2; }; done

L=/tmp/causal-chain.com1.log; C2=/tmp/causal-chain.com2.log
ND=/tmp/causal-chain.ndjson;   ASK=/tmp/causal-chain-ask.sh
rm -f "$L" "$C2" "$ND" "$ASK"
printf '#!/bin/sh\necho %s\n' "${SOTOS_SSH_PW:-hunter2}" > "$ASK"; chmod +x "$ASK"

# El atacante entra cuando el export ya esta vivo · lee lo que lee un atacante
( sleep 80
  { sleep 3
    for c in 'cat /etc/passwd' 'cat /root/.aws/credentials' 'ls -la /root/.ssh' 'id' 'uname -a'; do
        printf '%s\n' "$c"; sleep 3; done
    printf 'exit\n'; sleep 2
  } | timeout 90 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force ssh -tt -p 18022 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o LogLevel=ERROR root@127.0.0.1 > /tmp/causal-chain.ssh.log 2>&1
) &
SSHP=$!

# El operador enciende el export estructurado (COM2 es del drain y de nadie mas)
( sleep 32
  printf '%s\r' "${SOTOS_OP_PW:-sotdeception}"; sleep 3
  for _ in 1 2 3 4 5 6; do printf '\r'; sleep 2; done
  printf 'sottrace json on\r'; sleep 3
  printf 'sottrace on\r'; sleep 3
  sleep 110
) | timeout 240 qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$C2" -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$L" 2>&1
kill $SSHP 2>/dev/null; wait $SSHP 2>/dev/null
rm -f "$ASK"

LC_ALL=C tr -d '\r' < "$C2" 2>/dev/null | LC_ALL=C grep -a '^{"class_uid"' > "$ND"
echo "=== $(wc -l < "$ND") lineas NDJSON en el canal de auditoria"
if LC_ALL=C grep -aq 'sin acceso' "$L"; then
    echo "FAIL · el login del operador fue rechazado (SOTOS_OP_PW)"; rm -f "$L" "$C2"; exit 1; fi
if [ "$(wc -l < "$ND")" -lt 50 ]; then
    echo "INCONCLUSIVE · el export no produjo NDJSON · sin eventos esto no mide la cadena"
    echo "               com1: $L · com2: $C2"; exit 2; fi

# El canal cumple el contrato y es NDJSON puro (ver tools/sottrace_schema.py) · una cadena causal sobre lineas que
# no son del contrato no dice nada.
python3 tools/sottrace_schema.py check "$C2" --strict-stream --min 50 --require-kinds 0 || { echo "=== CAUSAL CHAIN: FAIL === (el canal rompe el contrato)"; exit 1; }

python3 - "$ND" <<'PY'
import json, sys, collections
byid = {}; links = []; conns = collections.Counter(); chained = collections.Counter()
FS_KINDS = {1, 2, 3, 12}        # FS_READ, FS_WRITE, FS_OPEN, CANARY_READ
for line in open(sys.argv[1], errors='replace'):
    line = line.strip()
    if not line.startswith('{'): continue
    o = json.loads(line); u = o['unmapped']; uid = o.get('metadata', {}).get('uid')
    if not uid:
        print(f"FAIL · evento sin metadata.uid: {line[:100]}"); sys.exit(1)
    byid[uid] = o; conns[u.get('conn_id', 0)] += 1
    if u.get('parent_uid'):
        links.append((uid, u['parent_uid'], u.get('conn_id', 0)))
        chained[u['sot_kind']] += 1

fail = 0
sesion = {c: n for c, n in conns.items() if c}
print(f"     eventos: {len(byid)} · de sesion: {sum(sesion.values())} en {len(sesion)} conexion(es)"
      f" · sin conexion: {conns.get(0, 0)}")
print(f"     enlaces: {len(links)} · tipos encadenados: {sorted(chained)}")

if not sesion:
    print("INCONCLUSIVE · ningun evento de sesion · la sesion SSH no llego"); sys.exit(2)

cruz = [(u, p) for (u, p, c) in links if p in byid and byid[p]['unmapped'].get('conn_id', 0) != c]
if cruz:
    print(f"FAIL · {len(cruz)} enlace(s) cruzan dos conexiones distintas: {cruz[:3]}"); fail = 1
else:
    print("PASS · ningun enlace cruza conexiones · la tabla de ultimos no mezcla conversaciones")

fwd = [(u, p) for (u, p, c) in links if p >= u]
if fwd:
    print(f"FAIL · {len(fwd)} enlace(s) apuntan a un id posterior o a si mismos: {fwd[:3]}"); fail = 1
else:
    print("PASS · todo padre es anterior a su hijo")

# Todos los eventos de una conexion menos el PRIMERO tienen que tener padre.
esperados = sum(sesion.values()) - len(sesion)
if len(links) < esperados:
    print(f"FAIL · {len(links)} enlaces para {sum(sesion.values())} eventos de sesion:"
          f" se esperaban {esperados} (todos menos el primero de cada conexion)"); fail = 1
else:
    print(f"PASS · la cadena cubre la sesion entera · {len(links)} enlaces para {esperados} esperados")

# Y tiene que encadenar lo que el atacante HACE, no solo los eventos de red.
if not (set(chained) & FS_KINDS):
    print(f"FAIL · ningun evento de ARCHIVO encadenado · la cadena no dice que hizo el atacante"
          f" (tipos vistos: {sorted(chained)})"); fail = 1
else:
    print(f"PASS · los eventos de archivo entran en la cadena (tipos {sorted(set(chained) & FS_KINDS)})")
sys.exit(fail)
PY
rc=$?
[ $rc -eq 0 ] && echo "=== CAUSAL CHAIN: PASS ===" || echo "=== CAUSAL CHAIN: FAIL === (com1: $L · com2: $C2 · ndjson: $ND)"
[ $rc -eq 0 ] && rm -f "$L" "$C2"
exit $rc
