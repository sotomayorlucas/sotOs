#!/usr/bin/env bash
# sotOs · Hito 1 gate · the structured export must produce real NDJSON in a real boot.
#
# `just test-sottrace-unit` proves the formatter in isolation.  This proves the
# whole path: the operator logs in, turns the export on, touches honeytokens, an
# attacker knocks on the honey-SSH, and every line that reaches the audit UART is
# parsed by a real JSON parser.
#
# Why a second serial is REQUIRED, not a nicety: the serial is not atomic between
# processes.  On a single-serial boot the drain shares COM1 with sotshell and the
# guest, and a concurrent printf cuts JSON lines in half (measured: 2 of 1769).
# COM2 gives the drain a UART nobody else writes to.
#
# Note orch's rule (src/orch/main.c · ORCH_OP_QUERY_INTERACTIVE):
#     imode = kbd_present ? 1 : (com2_present() ? 2 : 0)
# so asking for COM2 also selects the SERIAL-INTERACTIVE operator boot: no
# scripted demo, an operator login instead.  That is why this gate drives the
# console the way an operator would — and why it needs no source edit and no
# rebuild, unlike tools/bbsh-gate.sh.
#
# Usage: tools/sottrace-json-gate.sh [timeout_s]
#   SOTOS_OP_PW=... to override the operator password (default: the repo default)
set -uo pipefail
cd "$(dirname "$0")/.."

TIMEOUT="${1:-175}"
OP_PW="${SOTOS_OP_PW:-sotdeception}"
LOG=/tmp/sottrace-json-gate.log          # COM1 · operator console
COM2LOG=/tmp/sottrace-json-gate.com2.log # COM2 · the audit channel, drain-only
NDJSON=/tmp/sottrace-json-gate.ndjson

test -f build/images/sotOs-root-image-x86_64-pc99 || { echo "[json-gate] build first: just build"; exit 2; }
test -f build/images/sotfs.img || { echo "[json-gate] sotfs.img missing · just build"; exit 2; }
if pgrep -f "qemu-system-x86_64 -" >/dev/null 2>&1; then
    echo "[json-gate] BLOCKED · another qemu holds the image lock"
    echo "            close it, or: pkill -9 -f 'qemu-system-x86_64 -'"
    exit 2
fi

echo "[json-gate] booting · COM1=operator console, COM2=audit channel (${TIMEOUT}s)"
rm -f "$LOG" "$COM2LOG" "$NDJSON"

# an attacker knocks on the honey-SSH once the export is live → 4001 events
( sleep 78
  for _ in 1 2 3; do
      timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18022 && head -c 64 <&3 >/dev/null' 2>/dev/null
      sleep 2
  done
) &
KNOCK=$!

( sleep 32
  printf '%s\r' "$OP_PW";          sleep 3     # login
  for _ in 1 2 3 4 5 6; do printf '\r'; sleep 2; done   # features→services→family→persona→confirm
  printf 'sottrace json on\r';     sleep 3
  printf 'sottrace on\r';          sleep 3
  printf 'cat /etc/passwd\r';      sleep 4
  printf 'cat /etc/shadow\r';      sleep 4
  printf 'cat /root/.aws/credentials\r'; sleep 4
  printf 'sotinfo\r';              sleep 3
  printf 'dns\r';                  sleep 4
  # SONDEO DEL ENTORNO · sandbox_tells.bin le pregunta al procesador si hay hipervisor (CPUID, hojas 1 y
  # 0x80000002..4).  El kernel lo cuenta por hilo, orch lo muestrea y sale como hallazgo OCSF 2004: es la cadena
  # entera, de la instruccion del invitado al NDJSON.
  printf 'sandbox-tells\r';         sleep 12
  # LA PERSONALIDAD · daVE entra al pipe como Windows.  La misma pregunta (CPUID/RDTSC) hecha desde una caja NT, con un PE real: el hallazgo tiene
  # que salir con device.os.type_id = 100, y el de arriba (lucAs) con 200.
  printf 'dave cpuevade.exe\r';      sleep 18
  sleep 20                                      # let the SSH knocks land
) | timeout "$TIMEOUT" qemu-system-x86_64 \
    -m 4096 -display none -serial stdio -serial "file:$COM2LOG" \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::18022-:22,hostfwd=tcp::18443-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > "$LOG" 2>&1
kill $KNOCK 2>/dev/null; wait $KNOCK 2>/dev/null

fail=0
echo ""
echo "=== assertions ==="

if LC_ALL=C grep -aq 'live-drain . COM2\|live-drain.*COM2' "$LOG"; then
    echo "PASS · drain claimed its own UART (COM2)"
else
    echo "FAIL · COM2 not detected · the export would share COM1 and be corrupted"; fail=1
fi

if LC_ALL=C grep -aq 'sin acceso' "$LOG"; then
    echo "FAIL · operator login rejected (set SOTOS_OP_PW)"; fail=1
elif LC_ALL=C grep -aq 'sottrace json on' "$LOG"; then
    echo "PASS · operator reached the console and issued the toggle"
else
    echo "FAIL · never reached the operator console"; fail=1
fi

if LC_ALL=C grep -aq '+json' "$LOG"; then
    echo "PASS · orch acknowledged the json bit"
else
    echo "FAIL · orch never reported '+json'"; fail=1
fi

if LC_ALL=C grep -aq 'WARNING . structured export is sharing COM1' "$LOG"; then
    echo "FAIL · orch warned the export is sharing COM1"; fail=1
fi

# whole lines off the audit UART — no grep -o salvage, because a line that needs
# salvaging is exactly the corruption this gate exists to catch
LC_ALL=C tr -d '\r' < "$COM2LOG" 2>/dev/null | LC_ALL=C grep -a '^{"class_uid"' > "$NDJSON"
n=$(wc -l < "$NDJSON")
if [ "$n" -ge 3 ]; then
    echo "PASS · $n NDJSON lines on the audit channel"
else
    echo "FAIL · only $n NDJSON lines (expected at least 3)"; fail=1
fi

if [ "$n" -ge 1 ]; then
    json_first=$(LC_ALL=C grep -an '^{"class_uid"' "$COM2LOG" | head -1 | cut -d: -f1)
    humans_after=$(LC_ALL=C tail -n +"${json_first}" "$COM2LOG" | grep -ac '\[sottrace\] tsc=[0-9]* pid=')
    if [ "$humans_after" -eq 0 ]; then
        echo "PASS · human trace lines silenced once the export is on"
    else
        echo "FAIL · $humans_after human trace lines interleaved with the NDJSON"; fail=1
    fi

    python3 - "$NDJSON" <<'PY'
import json, sys
ok = bad = 0
kinds = set()
alllines = []
probes = []
byid = {}
links = []
for line in open(sys.argv[1], errors="replace"):
    line = line.strip()
    if not line:
        continue
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        bad += 1
        if bad <= 3:
            print(f"       malformed: {line[:110]}")
        continue
    ok += 1
    alllines.append(o)
    kinds.add(o.get("class_uid"))
    if o.get("class_uid", 0) * 100 + o.get("activity_id", 0) != o.get("type_uid"):
        print(f"FAIL · type_uid mismatch: {line[:110]}"); bad += 1
    if "time" in o:
        print("FAIL · guest wrote an OCSF `time` (wall-clock must stay host-side)"); bad += 1
    if "tsc" not in o.get("unmapped", {}):
        print("FAIL · missing unmapped.tsc"); bad += 1
    if o.get("unmapped", {}).get("sot_kind") == 30:        # SG_EV_ENV_PROBE
        probes.append(o)
    uid = o.get("metadata", {}).get("uid")
    if uid:
        byid[uid] = o
        par = o["unmapped"].get("parent_uid", 0)
        if par:
            links.append((uid, par, o["unmapped"].get("conn_id", 0)))
    else:
        print(f"FAIL · evento sin metadata.uid: {line[:110]}"); bad += 1
print(f"{'PASS' if ok and not bad else 'FAIL'} · {ok} lines parsed by json.loads, {bad} malformed")
print(f"INFO · OCSF classes seen: {sorted(k for k in kinds if k)}")
# LA CADENA CAUSAL · cada evento lleva su id (metadata.uid) y el del ULTIMO EVENTO DE SU MISMA CONEXION
# (unmapped.parent_uid).  Lo que se exige no es que haya enlaces, es que los que hay sean SANOS: el padre tiene que
# existir en el mismo export, ser anterior (id menor) y ser de la MISMA conexion.  Un padre de otra conexion
# significaria que la tabla de ultimos cruzo dos conversaciones, que es peor que no encadenar.
if not links:
    print("FAIL · ningun evento encadenado: parent_uid es 0 en todo el export"); bad += 1
else:
    cruzados = [(u, p) for (u, p, c) in links
                if p in byid and byid[p]["unmapped"].get("conn_id", 0) != c]
    huerfanos = [(u, p) for (u, p, c) in links if p not in byid]
    alrevés = [(u, p) for (u, p, c) in links if p >= u]
    if cruzados:
        print(f"FAIL · {len(cruzados)} enlace(s) cruzan conexiones distintas: {cruzados[:3]}"); bad += 1
    elif alrevés:
        print(f"FAIL · {len(alrevés)} enlace(s) apuntan a un id posterior o a si mismos: {alrevés[:3]}"); bad += 1
    else:
        # un padre fuera del export es NORMAL: el anillo desaloja, y el export empieza cuando el operador lo
        # enciende.  Se informa, no se falla.
        print(f"PASS · {len(links)} enlace(s) causales sanos, todos dentro de su conexion"
              f"{f' ({len(huerfanos)} con el padre fuera del export: el anillo desaloja)' if huerfanos else ''}")

# EL SONDEO DEL ENTORNO · la pregunta mas delatora que hace un atacante tiene que dejar un hallazgo.  Se exige la
# forma completa: clase 2004, severidad alta, el tipo propio y las dos cuentas crudas en `unmapped`.
if not probes:
    print("FAIL · ningun evento de sondeo del entorno (sot_kind 30) y el invitado corrio CPUID"); bad += 1
else:
    p0 = probes[0]
    shape = (p0.get("class_uid") == 2004
             and p0.get("severity_id") == 4
             and "sandbox-evasion" in p0.get("finding_info", {}).get("types", [])
             and p0["unmapped"].get("probe_cpuid", 0) > 0)
    if shape:
        print(f"PASS · {len(probes)} hallazgo(s) de sondeo del entorno · "
              f"cpuid={p0['unmapped']['probe_cpuid']} rdtsc={p0['unmapped'].get('probe_rdtsc')}")
    else:
        print(f"FAIL · el evento de sondeo no tiene la forma esperada: {json.dumps(p0)[:200]}"); bad += 1
# LA PERSONALIDAD · todo evento de una celda trae `device.os.type_id`, y el export tiene las DOS: Linux (lucAs) y Windows (daVE).  Los avisos del canal
# (sot_kind 0) no los origina ninguna celda y no la llevan.
os_por_probe = {}
for o in alllines:
    k = o.get("unmapped", {}).get("sot_kind")
    t = o.get("device", {}).get("os", {}).get("type_id")
    if k == 0:
        if "device" in o:
            print("FAIL · un aviso del canal (sot_kind 0) trae `device`: no lo origino ninguna celda"); bad += 1
        continue
    if t not in (100, 200, 300):
        print(f"FAIL · evento sin `device.os.type_id` valido: {json.dumps(o)[:160]}"); bad += 1
        continue
    if k == 30:
        os_por_probe[t] = os_por_probe.get(t, 0) + 1
if os_por_probe.get(200, 0) and os_por_probe.get(100, 0):
    print(f"PASS · el sondeo del entorno sale de las DOS personalidades: Linux (lucAs) x{os_por_probe[200]} y Windows (daVE, un PE real) x{os_por_probe[100]}")
else:
    print(f"FAIL · el sondeo del entorno deberia venir de lucAs (200) Y de daVE (100): {os_por_probe}"); bad += 1
sys.exit(0 if ok and not bad else 1)
PY
    [ $? -eq 0 ] || fail=1
fi

# EL CONTRATO sobre el canal REAL (docs/management-plane.md).  Lo que el python de arriba comprueba por su cuenta
# (campos sueltos) lo comprueba aca el schema completo, LEYENDO BYTES con UTF-8 estricto, y ademas exige que el canal
# de auditoria sea NDJSON PURO: ninguna linea que no sea un evento.  `--require-kinds 0` exige el ANCLA DE RELOJ (o un
# aviso de perdida): antes el ancla salia por COM1 y el archivo de auditoria solo no alcanzaba para fijar la hora.
if [ -s "$COM2LOG" ]; then
    if python3 tools/sottrace_schema.py check "$COM2LOG" --strict-stream --min 20 --require-kinds 0; then
        echo "PASS · el canal de auditoria cumple el contrato v1 (NDJSON puro, ancla de reloj presente)"
    else
        echo "FAIL · el canal de auditoria rompe el contrato v1 (arriba, las lineas)"; fail=1
    fi
fi

# EL DETECTOR, CON SU VEREDICTO · lo que `sandbox-tells` imprime en la consola tiene que ser cero tells.  Hasta ahora el gate solo miraba el hallazgo que
# deja el sondeo de CPUID; el numero de tells (y entre ellos que pid, grupo y sesion hablen el mismo espacio de pids) nadie lo exigia en un arranque real.
if LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$LOG" | LC_ALL=C grep -aqE '(^|│) *0 TELLS +de [0-9]+ comprobaciones'; then
    echo "PASS · sandbox-tells dentro de una sotBox: 0 tells (incluye W^X, pid/grupo/sesion, uname y uid contra /proc)"
else
    echo "FAIL · sandbox-tells acusa algun tell (o no llego a imprimir el veredicto): $(LC_ALL=C sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' "$LOG" | LC_ALL=C grep -aE 'TELL\]|TELLS +de' | head -3 | tr '\n' '|')"; fail=1
fi

echo ""
if [ $fail -eq 0 ]; then
    echo "=== SOTTRACE STRUCTURED EXPORT: PASS ==="
else
    echo "=== SOTTRACE STRUCTURED EXPORT: FAIL ==="
    echo "log: $LOG · audit: $COM2LOG · ndjson: $NDJSON"
fi
exit $fail
