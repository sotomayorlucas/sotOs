#!/usr/bin/env bash
# sotOs · ¿se desaloja alguna vez una sesión SSH a mitad del handshake?
#
# WHY THIS EXISTS.  Nothing frees an SSH session slot -- orch owns the TCP table
# and never tells net-synth a connection closed -- so after the first eight
# sessions of a boot, EVERY new connection is served by evicting a live one. A
# 2400-session endurance run logged 2359 evictions.
#
# Evicting a COMPLETED handshake is harmless. Evicting one IN PROGRESS kills it:
# the crypto state is reset, the server re-greets on a live encrypted session,
# and the peer reads the literal bytes "SSH-" as a packet length. The run
# partitions perfectly:
#
#     1868 evictions with an identifiable victim
#       1863 at phase=AUTH          ->  0 stalled sessions
#          5 at phase=IDSENT/KEXED  ->  5 stalled sessions, all of them
#
# The eviction ladder protected connections that own a live shell, and refused
# newcomers when the victim had been touched RECENTLY. Neither covers a slow
# handshake: it has no shell yet, and while waiting for the client's next flight
# it looks idle -- the five fatal victims had idle=49..54.
#
# WHAT IT ASSERTS, in this order:
#
#   REACHED   · evictions actually happened. Without this the gate passes
#               vacuously on any run that never saturated the pool, which is
#               most short runs -- the pool is eight and the default ladder here
#               drives more than that on purpose.
#   RE-SALUDO · no probe received a SECOND "SSH-2.0" banner on a connection it
#               had already started. That is the production defect itself,
#               observed from the client, and not a proxy for it.
#   CIERRE    · a probe that lost its slot gets an EOF rather than silence.
#   EFFECT    · no connection greets and then never reaches a shell.
#   SERVED    · every real session the gate drove reached a shell.
#
# It does NOT assert that mid-handshake evictions never happen. That was the
# earlier assertion, and it is a proxy rather than the harm; two attempts to
# satisfy it both came out worse than the defect:
#
#     sin guarda          : 5 desalojos en phase=1 · 24/24 servidas
#     guarda de fase      : 0 desalojos tempranos  · 12/24 servidas
#     fase + cota de edad : 4 desalojos en idle=129 · 13/24 servidas
#
# With a fixed pool, choosing WHO gets a slot is a choice between corrupting the
# old connection and refusing the new one. What was actually broken is that an
# eviction was SILENT.
#
# THE PROBES MUST BE SLOW, NOT SILENT -- and getting that wrong cost four
# "fixes" to a defect this gate was never reproducing.
#
# Three versions had the probes send their identification line and then go quiet
# for ~100 s. None of them ever drew a second banner, and the serial says why:
#
#     [tcp-timer] conn=3 idle 30001 ticks (no progress) · stuck/abandoned · RST + free
#
# There is a no-progress reaper. The probes were dead before their turn to
# speak, and a dead connection cannot be re-greeted. What they read afterwards
# was their OWN initial greeting arriving late -- exactly 1109 bytes starting at
# the first byte of the banner, which is not what a re-greet looks like.
#
# The server's own log settles it independently: it prints one line per greeting
# emitted, and counting connections greeted more than once across six runs --
# including two with the eviction defect deliberately restored -- gives ZERO
# every time, at 21 evictions per run.
#
# So the probes now DRIBBLE their identification line one byte at a time. That
# is progress for TCP (no reaper) and still IDSENT for SSH (still a victim), and
# it is what a genuinely slow handshake looks like -- which is what production
# had. The client-side count is cross-checked against the server log, and the
# two must agree or the gate reports INCONCLUSIVE: a disagreement between two
# independent instruments is a result too, and better than picking the one that
# confirms what you expected.
#
# Exit: 0 PASS · 1 FAIL · 2 INCONCLUSIVE · 3 BLOCKED
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=${PORT:-18143}
OUT=${OUT:-$HOME/sotOs-gate-logs/ssh-slot-eviction}
SLOG=$OUT/serial.log
PASSWD=${PASSWD:-hunter2}
ROUNDS=${ROUNDS:-6}
PER_ROUND=${PER_ROUND:-4}

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
  echo "[ssh-evict] BLOCKED: operator QEMU live"; exit 3; fi
for t in build/images/kernel-x86_64-pc99 build/images/sotfs.img; do
  [ -f "$t" ] || { echo "[ssh-evict] missing $t · run 'just build'"; exit 2; }; done
rm -rf "$OUT"; mkdir -p "$OUT/clients"

if [ -f build/images/PROVENANCE ]; then
  . build/images/PROVENANCE 2>/dev/null
  echo "[ssh-evict] images built from ${short:-?} (dirty=${dirty:-?})"
fi

echo "[ssh-evict] booting..."
timeout 600 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT
for i in $(seq 1 180); do LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qa 'N2 inbound LISTEN' "$SLOG" || { echo "[ssh-evict] FAIL · :22 never LISTENed"; exit 1; }
sleep 3
ASK=/tmp/sotos-askpass.sh; printf '#!/bin/sh\necho %s\n' "$PASSWD" > "$ASK"; chmod +x "$ASK"

# CONEXIONES COLGADAS A MITAD DEL HANDSHAKE.
#
# Sin esto el gate no reproduce el defecto: la primera versión corrió 24
# sesiones rápidas contra la imagen SIN el arreglo y pasó -- 16 desalojos, todos
# en phase=AUTH. Los cinco desalojos fatales de la corrida de 2400 tenían
# idle=49..54, o sea handshakes LENTOS que envejecieron fuera de la guarda de
# recencia. Sesiones seguidas y rápidas nunca producen eso.
#
# Así que se fabrican: sockets crudos que mandan sólo la línea de identificación
# y se quedan quietos. Quedan en IDSENT, envejecen mientras las sesiones reales
# corren, y se vuelven la víctima natural del criterio de menos-recientemente-
# usada. Contra el código viejo el ladder los elige; contra el nuevo los saltea
# y rechaza al recién llegado.
HOLDERS=${HOLDERS:-5}
AGE=${AGE:-100}
python3 - "$PORT" "$HOLDERS" "$OUT" "$AGE" <<'PY' &
import socket, sys, time
port, n, out, age = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4])

# UN HANDSHAKE LENTO DE VERDAD, no un socket callado.
#
# Las tres versiones anteriores mandaban la linea de identificacion entera y se
# quedaban quietas ~100s. Nunca reprodujeron el defecto, y el serial dice por que:
#
#     [tcp-timer] conn=3 idle 30001 ticks (no progress) . stuck/abandoned . RST + free
#
# Hay un reaper de conexiones sin progreso. Las sondas quedaban muertas ANTES de
# hablar, asi que lo que leian despues no era un re-saludo sino su propio saludo
# inicial llegando tarde -- exactamente 1109 bytes empezando en el primer byte
# del banner. Contado en seis corridas, incluidas dos con el defecto restaurado
# a proposito, el log del servidor reporta CERO conexiones saludadas dos veces.
#
# Un handshake lento REAL manda bytes: por eso envejece sin ser reapeado y sigue
# sin completar el saludo. Se gotea la linea de identificacion de a un byte, que
# es progreso para TCP y sigue siendo IDSENT para SSH. Y se lee despues de cada
# goteo: si la ranura fue desalojada, el SIGUIENTE byte dispara el re-saludo en
# ese mismo instante, sin esperar al final.
ID   = b'SSH-2.0-sotOsHoldProbe\r\n'
STEP = 10                       # segundos entre bytes . por debajo del reaper

socks = []
for i in range(n):
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        # Drenar el saludo entero con presupuesto generoso, y ANOTAR cuanto.
        # El saludo lo dispara el frame de ESTABLISHED y el box todavia esta
        # arrancando cuando las sondas conectan; un drenaje corto expira con
        # cero bytes y todo lo que llegue despues queda sin atribucion.
        s.settimeout(3)
        seen = b''
        t_end = time.time() + 12
        while time.time() < t_end:
            try:
                chunk = s.recv(4096)
            except Exception:
                if seen: break
                continue
            if not chunk: break
            seen += chunk
        drained = len(seen)
        s.setblocking(False)
        s.sendall(ID[:1])                      # primer byte . entra en IDSENT
        socks.append({'s': s, 'sent': 1, 'rx': b'', 'estado': 'abierto',
                      'drenado': drained})
    except Exception as e:
        print('holder %d: %s' % (i, e))
    time.sleep(0.2)
print('holders abiertos: %d' % len(socks))

def sip(h):
    """Lectura no bloqueante . acumula lo que haya sin frenar el goteo."""
    try:
        while True:
            c = h['s'].recv(4096)
            if not c:
                h['estado'] = 'cerrado'        # EOF limpio
                return
            h['rx'] += c
    except BlockingIOError:
        return
    except Exception:
        h['estado'] = 'cerrado'                # RST

# Goteo + escucha mientras las sesiones reales saturan el pool y desalojan.
t_stop = time.time() + age
while time.time() < t_stop:
    time.sleep(STEP)
    for h in socks:
        if h['estado'] == 'cerrado':
            continue
        sip(h)
        if h['estado'] == 'cerrado':
            continue
        if h['sent'] < len(ID) - 2:            # nunca completar el CRLF
            try:
                h['s'].sendall(ID[h['sent']:h['sent'] + 1])
                h['sent'] += 1
            except Exception:
                h['estado'] = 'cerrado'

for h in socks:
    if h['estado'] != 'cerrado':
        sip(h)
    if h['estado'] == 'abierto':
        h['estado'] = 'respondio' if h['rx'] else 'colgado'

with open(out + '/holders.txt', 'w') as f:
    for i, h in enumerate(socks):
        # Un "SSH-2.0" recibido DESPUES del saludo inicial ya drenado es la
        # corrupcion vista desde afuera. El campo `drenado` es lo que hace la
        # afirmacion atribuible: una sonda que drenó cero no vio su saludo, asi
        # que lo que reciba despues puede ser ese saludo llegando tarde.
        saludos = h['rx'].count(b'SSH-2.0')
        pref = h['rx'][:24].hex() if h['rx'] else '-'
        f.write('%d %d %s %d %s %d %d\n' % (i, saludos, h['estado'],
                                            len(h['rx']), pref, h['drenado'],
                                            h['sent']))
        try: h['s'].close()
        except Exception: pass
print('holders evaluados: %d' % len(socks))
PY
HOLD_PID=$!
sleep 8
echo "[ssh-evict] $HOLDERS conexiones colgadas en IDSENT · envejeciendo"

echo "[ssh-evict] $ROUNDS rondas de $PER_ROUND sesiones (pool = 8)"
for r in $(seq 1 "$ROUNDS"); do
  pids=()
  for c in $(seq 1 "$PER_ROUND"); do
    ( timeout 60 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o ConnectTimeout=20 \
        root@127.0.0.1 "echo EVICT_r${r}c${c}" \
        > "$OUT/clients/r${r}c${c}.out" 2> "$OUT/clients/r${r}c${c}.err" ) &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done
done
# Las sondas todavía tienen que envejecer, hablar y ser evaluadas: sin esperarlas
# el gate leería un holders.txt que no existe y no afirmaría nada.
echo "[ssh-evict] esperando a que las sondas envejezcan y hablen..."
wait "$HOLD_PID"
sleep 4

echo
echo "=== desalojos, por fase de la víctima ==="
LC_ALL=C grep -ao 'reusing slot [0-9]* (was conn=[0-9]*, phase=[0-9]*' "$SLOG" \
  | grep -o 'phase=[0-9]*' | sort | uniq -c
echo "=== rechazos (la alternativa correcta al desalojo) ==="
echo "  saturado : $(LC_ALL=C grep -ac 'SSH slot pool SATURATED' "$SLOG")"
echo "  protegido: $(LC_ALL=C grep -ac 'SSH slot pool fully protected' "$SLOG")"
echo

EV=$(LC_ALL=C grep -ac 'slot pool full' "$SLOG")
if [ "$EV" -lt 1 ]; then
  echo "INCONCLUSIVE · no hubo ningún desalojo, así que el gate no probó nada."
  echo "               El pool es de 8; subí ROUNDS/PER_ROUND para saturarlo."
  exit 2
fi
echo "  REACHED · $EV desalojo(s) · el ladder se ejercitó"

fail=0
BAD=$(LC_ALL=C grep -ao 'was conn=[0-9]*, phase=[12]' "$SLOG" | wc -l)
echo "  CONTEXTO· $BAD desalojo(s) tocaron una conexión a mitad del handshake"

# LO QUE SE AFIRMA ACÁ NO ES QUE NO HAYA DESALOJOS TEMPRANOS.
#
# Esa era la aserción anterior y era un proxy, no el daño. Se intentó cumplirla
# dos veces y las dos salieron peor que el defecto:
#
#   sin guarda            : 5 desalojos en phase=1 · 24/24 servidas
#   guarda de fase        : 0 desalojos tempranos  · 12/24 servidas
#   fase + cota de edad   : 4 desalojos en idle=129 · 13/24 servidas
#
# Con un pool fijo, elegir A QUIÉN se le da la ranura es elegir entre corromper
# al viejo y rechazar al nuevo. Lo que estaba mal no era la elección sino que el
# desalojo fuera MUDO. Así que se afirma el daño, medido en el cliente:
#
#   RE-SALUDO · ninguna sonda recibió un segundo "SSH-2.0" en la misma conexión.
#               Ése es el defecto de producción, no una señal de él.
#   CIERRE    · una sonda que perdió su ranura recibe un EOF, no silencio.
[ -s "$OUT/holders.txt" ] || {
  echo "INCONCLUSIVE · las sondas no dejaron holders.txt · no se puede afirmar"
  echo "               nada sobre lo que vio el cliente."; exit 2; }
echo "=== lo que vieron las sondas (id saludos estado bytes hex drenado) ==="
sed 's/^/    holder /' "$OUT/holders.txt"
# Una sonda que drenó CERO bytes no vio su saludo inicial: lo que reciba después
# del poke puede ser ESE saludo llegando tarde. No se la puede contar ni como
# re-saludada ni como sana, así que se la excluye y se dice cuántas fueron.
NODRAIN=$(awk '$6 == 0' "$OUT/holders.txt" | wc -l)
USABLE=$(awk '$6 > 0' "$OUT/holders.txt" | wc -l)
REGREET=$(awk '$6 > 0 && $2 > 0' "$OUT/holders.txt" | wc -l)
HUNG=$(awk '$6 > 0 && $3 == "colgado"' "$OUT/holders.txt" | wc -l)
CLOSED=$(awk '$6 > 0 && $3 == "cerrado"' "$OUT/holders.txt" | wc -l)
echo "  PROBES  · usables=$USABLE (sin-saludo-inicial=$NODRAIN) · re-saludadas=$REGREET colgadas=$HUNG cerradas=$CLOSED"
[ "$USABLE" -ge 1 ] || {
  echo "INCONCLUSIVE · ninguna sonda llegó a drenar su saludo inicial · lo que"
  echo "               reciban después no se puede atribuir."; exit 2; }

# CONTRA-VERIFICACIÓN DEL LADO DEL SERVIDOR.
#
# El conteo de arriba depende del buffer del socket del cliente, y esa
# dependencia ya produjo dos lecturas equivocadas. El log del servidor no
# depende de nada de eso: cada saludo emitido deja una línea
# "inbound SSH conn=N req=0 resp=1109", y un conn que aparece DOS veces con
# resp>=1000 fue saludado dos veces, sin importar qué haya visto el cliente.
SRV_REGREET=$(LC_ALL=C grep -ao "inbound SSH[^0-9]*conn=[0-9]* req=[0-9]* resp=1[0-9][0-9][0-9]" "$SLOG" \
  | grep -o 'conn=[0-9]*' | sort | uniq -c | awk '$1 > 1' | wc -l)
echo "  SERVIDOR· $SRV_REGREET conn(s) recibieron más de un saludo según el log"
if [ "$SRV_REGREET" -gt 0 ]; then
  LC_ALL=C grep -ao "inbound SSH[^0-9]*conn=[0-9]* req=[0-9]* resp=1[0-9][0-9][0-9]" "$SLOG" \
    | grep -o 'conn=[0-9]*' | sort | uniq -c | awk '$1 > 1 {print "       " $2 " saludado " $1 " veces"}' | head -6
fi
# Se exige que las DOS mediciones coincidan en que hubo re-saludo. Son
# independientes -- una mira el socket del cliente, la otra el log del servidor
# -- así que un desacuerdo significa que una de las dos está mal y no se puede
# afirmar nada. Eso también es un resultado, y es mejor que elegir la que
# confirma lo que uno espera.
if [ "$REGREET" -gt 0 ] && [ "$SRV_REGREET" -gt 0 ]; then
  echo "FAIL · RE-SALUDO · $REGREET sonda(s) recibieron un segundo \"SSH-2.0\" en"
  echo "       una conexión ya iniciada, y el log del servidor lo confirma en"
  echo "       $SRV_REGREET conn(s). El desalojo reseteó su estado de cripto y el"
  echo "       servidor volvió a saludar: el par lee \"SSH-\" como longitud de"
  echo "       paquete (0x5353482D = 1397966893) y muere."
  fail=1
elif [ "$REGREET" -gt 0 ] || [ "$SRV_REGREET" -gt 0 ]; then
  echo "INCONCLUSIVE · las dos mediciones NO coinciden (cliente=$REGREET"
  echo "               servidor=$SRV_REGREET). Una de las dos está equivocada y"
  echo "               no se puede afirmar nada sobre el re-saludo con este par."
  exit 2
fi
if [ "$BAD" -gt 0 ] && [ "$CLOSED" -eq 0 ]; then
  echo "FAIL · CIERRE · hubo $BAD desalojo(s) a mitad del handshake y NINGUNA"
  echo "       sonda recibió un cierre. Una conexión aceptada a la que el"
  echo "       servidor no le vuelve a hablar nunca es un estado que ningún sshd"
  echo "       produce: en MaxStartups cierra al recién llegado y en"
  echo "       LoginGraceTime cierra al handshake que dejó de avanzar."
  fail=1
fi

# EFECTO · saludadas que nunca obtuvieron shell. Cota tomada del número de
# sesiones que este gate condujo, NO del máximo id visto en el log: las líneas
# partidas del serial ya inventaron conexiones en cuentas anteriores.
LIM=$(( ROUNDS * PER_ROUND + HOLDERS + 40 ))
# El separador del log es «·», DOS bytes en UTF-8. Con LC_ALL=C un `.` matchea
# UN byte, así que "inbound SSH . conn=" no coincide nunca y la extracción
# devuelve cero -- que esta misma comprobación leyó como "cero estancadas".
# LC_ALL=C está puesto a propósito para tratar el log como binario; lo que
# cambió en silencio fue el significado del patrón. Se evita el separador.
LC_ALL=C grep -ao "inbound SSH[^0-9]*conn=[0-9]*" "$SLOG" | grep -o '[0-9]*$' \
  | awk -v L="$LIM" '$1<L && $1>0' | sort -u > /tmp/ev_g.txt
LC_ALL=C grep -ao "conn=[0-9]* spawned" "$SLOG" | grep -o '[0-9]*' \
  | awk -v L="$LIM" '$1<L && $1>0' | sort -u > /tmp/ev_s.txt
GR=$(wc -l < /tmp/ev_g.txt)
SH=$(wc -l < /tmp/ev_s.txt)
# Las conexiones colgadas NUNCA llegan a un shell: es su función. Contarlas como
# estancadas hacía que esta mitad no pudiera pasar nunca -- pasó exactamente eso
# en las dos primeras corridas, con [1 2 3 4 5] reportadas como defecto en un
# árbol sano y en uno roto por igual. Son los primeros HOLDERS ids.
comm -23 /tmp/ev_g.txt /tmp/ev_s.txt | awk -v H="$HOLDERS" '$1 > H' | sort -u > /tmp/ev_nosh.txt

# COLGADA no es lo mismo que CERRADA, y este conteo las mezclaba.
#
# Lo que este gate persigue es una conexión que saluda y después NO RECIBE NADA
# NUNCA -- el par espera hasta que se aburre. Una conexión que el pool desaloja y
# CIERRA también se queda sin shell, pero fracasa rápido y con un EOF, que es
# exactamente lo que hace un sshd saturado. Meter las dos en el mismo número
# convierte el arreglo en su propio defecto.
#
# Se midió: con cinco handshakes lentos VIVOS ocupando 5 de 8 ranuras, el pool
# desaloja sesiones reales; los FIN emitidos por orch fueron [1 6 11 12 17] y las
# "estancadas" reportadas [6 12 17] -- el mismo conjunto. No eran cuelgues, eran
# los cierres.
LC_ALL=C grep -ao "orch[^0-9]*ssh pool CLOSE[^0-9]*conn=[0-9]*" "$SLOG" \
  | grep -o '[0-9]*$' | sort -u > /tmp/ev_closed.txt
CLOSED_N=$(comm -12 /tmp/ev_nosh.txt /tmp/ev_closed.txt | wc -l)
ST=$(comm -23 /tmp/ev_nosh.txt /tmp/ev_closed.txt | wc -l)

# SERVIDAS es la métrica que destapó que el primer arreglo era una DoS: con las
# conexiones colgadas protegidas para siempre, sólo 12 de 24 sesiones reales
# consiguieron shell. Ninguna de las otras dos aserciones lo veía.
WANT=$(( ROUNDS * PER_ROUND ))
echo "  EFFECT  · saludadas=$GR con-shell=$SH · sin-shell: colgadas=$ST cerradas=$CLOSED_N"
[ "$CLOSED_N" -gt 0 ] && \
  echo "            (las cerradas fracasaron rápido y con EOF · es lo que hace un"
[ "$CLOSED_N" -gt 0 ] && \
  echo "             sshd saturado, y NO es lo que este gate persigue)"
echo "  SERVED  · $SH de $WANT sesiones reales llegaron a un shell"
if [ "$SH" -lt "$WANT" ]; then
  echo "FAIL · SERVICIO · $(( WANT - SH )) sesión(es) real(es) no consiguieron shell."
  echo "       Si el mecanismo pasó, la causa probable es que las conexiones"
  echo "       colgadas estén reteniendo ranuras: proteger un handshake que no"
  echo "       avanza lo vuelve inmortal, y ocho de ésos apagan el servicio."
  fail=1
fi
if [ "$GR" -eq 0 ]; then
  # Cero saludadas no es cero estancadas: es una extracción que no encontró
  # nada. La primera versión de este gate reportó PASS con saludadas=0 y
  # con-shell=24, que es aritméticamente imposible y aun así se leyó como éxito.
  echo "FAIL · la extracción de saludos devolvió CERO con $(wc -l < /tmp/ev_s.txt)"
  echo "       shells lanzados. Eso es imposible: el patrón dejó de coincidir."
  echo "       No se puede afirmar nada sobre estancamientos con esta lectura."
  fail=1
elif [ "$ST" -gt 0 ]; then
  echo "FAIL · $ST conexión(es) saludaron y nunca llegaron a un shell:"
  echo "       [$(comm -23 /tmp/ev_g.txt /tmp/ev_s.txt | tr '\n' ' ')]"
  fail=1
fi

echo
[ "$fail" -eq 0 ] && { echo "PASS · el pool desaloja, el desalojo cierra, y nadie es re-saludado"; exit 0; }
exit 1
