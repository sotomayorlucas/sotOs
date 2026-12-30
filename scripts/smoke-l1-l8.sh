#!/bin/bash
# sotOs · L1-L8 smoke regression check
#
# Boots the kernel + root + orchestrator in QEMU, captures serial
# stdout for ~30 seconds, then greps for the headline lines from
# each milestone. Exit 0 only when all requested raw substrings exist, 1 for missing results,
# 2 for inconclusive coverage/reconstruction. The normalized log is diagnostic.
# This is a smoke signature check, not emitter authentication: guest output and
# command echoes share the serial and can contain the same substrings.
#
# Usage:
#   bash scripts/smoke-l1-l8.sh            # 4096 MiB, like `just run-headless`
#   SMOKE_MEM=8192 bash scripts/smoke-l1-l8.sh
#   SMOKE_TIMEOUT=900 bash scripts/smoke-l1-l8.sh   # alcanzar la cola de la bateria
#
# Designed to be runnable from CI once the build is current.  Does
# NOT rebuild · assumes `just build` has produced fresh images.
#
# ---------------------------------------------------------------------------
# LO QUE QUEDA ROJO, Y POR QUE (auditado 2026-09-16 · no re-derivarlo)
#
# Los que fallan hoy NO son marcadores renombrados.  Comparten una causa: el
# guion de la demo corre TODO como trusted/Tier-0, y el propio serial lo dice:
#
#   [functor] pid=1 trusted · tier-pin · would promote → 1 · suppressed
#
# Con las promociones suprimidas, la ruta del ATACANTE Tier-2 nunca se ejecuta,
# y con ella no aparecen:
#   L6·silenced, L7·canary (admin/backer/ops), L8·canary-log, A3·anomaly,
#   A3·round-trip, sotFS-θ (RANSOMWARE), sotNet-β-4, γ-Phase-3-D.
#
# Que el codigo sigue ahi se verifico uno por uno: `SILENT (rollback` vive en
# src/lucas/handlers_fs.c, las filas canary de /etc/passwd en
# src/lucas/backends_static.c, `anomaly-driven promotion` en src/orch/main.c,
# `RANSOMWARE candidate` en src/sotfs/graph_curvature.c.  Y varios SI aparecen
# en el arranque INTERACTIVO (el de bbsh, que es donde vive el atacante): en el
# serial de gate-egress-dns estan `[vfs] TIER 2 · canary content active` y
# `[canary] pid=1 read /etc/passwd`.
#
# O sea que esto no es deuda de strings: es que estas firmas pertenecen a la
# ruta interactiva, no a la bateria scripteada, y este gate quedo apuntando a
# la bateria.  Se dejan ROJAS a proposito — tapar un gate que reporta una
# brecha de cobertura real es peor que verlo rojo.  El arreglo de verdad es
# moverlas a un gate de la ruta interactiva (el patron de
# tools/gtk3-demo-window-gate.sh: F12 + tipear) o hacer que la bateria spawnee
# un sotbox Tier-2 de verdad.
#
# Cinco chequeos esperaban textos que el codigo dejo de imprimir (dos de seL4, tres que
# perdieron una letra griega) y fallaron en todos los arranques desde entonces.  Ahora
# tests/host/repository/test_gate_markers.py rechaza un chequeo de esta tabla que ninguna
# fuente pueda satisfacer.
# ---------------------------------------------------------------------------

set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# An explicitly requested replay must never fall back to a live boot if its
# path was lost by a caller's shell expansion.
if [[ ${SMOKE_REPLAY_LOG+x} && -z "${SMOKE_REPLAY_LOG:-}" ]]; then
  echo "INCONCLUSIVE · SMOKE_REPLAY_LOG is set but empty; refusing live boot" >&2
  exit 2
fi
LOG="${SMOKE_REPLAY_LOG:-${SMOKE_LOG:-$(mktemp -t sotos-smoke-XXXXXX.log)}}"
# El log del arranque es la unica evidencia de por que un gate fallo, y esta
# receta lo borraba siempre: diagnosticar un rojo obligaba a re-arrancar la
# maquina para volver a mirarlo. SMOKE_KEEP_LOG=1 lo conserva y avisa donde,
# y SMOKE_LOG=<ruta> lo pone en un lugar fijo.
# SE CONSERVA SOLO CUANDO FALLA, que es cuando hace falta.
#
# Antes era todo o nada: sin SMOKE_KEEP_LOG se borraba SIEMPRE, tambien en un
# rojo, y diagnosticarlo obligaba a re-arrancar la maquina entera (~10 min con
# el build-full). Con la variable puesta se conservaba siempre, y cada corrida
# verde dejaba ~5 MB tirados en /tmp.
#
# Un log de una corrida verde no le sirve a nadie; el de una roja es la unica
# evidencia que hay. Asi que el trap mira el codigo de salida: si fallo, lo
# conserva y dice donde; si paso, lo borra. SMOKE_KEEP_LOG=1 sigue existiendo
# para forzar que se conserve tambien en verde.
#
# Esto no es hipotetico: una corrida 53/3 se perdio por no tener el log, y sin
# el no se pudo cerrar (docs/known-gaps.md 9p).
trap 'rc=$?;
      if [[ $rc -ne 0 || -n "${SMOKE_KEEP_LOG:-}" || "${SOTOS_SMOKE_KEEP:-0}" = "1" || -n "${SMOKE_REPLAY_LOG:-}" ]]; then
        echo "log del arranque conservado en $LOG" >&2
      else
        rm -f "$LOG" "$LOG.norm"
      fi' EXIT

# Replay existing raw evidence without booting or requiring build artifacts.
if [[ -n "${SMOKE_REPLAY_LOG:-}" ]]; then
  [[ -f "$LOG" ]] || { echo "INCONCLUSIVE · replay log missing: $LOG" >&2; exit 2; }
else
KERNEL="$ROOT/build/images/kernel-x86_64-pc99"
INITRD="$ROOT/build/images/sotOs-root-image-x86_64-pc99"

if [[ ! -f "$KERNEL" || ! -f "$INITRD" ]]; then
  echo "FAIL · build artifacts missing.  Run 'just build' first." >&2
  exit 2
fi

# 4096 MiB, matching every `just run*` recipe.  At 2048 the orchestrator runs
# out of delegated untypeds during orch_bootstrap_init (vka_alloc_endpoint
# fails), virtio-blk never reaches DRIVER_OK, the binstore header read fails and
# every SPAWN after that is NAKed with "SPAWN before BOOTSTRAP" — the whole
# battery fails for a reason that has nothing to do with the code under test.
MEM="${SMOKE_MEM:-4096}"

# 120 -> 300 s, con una medicion detras.  Hasta el 2026-09-16 la bateria
# scripteada ABORTABA a las ~27k lineas (un `dns install` con argumentos mal
# parseados devolvia -1 y el loop hacia `break`), asi que 120 s alcanzaban de
# sobra: no porque la bateria fuera corta, sino porque se cortaba sola.  Con eso
# arreglado corre entera: medido, 900 s dan 70283 lineas y TODAVIA no llega a
# `scripted demo complete`.
#
# 300 s era un compromiso explicito, no el numero correcto: alcanzaba para la
# mayor parte de las firmas L1-L8 sin convertir el gate en una espera de 15
# minutos.  Dejo de alcanzar el 2026-09-17, y por una razon medida.
#
# 300 -> 600 s.  pipe2() dejo de descartar O_NONBLOCK (handlers_fs.c), que era
# un flag aceptado-y-descartado — el cliente pedia un pipe no bloqueante y
# recibia uno bloqueante.  Con la semantica correcta, el pipeline de dpkg/apt
# pasa de parkear a girar en EAGAIN, y la bateria tarda aproximadamente el
# doble.  Medido, mismo build, mismo dia:
#
#   300 s -> 28 passed / 25 failed   (no llega ni al prompt del shell)
#   600 s -> 40 passed / 13 failed   (equivalente a la linea de base 41/12;
#                                     la 13a firma rota entre corridas)
#
# Esto NO es el numero correcto tampoco, y la causa de fondo esta identificada:
# LUCAS_PIPE_BUF_SIZE es 4096 y Linux usa 65536 (F_GETPIPE_SZ lo reporta, asi
# que ademas es observable por el guest).  Con lecturas bloqueantes un buffer
# de 4 KiB no se notaba; con O_NONBLOCK real el pipeline queda limitado por
# syscalls.  Agrandar el buffer es el arreglo, y es un cambio propio: 64 KiB x
# LUCAS_PIPE_POOL(64) son 4 MiB estaticos en orch y hay que medir el pool antes.
TIMEOUT="${SMOKE_TIMEOUT:-600}"

echo "Booting sotOs in QEMU (${TIMEOUT}s budget · ${MEM} MiB · virtio-blk per-read log throttled)..."
timeout "$TIMEOUT" qemu-system-x86_64 \
  -m "$MEM" -display none -serial stdio -enable-kvm -cpu host \
  -kernel "$KERNEL" -initrd "$INITRD" \
  -drive file="$ROOT/build/images/sotfs.img",format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  > "$LOG" 2>&1 || true
fi

# Expected signatures, one per milestone where reachable in a
# single boot (subject to the known allocman-pool limit · see the
# in docs).
declare -a CHECKS=(
  # L1 boot · kernel loaded + root + orchestrator alive.
  # La linea del kernel es la de sotKernel al entregar la maquina a root (era la de seL4).
  "L1·kernel:root: module [0-9a-f]+ \\([0-9]+ bytes\\) loaded"
  "L1·root:\\[root\\] bootstrap OK"
  "L3a·orch:\\[orch\\] BOOTSTRAP "
  # L4 sotShell + asymmetry tagline
  "L4·sotshell:sotos> sotinfo"
  "L4·tagline:you are NOT on Linux. you are on sotOs."
  # L5 profile switch.
  #
  # Era "profile = UBUNTU". La bateria corre el perfil ALPINE desde hace
  # rato, asi que esto afirmaba una ELECCION del demo, no una capacidad del
  # producto: el conmutador de perfil funciona igual sea cual sea el que se
  # elija. Se afirma que el conmutador CORRIO y dijo cual eligio.
  "L5·profile:\\[vfs\\] profile = (ALPINE|UBUNTU|DEBIAN)"
  # L6 modo silenciado · la escritura Tier-1 se revierte sin decirlo.
  # handlers_fs.c:540 lo emite para una caja en modo silenciado; la bateria
  # actual no arranca ninguna, asi que el camino no se ejercita.
  "L6·silenced:\\[silenced\\] pid=[0-9]+ write@@\\[silenced\\]"
  "L6·silenced:la base intacta \\(#[0-9]+\\)|SILENT, no sale de la caja@@\\[silenced\\]"
  # L7 Tier 2 · contenido canario.
  #
  # Los cuatro dependen del triple Tier-2, que siembra orch_handle_validate
  # (main.c:385) al llegar ORCH_OP_VALIDATE, y ESO lo dispara el comando de
  # operador `validate`. El demo guionado no lo tipea, asi que estos cuatro
  # no podian pasar nunca en un `just smoke` -- llevaban anos como rojos
  # permanentes sin que nadie los mirara.
  #
  # Nota aparte sobre TIER 2: afirma el flip GLOBAL vfs_set_tier(2), y el
  # diseno se movio a resolucion POR LLAMADOR (persona_table, backends_static
  # :1519). El flip global sigue existiendo y sigue siendo correcto cuando
  # corre, pero es el camino viejo.
  "L7·tier2:\\[vfs\\] TIER 2 · canary content active@@\\[validate\\] "
  # Los tres afirmaban el CONTENIDO literal del /etc/passwd canario, y ese
  # contenido se le sirve al invitado: no pasa por el serial salvo que algo
  # lo imprima. Con la bateria completa el canario SI se activa y SI se lee
  # ([canary] pid=1 read /etc/passwd . count=1), pero el eco no existe. Ademas
  # la carnada cambio de persona (prod-db-01), asi que admin/backer/ops ya no
  # son el juego actual. Se afirma la LECTURA, que es el hecho que importa
  # --alguien mordio-- y que ademas lleva el contador.
  "L7·canary:\\[canary\\] pid=[0-9]+ read /etc/passwd · count=[0-9]+@@\\[validate\\] "
  # L8 canary-access tracking · backends_static.c:1834 lo emite cuando una
  # caja Tier-2 lee un /etc canario. Mismo driver que L7: sin `validate` no
  # hay caja Tier-2 que lea nada.
  #
  # OJO con el prefijo: [canary] lo usan DOS subsistemas sin relacion, este y
  # el canario grafico de orch/canary_screenshot.c ("[canary] init 1280x720
  # 900 frames"). Hoy los patrones no se pisan, pero un grep de [canary] a
  # secas matchea el otro.
  "L8·canary-log:\\[canary\\] pid=[0-9]+ read /etc/passwd@@\\[validate\\] "
  # obsd-β · la pileta de entropia se siembra en el bootstrap de orch.
  #
  # Era "[orch] arc4random seeded". El sembrador se reescribio entero (el
  # viejo tomaba rdtsc mas el byte bajo de cada paddr, y decia que rdrand
  # habia contribuido cuando no) y la linea de hoy nombra cuantas fuentes de
  # hardware hubo, que afirma MAS que la anterior.
  "obsd-β·arc4random:\\[entropy\\] pool seeded · hardware-backed"
  # obsd-γ: guard-page + ASLR jitter log line from LucAs_sys_mmap
  "obsd-γ·guard:\\[mmap\\] pid=[0-9]+ obsd-[^ ]* vaddr="
  # sotFS-α Phase 2: DPO graph backend mounted at /tmp
  "sotFS-α·mount:\\[sotfs\\] mounted /tmp · root_id="
  # sotFS-α Phase 2 demo: busybox cat reads DPO-graph content
  "sotFS-α·demo:HOLA from sotFS"
  # sotFS-β: STO transaction log lines wrap each DPO rewrite
  "sotFS-β·sto:\\[sto\\] tx=[0-9]* COMMIT"
  # A3·anomaly: el motor de reglas de anomalia promueve de tier.
  #
  # Era "trigger=write_count". Ese camino se rediseno: la promocion es
  # REPLY-DRIVEN (anomaly contesta el Call de orch en vez de hacer el suyo,
  # ver src/anomaly/main.c:377), y el marcador quedo huerfano. Lo que
  # importaba --que el motor decide una promocion-- lo dice esta linea.
  "A3·anomaly:\\[anomaly\\] pid=[0-9]+ .*promote Tier [0-9]+"
  # ANOMALY·test · el veredicto del fixture, que NADIE leia.
  #
  # La precondicion lleva DOS anclas (regla 2 de arriba) porque ya se perdio
  # una vez: en una corrida `[anomaly-test] alive` salio empalmada y estos dos
  # chequeos figuraron "no ejercitados" con `ALL PASS` y `unlink burst`
  # PRESENTES en el log. El eco del demo es el segundo testigo.
  #
  # Su encabezado promete "[anomaly-test] ALL PASS" como marcador del gate, y
  # el gate no existia. Consecuencia: venia imprimiendo FAIL en los cinco
  # arranques de los que hay log, por dos causas distintas, sin que nadie lo
  # notara --el recon de credenciales no puntuaba (el clasificador no cubria
  # la carnada) y contaba como falla propia los borrados que el aislamiento le
  # dropeaba--. Un fixture cuyo veredicto nadie lee no es un fixture.
  "ANOMALY·test·verdict:\\[anomaly-test\\] ALL PASS@@sotos> anomaly-test|\\[anomaly-test\\] alive"
  # ...y la otra mitad: que el aislamiento efectivamente le corte la rafaga.
  # Se afirma la FORMA, no el numero: cuantos borrados llegan al grafo antes
  # de que la caja cruce T2 depende de los pesos del motor de anomalia y de si
  # la regla de curvatura lo caza antes, que son de otros modulos. Un
  # `contained=0` se lee a ojo y quiere decir que la rafaga entera paso sin
  # que nada la tocara.
  "ANOMALY·test·contenido:\\[anomaly-test\\] unlink burst · 6 requested · [0-9]+ contained@@sotos> anomaly-test|\\[anomaly-test\\] alive"
  # sotFS-η·graph_curvature: Forman-Ricci curvature monitor emits [graph-curvature] line after init
  "sotFS-η·graph_curvature:\\[graph-curvature\\] op=sotfs:.* mean_k="
  # sotFS-ζ·install: canary-installing API installs bait credential file (canary value)
  #
  # Era el literal AKIAFAKECANARY0SOTOS. El senuelo cambio a una clave que
  # NO se delata sola (AKIA5XK7QJ3NVB8TPLM2): una credencial trampa cuyo
  # valor dice "FAKE CANARY" es un tell, asi que el producto mejoro y el
  # chequeo se quedo. Se afirma la FORMA de una access key de AWS, que es
  # lo que hace creible al senuelo, en vez de un valor que va a rotar.
  "sotFS-ζ·install:AKIA[A-Z0-9]{16}"
  # sotFS-ε·mirror · escritura Tier-2 desviada al camino aislado.
  # Necesita una caja Tier-2 escribiendo: mismo driver que L7/L8.
  "sotFS-ε·mirror:\\[isolated\\] pid=[0-9]+ tier=2 · sotfs@@\\[validate\\] "
  # sotFS-ι·functor: deception functor transition log line (anomaly probe fires F_0→F_1)
  "sotFS-ι·functor:\\[functor\\] pid=. transition .* → F_"
  # sotFS-γ·wal: WAL emitter fires for committed DPO rewrites.
  #
  # `tx=.` matched exactly ONE character and only ever passed by luck: it needed
  # an install to land while the transaction counter was still single-digit.
  # Block maps shifted the record order and the first install now runs at tx=14,
  # so the check went MISSING while the emitter was working fine. It asserted the
  # transaction id's WIDTH, which is nothing anyone meant to depend on.
  #
  # `blkmap` is accepted alongside `install` because a write's bytes are no
  # longer journalled as content: a non-empty install emits a block map, and only
  # a zero-length one still emits KIND_INSTALL. Either proves the same thing this
  # check exists for -- that a committed DPO rewrite reached the WAL.
  "sotFS-γ·wal:\\[wal\\] tx=[0-9]+ kind=(install|blkmap)"
  # virtio-blk Phase 2b: PCI discovery finds the virtio-blk device on bus 0
  "virtio-blk·discovery:\\[virtio-blk\\] FOUND at"
  # virtio-blk Phase 2c: virtqueue init + first block read succeeds
  # CUALQUIER sector, no el 0: el ancla tiene que REPETIRSE.
  #
  # Este chequeo pedia `read sector 0 OK`, y antes de eso
  # `read sector 0 OK · first 16 bytes:`, acortado justamente porque un
  # empalme se lo habia comido. Volvio a caerse igual, con la linea presente:
  #
  #     [virtio-blk] read sector[ 0 OK · first 16 bytes: 42 4c 54 53 ...
  #
  # un `[` suelto entre `sector` y `0`. serial-normalize no lo repara: detecta
  # al intruso por su marcador `[tag] ` y este no tiene, que es el caso que el
  # propio script documenta como no cubierto.
  #
  # De ahi la regla que faltaba, y que es la general: ACORTAR EL ANCLA NO
  # DEFIENDE, porque el empalme puede caer en cualquier byte de lo que quede.
  # Lo que defiende es que el ancla aparezca MUCHAS VECES: un arranque emite 15
  # `read sector N OK`, asi que un empalme daña una y quedan 14. Medido sobre el
  # log de la corrida que fallo (12 corridas, 1 rojo, known-gaps 9z):
  #     `read sector 0 OK`       -> no matchea
  #     `read sector [0-9]+ OK`  -> matchea
  #
  # No se pierde lo que el chequeo afirma: una lectura de bloque que completa
  # prueba la virtqueue entera (request encolado, status escrito, datos leidos),
  # y que sea el sector 0 no lo verificaba nadie -- un grep no mira el orden.
  "virtio-blk·read:read sector [0-9]+ OK"
  # sotFS-γ·persist: Phase 2d · WAL backend swapped to virtio-blk persistent storage
  "sotFS-γ·persist:\\[sotfs\\] WAL backend = virtio-blk"
  # sotNet-β-1·discovery: virtio-net PCI device found on bus 0
  "sotNet-β-1·discovery:\\[virtio-net\\] FOUND at"
  # sotNet-β-2·init: virtio-net queue setup completes with DRIVER_OK
  "sotNet-β-2·init:\\[virtio-net\\] init done · DRIVER_OK"
  # sotNet-β-3·init: sotnet minimal stack initialised with our IP + MAC
  "sotNet-β-3·init:\\[sotnet\\] init · IP="
  # sotNet-β-4 · un sendto sale por la pila sotnet (sotnet.c:483).
  #
  # Dos cosas estaban mal. El binario udp_send.bin existia y estaba empaquetado
  # en el CPIO de orch desde hacia rato; lo que no existia era un comando que
  # lo lanzara, asi que nadie mandaba un datagrama nunca. Ahora la bateria
  # corre `udp-send`.
  #
  # Y la precondicion era incorrecta: `sendto(fd=` solo lo imprimen los
  # caminos de DESCARTE de handlers_net.c. El camino normal --el que SI emite
  # el marcador que este chequeo busca-- no imprime esa cadena, o sea que una
  # corrida exitosa se reportaba "no ejercitado". La precondicion correcta es
  # que el fixture haya arrancado.
  "sotNet-β-4·sendto:\\[sotnet-[^]]*\\] UDP send@@\\[udp-send\\] spawned"
  # L10 full: PTY VFS backend mounted at /dev/p alongside /proc + / + /tmp
  "L10·pty-mount:installed mount table \\(4 entries"
  # C5-A: Path-D anomaly-ext arrancado · escuchando en su EP.
  #
  # Figuraba como uno de los tres chequeos "no deterministas". La linea esta
  # SIEMPRE; lo que falla es que el serial la parte, y el ancla unica no
  # alcanzaba. Medido sobre tres arranques, la MISMA linea sale distinta cada
  # vez:
  #
  #  boot7  [anomaly-ext] spawned · receiving on EP slot=8 · orch callback EP=9 ...
  #  boot8                          receiving on EP slot=8 · orch callback EP=9 ...
  #  boot10 [anomaly-ext] spawned · receiving aly_event_slot=8 callback_slot=9 ...
  #
  # boot8 perdio el prefijo. boot10 perdio el medio Y le entro la cola de OTRA
  # linea (`anomaly_event_slot=8 callback_slot=9 procd_ep_slot=10`, que es de
  # `[orch] anomaly ready`). O sea que no son bytes que se caen: son dos
  # escritores intercalandose en el puerto serie sin arbitrar. Ver
  # docs/known-gaps.md.
  #
  # Por eso el chequeo pide DOS anclas alternativas de la misma linea en vez
  # de una: un empalme se come una o la otra, no las dos. Sigue fallando si la
  # linea no esta, que es lo que el chequeo tiene que medir. Anclarse mas
  # corto no arregla nada, porque cualquier tramo es partible.
  "Path-D·anomaly-spawn:receiving on EP slot=|\\[anomaly-ext\\] spawned"
  # A3 Phase-B round-trip · el evento llega al proceso anomaly EXTERNO.
  #
  # Afirmaba "[orch] anomaly-driven promotion", que es el handler del Call de
  # anomaly hacia orch (main.c:4755, badge 0xA005). Ese camino se reemplazo
  # por uno REPLY-DRIVEN --anomaly contesta el Call de orch en vez de hacer el
  # suyo, para no reentrar-- asi que el handler quedo muerto para esta ruta y
  # el marcador no puede aparecer.
  #
  # Junto con A3·anomaly (que afirma que la promocion se APLICO) esto cierra
  # el lazo: aca se afirma que el evento cruzo a OTRO PROCESO, que es la mitad
  # que la otra no cubre.
  "A3·round-trip:\\[anomaly-ext\\] event pid=[0-9]+ kind=@@\\[validate\\] "
  # sotFS-θ · el detector Forman-Ricci de ransomware.
  #
  # HISTORIA, porque explica por que este chequeo cambio tres veces.
  #
  # 1) Rojo permanente, y NO era una asercion vieja: el marcador existia, la
  #    regla estaba compilada y no disparaba. Medido sobre un arranque
  #    completo (1024 commits) la mayor caida de la media producida por una
  #    caja NO exenta fue 0.199 contra un umbral de 2.000. El umbral no
  #    estaba mal calibrado: la cantidad se diluye con 1/E y el grafo llego a
  #    2048 aristas, asi que para tocarlo hacia falta un directorio de ~1024
  #    entradas. Codigo muerto.
  #
  # 2) Se le puso una precondicion que nombraba un fixture inexistente
  #    (`sotos> ransomware-demo`, un comando de sotshell que no existia), o
  #    sea que paso de rojo permanente a "no ejercitado" permanente. Honesto,
  #    pero tampoco podia fallar.
  #
  # 3) HOY: la Regla 1 se reescribio como una regla LOCAL --la κ de la
  #    arista que se fue, recuperada exacta de los agregados de grado-- y la
  #    firma que busca es una CADENA de borrados en un mismo directorio. Y el
  #    comando que la precondicion nombraba ahora existe: `ransomware-demo`
  #    arma /tmp/docs con 8 documentos y 8 gemelos .enc y drena los
  #    originales.
  #
  # El fixture no escribe un solo byte, y no es un descuido: un write le da
  # score al motor de anomalia y CERO al detector (escribir en un archivo que
  # ya existe no mueve ni una arista del grafo), asi que escribir solo
  # serviria para que el guard de Tier 1 le rechace los open(O_CREAT) a mitad
  # de la puesta en escena. Con todo creado gratis, el drenaje arranca con
  # score 0 y seis borrados llegan al grafo antes de que Tier 2 dropee el
  # resto: al detector le alcanza con tres (SOTFS_DRAIN_RUN_MIN).
  #
  # La regla entera se ejercita ademas en host, sin arrancar la maquina:
  # `just test-curvature-unit` (casos 9 a 13) fija la identidad de la que
  # sale la κ local, las cuatro formas benignas que NO tienen que disparar,
  # y el teorema de que el ransomware que RENOMBRA es invisible.
  "sotFS-θ·fixture:\\[ransom\\] staged 8 documents@@\\[ransom\\] "
  "sotFS-θ·trigger:\\[sotfs-θ\\] RANSOMWARE candidate@@\\[ransom\\] staged 8 documents"
  # sotFS-θ·contenido: la otra mitad de la demostracion. El fixture NO termina
  # su guion: pide ocho borrados y el aislamiento de Tier 2 le corta los
  # ultimos. Se afirma la FORMA de la linea, no los numeros: el reparto exacto
  # depende de los pesos del motor de anomalia, que son de otro modulo y van a
  # cambiar. Un `contained=0` se lee a ojo en el log y quiere decir que la
  # contencion no actuo.
  "sotFS-θ·contenido:\\[ransom\\] originals deleted ok=[0-9]+ contained=[0-9]+@@staged 8 documents|\\[ransom\\] alive"
  # sotFS-θ·margen: el instrumento que imprime la corrida de drenaje mas larga
  # que produjo trafico NO exento, contra el umbral que hace falta. Es lo que
  # impide que la regla se vuelva inalcanzable en silencio otra vez: si el
  # numero se queda corto, el arranque lo dice. Sin precondicion a proposito:
  # imprime a los 128 commits y despues cada 512, o sea que cualquier arranque
  # que llegue a montar el FS lo tiene.
  "sotFS-θ·margen:\\[sotfs-θ\\] margen · [0-9]+ commits"
  # C5-A: el mkdir del operador es una op REAL del VFS por el camino de IPC.
  #
  # Pedia la transaccion STO, y esa solo existe cuando el directorio NO estaba.
  # El script de humo no borra build/images/sotfs.img, asi que a partir del
  # primer arranque /tmp/operator-dir queda creado y el mkdir del demo devuelve
  # rc=-17 (EEXIST) sin abrir tx. Medido: CERO transacciones sotfs:mkdir en un
  # arranque completo, sobre 226 tx en total. O sea que este chequeo estaba
  # midiendo "esta imagen es nueva", no "el mkdir es real".
  #
  # Es la misma trampa que §10: la suite corre contra imagenes recien nacidas,
  # que es el unico estado en el que ciertos defectos no existen. Y hay mas
  # pasos del demo que son de un solo uso por imagen; este es el que se noto.
  #
  # Lo que se puede probar con una imagen reusada, y es lo que el chequeo dice
  # llamarse: que el comando llego al backend por IPC y volvio con un errno
  # POSIX de verdad. La tx sigue valiendo cuando esta. Si el mkdir dejara de
  # llegar al backend, no aparece ninguna de las dos y esto FALLA.
  # La segunda alternativa es la linea del BACKEND, no la del shell: el shell
  # reporta `FAILED (rc=1)`, que es la etiqueta generica del IPC y no prueba
  # que sotfs haya contestado. `SOTFS_MKDIR path=... rc=-17` si. Y va sin el
  # prefijo [orch] a proposito: el serial parte lineas (ver 9g), y en el
  # arranque donde se midio esta salio como `otShell SOTFS_MKDIR path=...`.
  "sotShell·mkdir:\\[sto\\] tx=[0-9]* BEGIN op=sotfs:mkdir|SOTFS_MKDIR path=/tmp/operator-dir rc=-?[0-9]+"
  # C5-A: sotShell ls post-mkdir · el listado del VFS responde.
  #
  # Eran "8 entries". Hoy son 16, y van a ser otro numero en cuanto el demo
  # cree un archivo mas: el conteo es del CONTENIDO del demo, no del ls. Se
  # afirma que el ls corrio y devolvio un listado no vacio.
  "sotShell·ls:sotos> ls /tmp · [1-9][0-9]* entries"
  # C5-A: sotShell grep command executed against honey-aws-creds
  "sotShell·grep:sotos> grep aws_access /tmp/honey-aws-creds"
  # C5-A: sotShell tail command executed against honey-readme
  "sotShell·tail:sotos> tail /tmp/honey-readme.txt"
  # γ Phase 3-D-1 · el servidor synth elige un perfil de respuesta por pid.
  #
  # Esperaba el prefijo [orch]; la linea la emite net-synth y lleva el suyo
  # ([synth-srv] response_profile=SYNTHETIC-C2 . pid=N). El lazo funciona --lo
  # dispara tls_probe.bin, el segundo del triple-- y lo que fallaba era de
  # quien se esperaba la linea.
  "γ-Phase-3-D·loop:\\[synth-srv\\] response_profile=.* · pid=[0-9]+@@\\[validate\\] "
  # C5-A: L4-Phase-C · el demo guionado termina limpio.
  #
  # Esperaba "polling for interactive input". La linea dice hoy
  # "idle-poweroff (stays alive while probed)": el shell dejo de quedarse en
  # un poll y pasa a apagado por inactividad, que es otro final y no un
  # final peor. Se afirma que el demo llego al final.
  "L4-Phase-C·prompt:\\[sotshell\\] scripted demo complete"
  # sotNet-ζ/ε · el tripwire de dominios canarios.
  #
  # "el comando consulta otra cosa" era la lectura correcta a medias. El demo
  # consultaba un FANTASMA: `ransomware-pay.example.` no esta en la tabla
  # desde que dns.c:136-139 cambio los senuelos por nombres que no se delatan
  # solos. Daba MISS, la precondicion @@HIT no se cumplia, y el chequeo se
  # reportaba "no ejercitado" -- o sea que el mecanismo pensado para no
  # confundir un camino no pisado con una rotura estaba tapando una rotura.
  #
  # Ahora el demo consulta un senuelo VIVO y la precondicion es que el comando
  # haya CORRIDO (HIT o MISS), no que haya acertado. Si vuelve a consultar un
  # fantasma, esto FALLA en vez de saltearse. Y se afirma la forma + el sufijo
  # "(CANARY · tripwire armed)" en vez de un literal que ya se pudrio una vez.
  "sotShell·dns-lookup:\\[dns\\] HIT · .*\\(CANARY · tripwire armed\\)@@\\[dns\\] "
  # anomaly·dns-hit · la precondicion anterior era directamente incorrecta.
  #
  # `[dns] HIT` lo emite cmd_dns_lookup, que es 100% del lado CLIENTE: pide la
  # tabla por ORCH_OP_DNS_LIST y compara con strcmp. Nunca notifica a anomaly.
  # Son subsistemas sin relacion, asi que el chequeo se condicionaba sobre un
  # marcador que no prueba nada sobre lo que mide.
  #
  # El productor real es dns_lookup() del lado servidor, que imprime
  # `[dns] synth A record` JUSTO ANTES de notificar (sotnet/dns.c:198). Esa es
  # la precondicion correcta: si esa linea esta y el [anomaly-ext] no aparece,
  # eso SI es el puente roto, que es lo que este chequeo tiene que medir.
  #
  # Aviso para el dia que se ponga intermitente: el aviso viaja por un
  # sot_NBSend fire-and-forget (backends_sotnet.c:62). Si el receptor no esta
  # parado en su Recv, el mensaje se pierde en silencio. El probe corre en el
  # bootstrap de orch, despues de que root resume el proceso anomaly
  # (root/main.c:876) y le entrega BOOTSTRAP (root/main.c:1663), asi que el
  # orden es PROBABLE pero seL4 no promete que el TCB de anomaly ya haya
  # corrido hasta su Recv. Si esto empieza a parpadear, la respuesta NO es
  # bajarle la exigencia: es mover el probe a despues de
  # `[anomaly-ext] spawned`, no adivinar.
  "anomaly·dns-hit:\\[anomaly-ext\\] DNS HIT@@\\[dns\\] synth A record"
  # γ Phase 3-D-2 · redireccion synth pedida por el operador.
  # Los dos los maneja el comando `synth-trigger`, que el demo no tipea.
  "sotShell·synth-trigger:\\[synth-trigger\\] orch acknowledged@@sotos> synth-trigger"
  "γ-Phase-3-D-2·queue:\\[sotnet-[^]]*\\] queued recv · pid=@@sotos> synth-trigger"
  # PR1: procd Path D scaffold · banner-and-sleep ELF spawned by root
  # PROCD · procd arranco y su ABI es la que esperamos.
  #
  # Figuraba como "no determinista" (faltaba en 2 de 4 corridas) y la causa no
  # es procd: "[procd] alive . ep=" y "[procd] abi vN" son dos printf seguidos
  # (main.c:156 y :159), y medido, en el arranque temprano llega el segundo y
  # se pierde el primero. El serial se parte donde quiere. Se ancla en el
  # token mas corto de la linea que sobrevivio, que ademas afirma MAS: que la
  # version de ABI esta ahi, no solo que el proceso respira.
  "PROCD·alive:\\[procd\\] abi v[0-9]"
  # SP2 PR1 · WAL was at 60 MiB (64 MiB image) · SUPERSEDED by LIBC·wal-offset below
  # (tcc-libc PR1 relocated the WAL to 76 MiB / 80 MiB image · only one WAL offset can exist)
  # SP2 PR2 · binstore region populated + round-trip read of tcc.bin
  "SP2·binstore-selftest:\\[binstore\\] selftest tcc.bin · elf-magic OK · size=423896"
  # LIBC·graph-cap · el grafo escribible reporta su capacidad.
  #
  # Este chequeo fijo la constante TRES veces (256 -> 1024 -> y hoy el grafo
  # esta en inodes=1024 edges=2048 blocks=49152) y las dos primeras dejaron
  # comentarios "SUPERSEDED by ... below". La tercera nadie la actualizo. Un
  # chequeo de humo que fija una capacidad se pudre en cada bump por diseno:
  # afirma la FORMA, y si el numero importa que lo afirme un gate dedicado.
  "LIBC·graph-cap:\\[sotfs\\] graph capacity · inodes=[0-9]+ edges=[0-9]+ blocks=[0-9]+"
  # RWBIN·wal-offset · el WAL monta y dice sobre que respaldo.
  #
  # Misma historia que graph-cap: la direccion del WAL se movio cuatro veces
  # (60 -> 76 -> 92 -> 268 MiB), el chequeo se actualizo dos y despues no. Y
  # el campo "WAL offset=" ya no existe: desde §10g la linea reporta la MITAD
  # activa y su generacion, que es mas informativo. Se afirma la forma.
  "RWBIN·wal-offset:\\[wal\\] init · backend capacity=[0-9]+ bytes"
  # A2 PR2 · rwbinstore backend initializes (empty on a fresh image)
  "RWBIN·ready:\\[rwbinstore\\] ready · [0-9]+ entries"
  # A2 PR3 · rwbinstore write -> read-back round-trip
  # (the literal '+' in "wrote+read" is escaped so grep -E treats it as a
  #  literal, not the one-or-more quantifier; the boot prints "wrote+read")
  "RWBIN·selftest:\\[rwbinstore\\] selftest OK · wrote\\+read 4 bytes 'RWBT'"
  # tcc-libc PR4 · sysroot backend mounted, header read-back + getdents
  "LIBC·sysroot-ready:\\[sysroot\\] ready · [0-9]+ entries · mounted /usr"
)

# COMO SE ELIGE UN ANCLA EN ESTE ARCHIVO, y por que no es una preferencia.
#
# El serial tiene dos escritores y nada que los arbitre (docs/known-gaps.md
# §9g): sot_DebugPutChar es una syscall POR CARACTER, sin buffer ni lock, y
# cada PD la llama por su cuenta. Medido: ~230 lineas empalmadas por arranque
# sobre ~85000, estable en cuatro arranques. Una linea puede salir como la
# cabeza de una y la cola de otra.
#
# Consecuencia directa para esta suite: cada chequeo se juega a que SU linea
# no sea una de las 230. Con 56 chequeos eso no es raro, es rutina, y el modo
# de falla es el peor posible --una precondicion empalmada convierte
# resultados REALES en "no ejercitado", que esta suite trata como benigno--.
# Observado: en un arranque `[ransom] alive` salio como `[ransom][ransom]
# spawn OK` (la palabra `alive` desaparecida) y seis chequeos se apagaron
# porque `sotos> validate` se perdio igual, con `validate` corriendo entero.
#
# Las dos reglas que siguen de eso:
#
#   1. NO incluir el prefijo `[tag] ` en el ancla si el interior ya es
#      inconfundible. `read sector 0 OK · first 16 bytes:` no lo emite nadie
#      mas; pedir `\[virtio-blk\] ` adelante solo agrega superficie que se
#      puede comer un empalme. (Ese chequeo se cayo asi, con la linea
#      presente en el log.)
#
#   2. Para una precondicion, DOS anclas alternativas de la misma evidencia.
#      Un empalme se come una o la otra, no las dos. No baja la exigencia: si
#      el camino no se ejercito no aparece ninguna.
#
# Anclarse mas corto NO es la respuesta: cualquier tramo es partible. Lo que
# baja el riesgo es no pedir mas superficie de la necesaria, y tener dos
# testigos donde la ausencia se lee como "benigno".
#
# EL CRUDO DECIDE; EL NORMALIZADO SOLO AYUDA A DIAGNOSTICAR.
#
# Conservar bytes NO prueba atribucion: unir el "ALL P" de un escritor con
# el "ASS" de otro puede fabricar un marcador que nadie emitio. El control
# de monotonia solo detectaba matches perdidos, no estos positivos inventados.
# tools/serial-positive.sh acepta un positivo solo si el marcador y su
# precondicion ya estan en el crudo. Si solo aparece reconstruido devuelve
# INCONCLUSIVE (rc=2). Una precondicion ausente tiene el mismo resultado:
# el serial no puede distinguir "no ejercitado" de "ultima copia empalmada".
#
#   3. UNA SOLA APARICION ES UN ANCLA EXPUESTA. Acortar no defiende: el
#      empalme cae en cualquier byte de lo que quede. Lo que defiende es que
#      el ancla SE REPITA, para que un empalme dañe una y sobrevivan las
#      otras.
#
#      Medido con tools/smoke-anchor-sweep.py sobre un arranque sano:
#      32 de 56 anclas aparecen UNA sola vez, y 12 precondiciones tambien.
#      La precondicion es el caso peor, porque su perdida no da rojo sino
#      'no ejercitado', que la suite trata como benigno.
#
#      Donde habia alternativa repetida se cambio (known-gaps 9aa):
#        `sotos> validate`        -> `[validate] `   1 -> 7   (6 chequeos)
#        `sotos> ransomware-demo` -> `[ransom] `     1 -> 5
#        `[dns] (HIT|MISS) ·`    -> `[dns] `       1 -> 5
#      Y ademas son MEJORES precondiciones: `sotos> X` es el eco de lo
#      tecleado y solo prueba que se escribio el comando; el marcador que
#      emite el comando prueba que CORRIO.
#
#      Las 32 anclas de aparicion unica que quedan nombran eventos que pasan
#      una sola vez (`[root] bootstrap OK`): no se pueden hacer repetir sin
#      cambiar el producto. Para esas la defensa no es el ancla sino la
#      recuperacion del canal. El 4.5% historico no se declara recuperado:
#      un intruso sin framing o bytes ausentes pueden ser irreparables.
#      El contrato de tres resultados impide convertir esa perdida en verde.
NORM="$LOG.norm"
if python3 "$ROOT/tools/serial-normalize.py" "$LOG" "$NORM" 2>&1; then
  :
else
  echo "[smoke] serial-normalize fallo · se evalua el log crudo" >&2
  NORM="$LOG"
fi

source "$ROOT/tools/serial-positive.sh"
pass=0
fail=0
unknown=0
declare -a INCONCLUSIVE=()
for ent in "${CHECKS[@]}"; do
  label="${ent%%:*}"
  rest="${ent#*:}"
  pre=""
  case "$rest" in
    *"@@"*) pre="${rest##*@@}"; rest="${rest%%@@*}" ;;
  esac
  if serial_positive "$LOG" "$NORM" "$rest" "$pre"; then
    printf "  ✓ %-30s %s\n" "$label" "$rest"
    ((pass++))
  else
    verdict=$?
    if (( verdict == 2 )); then
      printf "  ? %-30s %s (INCONCLUSIVE: %s)\n" "$label" "$rest" "$SERIAL_POSITIVE_REASON"
      INCONCLUSIVE+=("$label")
      ((unknown++))
    else
      printf "  ✗ %-30s %s (MISSING)\n" "$label" "$rest"
      ((fail++))
    fi
  fi
done

# MONOTONIA · el normalizador no puede PERDER un match que el crudo tenia.
# Si lo pierde, la transformacion es la sospechosa y no el producto, y hay que
# saberlo en el acto: un arnes que come evidencia es peor que uno que la deja
# empalmada. Cuesta un grep por patron sobre un archivo que ya esta en cache.
if [ "$NORM" != "$LOG" ]; then
  monolost=0
  for ent in "${CHECKS[@]}"; do
    r="${ent#*:}"
    pre=""
    case "$r" in *"@@"*) pre="${r##*@@}"; r="${r%%@@*}" ;; esac
    # Losing a precondition is worse than losing the outcome: it silently
    # turns an exercised check into a skip. Guard both surfaces.
    for pat in "$r" "$pre"; do
      [ -n "$pat" ] || continue
      if grep -qE "$pat" "$LOG" && ! grep -qE "$pat" "$NORM"; then
        echo "  ✗ NORMALIZADOR PERDIO UN MATCH: ${ent%%:*} ($pat)"
        monolost=$((monolost+1))
      fi
    done
  done
  if [ "$monolost" -gt 0 ]; then
    echo "[smoke] tools/serial-normalize.py dejo de ser monotono · NO usarlo"
    fail=$((fail+monolost))
  fi
fi

echo
echo "──────────────────────────────────────────────"
echo "Summary: $pass passed, $fail failed, $unknown inconclusive"
if [ "$unknown" -gt 0 ]; then
  echo "Evidencia insuficiente (no demuestra que el camino no se ejercito):"
  printf "  %s\n" "${INCONCLUSIVE[@]}" | paste -sd" " -
fi
echo "Log crudo: $LOG · normalizado: $NORM"
echo "──────────────────────────────────────────────"

if (( fail == 0 )); then
  if (( unknown > 0 )); then
    echo "INCONCLUSIVE · $unknown chequeo(s) sin evidencia suficiente; no hay PASS global"
    exit 2
  fi
  echo "All L1-L8 minimal-viable signatures present in raw serial · regression PASS (emitter attribution unverified)"
  exit 0
fi

# On failure, show the last 50 lines of the log for diagnosis.
echo
echo "Last 50 lines of serial output for diagnosis:"
echo "──────────────────────────────────────────────"
tail -50 "$LOG"

exit 1
