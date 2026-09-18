#!/bin/bash
# sotOs · L1-L8 smoke regression check
#
# Boots the kernel + root + orchestrator in QEMU, captures serial
# stdout for ~30 seconds, then greps for the headline lines from
# each milestone.  Exit 0 if all PASS, 1 if anything's missing.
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
# Dos son distintas: `[silenced] pid=` y `trigger=write_count` ya no existen en
# el arbol — esos printf se fueron.  Hay que reescribirlas contra el marcador
# que los reemplazo, o borrarlas.
# ---------------------------------------------------------------------------

set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$(mktemp -t sotos-smoke-XXXXXX.log)"
# El serial se borraba SIEMPRE al salir, y las ultimas 50 lineas no alcanzan
# cuando lo que hay que saber es DONDE se quedo el arranque.  Con
# SOTOS_SMOKE_KEEP=1 se conserva y se imprime la ruta · diagnosticar no deberia
# costar otra corrida de diez minutos.
if [ "${SOTOS_SMOKE_KEEP:-0}" = "1" ]; then
  trap 'echo "[smoke] serial preservado: $LOG"' EXIT
else
  trap 'rm -f "$LOG"' EXIT
fi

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

# Expected signatures, one per milestone where reachable in a
# single boot (subject to the known allocman-pool limit · see the
# in docs).
declare -a CHECKS=(
  # L1 boot · kernel loaded + root + orchestrator alive
  "L1·kernel:Booting all finished, dropped to user space"
  "L1·root:\\[root\\] bootstrap OK"
  "L3a·orch:\\[orch\\] BOOTSTRAP "
  "L3a·orch:\\[orch\\] vka ready · sanity EP"
  # L4 sotShell + asymmetry tagline
  "L4·sotshell:sotos> sotinfo"
  "L4·tagline:you are NOT on Linux. you are on sotOs."
  # L5 profile switch
  "L5·profile:\\[vfs\\] profile = ALPINE"
  # L6 silenced mode silent rollback
  "L6·silenced:\\[silenced\\] pid=1 write"
  "L6·silenced:SILENT \\(rollback #1\\)"
  # L7 Tier 2 mirror synth canary content
  "L7·tier2:\\[vfs\\] TIER 2 · canary content active"
  "L7·canary:admin:x:1000:1000:Administrator"
  "L7·canary:backer:x:1001:1001:Backup Service"
  "L7·canary:ops:x:1002:1002:OpsEng"
  # L8 canary-access tracking
  "L8·canary-log:\\[canary\\] pid=1 read /etc/passwd"
  # obsd-β: arc4random CSPRNG seeded at orch bootstrap
  "obsd-β·arc4random:\\[orch\\] arc4random seeded"
  # obsd-γ: guard-page + ASLR jitter log line from LucAs_sys_mmap
  "obsd-γ·guard:\\[mmap\\] pid=. obsd-γ vaddr="
  # sotFS-α Phase 2: DPO graph backend mounted at /tmp
  "sotFS-α·mount:\\[sotfs\\] mounted /tmp · root_id="
  # sotFS-α Phase 2 demo: busybox cat reads DPO-graph content
  "sotFS-α·demo:HOLA from sotFS-α DPO"
  # sotFS-β: STO transaction log lines wrap each DPO rewrite
  "sotFS-β·sto:\\[sto\\] tx=[0-9]* COMMIT"
  # A3·anomaly: in-orch rule engine fires write_count > threshold
  "A3·anomaly:\\[anomaly\\] pid=. · trigger=write_count"
  # sotFS-η·graph_curvature: Forman-Ricci curvature monitor emits [graph-curvature] line after init
  "sotFS-η·graph_curvature:\\[graph-curvature\\] op=sotfs:.* mean_k="
  # sotFS-ζ·install: canary-installing API installs bait credential file (canary value)
  "sotFS-ζ·install:aws_access_key_id = AKIA[A-Z0-9]{16}"
  # sotFS-ε·mirror: Tier 2 write silenced by isolated-write path branching
  "sotFS-ε·mirror:\\[isolated\\] pid=. tier=2 · sotfs"
  # sotFS-ι·functor: deception functor transition log line (anomaly probe fires F_0→F_1)
  "sotFS-ι·functor:\\[functor\\] pid=. transition .* → F_"
  # sotFS-γ·wal: WAL emitter fires for committed DPO rewrites (install is the first at boot)
  "sotFS-γ·wal:\\[wal\\] tx=. kind=install"
  # virtio-blk Phase 2b: PCI discovery finds the virtio-blk device on bus 0
  "virtio-blk·discovery:\\[virtio-blk\\] FOUND at"
  # virtio-blk Phase 2c: virtqueue init + first block read succeeds
  "virtio-blk·read:\\[virtio-blk\\] read sector 0 OK"
  # sotFS-γ·persist: Phase 2d · WAL backend swapped to virtio-blk persistent storage
  "sotFS-γ·persist:\\[sotfs\\] WAL backend = virtio-blk"
  # sotNet-β-1·discovery: virtio-net PCI device found on bus 0
  "sotNet-β-1·discovery:\\[virtio-net\\] FOUND at"
  # sotNet-β-2·init: virtio-net queue setup completes with DRIVER_OK
  "sotNet-β-2·init:\\[virtio-net\\] init done · DRIVER_OK"
  # sotNet-β-3·init: sotnet minimal stack initialised with our IP + MAC
  "sotNet-β-3·init:\\[sotnet\\] init · IP="
  # sotNet-β-4·sendto: LucAs sendto routes a UDP packet through the sotnet stack
  "sotNet-β-4·sendto:\\[sotnet-β\\] UDP send"
  # L10 full: PTY VFS backend mounted at /dev/p alongside /proc + / + /tmp
  "L10·pty-mount:installed mount table \\(4 entries"
  # C5-A: Path-D anomaly-ext spawned · receiving on IPC EP
  "Path-D·anomaly-spawn:\\[anomaly-ext\\] spawned.*receiving on EP"
  # C5-A: A3 Phase-B round-trip · orch processes anomaly-driven promotion
  "A3·round-trip:\\[orch\\] anomaly-driven promotion.*pid="
  # C5-A: sotFS-θ Forman-Ricci RANSOMWARE candidate trigger fires at init
  "sotFS-θ·trigger:\\[sotfs-θ\\] RANSOMWARE candidate"
  # C5-A: sotShell mkdir · STO IPC confirms real VFS op (real IPC path)
  "sotShell·mkdir:\\[sto\\] tx=[0-9]* BEGIN op=sotfs:mkdir"
  # C5-A: sotShell ls post-mkdir · 8 entries visible after operator-dir installed
  "sotShell·ls:sotos> ls /tmp · [0-9]+ entries"
  # C5-A: sotShell grep command executed against honey-aws-creds
  "sotShell·grep:sotos> grep aws_access /tmp/honey-aws-creds"
  # C5-A: sotShell tail command executed against honey-readme
  "sotShell·tail:sotos> tail /tmp/honey-readme.txt"
  # γ Phase 3-D-1: close-the-loop · synth→orch callback fires after response_profile_dispatch
  "γ-Phase-3-D·loop:\\[orch\\] synth.*response · pid="
  # C5-A: L4-Phase-C interactive-input polling · scripted demo completes cleanly
  "L4-Phase-C·prompt:\\[sotshell\\] scripted demo complete"
  # sotNet-ζ: sotShell dns lookup HIT against pre-seeded canary domain (tripwire armed)
  "sotShell·dns-lookup:\\[dns\\] HIT · operator-c2\\.example"
  # sotNet-ε Phase 2: orch-side dns_lookup HIT fires anomaly-ext audit event
  "anomaly·dns-hit:\\[anomaly-ext\\] DNS HIT · operator-lookup canary-domain=cdn-edge-telemetry"
  # γ Phase 3-D-2: sotShell synth-trigger · operator-driven redirect demo acknowledged
  "sotShell·synth-trigger:\\[synth-trigger\\] orch acknowledged"
  # γ Phase 3-D-2: pending_recv queue · orch enqueues synthetic synth response for later recvfrom
  "γ-Phase-3-D-2·queue:\\[sotnet-γ\\] queued recv · pid="
  # PR1: procd Path D scaffold · banner-and-sleep ELF spawned by root
  "PROCD·alive:\\[procd\\] alive · ep="
  # SP2 PR1 · WAL was at 60 MiB (64 MiB image) · SUPERSEDED by LIBC·wal-offset below
  # (tcc-libc PR1 relocated the WAL to 76 MiB / 80 MiB image · only one WAL offset can exist)
  # SP2 PR2 · binstore region populated + round-trip read of tcc.bin
  "SP2·binstore-selftest:\\[binstore\\] selftest tcc.bin · elf-magic OK · size=423896"
  # SP2 PR5 · writable graph was 256 blocks · SUPERSEDED by LIBC·graph-cap below
  # (tcc-libc PR5 bumped the graph to 1024 blocks · the capacity log prints the
  #  live macros, so only one graph-cap assertion can match)
  # tcc-libc PR5 · writable graph bumped 256 -> 1024 blocks for hosted emitted ELFs
  "LIBC·graph-cap:\\[sotfs\\] graph capacity · inodes=[0-9]+ edges=[0-9]+ blocks=[0-9]+"
  # tcc-libc PR1 · WAL was at 76 MiB (80 MiB image) · SUPERSEDED by RWBIN·wal-offset below
  # (A2 PR1 relocated the WAL to 92 MiB / 96 MiB image · only one WAL offset can exist)
  # A2 PR1 · WAL relocated to 92 MiB after image grew to 96 MiB
  "RWBIN·wal-offset:\\[wal\\] init · backend capacity=[0-9]+ bytes · WAL offset=[0-9]+"
  # A2 PR2 · rwbinstore backend initializes (empty on a fresh image)
  "RWBIN·ready:\\[rwbinstore\\] ready · [0-9]+ entries"
  # A2 PR3 · rwbinstore write -> read-back round-trip
  # (the literal '+' in "wrote+read" is escaped so grep -E treats it as a
  #  literal, not the one-or-more quantifier; the boot prints "wrote+read")
  "RWBIN·selftest:\\[rwbinstore\\] selftest OK · wrote\\+read 4 bytes 'RWBT'"
  # tcc-libc PR4 · sysroot backend mounted, header read-back + getdents
  "LIBC·sysroot-ready:\\[sysroot\\] ready · [0-9]+ entries · mounted /usr"
)

pass=0
fail=0
for ent in "${CHECKS[@]}"; do
  label="${ent%%:*}"
  rest="${ent#*:}"
  if grep -qE "$rest" "$LOG"; then
    printf "  ✓ %-30s %s\n" "$label" "$rest"
    ((pass++))
  else
    printf "  ✗ %-30s %s (MISSING)\n" "$label" "$rest"
    ((fail++))
  fi
done

echo
echo "──────────────────────────────────────────────"
echo "Summary: $pass passed, $fail failed"
echo "Log saved to: $LOG (will be deleted on exit)"
echo "──────────────────────────────────────────────"

if (( fail == 0 )); then
  echo "All L1-L8 minimal-viable signatures present · regression PASS"
  exit 0
fi

# On failure, show the last 50 lines of the log for diagnosis.
echo
echo "Last 50 lines of serial output for diagnosis:"
echo "──────────────────────────────────────────────"
tail -50 "$LOG"

exit 1
