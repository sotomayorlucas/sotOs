#!/usr/bin/env bash
# sotOs · supervised launcher.
#
# WHY THIS EXISTS
#   Every way to start sotOs was a `just` recipe run by hand from a git
#   checkout, and nothing brought it back when it stopped.  For a honeypot --
#   whose whole job is to sit exposed and be there when someone knocks -- an
#   unsupervised process is the difference between a demo and a deployment.
#
#   This runs QEMU in the FOREGROUND and execs it, so the supervisor (systemd,
#   or anything else) tracks the real PID and its own restart policy applies.
#   It deliberately does NOT loop or daemonise: a launcher that restarts things
#   itself competes with the supervisor and hides failures from it.
#
#   It also does not pkill.  A launcher that kills every qemu on the box will
#   one day kill the operator's, or a second instance -- and this is meant to be
#   run on a host where other things are also true.
#
# CONFIGURATION
#   Environment, or an env-file the unit reads (see deploy/sotos.service).
#   These are HOST-side and genuinely runtime -- unlike the decoy's identity,
#   which is compiled in (see scripts/gen-persona-identity.sh).
#
#     SOTOS_IMAGES   directory holding kernel / rootserver / sotfs.img
#     SOTOS_MEM      guest memory, MiB                        (default 4096)
#     SOTOS_SSH_PORT host port forwarded to guest :22         (default 22)
#     SOTOS_HTTP_PORT                        :80              (default 80)
#     SOTOS_TLS_PORT                         :443             (default 443)
#     SOTOS_BIND     address to publish on   (default 127.0.0.1 — see below)
#     SOTOS_ACCEL    kvm|tcg                 (default: kvm when /dev/kvm is usable)
#
#     SOTOS_TESTIMONY file where every tier change leaves the machine before it
#                     happens (ADR 0013, decision 5); appended across boots,
#                     checked with tools/testimony-verify.py   (default: none)
#
#   SOTOS_BIND defaults to LOOPBACK on purpose.  Publishing a honeypot to the
#   internet has to be a decision someone makes explicitly, not what happens
#   when they forget to set a variable.
set -euo pipefail

log() { printf '[sotos-run] %s\n' "$*" >&2; }
die() { printf '[sotos-run] FATAL · %s\n' "$*" >&2; exit 2; }

IMAGES="${SOTOS_IMAGES:-}"
if [ -z "$IMAGES" ]; then
    if root=$(git rev-parse --show-toplevel 2>/dev/null); then
        IMAGES="$root/build/images"
    else
        die "SOTOS_IMAGES is not set and this is not a git checkout"
    fi
fi

KERNEL="$IMAGES/kernel-x86_64-pc99"
INITRD="$IMAGES/sotOs-root-image-x86_64-pc99"
DISK="$IMAGES/sotfs.img"
for f in "$KERNEL" "$INITRD" "$DISK"; do
    [ -f "$f" ] || die "missing $f · build first, or point SOTOS_IMAGES at a built tree"
done

MEM="${SOTOS_MEM:-4096}"
SSH_PORT="${SOTOS_SSH_PORT:-22}"
HTTP_PORT="${SOTOS_HTTP_PORT:-80}"
TLS_PORT="${SOTOS_TLS_PORT:-443}"
BIND="${SOTOS_BIND:-127.0.0.1}"

ACCEL="${SOTOS_ACCEL:-}"
if [ -z "$ACCEL" ]; then
    if [ -w /dev/kvm ]; then ACCEL=kvm; else ACCEL=tcg; fi
fi
case "$ACCEL" in
    kvm) ACCEL_ARGS=(-enable-kvm -cpu host) ;;
    tcg) ACCEL_ARGS=(-accel tcg -cpu max) ;;
    *)   die "SOTOS_ACCEL must be kvm or tcg, got '$ACCEL'" ;;
esac

HOSTFWD="hostfwd=tcp:$BIND:$SSH_PORT-:22"
HOSTFWD="$HOSTFWD,hostfwd=tcp:$BIND:$HTTP_PORT-:80"
HOSTFWD="$HOSTFWD,hostfwd=tcp:$BIND:$TLS_PORT-:443"

# procd's own UART: orch holds no capability to it, so it can neither write there nor unsay what left.
TESTIMONY_ARGS=()
if [ -n "${SOTOS_TESTIMONY:-}" ]; then
    case "$SOTOS_TESTIMONY" in *,*) die "SOTOS_TESTIMONY: a comma separates QEMU options" ;; esac
    TESTIMONY_ARGS=(-chardev "file,id=tst0,path=$SOTOS_TESTIMONY,append=on" -device isa-serial,chardev=tst0,iobase=0x2f0,irq=3)
    log "testimony=$SOTOS_TESTIMONY"
else
    log "no SOTOS_TESTIMONY · the record of tier changes stays in guest memory and dies with it"
fi

log "images=$IMAGES mem=${MEM}M accel=$ACCEL"
log "publishing $BIND: ssh=$SSH_PORT http=$HTTP_PORT tls=$TLS_PORT"
[ "$BIND" = "127.0.0.1" ] && log "bound to loopback · set SOTOS_BIND=0.0.0.0 to expose (deliberate)"

# exec: the supervisor should watch QEMU itself, not a shell wrapping it.
exec qemu-system-x86_64 \
    -m "$MEM" -display none -serial stdio \
    "${ACCEL_ARGS[@]}" "${TESTIMONY_ARGS[@]}" \
    -kernel "$KERNEL" -initrd "$INITRD" \
    -drive "file=$DISK,format=raw,if=none,id=sd0" \
    -device virtio-blk-pci,drive=sd0 \
    -netdev "user,id=net0,$HOSTFWD" \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56
