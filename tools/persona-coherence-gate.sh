#!/usr/bin/env bash
# sotOs · persona-coherence-gate (M0) — the Tier-2 honey SSH session must tell
# ONE coherent Alpine story, with ZERO Ubuntu/Debian leak.
#
# This is the freeze/baseline gate + the embryo of the anti-sandbox coherence
# matrix.  It opens the honey shell, probes every persona-defining surface, and
# asserts they all belong to the SAME story (Alpine 3.20.10 / kernel 6.6.30-0-lts
# / musl / apk / busybox).  A human analyst needs only ONE contradiction; this
# gate hunts for it.
#
# Exit codes: 0=PASS, 1=FAIL (a tell), 2=missing image, 3=BLOCKED (operator QEMU)
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PORT=18022
SLOG=/tmp/sotos-persona-serial.log
ALOG=/tmp/sotos-persona-sessA.log

if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[persona] BLOCKED: operator QEMU live"; exit 3
fi
for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[persona] missing $t · run 'just build'"; exit 2; }
done
rm -f "$SLOG" "$ALOG"

echo "[persona] booting honeypot headless…"
timeout 240 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::18080-:80,hostfwd=tcp::${PORT}-:22,hostfwd=tcp::18443-:443 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < /dev/null > "$SLOG" 2>&1 &
QPID=$!; trap 'kill $QPID 2>/dev/null' EXIT

for i in $(seq 1 60); do LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" && break; sleep 1; done
LC_ALL=C grep -qaE 'N2 inbound LISTEN' "$SLOG" || { echo "[persona] FAIL · :22 never LISTENed"; exit 1; }
sleep 2

ASK=/tmp/sotos-persona-ask.sh
printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
send(){ printf '%s\n' "$1"; sleep "${2:-2}"; }
run_ssh() {
    local LOG="$1" FN="$2"
    "$FN" | \
        timeout 150 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=3 -o ConnectTimeout=15 \
        root@127.0.0.1 >"$LOG" 2>&1 || true
}

session_a(){
    sleep 3
    send 'echo PERSONA_PROBE_START' 1
    send 'uname -a' 1
    send 'uname -r' 1
    send 'cat /etc/os-release' 1
    send 'cat /etc/alpine-release 2>&1' 1
    send 'echo LSB:; cat /etc/lsb-release 2>&1' 1
    send 'echo DEBVER:; cat /etc/debian_version 2>&1' 1
    send 'cat /proc/version' 1
    send 'echo SHELLS:; cat /etc/shells 2>&1' 1
    send 'echo MUSL:; ls /lib/ld-musl-x86_64.so.1 2>&1' 1
    send 'echo GLIBC:; ls /lib/x86_64-linux-gnu 2>&1' 1
    send 'echo APKV:; apk --version 2>&1' 1
    send 'echo APT:; command -v apt dpkg 2>&1' 1
    send 'echo HOST:; hostname' 1
    send 'echo PASSWD:; head -2 /etc/passwd' 1
    send 'echo MAPS:; head -4 /proc/self/maps 2>&1' 1
    send 'echo EXE:; readlink /proc/self/exe 2>&1' 1
    # EL BANNER, POR LAS CUATRO PUERTAS QUE LO SIRVEN.  Se marcan con BEG/END
    # para poder compararlos EXACTOS en el host: el chequeo de mas abajo no es
    # "contiene 6.6.30" —eso lo pasaban tres cadenas distintas— sino que las
    # cuatro puertas devuelvan EL MISMO dato, que es lo que pasa en un Linux.
    send 'echo PV_BEG; cat /proc/version; echo PV_END' 1
    send 'echo DM_BEG; dmesg 2>/dev/null | head -1; echo DM_END' 1
    send 'echo KR_BEG; uname -r; echo KR_END' 1
    send 'echo KV_BEG; uname -v; echo KV_END' 1
    # LOS PATHS REALES SON /proc/sys/kernel/* · en un Linux de verdad
    # /sys/kernel/osrelease NO EXISTE (sysfs no publica la identidad del
    # kernel; el sysctl si).  Se sondean los dos: el real tiene que contestar,
    # y el inventado tiene que dar ENOENT como en cualquier maquina.
    send 'echo SR_BEG; cat /proc/sys/kernel/osrelease 2>/dev/null; echo SR_END' 1
    send 'echo SV_BEG; cat /proc/sys/kernel/version 2>/dev/null; echo SV_END' 1
    send 'echo SH_BEG; cat /proc/sys/kernel/hostname 2>/dev/null; echo SH_END' 1
    send 'echo HN_BEG; hostname; echo HN_END' 1
    send 'echo FAKE_BEG; ls /sys/kernel/ 2>&1; echo FAKE_END' 1
    send 'echo PERSONA_PROBE_END' 1
    send 'exit' 3
}
echo "[persona] session A (persona coherence probe)…"
run_ssh "$ALOG" session_a
clean(){ LC_ALL=C sed 's/\r//g; s/\x1b\[[0-9;?]*[a-zA-Z]//g' "$ALOG"; }

[ "$(clean | grep -ac 'PERSONA_PROBE_START')" -ge 1 ] || { echo "[persona] FAIL · probe did not run"; exit 1; }

echo "=== PERSONA COHERENCE · honey session must tell ONE Alpine story ==="
tells=0
tell(){ echo "TELL · $1"; tells=$((tells+1)); }
ok(){ echo "OK   · $1"; }

# 1 · uname is Alpine kernel
clean | grep -qaE 'Linux .* 6\.6\.30-0-lts' && ok "uname → Alpine LTS kernel 6.6.30-0-lts" \
    || tell "uname is NOT the Alpine 6.6.30-0-lts kernel string"
clean | grep -qaiE '#1-Alpine SMP' && ok "uname version → #1-Alpine SMP" \
    || tell "uname version string is not the Alpine build (#1-Alpine SMP)"

# 2 · os-release says alpine, NOT ubuntu/debian
if clean | sed -n '/cat \/etc\/os-release/,/alpine-release/p' | grep -qaiE '^ID=alpine|NAME="?Alpine'; then
    ok "/etc/os-release → ID=alpine"
else
    tell "/etc/os-release does NOT say Alpine (ID=alpine / NAME=Alpine)"
fi
if clean | sed -n '/cat \/etc\/os-release/,/alpine-release/p' | grep -qaiE 'ubuntu|debian'; then
    tell "/etc/os-release LEAKS ubuntu/debian (incoherent with Alpine uname)"
else
    ok "/etc/os-release has no ubuntu/debian leak"
fi

# 3 · /etc/alpine-release present, no Ubuntu lsb / debian_version leak in honey
clean | grep -qaE '^3\.(18|19|20|21)\.' && ok "/etc/alpine-release → 3.x present" \
    || tell "/etc/alpine-release missing or wrong"
if clean | sed -n '/^LSB:/,/^DEBVER:/p' | grep -qaiE 'DISTRIB_ID=Ubuntu|Ubuntu'; then
    tell "/etc/lsb-release leaks Ubuntu in the honey session"
else
    ok "no Ubuntu /etc/lsb-release leak"
fi

# 4 · /proc/version coherent with Alpine kernel
clean | sed -n '/cat \/proc\/version/,/SHELLS:/p' | grep -qaiE '6\.6\.30|Alpine' \
    && ok "/proc/version coherent with the Alpine kernel" \
    || tell "/proc/version does not match the Alpine kernel string"

# 4b · EL KERNEL CUENTA LA MISMA HISTORIA POR LAS SEIS PUERTAS
#
# En un Linux real `/proc/version` es el `linux_banner` que el kernel lleva
# compilado adentro; la primera linea de `dmesg` es ese mismo banner con el
# sello de tiempo delante, `uname -r` y `uname -v` son dos pedazos suyos, y
# `/sys/kernel/{osrelease,version}` son esos dos pedazos otra vez.  No se
# parecen: son EL MISMO DATO.
#
# Esta comprobacion existe porque el chequeo de arriba (grep '6.6.30|Alpine')
# lo pasaban TRES cadenas distintas que habia en el arbol al mismo tiempo, y
# `cat /proc/version; dmesg | head -1` las delataba en dos comandos.  Un portin
# que solo mira si aparece el numero de version no mide coherencia: mide que
# alguien escribio el numero.
between(){ clean | sed -n "/^$1_BEG/,/^$1_END/p" | sed "1d;\$d" | grep -v "_BEG\|_END" | head -1; }
PV="$(between PV)"; DM="$(between DM)"; KR="$(between KR)"; KV="$(between KV)"
SR="$(between SR)"; SV="$(between SV)"

if [ -z "$PV" ]; then
    tell "/proc/version is EMPTY (a real Linux always has a banner)"
elif [ -z "$DM" ]; then
    echo "INFO · dmesg gave no first line in this session (skipping banner==dmesg)"
elif [ "$PV" = "$(printf '%s' "$DM" | sed 's/^\[[^]]*\] //')" ]; then
    ok "dmesg line 0 == /proc/version (the same linux_banner)"
else
    tell "dmesg line 0 and /proc/version tell DIFFERENT stories"
    echo "       /proc/version: $PV"
    echo "       dmesg      [0]: $DM"
fi

case "$PV" in
    *"$KR"*) ok "uname -r is a substring of /proc/version" ;;
    *) tell "uname -r ($KR) does NOT appear in /proc/version" ;;
esac
case "$PV" in
    *"$KV"*) ok "uname -v is a substring of /proc/version" ;;
    *) tell "uname -v ($KV) does NOT appear in /proc/version" ;;
esac
SH="$(between SH)"; HN="$(between HN)"
if [ -n "$SR" ]; then
    [ "$SR" = "$KR" ] && ok "/proc/sys/kernel/osrelease == uname -r" \
        || tell "/proc/sys/kernel/osrelease ($SR) != uname -r ($KR)"
else
    tell "/proc/sys/kernel/osrelease is EMPTY (every Linux has this sysctl)"
fi
if [ -n "$SV" ]; then
    [ "$SV" = "$KV" ] && ok "/proc/sys/kernel/version == uname -v" \
        || tell "/proc/sys/kernel/version ($SV) != uname -v ($KV)"
else
    tell "/proc/sys/kernel/version is EMPTY (every Linux has this sysctl)"
fi
# `hostname` y el sysctl son el MISMO nodename · dos puertas, un dato.
if [ -n "$SH" ] && [ -n "$HN" ]; then
    [ "$SH" = "$HN" ] && ok "/proc/sys/kernel/hostname == hostname" \
        || tell "/proc/sys/kernel/hostname ($SH) != hostname ($HN)"
fi
# sysfs NO publica la identidad del kernel · un /sys/kernel/osrelease que
# contesta es un tell al reves: no falta un archivo, SOBRA uno que ningun
# kernel creo nunca.
if clean | sed -n '/^FAKE_BEG/,/^FAKE_END/p' | grep -qaE '^(osrelease|ostype|hostname)$|[[:space:]](osrelease|ostype|hostname)([[:space:]]|$)'; then
    tell "/sys/kernel/ exposes osrelease/ostype/hostname — files NO Linux has"
else
    ok "/sys/kernel/ does not invent osrelease/ostype/hostname"
fi

# 5 · libc = musl, not glibc multiarch dir
clean | sed -n '/^MUSL:/,/^GLIBC:/p' | grep -qaE 'ld-musl-x86_64' \
    && ok "musl ld-musl present (Alpine libc)" \
    || tell "musl ld-musl-x86_64.so.1 not present"
if clean | sed -n '/^GLIBC:/,/^APKV:/p' | grep -qaiE 'libc\.so\.6|x86_64-linux-gnu/'; then
    tell "glibc multiarch dir /lib/x86_64-linux-gnu present (Ubuntu/Debian tell)"
else
    ok "no glibc /lib/x86_64-linux-gnu (coherent with musl)"
fi

# 6 · apk present; apt/dpkg not the advertised manager
clean | sed -n '/^APKV:/,/^APT:/p' | grep -qaiE 'apk-tools|^[0-9]' \
    && ok "apk present + reports a version" \
    || tell "apk not present / not working in the honey persona"

# 7 · hostname coherent with canary persona
clean | sed -n '/^HOST:/,/^PASSWD:/p' | grep -qaE 'prod-db-01|alpine' \
    && ok "hostname coherent with the canary persona" \
    || echo "INFO · hostname not the expected canary value (check $ALOG)"

# 8 · EL SELF-TEST DE PERSONA DEL ARRANQUE · esta en el log de la consola, no en
# la sesion, y mide lo que una sesion NO puede: que las tres distros del catalogo
# se puedan fijar y que cada una sirva SU `/etc/os-release`.  Una persona que se
# agrega al catalogo y se olvida en la tabla de contenido dice llamarse Fedora
# por `uname` y sirve el os-release de Alpine — y eso no se ve desde una sesion
# pineada en Alpine, que es la unica que este portin abre.
if LC_ALL=C grep -qa 'persona-selftest' "$SLOG"; then
    if LC_ALL=C grep -a 'persona-selftest' "$SLOG" | grep -qa 'FAIL'; then
        tell "el self-test de persona del arranque FALLA"
        LC_ALL=C grep -a 'persona-selftest' "$SLOG" | grep -a 'FAIL' | sed 's/^/       /'
    else
        n_pers=$(LC_ALL=C grep -a 'persona-selftest.*tabla' "$SLOG" | wc -l)
        ok "self-test de persona · $n_pers distros, cada una con su os-release"
    fi
else
    tell "el self-test de persona no corrio (no esta en el log de consola)"
fi

# INFO · procfs-live preview (M1 target — not a fail here)
if clean | sed -n '/^MAPS:/,/^EXE:/p' | grep -qaE '^[0-9a-f]+-[0-9a-f]+ '; then
    echo "INFO · /proc/self/maps returns map-like lines (verify they are REAL in M1)"
else
    echo "INFO · /proc/self/maps empty/absent → procfs-live-M1 target"
fi

echo
echo "=== persona-coherence: $tells tell(s) ==="
if [ "$tells" -eq 0 ]; then
    echo "=== persona-coherence-gate: PASS (one coherent Alpine story · no Ubuntu leak) ==="
    echo "(serial: $SLOG · sess: $ALOG)"; exit 0
else
    echo "=== persona-coherence-gate: FAIL ($tells coherence tell(s) — see above) ==="
    echo "(serial: $SLOG · sess: $ALOG)"; exit 1
fi
