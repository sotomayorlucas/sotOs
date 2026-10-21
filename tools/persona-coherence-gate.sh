#!/usr/bin/env bash
# sotOs · persona-coherence-gate — la sesion honey tiene que contar UNA sola
# historia, la de SU distro, sin una sola linea de otra.
#
# EL PORTIN YA NO SABE QUE DISTRO ES.  Preguntaba «¿es Alpine?» con Alpine
# escrito en cada asercion, asi que cubria exactamente una de las tres personas
# del catalogo y, el dia que el box arrancara con otra, iba a reportar catorce
# tells sobre un box perfectamente coherente.
#
# Ahora LEE el `ID=` que la sesion contesta y verifica la historia de ESA
# distro contra una tabla de expectativas: que archivo de version tiene, con que
# libc esta hecha, cual es su gestor de paquetes — y, sobre todo, cuales son los
# de las OTRAS dos, que no pueden aparecer.  Un analista necesita una sola
# contradiccion; esto la busca para las tres.
#
# Uso:  tools/persona-coherence-gate.sh [id-esperado]
#       sin argumento verifica la coherencia de la distro que conteste el box;
#       con `alpine`/`debian`/`fedora` ademas exige que sea esa.
#
# Exit codes: 0=PASS, 1=FAIL (a tell), 2=missing image, 3=BLOCKED (operator QEMU)
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

WANT_ID="${1:-}"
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
timeout 420 qemu-system-x86_64 -m 4096 -display none -serial stdio -enable-kvm -cpu host \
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
        timeout 300 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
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
    # LOS ARCHIVOS DE VERSION DE LAS TRES FAMILIAS · el de la distro tiene que
    # estar y los de las otras dos NO.  Se piden todos en la misma sesion
    # porque un atacante hace exactamente eso: un `cat` de los tres.
    send 'echo ALPREL_BEG; cat /etc/alpine-release 2>/dev/null; echo ALPREL_END' 1
    send 'echo DEBREL_BEG; cat /etc/debian_version 2>/dev/null; echo DEBREL_END' 1
    send 'echo RHREL_BEG; cat /etc/redhat-release 2>/dev/null; echo RHREL_END' 1
    send 'echo LSB:; cat /etc/lsb-release 2>&1' 1
    send 'echo OSID_BEG; . /etc/os-release 2>/dev/null; echo $ID; echo OSID_END' 1
    send 'echo PKG_BEG; command -v apk apt dnf zypper rpm dpkg 2>/dev/null; echo PKG_END' 1
    send 'echo LIBC_BEG; ls /lib/ld-musl-x86_64.so.1 /lib64/ld-linux-x86-64.so.2 2>/dev/null; echo LIBC_END' 1
    send 'echo LSVER_BEG; ls --version 2>&1 | head -1; echo LSVER_END' 1
    # EL GESTOR TIENE QUE CONTESTAR, no solo existir · un `/usr/bin/dnf` que
    # esta en el PATH y no arranca es peor que uno ausente: el atacante ya lo
    # escribio y ve el error.
    #
    # Se piden LOS TRES y sin pipe, a proposito.  Los gestores de las otras dos
    # familias estan ocultos, asi que solo contesta el propio; y un `| head -1`
    # no sirve: `apk` es un spawn de verdad cuya salida llega a la consola
    # DESPUES del prompt, fuera del pipe del shell.  Medir por el pipe daba
    # vacio y el portin lo leia como «el gestor no contesta» — un tell
    # inventado por el medidor, que es el error que mas caro sale.
    send 'echo PKGV_BEG; apk --version 2>&1; dpkg --version 2>&1; zypper --version 2>&1; rpm --version 2>&1; echo PKGV_END' 5
    send 'echo SHVAR_BEG; echo $SHELL; echo SHVAR_END' 1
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

echo "=== PERSONA COHERENCE · la sesion tiene que contar UNA sola historia ==="
tells=0
tell(){ echo "TELL · $1"; tells=$((tells+1)); }
ok(){ echo "OK   · $1"; }

# ── QUE DISTRO DICE SER ──────────────────────────────────────────────────────
between(){ clean | sed -n "/^$1_BEG/,/^$1_END/p" | sed "1d;\$d" | grep -v "_BEG\|_END" | head -1; }
allof(){ clean | sed -n "/^$1_BEG/,/^$1_END/p" | sed "1d;\$d" | grep -v "_BEG\|_END"; }

ID="$(between OSID)"
[ -n "$ID" ] || ID="$(clean | sed -n '/cat \/etc\/os-release/,/ALPREL_BEG/p' | sed -n 's/^ID=//p' | head -1)"
if [ -z "$ID" ]; then
    tell "la sesion no dice que distro es (no hay ID= en /etc/os-release)"
    ID="(desconocida)"
else
    ok "la sesion se identifica como ID=$ID"
fi
if [ -n "$WANT_ID" ]; then
    [ "$ID" = "$WANT_ID" ] && ok "la persona es la pedida ($WANT_ID)" \
        || tell "se pidio la persona $WANT_ID y el box contesta $ID"
fi

# LA MATRIZ · por cada distro: su archivo de version, su libc, su gestor, y
# —lo que mas importa— los de las OTRAS, que no pueden estar.
case "$ID" in
  alpine) V_FILE=ALPREL; V_DESC="/etc/alpine-release"; V_RE='^3\.[0-9]+\.'
          WANT_LIBC=musl;  WANT_PKG=apk;  BAD_PKG='^(apt|dpkg|dnf|rpm)$' ;;
  debian|ubuntu)
          V_FILE=DEBREL; V_DESC="/etc/debian_version"; V_RE='^[0-9]+'
          WANT_LIBC=glibc; WANT_PKG=apt;  BAD_PKG='^(apk|dnf|rpm)$' ;;
  fedora|rhel|centos|rocky|almalinux)
          V_FILE=RHREL;  V_DESC="/etc/redhat-release"; V_RE='release [0-9]+'
          WANT_LIBC=glibc; WANT_PKG=dnf;  BAD_PKG='^(apk|apt|dpkg)$' ;;
  opensuse-leap|opensuse-tumbleweed|sles|sled)
          # SUSE 15.x NO TIENE archivo de version propio · `/etc/SuSE-release`
          # se quito en Leap 15.0, asi que os-release es el unico.  Exigirle uno
          # seria pedirle que invente un archivo que la distro borro.
          V_FILE=NONE;   V_DESC="(os-release · SUSE 15.x no tiene otro)"; V_RE=''
          WANT_LIBC=glibc; WANT_PKG=zypper; BAD_PKG='^(apk|apt|dpkg|dnf)$' ;;
  *)      V_FILE=""; V_DESC=""; V_RE=""; WANT_LIBC=""; WANT_PKG=""; BAD_PKG="" ;;
esac

if [ -n "$V_FILE" ]; then
    if [ "$V_FILE" = NONE ]; then
        ok "$ID no declara archivo de version propio $V_DESC"
    elif allof "$V_FILE" | grep -qaE "$V_RE"; then
        ok "$V_DESC presente y con la forma de $ID"
    else
        tell "$V_DESC ausente o mal formado (es EL archivo de version de $ID)"
    fi
    # los de las otras familias tienen que estar AUSENTES
    for other in ALPREL:/etc/alpine-release DEBREL:/etc/debian_version RHREL:/etc/redhat-release; do
        of="${other%%:*}"; od="${other##*:}"
        [ "$of" = "$V_FILE" ] && continue
        if [ -n "$(allof "$of")" ]; then
            tell "$od EXISTE en un box que dice ser $ID (fuga de otra familia)"
        else
            ok "$od ausente, como corresponde a $ID"
        fi
    done
else
    tell "no hay expectativas escritas para ID=$ID · agregalas a la matriz"
fi

# ── LIBC · la que dice la distro, y NO la otra ───────────────────────────────
LIBC_LINES="$(allof LIBC)"
HAS_MUSL=0; HAS_GLIBC=0
echo "$LIBC_LINES" | grep -qa 'ld-musl-x86_64'        && HAS_MUSL=1
echo "$LIBC_LINES" | grep -qa 'ld-linux-x86-64'       && HAS_GLIBC=1
case "$WANT_LIBC" in
  musl)  [ "$HAS_MUSL" = 1 ]  && ok "musl presente (la libc de $ID)" \
             || tell "$ID dice ser musl y no hay ld-musl-x86_64.so.1" ;;
  glibc) [ "$HAS_GLIBC" = 1 ] && ok "glibc presente (la libc de $ID)" \
             || tell "$ID dice ser glibc y no hay ld-linux-x86-64.so.2" ;;
esac
if clean | sed -n '/^GLIBC:/,/^APKV:/p' | grep -qaiE 'libc\.so\.6|x86_64-linux-gnu/'; then
    [ "$WANT_LIBC" = glibc ] && ok "el multiarch de glibc esta, coherente con $ID" \
        || tell "/lib/x86_64-linux-gnu presente en un box $ID/$WANT_LIBC"
else
    [ "$WANT_LIBC" = musl ] && ok "sin /lib/x86_64-linux-gnu, coherente con musl" \
        || echo "INFO · sin multiarch Debian (Fedora usa /lib64 · no es un tell)"
fi

# ── EL GESTOR DE PAQUETES · el suyo, y NINGUNO de los otros ──────────────────
PKGS="$(allof PKG)"
if [ -n "$WANT_PKG" ]; then
    if echo "$PKGS" | grep -qa "/$WANT_PKG\$"; then
        ok "$WANT_PKG presente (el gestor de $ID)"
    else
        tell "$ID no tiene $WANT_PKG en el PATH · es POR DONDE un atacante trae lo que le falta"
    fi
    leak="$(echo "$PKGS" | sed 's#.*/##' | grep -aE "$BAD_PKG" | tr '\n' ' ')"
    [ -z "$leak" ] && ok "sin gestores de otras familias" \
        || tell "un box $ID expone gestores de otra familia: $leak"

    PKGV="$(allof PKGV | grep -av '^$' | tr '\n' ' ')"
    case "$ID" in
      alpine)               PKGV_RE='apk-tools|^[0-9]' ;;
      debian|ubuntu)        PKGV_RE="dpkg' package management|dpkg.*version" ;;
      fedora|rhel|centos|rocky|almalinux) PKGV_RE='RPM version' ;;
      opensuse-leap|opensuse-tumbleweed|sles|sled) PKGV_RE='zypper [0-9]|RPM version' ;;
      *)                    PKGV_RE='.' ;;
    esac
    if [ -n "$PKGV" ] && echo "$PKGV" | grep -qaE "$PKGV_RE"; then
        ok "el gestor CONTESTA su version · «$PKGV»"
    else
        tell "el gestor de $ID no contesta su version (dio «$PKGV»)"
    fi
fi

# ── EL USERLAND · busybox en una distro glibc es el tell mas profundo ────────
LSVER="$(between LSVER)"
if [ -n "$LSVER" ]; then
    # EL DISCRIMINADOR REAL · `ls --version` en GNU imprime «ls (GNU coreutils)
    # 9.x»; el applet de busybox NO conoce esa opcion y contesta «unrecognized
    # option».  El error ES la firma, y es lo que un atacante mira primero.
    if echo "$LSVER" | grep -qaiE 'busybox|unrecognized option|invalid option'; then
        [ "$WANT_LIBC" = musl ] && ok "\`ls --version\` → applet de BusyBox, coherente con $ID" \
            || tell "\`ls --version\` es un applet de BusyBox en un box $ID (que no trae busybox)"
    elif echo "$LSVER" | grep -qai 'coreutils'; then
        [ "$WANT_LIBC" = glibc ] && ok "\`ls --version\` → GNU coreutils, coherente con $ID" \
            || tell "\`ls --version\` dice GNU coreutils en un box musl/$ID"
    else
        echo "INFO · \`ls --version\` no contesto nada reconocible: $LSVER"
    fi
fi

# ── EL PROMPT Y $SHELL · lo que se ve en CADA linea ──────────────────────────
SHV="$(between SHVAR)"
if [ -n "$SHV" ]; then
    case "$WANT_LIBC" in
      musl)  [ "$SHV" = "/bin/ash" ] && ok "\$SHELL=$SHV, coherente con $ID" \
                 || tell "\$SHELL=$SHV en un box $ID (musl/busybox espera /bin/ash)" ;;
      glibc) [ "$SHV" = "/bin/bash" ] && ok "\$SHELL=$SHV, coherente con $ID" \
                 || tell "\$SHELL=$SHV en un box $ID (glibc espera /bin/bash)" ;;
    esac
fi
if clean | grep -qaE 'bash-[0-9]+\.[0-9]+[#$]'; then
    tell "el prompt es el default de bash (\`bash-5.x#\`) · ninguna distro deja ese prompt"
fi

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

# LAS SUBCADENAS SOLO SE PUEDEN COMPARAR SI HAY ALGO QUE COMPARAR.  Sin esta
# guarda, con `$PV` y `$KR` vacios el `case "" in *""*)` ACIERTA y la asercion
# pasaba al vacio — que es peor que fallar, porque dice OK sobre una sesion que
# no contesto nada.
if [ -n "$PV" ] && [ -n "$KR" ]; then
    case "$PV" in
        *"$KR"*) ok "uname -r es subcadena de /proc/version" ;;
        *) tell "uname -r ($KR) NO aparece en /proc/version" ;;
    esac
else
    tell "no se pudo comparar uname -r con /proc/version (uno de los dos vino vacio)"
fi
if [ -n "$PV" ] && [ -n "$KV" ]; then
    case "$PV" in
        *"$KV"*) ok "uname -v es subcadena de /proc/version" ;;
        *) tell "uname -v ($KV) NO aparece en /proc/version" ;;
    esac
else
    tell "no se pudo comparar uname -v con /proc/version (uno de los dos vino vacio)"
fi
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

# (la libc y el gestor de paquetes los verifica la MATRIZ de mas arriba, contra
#  la distro que el box dice ser · estos bloques tenian «Alpine» escrito adentro
#  y por eso solo servian para una de las tres personas del catalogo)

# 7 · el hostname sale de la persona · lo unico que se puede exigir sin saber
# cual es, es que `hostname` y `uname -n` digan lo MISMO (ya se compara arriba
# contra /proc/sys/kernel/hostname) y que no sea un nombre de laboratorio.
# UN HOSTNAME TIENE FORMA · esta asercion acepto «Segmentation fault» como si
# fuera el nombre del host y lo dio por bueno, en la medicion de la sesion
# Fedora.  Una asercion que toma un mensaje de error por dato no mide nada — es
# el mismo defecto que este portin busca, escrito en el medidor.  RFC 1123: solo
# letras, digitos, guiones y puntos.
if [ -n "$HN" ]; then
    if ! printf '%s' "$HN" | grep -qaE '^[A-Za-z0-9][A-Za-z0-9.-]*$'; then
        tell "«$HN» no es un hostname · el comando fallo y la sonda devolvio su error"
    else
        case "$HN" in
          localhost|localhost.localdomain|ubuntu|debian|fedora|alpine|box|test|sandbox|vm|vagrant)
            tell "el hostname es «$HN» · ningun prod se llama asi" ;;
          *) ok "hostname «$HN» · no es un nombre de laboratorio" ;;
        esac
    fi
fi

# EL MISMO CUIDADO PARA TODA SONDA · si algun comando de la bateria devolvio un
# fallo de verdad, la sesion no es utilizable y el resto de los OK valen poco.
crashes="$(clean | grep -acE 'Segmentation fault|Bus error|core dumped' || true)"
if [ "$crashes" -gt 0 ]; then
    tell "$crashes comando(s) de la sonda CRASHEARON en la sesion"
    clean | grep -aE 'Segmentation fault|Bus error|core dumped' | sort -u | head -4 | sed 's/^/       /'
else
    ok "ningun comando de la sonda crasheo"
fi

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

# 9 · ELEGIR LA PERSONA DESDE LA CONSOLA DEL OPERADOR
#
# El guion de arranque corre `persona`, `persona fedora`, `persona noexiste` y
# `persona default`.  Se verifica que las cuatro contesten lo que deben — en
# particular que un nombre que NO existe deje la politica como estaba: el
# selector viejo caia a round-robin en silencio, o sea que un tipeo del
# operador le cambiaba la identidad al box sin decirlo.
# (la consola paso al ingles: «persona 'x' is not in the catalog»; antes era «persona «x»…»)
if LC_ALL=C grep -qaE "sotshell\] persona ('|«)" "$SLOG"; then
    ok "un nombre de persona inexistente se RECHAZA y lista el catalogo"
else
    tell "el camino de nombre invalido de \`persona\` no dejo rastro en la consola"
fi
n_pinned=$(LC_ALL=C grep -ac 'PERSONA selection for NEW sessions: PINNED' "$SLOG" || true)
if [ "$n_pinned" -ge 3 ]; then
    ok "\`persona <nombre>\` fija desde la consola ($n_pinned cambios en el arranque)"
else
    tell "\`persona <nombre>\` no fijo la persona desde la consola ($n_pinned)"
fi
# y la ULTIMA tiene que ser la del despliegue · `persona default` cierra el
# ejercicio sin escribir el nombre de la persona por omision en otro sitio.
last_pin="$(clean_serial(){ LC_ALL=C sed 's/\r//g' "$SLOG"; }; clean_serial | grep -a 'PERSONA selection for NEW sessions: PINNED' | tail -1 | sed 's/.*PINNED //')"
if [ -n "$last_pin" ]; then
    [ "$last_pin" = "$ID" ] && ok "\`persona default\` dejo el box en su identidad de despliegue ($last_pin)" \
        || tell "tras el arranque la persona quedo en «$last_pin» y la sesion es «$ID»"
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
    echo "=== persona-coherence-gate: PASS · una historia coherente de $ID, sin fuga de otra familia ==="
    echo "(serial: $SLOG · sess: $ALOG)"; exit 0
else
    echo "=== persona-coherence-gate: FAIL ($tells coherence tell(s) — see above) ==="
    echo "(serial: $SLOG · sess: $ALOG)"; exit 1
fi
