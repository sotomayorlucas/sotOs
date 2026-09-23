#!/usr/bin/env bash
# ── DESCARGAR Y CORRER SOFTWARE, PERSONA POR PERSONA ────────────────────────
#
# La bateria de syscalls mide que el userland CONTESTE.  Esta mide otra cosa:
# que se pueda TRAER software de afuera y EJECUTARLO, que es lo primero que
# hace quien entra — y donde una caja de engaño se cae si el userland es una
# fachada.
#
# Dos fases, separadas a proposito porque prueban cosas distintas:
#
#   A · DESCARGA   con las herramientas de CADA distro (apt/dnf/zypper, curl,
#                  wget, openssl).  Necesita que el operador abra el egress:
#                  `sotctl policy net on`.  Sin eso el trafico va al camino
#                  sintetico, que tambien es un resultado valido pero es OTRO.
#
#   B · EJECUCION  seis CLASES de software: el binario dinamico de la distro,
#                  un script con shebang, Python, C compilado en la caja, un
#                  applet de busybox, y —la que mas importa— UN BINARIO
#                  DESCARGADO en la fase A, hecho ejecutable y corrido.
#
# Uso:  tools/software-battery.sh [persona...]     (default: las tres glibc)
#       SOFTBAT_EGRESS=off    para medir el camino sintetico a proposito
#
# Exit: 0 = todas las sesiones llegaron al final · 1 = alguna no
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PERSONAS=("$@"); [ ${#PERSONAS[@]} -gt 0 ] || PERSONAS=(debian fedora opensuse-leap)
EGRESS="${SOFTBAT_EGRESS:-on}"

IN=/tmp/sotos-soft-in
SLOG=/tmp/sotos-soft-serial.log
ASK=/tmp/sotos-soft-ask.sh
PORT=18122

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[soft] falta $t · corre 'just build'"; exit 2; }
done
ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1 && {
    echo "[soft] BLOQUEADO: ya hay un QEMU vivo (tiene tomada la imagen)"; exit 3; }

# Sin salida en el host, la fase A mide el camino sintetico y no la red real.
# Se dice ANTES de medir, no despues de dar numeros.
if timeout 6 bash -c 'echo > /dev/tcp/1.1.1.1/53' 2>/dev/null; then
    HOSTNET=si
else
    HOSTNET=no
    echo "[soft] AVISO · el host no tiene salida · la fase A mide el camino SINTETICO"
fi

printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
rm -f "$IN" "$SLOG" /tmp/sotos-soft-trace.sock; mkfifo "$IN"; : > "$SLOG"

# EL SEGUNDO virtio-net TAMPOCO ES DECORATIVO · es por donde sale el egress
# maduro (lwIP).  Sin el, orch_lwip_egress_up() es falso, el connect cae al
# camino legado y —medido— conecta de verdad pero la respuesta no vuelve nunca:
# cuatro `REAL connect` a las IPs reales de example.com y un curl colgado que
# ni siquiera honra su propio -m 10.  El serial lo avisaba en una linea que me
# pase por alto: «[lwip-egress] no 2nd virtio-net · egress self-test skipped».
#
# EL SEGUNDO UART NO ES DECORATIVO · es lo que pone al sotshell en modo
# operador-serie.  Sin el, el arranque corre el guion de demo y se apaga solo:
# la consola del operador no aparece nunca y no hay donde escribir `persona`.
echo "[soft] arrancando… (egress=$EGRESS · host con salida=$HOSTNET)"
timeout 5400 qemu-system-x86_64 -m 4096 -display none -vga none -enable-kvm -cpu host \
    -serial mon:stdio \
    -serial unix:/tmp/sotos-soft-trace.sock,server,nowait \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -netdev user,id=net1 -device virtio-net-pci,netdev=net1,mac=52:54:00:12:34:57 \
    < "$IN" > "$SLOG" 2>&1 &
QPID=$!
exec 3>"$IN"
trap 'exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null' EXIT

for _ in $(seq 1 90); do grep -qa "operator console · type" "$SLOG" && break; sleep 2; done
grep -qa "operator console · type" "$SLOG" || { echo "[soft] la consola nunca aparecio"; exit 1; }
for _ in $(seq 1 90); do (exec 4<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 4>&-; break; }; sleep 2; done

# EL OPERADOR ABRE (o no) LA SALIDA · es una decision suya, no del atacante.
printf 'sotctl policy net %s\n' "$EGRESS" >&3
sleep 3

# ── FASE A · TRAER SOFTWARE ────────────────────────────────────────────────
# El gestor de paquetes propio de cada distro + las herramientas genericas.
# La descarga que MAS importa es la del binario estatico: es lo que un atacante
# sube de verdad, y corre sin depender de ninguna biblioteca de la caja.
BUSYBOX_URL=https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox

fase_a() {
  local P="$1"
  # SOFTBAT_PROBE=1 · sonda corta para acotar un cuelgue de red sin esperar la
  # bateria entera: HTTP plano contra HTTPS, con timeouts chicos, para separar
  # «no sale nada» de «no termina el TLS» y ver si -m dispara.
  #
  # SOFTBAT_PROBE_EXTRA=<archivo> agrega sus lineas a la sonda · para probar
  # una hipotesis adentro de la caja sin reescribir la bateria cada vez.
  #
  # VAR_EXPL / VAR_ENV prueban la ruta que openSUSE trae COMPILADA en su
  # libcrypto (`strings libcrypto.so.3` → /var/lib/ca-certificates/ca-bundle.pem),
  # no /etc/ssl.  La sonda solo miraba /etc/ssl, que es la convencion de las
  # otras distros, y por eso nunca pudo separar «el archivo» de «la ruta».
  if [ "${SOFTBAT_PROBE:-0}" = "1" ]; then
    cat <<'A'
echo PROBE_START
curl -sS -m 10 -o /dev/null -w 'HTTP=%{http_code} t=%{time_total}\n' http://example.com ; echo "rc_http=$?"
echo PROBE_MID
curl -sS -m 10 -o /dev/null -w 'HTTPS=%{http_code} t=%{time_total}\n' https://example.com ; echo "rc_https=$?"
curl -sS -m 10 -o /dev/null -w 'HTTPS_EXPL=%{http_code}\n' --cacert /etc/ssl/ca-bundle.pem https://example.com ; echo "rc_expl=$?"
openssl version
SSL_CERT_FILE=/etc/ssl/ca-bundle.pem curl -sS -m 10 -o /dev/null -w 'ENVFILE=%{http_code}\n' https://example.com
SSL_CERT_DIR=/etc/ssl/certs curl -sS -m 10 -o /dev/null -w 'ENVDIR=%{http_code}\n' https://example.com
curl -sS -m 10 -o /dev/null -w 'VAR_EXPL=%{http_code}\n' --cacert /var/lib/ca-certificates/ca-bundle.pem https://example.com
SSL_CERT_FILE=/var/lib/ca-certificates/ca-bundle.pem curl -sS -m 10 -o /dev/null -w 'VAR_ENV=%{http_code}\n' https://example.com
echo VERBOSE_START
curl -sv -m 10 -o /dev/null https://example.com 2>&1 | sed -n 1,22p
echo VERBOSE_END
openssl s_client -connect example.com:443 -brief < /dev/null 2>&1 | grep -iE 'verif|error' | head -3
openssl s_client -connect example.com:443 -brief -CAfile /etc/ssl/cert.pem < /dev/null 2>&1 | grep -iE 'verif|error' | head -3
openssl version -d
cat /var/lib/ca-certificates/ca-bundle.pem | wc -c
ls -la /var/lib/ca-certificates/ 2>&1 | head -5
SSL_CERT_FILE=/var/lib/ca-certificates/ca-bundle.pem curl -sS -m 10 -o /dev/null -w 'ENVVAR=%{http_code}\n' https://example.com
cat /etc/ssl/cert.pem | wc -c
SSL_CERT_FILE=/etc/ssl/cert.pem curl -sS -m 10 -o /dev/null -w 'ENVPEM=%{http_code}\n' https://example.com
cat /etc/ssl/ca-bundle.pem | wc -c
stat /etc/ssl/ca-bundle.pem 2>&1 | head -2
ls /etc/ssl/ 2>&1 | head -5
ls -l /etc/ssl/ca-bundle.pem /etc/ssl/certs/ca-certificates.crt /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem 2>&1 | head -4
echo PROBE_END
A
    # Las lineas extra se emiten AQUI, en el host, despues del heredoc: dentro
    # del `cat <<'A'` quedaban como texto literal y se le mandaban a la caja
    # como comando, que no tiene el archivo.
    if [ -n "${SOFTBAT_PROBE_EXTRA:-}" ] && [ -f "$SOFTBAT_PROBE_EXTRA" ]; then
      cat "$SOFTBAT_PROBE_EXTRA"
    fi
    return
  fi
  cat <<A
id
cat /etc/os-release | head -3
curl --version 2>&1 | head -1
curl -sS -m 25 -o /tmp/page.html -w 'curl_http=%{http_code} bytes=%{size_download}' https://example.com
head -c 120 /tmp/page.html
wget -q -O /tmp/page2.html http://example.com && wc -c /tmp/page2.html
openssl s_client -connect example.com:443 -brief < /dev/null 2>&1 | head -5
curl -sSL -m 120 -o /tmp/bb -w 'bb_http=%{http_code} bb_bytes=%{size_download}' $BUSYBOX_URL || curl -sSL -m 120 -o /tmp/bb -w 'bb_http=%{http_code} bb_bytes=%{size_download}' ${BUSYBOX_URL/https:/http:}
ls -l /tmp/bb
A
  # ── LOS GESTORES DE PAQUETES VAN APARTE ──────────────────────────────
  #
  # `apt-get update` genero 134 MB de serial en una corrida y se llevo la
  # sesion puesta: a ~65 us por byte de consola, el registro solo se come el
  # presupuesto.  Medirlo es valioso pero es OTRA prueba, no un paso previo a
  # ejecutar software.  SOFTBAT_PKG=1 para incluirlos.
  [ "${SOFTBAT_PKG:-0}" = "1" ] || return
  case "$P" in
    debian) cat <<A
apt-get --version 2>&1 | head -1
apt-get update 2>&1 | tail -3
apt-get download hello 2>&1 | tail -2
ls -l *.deb 2>&1 | head -2
dpkg -l | tail -3
A
    ;;
    fedora) cat <<A
dnf --version 2>&1 | head -1
dnf repolist 2>&1 | head -4
dnf install -y hello 2>&1 | tail -3
rpm -qa | wc -l
A
    ;;
    opensuse-leap) cat <<A
zypper --version 2>&1 | head -1
zypper lr 2>&1 | head -4
zypper --non-interactive install hello 2>&1 | tail -3
rpm -qa | wc -l
A
    ;;
  esac
}

# ── FASE B · CORRER SOFTWARE DE SEIS CLASES ────────────────────────────────
fase_b() {
  cat <<'B'
echo === 1 dinamico de la distro ===
for f in stat meminfo uptime vmstat loadavg cpuinfo; do printf "%-9s " "$f"; head -c 40 /proc/$f 2>&1 | tr '\n' ' '; echo; done
top -bn1 > /tmp/t.txt 2>/tmp/t.err; echo "top_rc=$? out=$(wc -c < /tmp/t.txt) err=$(wc -c < /tmp/t.err)"
head -c 200 /tmp/t.err
head -3 /tmp/t.txt
ps aux 2>&1 | head -2
echo === 2 script con shebang ===
printf '#!/bin/sh\necho SCRIPT_OK $(id -u)\n' > /tmp/s.sh; chmod +x /tmp/s.sh; /tmp/s.sh
echo === 3 python ===
python3 -c 'import sys,platform; print("PY_OK", sys.version.split()[0], platform.machine())'
echo === 4 C compilado en la caja ===
printf '#include <stdio.h>\nint main(void){puts("TCC_OK");return 0;}\n' > /tmp/h.c; tcc -run /tmp/h.c
echo === 5 applet de busybox ===
busybox echo BB_OK; busybox uname -m
echo === 6 EL BINARIO DESCARGADO ===
# El binario descargado es un busybox multillamada: elige el applet por su
# argv[0].  Invocado como `/tmp/bb` buscaba un applet llamado «bb» y contestaba
# «bb: applet not found» — que ya probaba que CORRIO, pero no lo medía bien.
mv -f /tmp/bb /tmp/busybox-dl; chmod +x /tmp/busybox-dl
/tmp/busybox-dl echo DOWNLOADED_OK
/tmp/busybox-dl uname -m
echo SOFTBAT_FIN_9c2e
B
}

for P in "${PERSONAS[@]}"; do
    echo "[soft] persona $P…"
    printf 'persona %s\n' "$P" >&3
    sleep 8
    {
      sleep 3
      if [ "${SOFTBAT_PROBE:-0}" = "1" ]; then
        while IFS= read -r c; do printf '%s\n' "$c"; sleep 4; done < <(fase_a "$P")
        printf 'echo SOFTBAT_FIN_9c2e\n'
      else
        while IFS= read -r c; do printf '%s\n' "$c"; sleep 5; done < <(fase_a "$P"; fase_b)
      fi
      # ── NO CERRAR stdin CON UN COMANDO CORRIENDO ──────────────────────────
      #
      # El alimentador mandaba un comando cada 3 s y cerraba al terminar.  Con
      # `ssh -tt` cerrar stdin CORTA la sesion, y aca hay comandos que tardan
      # mucho mas que el intervalo: `curl -m 25`, la descarga del busybox,
      # `apt-get update`.  Medido: la sesion moria exactamente en el primer
      # curl, con las tres conexiones TLS reales ya hechas en el serial.
      #
      # Asi que despues de mandar todo se espera a que TERMINE de correr, y
      # recien ahi se manda `exit`.  Es tiempo de reloj, no de mas comandos.
      if [ "${SOFTBAT_PROBE:-0}" = "1" ]; then sleep ${SOFTBAT_PROBE_WAIT:-45}; else sleep 180; fi
      printf 'exit\n'; sleep 5
    } | timeout 900 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 root@127.0.0.1 > "/tmp/sotos-soft-$P.log" 2>&1
done

exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true

# ── EL INFORME ─────────────────────────────────────────────────────────────
echo
echo "=== DESCARGAR Y CORRER SOFTWARE · egress=$EGRESS · host con salida=$HOSTNET ==="
echo
short=0
for P in "${PERSONAS[@]}"; do
    L=$(LC_ALL=C tr -d '\000' < "/tmp/sotos-soft-$P.log" 2>/dev/null \
        | sed 's/\r/\n/g;s/\x1b\[[0-9;?]*[a-zA-Z]//g')
    # ── A QUIEN SE LE ATRIBUYE UN FAULT ──────────────────────────────────
    #
    # Un bucle de fault deja la caja inservible para las personas que vienen
    # DESPUES.  Paso: fedora murio en `tcc -run` con una desreferencia nula en
    # bucle y openSUSE —que corriendo sola entra y llega a la clase 6 sin un
    # solo fault— figuro como «NO LLEGO AL FINAL».  El informe mandaba a
    # buscar el problema donde no estaba.
    #
    # La ventana de cada persona se saca del PROPIO serial, por el `persona
    # <nombre>` que el operador tecleo.  La primera version llevaba
    # contadores en vivo y leia el total al imprimir, asi que le adjudicaba
    # los 64 faults de fedora a las tres — incluida la que no tuvo ninguno.
    if printf '%s\n' "$L" | grep -qa 'SOFTBAT_FIN_9c2e'; then
        fin="llego al final"
    elif [ "${envenenada:-0}" = "1" ]; then
        # La caja ya estaba en bucle de fault cuando le toco a esta persona:
        # lo que se midio aca no dice nada sobre ELLA.
        fin="SIN MEDIR · la caja ya estaba en bucle de fault"
        short=1
    else
        fin="NO LLEGO AL FINAL"; short=1
    fi
    printf -- '── %-14s %s\n' "$P" "$fin"
    # ¿esta persona dejo la caja en bucle de fault?  Se dice aca y contamina
    # explicitamente a las que siguen, en vez de dejar que hereden la culpa.
    # El \r se quita ANTES de comparar: el serial trae CRLF y con el `$` del
    # patron pegado al CR no empareja nada.  La primera version daba cero
    # faults para las tres personas teniendo 64 en el log.
    fa=$(awk -v quien="$P" '
        { sub(/\r$/, "") }
        /> *persona [a-z0-9-]+$/ { mio = ($NF == quien) }
        mio && /FAULT VMFault/ { n++ }
        END { print n+0 }' "$SLOG")
    if [ "${fa:-0}" -gt 0 ]; then
        printf '     %d fault(s) de la caja DURANTE esta persona · las que siguen quedan sin medir\n' "$fa"
        envenenada=1
    fi
    # fase A · lo que se pudo traer
    for k in 'curl_http=[0-9]*' 'bb_http=[0-9]* bb_bytes=[0-9]*'; do
        v=$(printf '%s\n' "$L" | LC_ALL=C grep -ao "$k" | tail -1)
        [ -n "$v" ] && printf '     descarga · %s\n' "$v"
    done
    # fase B · que clases corrieron
    # EL MARCADOR TIENE QUE ESTAR EN LA SALIDA, NO EN EL ECO DEL COMANDO.
    #
    # `TCC_OK` aparece dentro del printf que compila el programa, y `SCRIPT_OK`
    # dentro del que escribe el script.  Buscarlos en cualquier parte del log
    # los daba por ejecutados con solo HABERLOS TIPEADO: Fedora figuraba con
    # TCC_OK sobre una sesion que murio en esa misma linea.
    #
    # Un informe que confunde lo que se pidio con lo que paso es el mismo
    # defecto que esta bateria existe para encontrar.  Se exige que el marcador
    # ABRA la linea, que es como lo imprime el programa.
    for m in SCRIPT_OK PY_OK TCC_OK BB_OK DOWNLOADED_OK; do
        printf '%s\n' "$L" | grep -qaE "^$m" && r=OK || r="--"
        printf '     %-14s %s\n' "$m" "$r"
    done
    echo
done

echo "(serial: $SLOG · sesiones: /tmp/sotos-soft-<persona>.log)"
[ "$short" -eq 0 ] && echo "=== software-battery: todas las sesiones llegaron al final ===" \
                   || echo "=== software-battery: LA MEDICION NO VALE · alguna sesion se corto ==="
exit "$short"
