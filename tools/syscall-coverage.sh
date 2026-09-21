#!/usr/bin/env bash
# lucAs · COBERTURA DE SYSCALLS CONTRA USERLAND REAL
#
# EL KERNEL ES LA FACHADA · EL USERLAND NO.
#
# La deception vive en la capa del kernel: nosotros decidimos que dice `/proc`,
# que identidad tiene la caja, y a donde van a parar las escrituras.  Lo que
# NO se puede falsificar es lo que el atacante ejecuta, porque no sabemos que
# va a ejecutar.  Un `ps` que imprime una lista inventada funciona hasta que
# alguien corre `ps -eo pid,ppid,etimes` — y ahi no hay fachada que alcance.
#
# Entonces la medida que importa no es «cuantos syscalls implementamos» sino
# «cuantos PIDE el userland real de cada distro, y cuantos de esos faltan».
# Eso es lo que mide esto: corre binarios REALES (los importados de los repos
# oficiales) y lee del log del kernel cada ENOSYS que devolvemos.
#
# Uso:  tools/syscall-coverage.sh [persona ...]     (por omision: las glibc)
# Exit: 0 = sin ENOSYS nuevos · 1 = hay huecos por encima del tope
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

PERSONAS=("$@"); [ ${#PERSONAS[@]} -gt 0 ] || PERSONAS=(debian fedora opensuse-leap)

IN=/tmp/sotos-cov-in
SLOG=/tmp/sotos-cov-serial.log
ASK=/tmp/sotos-cov-ask.sh
PORT=18022

for t in build/images/kernel-x86_64-pc99 build/images/sotOs-root-image-x86_64-pc99 build/images/sotfs.img; do
    [ -f "$t" ] || { echo "[cov] falta $t · corre 'just build'"; exit 2; }
done
if ps -C qemu-system-x86_64 --no-headers >/dev/null 2>&1; then
    echo "[cov] BLOQUEADO: ya hay un QEMU vivo"; exit 3
fi

printf '#!/bin/sh\necho hunter2\n' > "$ASK"; chmod +x "$ASK"
rm -f "$IN" "$SLOG" /tmp/sotos-cov-trace.sock; mkfifo "$IN"; : > "$SLOG"

# El SEGUNDO UART es lo que pone al sotshell en modo operador-serie (sin guion
# de demo) · sin el, el arranque corre la bateria de demo y se apaga solo.
echo "[cov] arrancando…"
timeout 5400 qemu-system-x86_64 -m 4096 -display none -vga none -enable-kvm -cpu host \
    -serial mon:stdio \
    -serial unix:/tmp/sotos-cov-trace.sock,server,nowait \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0,hostfwd=tcp::${PORT}-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    < "$IN" > "$SLOG" 2>&1 &
QPID=$!
exec 3>"$IN"
trap 'exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null' EXIT

for _ in $(seq 1 90); do grep -qa "operator console · type" "$SLOG" && break; sleep 2; done
grep -qa "operator console · type" "$SLOG" || { echo "[cov] la consola nunca aparecio"; exit 1; }
for _ in $(seq 1 90); do (exec 4<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { exec 4>&- ; break; }; sleep 2; done

# ── LA BATERIA · lo que un atacante hace de verdad, con binarios reales ──────
#
# No son pruebas de identidad: son USOS.  Cada linea es un binario real de la
# distro pidiendo superficie de kernel.
bateria() {
cat <<'B'
rpm --version
rpm -qa
rpm -q bash glibc
dpkg -l
dpkg --version
tar --version
tar -cf /tmp/t.tar /etc/passwd
tar -tf /tmp/t.tar
id
ps
ps aux
ps -eo pid,ppid,comm
ps -eo pid,ppid,etimes,stat,comm
uptime
free -m
df -h
ls -la /usr/bin
ls -laR /etc
grep -r root /etc/passwd
grep -c . /proc/meminfo
find /etc -maxdepth 2
find / -maxdepth 2 -name '*.conf'
cat /proc/self/status
cat /proc/self/maps
cat /proc/self/cmdline
cat /proc/1/stat
cat /proc/meminfo
cat /proc/cpuinfo
cat /proc/mounts
stat /etc/passwd
stat -f /
du -sh /etc
sort -r /etc/passwd
wc -l /etc/passwd
readlink -f /proc/self/exe
sleep 1
date -u
env
apt-cache policy
gzip -c /etc/passwd | wc -c
sed -n '1,2p' /etc/passwd
awk -F: '{print $1}' /etc/passwd
head -2 /etc/passwd | tail -1
cut -d: -f1 /etc/passwd
tr a-z A-Z < /etc/hostname
xargs -a /etc/hostname echo
sh -c 'echo SUBSHELL; for i in 1 2 3; do echo $i; done'
echo '#!/bin/sh' > /tmp/s.sh; echo 'echo SCRIPT_RAN' >> /tmp/s.sh; chmod +x /tmp/s.sh; /tmp/s.sh
ln -sf /etc/passwd /tmp/lnk; readlink /tmp/lnk; cat /tmp/lnk | head -1
cp /etc/passwd /tmp/pw; diff /etc/passwd /tmp/pw && echo DIFF_OK
kill -0 1 && echo KILL0_OK
ulimit -a
getent passwd root
hostname -f
uname -srm
ss -tln
netstat -tln
lsof -p 1
top -bn1
ip addr
ifconfig
curl --version
wget --version
python3 --version
openssl version
ssh -V
crontab -l
last
w
who
mount
lsblk
dmesg | tail -3
cat /var/log/auth.log /var/log/secure
systemctl --version
service --status-all
bash --version
echo COV_FIN_a7f3
B
}


for P in "${PERSONAS[@]}"; do
    echo "[cov] persona $P…"
    printf 'persona %s\n' "$P" >&3
    sleep 8
    # EL OFFSET, NO UNA MARCA DENTRO DEL LOG.
    #
    # Antes esto hacia `printf ... >> "$SLOG"` para delimitar la ventana de
    # cada persona.  QEMU tiene ESE archivo abierto para escribir, asi que las
    # marcas nunca llegaron: el `sed` de rango no encontraba nada y el informe
    # dijo CERO huecos en dos corridas seguidas — sobre una sesion donde el
    # atacante veia «Function not implemented» en la cara.
    #
    # Un instrumento que mide de menos es peor que no tener instrumento: dice
    # que no hay trabajo.  Se anota el tamaño del log y se corta por bytes.
    eval "OFF_BEGIN_${P//-/_}=$(wc -c < "$SLOG")"
    {
      sleep 3
      while IFS= read -r c; do printf '%s 2>&1 | head -6\n' "$c"; sleep 2; done < <(bateria)
      printf 'exit\n'; sleep 3
    } | timeout 700 env SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force \
        ssh -tt -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o NumberOfPasswordPrompts=3 root@127.0.0.1 > "/tmp/sotos-cov-$P.log" 2>&1
    eval "OFF_END_${P//-/_}=$(wc -c < "$SLOG")"
done

exec 3>&- 2>/dev/null; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null || true

# ── EL INFORME ──────────────────────────────────────────────────────────────
UNISTD=/usr/include/x86_64-linux-gnu/asm/unistd_64.h
name_of(){ awk -v n="$1" '/^#define __NR_/ { if ($3 == n) { sub(/^__NR_/,"",$2); print $2; exit } }' "$UNISTD"; }

echo
echo "=== COBERTURA DE SYSCALLS · USERLAND REAL ==="
impl=$(grep -c "define LX_SYS_" include/lucas/syscalls.h)
total=$(grep -c "define __NR_" "$UNISTD" 2>/dev/null || echo "?")
echo "implementados en el arbol: $impl · tabla x86_64 de Linux: $total"
echo

miss_total=0
for P in "${PERSONAS[@]}"; do
    V="${P//-/_}"; b=$(eval echo \$OFF_BEGIN_$V); e=$(eval echo \$OFF_END_$V)
    slice(){ tail -c +$((b+1)) "$SLOG" | head -c $((e-b)); }
    nums=$(slice | LC_ALL=C grep -ao '\[cov\] ENOSYS sysno=[0-9]*' | cut -d= -f2 | sort -n -u)
    n=$(printf '%s\n' "$nums" | grep -c '[0-9]' || true)
    printf '%-14s %s syscall(s) sin implementar que el userland PIDIO\n' "$P" "$n"
    for s in $nums; do
        [ -n "$s" ] || continue
        nm=$(name_of "$s"); [ -n "$nm" ] || nm="(desconocido)"
        hits=$(slice | LC_ALL=C grep -ac "\[cov\] ENOSYS sysno=$s ")
        printf '   %4s  %-22s  %s llamada(s)\n' "$s" "$nm" "$hits"
    done
    miss_total=$((miss_total + n))
done

# ── CUANTO SE MIDIO · UN INSTRUMENTO QUE NO LO DICE PUEDE DECIR QUE TODO ESTA
# BIEN SOBRE LA NADA.
#
# Paso TRES VECES en este arco.  La ultima: un arreglo roto mataba la sesion al
# segundo comando y el informe decia «0 ENOSYS · sin fallos» — cierto, y sin
# valor, porque no se ejecuto nada.  Solo se veia en el conteo, que nadie
# imprimia.
#
# Ahora el portin compara lo EJECUTADO contra lo PEDIDO y falla si no llego.
n_bat=$(bateria | grep -cv '^$')
echo
echo "--- cobertura de la propia bateria ---"
short=0
for P in "${PERSONAS[@]}"; do
    # ── ¿LLEGO LA SESION HASTA EL FINAL? ─────────────────────────────────
    #
    # Tres intentos de contar esto fallaron, y vale dejar por que:
    #
    #  1. `grep -c '#'` contaba el prompt de root... de TRES de las cuatro
    #     personas.  El de openSUSE es `\u@\h:\w> ` y termina en '>', asi que
    #     una sesion que corrio los 76 comandos y salio limpia se informaba
    #     como «1 de 76 · el resultado NO vale».
    #
    #  2. Buscar cada comando en el log tampoco: el ECO del terminal duplica un
    #     caracter al llegar al borde de linea (se ve `/tmmp/s.sh`, `lnnk`),
    #     aunque el comando llego entero y su salida es correcta.
    #
    #  3. Contar el marcador de readline (ESC[?2004h) anda en bash pero no en
    #     el `ash` de Alpine, que no lo emite.
    #
    # Los tres compartian el error: medir el ECO, que lo dibuja el terminal y
    # cambia con la persona.  El centinela de abajo es SALIDA del invitado —la
    # imprime el shell mismo, no se redibuja, y es igual en las cuatro.
    #
    # Se informa ademas cuantos prompts se vieron, como dato, sin decidir nada.
    LOG=$(LC_ALL=C tr -d '\000' < "/tmp/sotos-cov-$P.log" 2>/dev/null \
          | sed 's/\r/\n/g;s/\x1b\[[0-9;?]*[a-zA-Z]//g')
    llego=0
    printf '%s\n' "$LOG" | grep -qa 'COV_FIN_a7f3' && llego=1
    ran=$(printf '%s\n' "$LOG" | grep -ac 'head -6' || true)
    if [ "$llego" -eq 0 ]; then
        printf '%-14s NO LLEGO AL FINAL · se vieron %s de %s · el resultado NO vale\n' \
               "$P" "$ran" "$n_bat"
        short=1
    else
        printf '%-14s llego al final · %s de %s comandos vistos\n' "$P" "$ran" "$n_bat"
    fi
done

echo
echo "--- lo que el atacante VIO fallar ---"
for P in "${PERSONAS[@]}"; do
    LC_ALL=C sed 's/\r/\n/g;s/\x1b\[[0-9;?]*[a-zA-Z]//g' "/tmp/sotos-cov-$P.log" 2>/dev/null | \
      grep -aiE "not implemented|cannot |error while loading|Function not|failed to" | sort -u | \
      sed "s/^/  [$P] /" | head -8
done

echo
echo "(serial: $SLOG · sesiones: /tmp/sotos-cov-<persona>.log)"
if [ "$short" -ne 0 ]; then
    echo "=== syscall-coverage: LA MEDICION NO VALE · alguna sesion no llego al final ==="
    exit 1
fi
[ "$miss_total" -eq 0 ] && { echo "=== syscall-coverage: sin ENOSYS · bateria completa ==="; exit 0; }
echo "=== syscall-coverage: $miss_total hueco(s) medidos ==="
exit 1
