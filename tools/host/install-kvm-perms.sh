#!/usr/bin/env bash
# sotOs · arregla /dev/kvm en el host de desarrollo (WSL2).
#
# EL SÍNTOMA. Cada tanto QEMU falla con "Could not access KVM kernel module:
# Permission denied" y /dev/kvm aparece como root:pcscd(991) 0660 en vez de
# root:kvm(36) 0666. En una corrida de gates que encadena ocho arranques de
# ~4 minutos, cruzarse con eso es casi seguro: costó dos corridas enteras.
#
# NO ES LA REGLA DE UDEV DE ESTA DISTRO, aunque lo parezca. En Fedora,
# /usr/lib/udev/rules.d/50-udev-default.rules:116 dice
# KERNEL=="kvm", GROUP="kvm", MODE="0666"; `udevadm test` confirma que decide
# "Set group ID: 36" y "Set mode: 0666"; y 30 `udevadm trigger` seguidos dejan el
# nodo correcto 30 de 30 veces. Tampoco hay regla ni tmpfiles que mencione pcscd,
# y pcscd.service ni corre.
#
# LA CAUSA, medida. WSL2 corre TODAS las distros instaladas en una sola VM, con
# un solo kernel y un solo devtmpfs: /dev/kvm es UN nodo compartido, no hay una
# copia por distro, y la última que arranca le estampa sus permisos a las demás.
#
#   Fedora  GROUP="kvm" MODE="0666"   kvm = GID 36
#   Ubuntu  GROUP="kvm" MODE="0660"   kvm = GID 991
#
# GID 991 en Fedora es el grupo `pcscd`: el mismo número, otro nombre. De ahí
# salía el `root:pcscd` que no se explicaba por nada de Fedora. Confirmado
# arrancando Ubuntu a propósito --su `getent group kvm` devuelve 991-- y viendo
# las tres reparaciones aparecer en el journal de Fedora en el acto.
#
# DOS CAPAS, porque cubren cosas distintas:
#   1. EN LA FUENTE · ubuntu-99-sotos-kvm-0666.rules pone MODE="0666" en la otra
#      distro, con lo que su GID deja de importar. Verificado: con el demonio
#      apagado, reiniciar Ubuntu deja el nodo en 991:666 y QEMU abre bien.
#   2. ACÁ · un demonio que restaura kvm:0666 en ~1 s (medido: 450-940 ms). Cubre
#      lo que la fuente no puede: arch y kali harían lo mismo si se las arranca,
#      y una distro nueva también. Es no-op salvo que algo se mueva, y anota
#      cuándo lo hizo -- así que el arreglo es además el instrumento.
# Los gates que encadenan QEMU hacen un chmod justo antes de cada lanzamiento,
# que cubre una máquina donde nada de esto esté instalado.
#
# Para deshacerlo:
#   sudo systemctl disable --now sotos-kvm-perms.service
#   sudo rm /etc/systemd/system/sotos-kvm-perms.service /usr/local/sbin/sotos-kvm-perms
#   sudo systemctl daemon-reload
#   sudo gpasswd -d "$USER" kvm          # si además querés salir del grupo
#   wsl -d Ubuntu -u root -e rm -f /etc/udev/rules.d/99-sotos-kvm-0666.rules \
#                                  /etc/tmpfiles.d/static-nodes-permissions.conf
set -euo pipefail
cd "$(dirname "$0")"

[ "$(id -u)" -eq 0 ] || SUDO=sudo
: "${SUDO:=}"

$SUDO install -m 0755 sotos-kvm-perms         /usr/local/sbin/sotos-kvm-perms
$SUDO install -m 0644 sotos-kvm-perms.service /etc/systemd/system/
$SUDO systemctl daemon-reload
# El timer de la primera version se retira: se midio su agujero en vivo (chequeo
# a las 13:17:54 dando bien, QEMU fallando a las 13:18:5x). Lo reemplaza un
# demonio que chequea cada segundo.
$SUDO systemctl disable --now sotos-kvm-perms.timer 2>/dev/null || true
$SUDO rm -f /etc/systemd/system/sotos-kvm-perms.timer
$SUDO systemctl daemon-reload
$SUDO systemctl enable --now sotos-kvm-perms.service

if ! id -nG | tr ' ' '\n' | grep -qx kvm; then
    $SUDO usermod -aG kvm "$(id -un)"
    echo "[kvm-perms] $(id -un) agregado al grupo kvm (toma efecto en sesiones nuevas)"
fi

echo "[kvm-perms] instalado · estado actual:"
stat -c '           /dev/kvm gid=%g(%G) mode=%a' /dev/kvm 2>/dev/null || echo "           /dev/kvm no existe"
echo "[kvm-perms] la capa 1 va en la OTRA distro · ver"
echo "           tools/host/ubuntu-99-sotos-kvm-0666.rules"
echo "[kvm-perms] cuando otra distro pise el nodo lo vas a ver en:"
echo "           journalctl -t sotos-kvm-perms"
