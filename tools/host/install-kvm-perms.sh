#!/usr/bin/env bash
# sotOs · arregla /dev/kvm en el host de desarrollo (WSL/Fedora).
#
# EL SÍNTOMA. Cada tanto /dev/kvm aparece como root:pcscd(991) 0660 en vez de
# root:kvm(36) 0666, y QEMU falla con "Could not access KVM kernel module:
# Permission denied". En una corrida de gates que encadena ocho arranques de
# ~4 minutos, cruzarse con eso es casi seguro: costó dos corridas enteras.
#
# NO ES LA REGLA DE UDEV, aunque lo parezca. /usr/lib/udev/rules.d/
# 50-udev-default.rules:116 dice KERNEL=="kvm", GROUP="kvm", MODE="0666", y
# `udevadm test /devices/virtual/misc/kvm` confirma que udev decide "Set group
# ID: 36" y "Set mode: 0666". Disparar `udevadm trigger` a mano deja el nodo
# correcto. Tampoco hay una regla ni un tmpfiles que mencione pcscd -- de hecho
# pcscd.service ni corre -- y /usr/lib/tmpfiles.d/static-nodes-permissions.conf
# también pide `z /dev/kvm 0666 - kvm -`.
#
# O sea: los dos mecanismos que deberían dejarlo bien piden lo correcto, y algo
# lo pisa igual. No se reprodujo a pedido (un vigía de 7 minutos con carga de
# QEMU no lo vio) ni dejó rastro en el journal, así que ESTO NO INTENTA ADIVINAR
# AL CULPABLE: comprueba y corrige, y anota cuándo tuvo que hacerlo. Si aparecen
# líneas `sotos-kvm-perms` en el journal, el problema sigue vivo y ahora tiene
# marca de tiempo -- el arreglo es también el instrumento.
#
# DOS CAPAS, porque cubren cosas distintas:
#   1. el usuario entra al grupo kvm  -> funciona en el estado normal (0660 con
#      grupo kvm), que es el default de muchas distros;
#   2. el timer restaura kvm:0666     -> cubre el estado anómalo, sea cual sea
#      el GID al que derive.
# Los gates que arrancan QEMU en cadena hacen además un chmod justo antes de
# cada lanzamiento, que cierra la ventana de hasta un minuto entre chequeos.
#
# Para deshacerlo:
#   sudo systemctl disable --now sotos-kvm-perms.timer
#   sudo rm /etc/systemd/system/sotos-kvm-perms.{service,timer} \
#           /usr/local/sbin/sotos-kvm-perms
#   sudo systemctl daemon-reload
#   sudo gpasswd -d "$USER" kvm     # si además querés salir del grupo
set -euo pipefail
cd "$(dirname "$0")"

[ "$(id -u)" -eq 0 ] || SUDO=sudo
: "${SUDO:=}"

$SUDO install -m 0755 sotos-kvm-perms         /usr/local/sbin/sotos-kvm-perms
$SUDO install -m 0644 sotos-kvm-perms.service /etc/systemd/system/
$SUDO install -m 0644 sotos-kvm-perms.timer   /etc/systemd/system/
$SUDO systemctl daemon-reload
$SUDO systemctl enable --now sotos-kvm-perms.timer

if ! id -nG | tr ' ' '\n' | grep -qx kvm; then
    $SUDO usermod -aG kvm "$(id -un)"
    echo "[kvm-perms] $(id -un) agregado al grupo kvm (toma efecto en sesiones nuevas)"
fi

echo "[kvm-perms] instalado · estado actual:"
stat -c '           /dev/kvm gid=%g(%G) mode=%a' /dev/kvm 2>/dev/null || echo "           /dev/kvm no existe"
echo "[kvm-perms] cuando tenga que reparar algo lo vas a ver en:"
echo "           journalctl -t sotos-kvm-perms"
