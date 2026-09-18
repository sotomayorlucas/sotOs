#!/usr/bin/env bash
# Cuenta lineas de PROGRESO DEL GUEST en un log de serial.
#
# Una sola definicion, usada por el detector de atascos del gate
# (tools/gvisor-oracle-gate.sh) y por su test (tools/stall-detector-test.sh),
# para que el test ejerza la logica de verdad y no una copia.
#
# Progreso es toda linea que NO sea ruido de fondo.  El unico ruido conocido
# son los anuncios IPv6 del host, que siguen llegando con el guest clavado:
#   [virtio-net] rx 1526 bytes from buf[9] · ethertype=0x86dd
#   [ipv6] unknown from fe80:0:0:0:0:0:0:2
set -euo pipefail
SERIAL_NOISE_RE='ethertype=0x86dd\|\[ipv6\] unknown'
LC_ALL=C grep -avc "$SERIAL_NOISE_RE" "${1:?uso: serial-progress.sh <log>}" 2>/dev/null || echo 0
