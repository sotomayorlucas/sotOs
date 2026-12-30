#!/bin/sh
# SPDX-License-Identifier: MIT
# Corte vertical v0.1: red -> Mercury -> sotBox, con escritorio.
# Construye la imagen y abre QEMU con ventana (virtio-gpu + virtio-keyboard + virtio-net).
# El puerto Modbus del sotBox (slot 0) queda publicado en 127.0.0.1:15020 del host, y el
# de la nanoVM (slot 1) en 127.0.0.1:25020.
# En otra terminal: demos/v01_vertical_slice/client.py [25020]
set -eu
cd "$(dirname "$0")/../.."
[ -x third_party/_cache/microkit-sdk-2.3.0/bin/microkit ] || third_party/fetch.sh
make -j"$(nproc)"
exec make run
