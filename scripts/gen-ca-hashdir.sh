#!/usr/bin/env bash
# ── EL CApath HASHEADO DE openSUSE, GENERADO EN BUILD ───────────────────────
#
# USO: bash scripts/gen-ca-hashdir.sh <bundle.crt> <salida.h>
#
# openSUSE trae su libcrypto compilada con el CApath por defecto en
# /var/lib/ca-certificates/openssl (lo dice el binario mismo:
# `strings libcrypto.so.3`), y encuentra las CA SOLO por ahi: un archivo por
# autoridad, nombrado por el hash de su sujeto (`<hash>.0`), que en una maquina
# real genera `update-ca-certificates`.
#
# El nuestro estaba VACIO.  Con eso todo `curl https://…` de la persona daba
#
#     curl: (60) SSL certificate problem: unable to get local issuer certificate
#
# con el bundle de 217769 bytes a un directorio de distancia.  Poblarlo a mano
# adentro de la caja lo confirmo: `curl https://example.com` pelado → 200.
#
# Aca se hace lo mismo que update-ca-certificates, en el HOST y en build: se
# parte el bundle, se calcula cada hash con el openssl del host (el mismo
# algoritmo que usa OpenSSL 3 para buscar), y se emite una tabla de
# (nombre, offset, largo) sobre el bundle.  El arranque solo copia rangos: no
# hay que meter un parser X.509 en el orch, ni duplicar 217 KB de datos
# estaticos — que es la escala con la que este arbol ya se colgo al arrancar.
#
# Las colisiones de hash van como .1, .2… igual que c_rehash.
set -euo pipefail
BUNDLE="$1"; OUT="$2"
command -v openssl >/dev/null || { echo "[ca-hashdir] falta openssl en el host" >&2; exit 2; }
mkdir -p "$(dirname "$OUT")"
python3 - "$BUNDLE" "$OUT" <<'PY'
import sys, subprocess
bundle, out = sys.argv[1], sys.argv[2]
data = open(bundle, 'rb').read()
BEGIN = b'-----BEGIN CERTIFICATE-----'
END   = b'-----END CERTIFICATE-----'
rows, seen = [], {}
i = 0
while True:
    a = data.find(BEGIN, i)
    if a < 0: break
    b = data.find(END, a)
    if b < 0: break
    b += len(END)
    if b < len(data) and data[b:b+1] == b'\n': b += 1
    pem = data[a:b]
    h = subprocess.run(['openssl', 'x509', '-hash', '-noout'], input=pem,
                       capture_output=True, check=True).stdout.decode().strip()
    n = seen.get(h, 0); seen[h] = n + 1
    rows.append((f'{h}.{n}', a, b - a))
    i = b
if not rows:
    sys.exit('[ca-hashdir] FATAL: el bundle no tiene ningun certificado')
with open(out, 'w') as f:
    f.write('/* GENERADO por scripts/gen-ca-hashdir.sh · no editar a mano.\n')
    f.write(f' * {len(rows)} autoridades del bundle, una por <hash>.N · ver el script. */\n')
    f.write('#ifndef LUCAS_CA_HASHDIR_H\n#define LUCAS_CA_HASHDIR_H\n#include <stdint.h>\n')
    f.write(f'#define CA_HASHDIR_N {len(rows)}\n')
    f.write('static const struct { char name[12]; uint32_t off; uint32_t len; }\n')
    f.write('ca_hashdir[CA_HASHDIR_N] = {\n')
    for name, off, ln in rows:
        f.write(f'    {{ "{name}", {off}u, {ln}u }},\n')
    f.write('};\n#endif\n')
print(f'[ca-hashdir] {len(rows)} autoridades · {sum(1 for v in seen.values() if v > 1)} hash(es) con colision')
PY
