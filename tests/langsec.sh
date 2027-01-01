#!/bin/sh
# SPDX-License-Identifier: MIT
# Pruebas de host de mercury/langsec, heredadas de MercuriOS v0.5 (tests/all.sh).
# Corre lo que no depende de su microkernel, de Suricata ni de libmodbus instalado:
# oráculo dual de front-ends, rechazo dual, fuzz dual, diferencial de backends,
# verify() contra bytecodes adversarios, comic-vm contra el reconocedor nativo,
# contenedores CVM1 y SHA-256. NO corre CBMC ni los mutantes (hace falta cbmc).
# Los avisos de build.sh dicen qué variantes se omitieron en esta máquina.
set -u
cd "$(dirname "$0")/../mercury/langsec"
fail=0
# Todo se compila en out/, que es uno solo para las dos arquitecturas: si `make test` corre para las
# dos a la vez, la segunda espera acá.
exec 9< build.sh
if command -v flock > /dev/null; then flock 9; fi
./build.sh || exit 1
echo "== oraculo dual: comic-rs contra comic.py =="; tests/dual.sh | tail -1 || fail=1
tests/dual.sh > /dev/null || fail=1
echo "== gramaticas que deben rechazarse, contra los dos front-ends =="; python3 tests/reject.py | tail -1 || fail=1
echo "== fuzz dual de front-ends =="
python3 tests/fuzz_dual.py 2000 4 | tail -1 || fail=1
echo "== diferencial: interprete de referencia / C generado / Rust generado / interprete de comic-rs =="
for n in node_descriptor shadow_repro modbus_tcp_request modbus_tcp_response dnp3_request dnp3_response resp_request resp_reply torture torture_vm; do
  python3 tests/diff.py grammars/$n.comic out/$n.cdrv out/$n.rdrv out/comic-rs+eval+grammars/$n.comic --n 300 --maxlen 6000 | tail -1 || fail=1
done
echo "== verify(): bytecodes y contenedores adversarios =="; out/reject_vm | tail -1 || fail=1
echo "== comic-vm contra el reconocedor nativo, y hashes de los contenedores =="
for n in node_descriptor mcp1_envelope shadow_repro modbus_tcp_request modbus_tcp_response dnp3_request dnp3_response resp_request resp_reply torture torture_vm; do
  python3 tests/mkcorpus.py grammars/$n.comic 300 3 6000 > out/$n.corpus
  out/$n.vmdrv < out/$n.corpus > /dev/null || fail=1
  out/$n.cvm1drv out/$n.cvm1 < out/$n.corpus > out/$n.cvm1.log || fail=1
  [ "$(sed -n 's/^bytecode_hash=//p' out/$n.cvm1.log)" = "$(sha256sum out/$n.cvm1 | cut -c1-64)" ] || { echo "bytecode_hash de $n no coincide"; fail=1; }
  echo "$n: $(tail -1 out/$n.cvm1.log)"
done
echo "== SHA-256 de comic-vm contra hashlib =="
python3 tests/sha_vectors.py --check > out/sha_vectors.txt || fail=1
out/sha_driver < out/sha_vectors.txt | tail -1 || fail=1
echo "== langsec: fail=$fail =="
exit $fail
