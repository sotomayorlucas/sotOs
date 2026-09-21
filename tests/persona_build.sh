#!/usr/bin/env bash
# Construye y corre las pruebas de host de persona/ · sin warnings nuevos.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
cc -std=c99 -Wall -Wextra -Werror -O1 -o tests/persona_invariants \
   tests/persona_invariants.c persona/persona.c persona/invariants.c
cc -std=c99 -Wall -Wextra -Werror -O1 -o tests/sentinel_test \
   tests/sentinel_test.c persona/sentinel.c
bash tests/persona_purity.sh
bash tests/persona_decoys.sh   # señuelo declarado == señuelo servido
./tests/persona_invariants
./tests/sentinel_test
