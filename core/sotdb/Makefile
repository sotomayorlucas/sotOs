# sotDB · fase 1: núcleo standalone y su batería de host.
#
#   make -C core/sotdb test        todo lo que tiene que estar en verde (un par de minutos)
#   make -C core/sotdb test-long   lo mismo con 10 veces más semillas e iteraciones
#   make -C core/sotdb mutants     defectos plantados: cada uno tiene que hacer fallar la batería
#   make -C core/sotdb check-freestanding   el núcleo compila para aarch64-unknown-none
#
# Se compila con rustc a secas, sin cargo ni crates externos, igual que el
# resto del árbol. El compilador es el que materializa third_party/fetch.sh.
#
# TODO(clementina): enganchar `test` y `check-freestanding` al `make test` de la raíz.

ROOT   := $(abspath ../..)
RUSTC  ?= $(firstword $(wildcard $(ROOT)/third_party/_cache/cargo/bin/rustc) rustc)
export RUSTUP_HOME ?= $(ROOT)/third_party/_cache/rustup
export CARGO_HOME  ?= $(ROOT)/third_party/_cache/cargo

B      ?= $(ROOT)/build/sotdb
SRC    ?= src
CORE   := $(wildcard $(SRC)/*.rs)
TESTS  := $(wildcard tests/*.rs) adapters/file_dev.rs
# Desbordes aritméticos y aserciones de depuración encendidos también con -O:
# en las pruebas, un desborde es una falla, no un resultado.
FLAGS  := --edition 2021 -D warnings -C opt-level=2 -C overflow-checks=on -C debug-assertions=on
FILTER ?=

all: $(B)/libsotdb.rlib $(B)/sotdb-cli

$(B)/libsotdb.rlib: $(CORE)
	@mkdir -p $(B)
	$(RUSTC) $(FLAGS) --crate-type rlib --crate-name sotdb $(SRC)/lib.rs -o $@

$(B)/sotdb_tests: $(B)/libsotdb.rlib $(TESTS)
	$(RUSTC) $(FLAGS) --test tests/main.rs --extern sotdb=$(B)/libsotdb.rlib -o $@

$(B)/sotdb-cli: $(B)/libsotdb.rlib adapters/cli.rs adapters/file_dev.rs
	$(RUSTC) $(FLAGS) adapters/cli.rs --extern sotdb=$(B)/libsotdb.rlib -o $@

test: $(B)/sotdb_tests check-freestanding
	SOTDB_TMPDIR=$(B) $(B)/sotdb_tests --nocapture $(FILTER)

test-long: $(B)/sotdb_tests
	SOTDB_TMPDIR=$(B) SOTDB_SCALE=10 $(B)/sotdb_tests --nocapture $(FILTER)

# El núcleo no puede depender de un sistema operativo: tiene que compilar
# para el mismo destino sin SO que ya usa el oráculo de Shadow Twin.
check-freestanding: $(CORE)
	@mkdir -p $(B)
	$(RUSTC) $(FLAGS) --target aarch64-unknown-none --crate-type rlib --crate-name sotdb $(SRC)/lib.rs -o $(B)/libsotdb-aarch64.rlib
	@echo "sotdb: el núcleo compila para aarch64-unknown-none (no_std, sin alloc)"

mutants:
	RUSTC=$(RUSTC) python3 tests/mutants.py

clean:
	rm -rf $(B)

.PHONY: all test test-long check-freestanding mutants clean
