# sotDB · el motor, su borde con C y su batería de host.
#
#   make -C core/sotdb test        todo lo que tiene que estar en verde (unos dos minutos)
#   make -C core/sotdb test-long   lo mismo con 10 veces más semillas e iteraciones
#   make -C core/sotdb mutants     defectos plantados: cada uno tiene que hacer fallar la batería
#   make -C core/sotdb kani        verificación acotada con Kani (alrededor de un minuto)
#   make -C core/sotdb kani-mutants         defectos plantados: Kani tiene que encontrar cada uno
#   make -C core/sotdb check-freestanding   el motor y el borde compilan para los destinos sin SO
#   make -C core/sotdb check-unsafe         el único `unsafe` está en ffi/raw.rs, y son ocho bloques
#
# Se compila con rustc a secas, sin cargo ni crates externos, igual que el
# resto del árbol. El compilador es el que materializa third_party/fetch.sh.
#
# `test` es lo que corre `make test` de la raíz (tests/run_all.sh). `test-long`
# y `mutants` quedan aparte: tardan unos 50 y unos 20 minutos, y hay que
# correrlos cuando se toca src/. La biblioteca que enlaza el PD `sotfs` no se
# arma acá sino en el Makefile de la raíz, con la arquitectura del build.

ROOT   := $(abspath ../..)
RUSTC  ?= $(firstword $(wildcard $(ROOT)/third_party/_cache/cargo/bin/rustc) rustc)
export RUSTUP_HOME ?= $(ROOT)/third_party/_cache/rustup
export CARGO_HOME  ?= $(ROOT)/third_party/_cache/cargo

B      ?= $(ROOT)/build/sotdb
SRC    ?= src
CORE   := $(wildcard $(SRC)/*.rs)
FFI    := $(wildcard ffi/*.rs)
TESTS  := $(wildcard tests/*.rs) adapters/file_dev.rs
# Los destinos sin sistema operativo donde corre el sistema (third_party/pins.lock).
TARGETS := aarch64-unknown-none riscv64gc-unknown-none-elf
# Desbordes aritméticos y aserciones de depuración encendidos también con -O:
# en las pruebas, un desborde es una falla, no un resultado.
FLAGS  := --edition 2021 -D warnings -C opt-level=2 -C overflow-checks=on -C debug-assertions=on
# Las opciones con que se arma la biblioteca del PD (las mismas del Makefile de la raíz).
PDFLAGS := --edition 2021 -D warnings -C opt-level=2 -C overflow-checks=on -C panic=abort
FILTER ?=

all: $(B)/libsotdb.rlib $(B)/sotdb-cli

$(B)/libsotdb.rlib: $(CORE)
	@mkdir -p $(B)
	$(RUSTC) $(FLAGS) --crate-type rlib --crate-name sotdb $(SRC)/lib.rs -o $@

$(B)/sotdb_tests: $(B)/libsotdb.rlib $(TESTS)
	$(RUSTC) $(FLAGS) --test tests/main.rs --extern sotdb=$(B)/libsotdb.rlib -o $@

$(B)/sotdb-cli: $(B)/libsotdb.rlib adapters/cli.rs adapters/file_dev.rs
	$(RUSTC) $(FLAGS) adapters/cli.rs --extern sotdb=$(B)/libsotdb.rlib -o $@

test: $(B)/sotdb_tests check-unsafe check-freestanding
	SOTDB_TMPDIR=$(B) $(B)/sotdb_tests --nocapture $(FILTER)

test-long: $(B)/sotdb_tests
	SOTDB_TMPDIR=$(B) SOTDB_SCALE=10 $(B)/sotdb_tests --nocapture $(FILTER)

# Ni el motor ni su borde con C pueden depender de un sistema operativo: tienen que
# compilar, sin advertencias, para los dos destinos del sistema. Acá no se ejecutan.
check-freestanding: $(CORE) $(FFI)
	@mkdir -p $(B)/freestanding
	@for target in $(TARGETS); do \
	    $(RUSTC) $(PDFLAGS) --target $$target --crate-type rlib --crate-name sotdb $(SRC)/lib.rs \
	        -o $(B)/freestanding/libsotdb-$$target.rlib \
	    && $(RUSTC) $(PDFLAGS) --target $$target --crate-type staticlib --crate-name sotdb_ffi ffi/sotdb_ffi.rs \
	        --extern sotdb=$(B)/freestanding/libsotdb-$$target.rlib -o $(B)/freestanding/libsotdb_ffi-$$target.a \
	    && echo "sotdb: el motor y su borde con C compilan para $$target (no_std, sin alloc)" || exit 1; \
	done

check-unsafe:
	@python3 tests/check_unsafe.py

mutants:
	RUSTC=$(RUSTC) python3 tests/mutants.py

# Aparte de `test`: necesitan Kani, que baja third_party/fetch_verify.sh a pedido. Si no
# está, run.py sale con 77 y lo dice.
kani:
	python3 tests/kani/run.py

kani-mutants:
	python3 tests/kani/run.py --mutants

clean:
	rm -rf $(B)

.PHONY: all test test-long check-freestanding check-unsafe mutants kani kani-mutants clean
