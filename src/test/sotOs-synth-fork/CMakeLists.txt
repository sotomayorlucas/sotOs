# sotOs-synth-fork guest fixture (Fase 4): un proceso de nivel 2 que hace fork() -> phantom fork real.
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(SYNTH_FORK_BIN "${CMAKE_CURRENT_SOURCE_DIR}/synth_fork.bin"
    CACHE FILEPATH "Pre-built sotOs-synth-fork guest binary" FORCE)
if(NOT EXISTS "${SYNTH_FORK_BIN}")
    message(WARNING "sotOs-synth-fork: ${SYNTH_FORK_BIN} missing; run 'make -f Makefile.fixture'")
endif()
