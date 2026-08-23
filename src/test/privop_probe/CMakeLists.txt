# Marker target for the kernel-surface capture probe
# fixture · the binary is pre-built and committed; CMake doesn't compile it.
# We expose its path as a variable for orch's CPIO bundling step (see
# src/orch/CMakeLists.txt).

set(LUCAS_PRIVOP_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/privop_probe.bin"
    CACHE FILEPATH "Path to the pre-built privop_probe kernel-surface capture fixture"
    FORCE)

if(NOT EXISTS "${LUCAS_PRIVOP_BIN}")
    message(WARNING "privop_probe: ${LUCAS_PRIVOP_BIN} not found · run rebuild per Makefile.fixture")
endif()
