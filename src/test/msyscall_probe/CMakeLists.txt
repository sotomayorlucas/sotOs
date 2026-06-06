# Marker target for the L1a escape-deny out-of-text syscall (msyscall) probe
# fixture · the binary is pre-built and committed; CMake doesn't compile it. We
# expose its path as a variable for orch's CPIO bundling step (see
# src/orch/CMakeLists.txt), exactly like fork_bomb / antidbg_probe.

set(LUCAS_MSYSCALL_PROBE_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/msyscall_probe.bin"
    CACHE FILEPATH "Path to the pre-built msyscall out-of-text probe fixture"
    FORCE)

if(NOT EXISTS "${LUCAS_MSYSCALL_PROBE_BIN}")
    message(WARNING "msyscall_probe: ${LUCAS_MSYSCALL_PROBE_BIN} not found · run rebuild per Makefile.fixture")
endif()
