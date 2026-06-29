# Embed scripts/demo/simulated_attacker.py into lucas as a C array so the root
# task can install it into sotfs at boot.  Generated header lives in the build
# tree; sotOs-lucas re-fires the conversion when the .py file changes.
set(AGENT_DECEPTION_HEADER
    "${CMAKE_BINARY_DIR}/include/lucas/simulated_attacker_py.h")
add_custom_command(
    OUTPUT "${AGENT_DECEPTION_HEADER}"
    COMMAND ${CMAKE_COMMAND} -E make_directory
            "${CMAKE_BINARY_DIR}/include/lucas"
    COMMAND bash -c
            "cd ${CMAKE_SOURCE_DIR} && xxd -i scripts/demo/simulated_attacker.py \
                > ${AGENT_DECEPTION_HEADER}"
    DEPENDS "${CMAKE_SOURCE_DIR}/scripts/demo/simulated_attacker.py"
    COMMENT "Embedding simulated_attacker.py as a C array"
    VERBATIM
)
add_custom_target(agent-deception-header
    DEPENDS "${AGENT_DECEPTION_HEADER}")

# SP1 PR 5 · embed the vendored TinyCC `runmain.o` (the `-run` startup
# stub that calls main) as a C array so the root task can install it into
# sotfs at boot.  `tcc -run` of a freestanding source needs only this one
# runtime object (with -nostdlib · no libc, no libtcc1.a); installing it at
# sotfs /runmain.o lets the trusted tcc sotbox find it via -B/tmp.
set(TCC_RUNMAIN_HEADER
    "${CMAKE_BINARY_DIR}/include/lucas/tcc_runmain_o.h")
add_custom_command(
    OUTPUT "${TCC_RUNMAIN_HEADER}"
    COMMAND ${CMAKE_COMMAND} -E make_directory
            "${CMAKE_BINARY_DIR}/include/lucas"
    COMMAND bash -c
            "cd ${CMAKE_SOURCE_DIR}/src/test/tcc-bin && xxd -i runmain.o \
                > ${TCC_RUNMAIN_HEADER}"
    DEPENDS "${CMAKE_SOURCE_DIR}/src/test/tcc-bin/runmain.o"
    COMMENT "Embedding TinyCC runmain.o as a C array"
    VERBATIM
)
add_custom_target(tcc-runmain-header
    DEPENDS "${TCC_RUNMAIN_HEADER}")

add_library(sotOs-lucas STATIC
    functor.c
    lucas_l1.c
    elf_loader.c
    elf_segments.c
    stack_setup.c
    client_setup.c
    fault_loop.c
    dispatch.c
    handlers_fs.c
    handlers_abi.c
    handlers_fb.c
    handlers_proc.c
    antidos.c
    handlers_mem.c
    handlers_net.c
    handlers_python.c
    handlers_sched.c
    iomux.c
    vfs.c
    backends_static.c
    backends_proc.c
    backends_python_stdlib.c
    backends_sysroot.c
    backends_binstore.c
    backends_doom_wad.c
    backends_rwbinstore.c
    backends_sotfs.c
    backends_pty.c
    backends_shm.c
    handlers_shm.c
    sto_local.c
    pledge.c
    unveil.c
    anomaly.c
    signals.c
    threading.c
    procd_view.c
    shellhook.c
    path_matcher.c
    audit_ipc.c
    clock.c        # vDSO arc · rdtsc wall-clock + tsc mult/shift (lucas_clock_*)
    vvar_fill.c    # vDSO arc · orch-side fill of the guest [vvar] clock page
)

add_dependencies(sotOs-lucas agent-deception-header)
add_dependencies(sotOs-lucas tcc-runmain-header)

target_include_directories(sotOs-lucas PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/include
    ${CMAKE_SOURCE_DIR}/src   # vDSO arc · so "vdso/sotos_vvar.h" resolves (vvar_fill.c + orch/vdso_map.c)
    .
)

target_link_libraries(sotOs-lucas
    sotos-string
    sotos-sotfs
    sotos-sotguard
    sotos-sottrace
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    cpio
    sotos-sotguard      # SG-FS Phase 2 · sotGuard event bus producers
)
