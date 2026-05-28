# Embed scripts/demo/agent_deception.py into lucas as a C array so the root
# task can plant it into sotfs at boot.  Generated header lives in the build
# tree; sotOs-lucas re-fires the conversion when the .py file changes.
set(AGENT_DECEPTION_HEADER
    "${CMAKE_BINARY_DIR}/include/lucas/agent_deception_py.h")
add_custom_command(
    OUTPUT "${AGENT_DECEPTION_HEADER}"
    COMMAND ${CMAKE_COMMAND} -E make_directory
            "${CMAKE_BINARY_DIR}/include/lucas"
    COMMAND bash -c
            "cd ${CMAKE_SOURCE_DIR} && xxd -i scripts/demo/agent_deception.py \
                > ${AGENT_DECEPTION_HEADER}"
    DEPENDS "${CMAKE_SOURCE_DIR}/scripts/demo/agent_deception.py"
    COMMENT "Embedding agent_deception.py as a C array"
    VERBATIM
)
add_custom_target(agent-deception-header
    DEPENDS "${AGENT_DECEPTION_HEADER}")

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
    handlers_proc.c
    handlers_mem.c
    handlers_net.c
    handlers_python.c
    handlers_sched.c
    iomux.c
    vfs.c
    backends_static.c
    backends_proc.c
    backends_python_stdlib.c
    backends_sotfs.c
    backends_pty.c
    backends_shm.c
    handlers_shm.c
    sto_local.c
    pledge.c
    unveil.c
    sentinel.c
    signals.c
    threading.c
    procd_view.c
    shellhook.c
    path_matcher.c
    audit_ipc.c
)

add_dependencies(sotOs-lucas agent-deception-header)

target_include_directories(sotOs-lucas PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/include
    .
)

target_link_libraries(sotOs-lucas
    sotos-string
    sotos-sotfs
    sotos-sotguard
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
