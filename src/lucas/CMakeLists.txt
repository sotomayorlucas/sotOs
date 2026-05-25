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
)

target_include_directories(sotOs-lucas PUBLIC
    ${CMAKE_SOURCE_DIR}/include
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
