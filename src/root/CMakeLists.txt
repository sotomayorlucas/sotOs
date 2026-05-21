include(${CMAKE_SOURCE_DIR}/tools/cmake-tool/helpers/cpio.cmake)

# Bundle the child binaries into a CPIO archive that the rootserver
# embeds. sel4utils_configure_process(elf_name) does a lookup against
# the _cpio_archive symbol the linker resolves from this .o.
set(CHILD_BINS
    "$<TARGET_FILE:sotOs-sto>"
    "$<TARGET_FILE:sotOs-sto_hello>"
    "$<TARGET_FILE:sotOs-sto_conflict>"
    "$<TARGET_FILE:sotOs-sto_attacker>"
    "$<TARGET_FILE:sotOs-sto_cap_revoke>"
    "$<TARGET_FILE:sotOs-bench_baseline>"
    "$<TARGET_FILE:sotOs-bench_sto_ops>"
    "$<TARGET_FILE:sotOs-bench_throughput>"
    "$<TARGET_FILE:sotOs-bench_sweep_cost>"
    "$<TARGET_FILE:sotOs-lucas-orch>"
    "${LUCAS_HELLO_BIN}"
    "${LUCAS_BUSYBOX_BIN}"
)
MakeCPIO(children_archive.o "${CHILD_BINS}"
    DEPENDS sotOs-sto sotOs-sto_hello sotOs-sto_conflict sotOs-sto_attacker
            sotOs-sto_cap_revoke
            sotOs-bench_baseline sotOs-bench_sto_ops
            sotOs-bench_throughput sotOs-bench_sweep_cost
            sotOs-lucas-orch
            "${LUCAS_HELLO_BIN}"
            "${LUCAS_BUSYBOX_BIN}")

add_executable(sotOs-root
    main.c
    bootstrap.c
    children_archive.o
)

target_include_directories(sotOs-root PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    .
)

target_link_libraries(sotOs-root
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4simple-default
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
    sotOs-lucas
)
