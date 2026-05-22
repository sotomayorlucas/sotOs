include(${CMAKE_SOURCE_DIR}/tools/cmake-tool/helpers/cpio.cmake)

# Bundle child binaries into orch's own CPIO archive so sotbox_spawn
# can locate them via cpio_get_file at runtime.
# busybox-static.bin: L2 regression demo.
# fork_test.bin: L3a fork+wait4 end-to-end demo.
set(ORCH_CHILD_BINS "${LUCAS_BUSYBOX_BIN}" "${LUCAS_FORK_TEST_BIN}")
MakeCPIO(orch_archive.o "${ORCH_CHILD_BINS}"
    DEPENDS "${LUCAS_BUSYBOX_BIN}" "${LUCAS_FORK_TEST_BIN}")

add_executable(sotOs-lucas-orch main.c bootstrap.c spawn.c sotbox_table.c fork.c fault_loop.c execve.c pipe.c orch_archive.o)

target_include_directories(sotOs-lucas-orch PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-lucas-orch
    sotOs-lucas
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
    cpio)
