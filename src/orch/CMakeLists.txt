include(${CMAKE_SOURCE_DIR}/tools/cmake-tool/helpers/cpio.cmake)

# Bundle busybox-static.bin into orch's own CPIO archive so sotbox_spawn
# can locate it via cpio_get_file at runtime.
set(ORCH_CHILD_BINS "${LUCAS_BUSYBOX_BIN}")
MakeCPIO(orch_archive.o "${ORCH_CHILD_BINS}"
    DEPENDS "${LUCAS_BUSYBOX_BIN}")

add_executable(sotOs-lucas-orch main.c bootstrap.c spawn.c sotbox_table.c fork.c orch_archive.o)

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
