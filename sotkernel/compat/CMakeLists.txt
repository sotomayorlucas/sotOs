# sotKernel compatibility layer for programs written against libsel4 / seL4_libs.  Only in a SOTK build
# (cmake -DSOTK=ON, with the compat include directory first in CFLAGS: see sotkernel/compat/README.md).
if(NOT SOTK)
    return()
endif()

add_library(sotk_compat STATIC
    src/sotk_start.S
    src/sotk_invoke.c
    src/sotk_root.c
    src/utspace_sotk.c)

target_include_directories(sotk_compat PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_LIST_DIR}/../include)

target_link_libraries(sotk_compat PUBLIC
    sel4
    sel4_autoconf
    sel4vka
    sel4vspace
    sel4allocman
    sel4utils
    sel4simple
    utils
    muslc)
