# sotKernel compatibility layer for programs written against libsotapi / sot_libs.  Only in a SOTK build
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
    sotapi
    sot_autoconf
    sotvka
    sotvspace
    sotallocman
    sotutils
    sotsimple
    utils
    muslc)
