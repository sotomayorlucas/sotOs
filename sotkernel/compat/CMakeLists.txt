# sotKernel compatibility layer for programs written against libsotapi / sot_libs.  Only in a SOTK build
# (cmake -DSOTK=ON, with the compat include directory first in CFLAGS: see sotkernel/compat/README.md).
if(NOT SOTK)
    return()
endif()

# The root task's entry glue: builds the boot information the root task reads (src/root) from the kernel's, and enters it.
add_library(sotk_compat STATIC
    src/sotk_start.S
    src/sotk_root.c)

target_include_directories(sotk_compat PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_LIST_DIR}/../include)

target_link_libraries(sotk_compat PUBLIC
    sotapi
    sot_autoconf
    muslc)
