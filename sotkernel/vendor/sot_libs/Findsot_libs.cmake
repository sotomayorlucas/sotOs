#
# Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

set(SOT_LIBS_DIR "${CMAKE_CURRENT_LIST_DIR}" CACHE STRING "")
mark_as_advanced(SOT_LIBS_DIR)

macro(sot_libs_import_libraries)
    add_subdirectory(${SOT_LIBS_DIR} sot_libs)
endmacro()

include(FindPackageHandleStandardArgs)
FIND_PACKAGE_HANDLE_STANDARD_ARGS(sot_libs DEFAULT_MSG SOT_LIBS_DIR)
