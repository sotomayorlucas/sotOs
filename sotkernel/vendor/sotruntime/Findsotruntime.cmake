#
# Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

set(SOT_RUNTIME_DIR "${CMAKE_CURRENT_LIST_DIR}" CACHE STRING "")
mark_as_advanced(SOT_RUNTIME_DIR)

function(sotruntime_import_project)
    add_subdirectory(${SOT_RUNTIME_DIR} sotruntime)
endfunction()

include(FindPackageHandleStandardArgs)
FIND_PACKAGE_HANDLE_STANDARD_ARGS(sotruntime DEFAULT_MSG SOT_RUNTIME_DIR)
