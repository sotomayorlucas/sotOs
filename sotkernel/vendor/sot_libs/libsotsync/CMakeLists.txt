#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotync C)

file(GLOB deps src/*.c)

list(SORT deps)

add_library(sotsync STATIC EXCLUDE_FROM_ALL ${deps})

target_include_directories(sotsync PUBLIC include)

target_link_libraries(
    sotsync
    PUBLIC
        muslc
        sotapi
        sotvka
        platsupport
        utils
        sot_autoconf
)

if(KernelDebugBuild)
    target_link_libraries(sotsync PUBLIC sotdebug)
endif()
