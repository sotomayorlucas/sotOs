#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotallocman C)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=gnu99")

file(
    GLOB
        deps
        src/*.c
        src/cspace/*.c
        src/utspace/*.c
        src/mspace/*.c
)

list(SORT deps)

add_library(sotallocman STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sotallocman PUBLIC include "sot_arch/${KernelSotArch}")
target_include_directories(sotallocman PUBLIC include "arch/${KernelArch}")
target_link_libraries(
    sotallocman
    PUBLIC
        muslc
        sotapi
        sotvka
        sotutils
        sotvspace
        sot_autoconf
)
