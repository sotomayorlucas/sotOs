#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotsimple-default C)

file(GLOB deps src/*.c src/arch/${KernelArch}/*.c)

list(SORT deps)

add_library(sotsimple-default STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sotsimple-default PUBLIC include)
target_link_libraries(
    sotsimple-default
    PUBLIC
        muslc
        sotapi
        sotsimple
        sotdebug
        sotvspace
    PRIVATE sot_autoconf
)
