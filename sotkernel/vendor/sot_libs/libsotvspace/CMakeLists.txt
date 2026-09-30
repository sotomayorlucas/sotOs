#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotvspace C)

file(
    GLOB
        deps
        src/*.c
        src/arch/${KernelArch}/*.c
        src/sot_arch/${KernelSotArch}/*.c
)

list(SORT deps)

add_library(sotvspace STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sotvspace PUBLIC include "arch_include/${KernelArch}")
target_link_libraries(sotvspace muslc sotapi sotvka sot_autoconf sotutils_Config)
