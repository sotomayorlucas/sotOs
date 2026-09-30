#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotutils C)

set(configure_string "")

config_string(
    LibSotUtilsStackSize
    SOTUTILS_STACK_SIZE
    "Size of stacks in bytes to allocate if using vspace interface in this library"
    DEFAULT
    65536
    UNQUOTE
)
config_string(
    LibSotUtilsCSpaceSizeBits
    SOTUTILS_CSPACE_SIZE_BITS
    "Size of default cspace to spawn processes with"
    DEFAULT
    12
    UNQUOTE
)
config_option(LibSotUtilsProfile SOTUTILS_PROFILE "Profiling tools \
    Enables the functionality of a set of profiling tools. When disabled these profiling tools \
    will compile down to nothing." DEFAULT OFF)
mark_as_advanced(LibSotUtilsStackSize LibSotUtilsCSpaceSizeBits LibSotUtilsProfile)
add_config_library(sotutils "${configure_string}")

file(
    GLOB
        deps
        src/*.c
        src/vspace/*.c
        src/irq_server/*.c
        src/serial_server/*.c
        src/time_server/*.c
        src/sot_arch/${KernelSotArch}/*.c
        src/arch/${KernelArch}/*.c
)

list(SORT deps)

add_library(sotutils STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(
    sotutils
    PUBLIC include "sot_arch_include/${KernelSotArch}" "arch_include/${KernelArch}"
)
target_link_libraries(
    sotutils
    muslc
    sotapi
    sotruntime
    sotvspace
    sotsimple
    sotplatsupport
    elf
    cpio
    sotutils_Config
    sot_autoconf
)
