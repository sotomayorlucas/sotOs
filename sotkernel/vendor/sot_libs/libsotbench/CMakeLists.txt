#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotbench C)

file(
    GLOB
        deps
        src/*.c
        src/arch/${KernelArch}/*.c
        src/arch/${KernelArch}/armv/${KernelArmArmV}/*.c
        src/arch/${KernelArch}/cpu/${KernelArmCPU}/*.c
)

list(SORT deps)

add_library(sotbench EXCLUDE_FROM_ALL ${deps})
target_include_directories(
    sotbench
    PUBLIC
        include
        "arch_include/${KernelArch}/armv/${KernelArmArmV}"
        "arch_include/${KernelArch}/cpu/${KernelArmCPU}"
        "sot_arch_include/${KernelSotArch}/"
        "arch_include/${KernelArch}"
        src
)
if(KernelArmArmV STREQUAL "armv7ve")
    target_include_directories(sotbench PUBLIC "arch_include/${KernelArch}/armv/armv7-a")
endif()
target_link_libraries(sotbench muslc sotapi utils sot_autoconf)
