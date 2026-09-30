#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotsimple C)

if(KernelArchRiscV)
    set(kernel_arch arm)
else()
    set(kernel_arch ${KernelArch})
endif()

file(GLOB deps src/*.c)

list(SORT deps)

add_library(sotsimple STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sotsimple PUBLIC include "arch_include/${kernel_arch}")
target_link_libraries(sotsimple muslc sotapi utils sotvka sot_autoconf)
