#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotplatsupport C ASM)

set(configure_string "")

config_option(
    LibSotPlatSupportUseDebugPutChar
    LIB_SOT_PLAT_SUPPORT_USE_SOT_DEBUG_PUTCHAR
    "Redirect putchar() to sot_DebugPutchar()"
    DEFAULT
    ON
    DEPENDS
    "KernelPrinting"
    DEFAULT_DISABLED
    OFF
)

config_option(
    LibSotPlatSupportStart
    LIB_SOT_PLAT_SUPPORT_START
    "Supply _start entry point. Emit _start with a default definition that sets up a \
    stack and does what's required to enter main()."
    DEFAULT
    OFF
)

config_option(
    LibSotSupportSotStart
    LIB_SOT_PLAT_SUPPORT_SOT_START
    "Supply _sot_start entry point. Emit a _sot_start that sets up a stack and does \
    what's required to enter a regular _start routine"
    DEFAULT
    ON
)
mark_as_advanced(LibSotPlatSupportUseDebugPutChar LibSotPlatSupportStart LibSotSupportSotStart)
add_config_library(sotplatsupport "${configure_string}")

if(KernelArchRiscV)
    set(kernel_arch arm)
else()
    set(kernel_arch ${KernelArch})
endif()

file(
    GLOB
        deps
        src/*.c
        src/cspace/*.c
        src/arch/${kernel_arch}/*.c
        src/plat/${KernelPlatform}/*.c
        src/mach/${KernelArmMach}/*.c
        src/sot_arch/${KernelSotArch}/*.S
        src/arch/${kernel_arch}/*.S
)

list(SORT deps)

add_library(sotplatsupport STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(
    sotplatsupport
    PUBLIC include "arch_include/${kernel_arch}" plat_include/${KernelPlatform}
)
if(NOT "${KernelArmMach}" STREQUAL "")
    target_include_directories(sotplatsupport PUBLIC include "mach_include/${KernelArmMach}")
endif()
target_link_libraries(
    sotplatsupport
    PUBLIC
        muslc
        sotapi
        sotruntime
        sotsimple
        utils
        sotvspace
        platsupport
        sotsimple-default
    PRIVATE sotplatsupport_Config sotmuslcsys_Config sot_autoconf
)
