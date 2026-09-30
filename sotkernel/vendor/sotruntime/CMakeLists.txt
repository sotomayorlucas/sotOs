#
# Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

# Compile CRT for given arch and get crt0.o, crti.o, and crtn.o.
# Add crt0.o and crti.o to the start of all targets link flags.
# Add crtn.o to the end of all targets link flags.

# Compile sotruntime library from src.
# Use src as private includes for crt and sotruntime.
# Use include as public includes for crt and sotruntime.

cmake_minimum_required(VERSION 3.12.0)

project(sotruntime C ASM)

set(configure_string "")
config_string(
    SotRuntimeRootStack
    SOTRUNTIME_ROOT_STACK
    "Size of the initial stack for the root task"
    DEFAULT
    16384
    UNQUOTE
)
config_string(
    SotRuntimeStaticTLS
    SOTRUNTIME_STATIC_TLS
    "Size of static TLS area for new processes"
    DEFAULT
    16384
    UNQUOTE
)
add_config_library(sotruntime "${configure_string}")

list(APPEND crt_files crt/sot_arch/${KernelSotArch}/crti.S crt/sot_arch/${KernelSotArch}/crtn.S)
if("${KernelArch}" STREQUAL "riscv")
    list(APPEND crt_files crt/arch/${KernelArch}/crt0.S crt/arch/${KernelArch}/sot_crt0.S)
else()
    list(
        APPEND
            crt_files crt/sot_arch/${KernelSotArch}/crt0.S
            crt/sot_arch/${KernelSotArch}/sot_crt0.S
    )
endif()
add_library(sotruntime_crt_obj OBJECT ${crt_files})
target_include_directories(
    sotruntime_crt_obj
    PRIVATE
        src
        src/mode/${KernelWordSize}
        src/arch/${KernelArch}
        src/sot_arch/${KernelSotArch}
    PUBLIC include
)
target_link_libraries(sotruntime_crt_obj sot_autoconf sotruntime_Config)
add_custom_command(
    OUTPUT
        "${CMAKE_BINARY_DIR}/lib/crt0.o" "${CMAKE_BINARY_DIR}/lib/crti.o"
        "${CMAKE_BINARY_DIR}/lib/crtn.o"
    DEPENDS sotruntime_crt_obj
    COMMAND
        ${CMAKE_COMMAND} -E env cp "$<TARGET_OBJECTS:sotruntime_crt_obj>" ${CMAKE_BINARY_DIR}/lib/
    COMMAND
        ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crt0.S${CMAKE_C_OUTPUT_EXTENSION}
        ${CMAKE_BINARY_DIR}/lib/crt0.o
    COMMAND
        ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crti.S${CMAKE_C_OUTPUT_EXTENSION}
        ${CMAKE_BINARY_DIR}/lib/crti.o
    COMMAND
        ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crtn.S${CMAKE_C_OUTPUT_EXTENSION}
        ${CMAKE_BINARY_DIR}/lib/crtn.o COMMAND_EXPAND_LISTS
)
add_custom_target(
    sotruntime_crt
    DEPENDS
        "${CMAKE_BINARY_DIR}/lib/crt0.o" "${CMAKE_BINARY_DIR}/lib/crti.o"
        "${CMAKE_BINARY_DIR}/lib/crtn.o"
)

list(
    APPEND
        sources
        src/crt1.c
        src/start.c
        src/start_root.c
        src/env.c
        src/init.c
        src/memset.c
        src/memcpy.c
        src/vsyscall.c
)
if(("${KernelSotArch}" STREQUAL "aarch32") OR ("${KernelSotArch}" STREQUAL "arm_hyp"))
    list(
        APPEND
            sources src/sot_arch/${KernelSotArch}/__aeabi_read_tp.S
            src/sot_arch/${KernelSotArch}/__aeabi_read_tp_c.c
    )
endif()

# The sotruntime library.
add_library(sotruntime STATIC ${crt_files} ${sources})
target_include_directories(
    sotruntime
    PRIVATE
        src
        src/mode/${KernelWordSize}
        src/arch/${KernelArch}
        src/sot_arch/${KernelSotArch}
    PUBLIC
        include
        include/mode/${KernelWordSize}
        include/arch/${KernelArch}
        include/sot_arch/${KernelSotArch}
)
add_dependencies(sotruntime sotruntime_crt)

# A C library is still needed here to provide memcpy, stdint.h, and
# elf.h
target_link_libraries(sotruntime PUBLIC sotapi sot_autoconf PRIVATE sotruntime_Config)
