#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotdebug C ASM)

set(configure_string "")

config_string(
    LibSotDebugAllocBufferEntries
    LIBSOTDEBUG_ALLOC_BUFFER_ENTRIES
    "Pointer tracking buffer entries \
    Size of buffer to use for tracking memory allocations within \
    instrumentation. This setting has no effect if you are not using the \
    allocation instrumentation. Setting this value to 0 disables pointer \
    tracking."
    DEFAULT
    0
    UNQUOTE
)

config_choice(
    LibSotDebugFunctionInstrumentation
    LIB_SOT_DEBUG_FUNCTION_INSTRUMENTAITON
    "Function instrumentation to apply to function calls. This setting will only have \
    an effect when your CFLAGS include -finstrument-functions, in which \
    case __cyg_profile_func_enter will be called on every function entry \
    and __cyg_profile_func_exit will be called on every function exit. The \
    value of this setting determines the implementation of \
    __cyg_profile_func_enter and __cyg_profile_func_exit supplied by this \
    library. Regardless of the option you select, you can always override \
    the implementation by providing your own in your application. \
    none -> \
        No implementation of __cyg_profile_func_enter and \
        __cyg_profile_func_exit are provided. \
    printf -> \
        Print entry and exit of every function call. This option is useful for \
        a very coarse and noisy description of what your code is doing. \
    backtrace -> \
        Track function calls for the purposes of a backtrace. You will need to \
        enable this option if you want to retrieve programmatic backtraces."
    "none;LibSotDebugFunctionInstrumentationNone;LIBSOTDEBUG_FUNCTION_INSTRUMENTATION_NONE"
    "printf;LibSotDebugFunctionInstrumentationPrintf;LIBSOTDEBUG_FUNCTION_INSTRUMENTATION_TRACE"
    "backtrace;LibSotDebugFunctionInstrumentationBacktrace;LIBSOTDEBUG_FUNCTION_INSTRUMENTATION_BACKTRACE"
)
mark_as_advanced(LibSotDebugAllocBufferEntries LibSotDebugFunctionInstrumentation)
add_config_library(sotdebug "${configure_string}")

file(
    GLOB
        deps
        src/*.c
        src/sot_arch/${KernelSotArch}/*.c
        src/plat/${KernelPlatform}/*.c
        src/sot_arch/${KernelSotArch}/*.S
)

list(SORT deps)

add_library(sotdebug STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(
    sotdebug
    PUBLIC include "arch_include/${KernelArch}" sot_arch_include/${KernelSotArch}
)
target_link_libraries(sotdebug PUBLIC muslc sotapi utils PRIVATE sotdebug_Config sot_autoconf)
