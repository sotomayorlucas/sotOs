#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsottest C)

set(configure_string "")

config_string(
    LibSotTestPrinterRegex
    TESTPRINTER_REGEX
    "A POSIX regex pattern that is used to filter the tests to run"
    DEFAULT
    ".*"
)

config_option(
    LibSotTestPrinterHaltOnTestFailure
    TESTPRINTER_HALT_ON_TEST_FAILURE
    "Halt on the first test failure \
    Default behaviour is to try and run the test suite, regardless of any failures. \
    Turning this on will stop the test suite on the first error"
    DEFAULT
    OFF
)
config_option(LibSotTestPrintXML PRINT_XML "Print XML output. This will \
    buffer the test output and print in <stdout> blocks so that bamboo \
    can parse the test logs properly. Turn this off for debugging your test suite" DEFAULT OFF)
mark_as_advanced(LibSotTestPrinterRegex LibSotTestPrinterHaltOnTestFailure LibSotTestPrintXML)
add_config_library(sottest "${configure_string}")

file(GLOB deps src/*.c)

list(SORT deps)

add_library(sottest STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sottest PUBLIC include)
target_link_libraries(
    sottest
    muslc
    sotapi
    utils
    sotvka
    sotvspace
    sotplatsupport
    sotrpc
    sotsync
    sotsimple
    sotutils
    sot_autoconf
    sottest_Config
)
