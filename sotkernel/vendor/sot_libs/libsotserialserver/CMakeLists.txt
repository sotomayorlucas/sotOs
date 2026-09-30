#
# Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotserialserver C)

set(configure_string "")

config_option(
    LibSotSerialServerColoredOutput
    SERIAL_SERVER_COLOURED_OUTPUT
    "Annotate output with different ansi colours for each client"
    DEFAULT
    ON
)
mark_as_advanced(LibSotSerialServerColoredOutput)
add_config_library(sotserialserver "${configure_string}")

set(deps src/clientapi.c src/parentapi.c src/server.c)

add_library(sotserialserver STATIC EXCLUDE_FROM_ALL ${deps})
target_include_directories(sotserialserver PUBLIC include)
target_link_libraries(
    sotserialserver
    PUBLIC
        muslc
        sotapi
        sotvspace
        sotsimple
        sotplatsupport
        utils
        sotutils
        sotvka
    PRIVATE sot_autoconf sotserialserver_Config
)

add_library(sotserialserver_tests STATIC EXCLUDE_FROM_ALL src/test.c)
target_link_libraries(sotserialserver_tests sotserialserver sottest)
