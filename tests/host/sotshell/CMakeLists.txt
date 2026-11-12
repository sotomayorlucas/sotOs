# Exercise the production demo build rule without the sotKernel toolchain.
cmake_minimum_required(VERSION 3.16)
project(sotshell_demo_host C)

get_filename_component(SOTOS_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(SOTSHELL_SOURCE "${SOTOS_SOURCE}/src/sotshell" CACHE PATH "Real or materialized sotShell source")
option(SOTOS_DEMO_FULL "Compile the FULL catalog" OFF)
add_executable(sotOs-shell "${SOTSHELL_SOURCE}/demo.c" demo_test.c)
target_include_directories(sotOs-shell PRIVATE "${SOTSHELL_SOURCE}")
target_compile_options(sotOs-shell PRIVATE -Wall -Wextra -Werror
  -fsanitize=address,undefined -fno-sanitize-recover=all)
target_link_options(sotOs-shell PRIVATE -fsanitize=address,undefined)
set_property(TARGET sotOs-shell PROPERTY C_STANDARD 11)
if(SOTOS_DEMO_FULL)
  target_compile_definitions(sotOs-shell PRIVATE SOTOS_DEMO_FULL=1)
endif()
include("${SOTSHELL_SOURCE}/demo-config.cmake")
