cmake_minimum_required(VERSION 3.16)

# Find seL4 build tooling
set(SEL4_KERNEL_DIR  "${CMAKE_SOURCE_DIR}/external/kernel"      CACHE PATH "")
set(SEL4_LIBS_DIR    "${CMAKE_SOURCE_DIR}/external/seL4_libs"   CACHE PATH "")
set(UTIL_LIBS_DIR    "${CMAKE_SOURCE_DIR}/external/util_libs"   CACHE PATH "")
set(MUSLLIBC_DIR     "${CMAKE_SOURCE_DIR}/external/musllibc"    CACHE PATH "")
set(SEL4_TOOLS_DIR   "${CMAKE_SOURCE_DIR}/external/seL4_tools"  CACHE PATH "")

# Include the seL4 helper macros and base toolchain stuff
include(${SEL4_KERNEL_DIR}/configs/seL4Config.cmake)

project(sotOs C ASM)

# Bring in kernel + base libs
add_subdirectory(${SEL4_KERNEL_DIR}      kernel)
add_subdirectory(${MUSLLIBC_DIR}         musllibc)
add_subdirectory(${UTIL_LIBS_DIR}        util_libs)
add_subdirectory(${SEL4_LIBS_DIR}        seL4_libs)

# sotOs own components
add_subdirectory(src/root)
add_subdirectory(src/sto)
add_subdirectory(src/test)

# Compose the boot image: root task = root task ELF, includes sto and tests
# as initial children in the CPIO archive.
include(${SEL4_TOOLS_DIR}/cmake-tool/helpers/rootserver.cmake)
DeclareRootserver(sotOs-root)

# Final image lives at build/images/sotOs-image-x86_64-pc99
