cmake_minimum_required(VERSION 3.16.0)
project(sotOs NONE)

# The root task runs on a static stack (crt0 .space); the IPC migration put a
# sot_msg_t (~1 KiB) in main() and 16 KiB no longer leaves room: the overflow
# corrupts the neighbouring BSS and spawn_orch fails with no diagnostics.
set(SotRuntimeRootStack 65536 CACHE STRING "Size of the initial stack for the root task" FORCE)

# Loaded via -C settings.cmake by init-build.sh; reload here so direct cmake
# invocations also see the kernel/platform selection.
include(settings.cmake)

# sotOs PY7 · propagate KernelLucAsTrace (see settings.cmake) into the kernel
# compile.  Must run before all.cmake adds the kernel subdirectory, otherwise
# add_compile_definitions won't reach kernel.elf.  Default-OFF keeps default
# builds byte-identical to before.
if(KernelLucAsTrace)
    add_compile_definitions(CONFIG_LucAs_KERNEL_TRACE=1)
    message(STATUS "sotOs PY7: CONFIG_LucAs_KERNEL_TRACE enabled")
endif()

# sotOs VFS-FS-TRACE · propagate KernelLucAsFsTrace (see settings.cmake)
# into the user-side compile.  Default-OFF keeps default builds
# byte-identical to before (LucAs_FS_TRACE expands to a no-op).
if(KernelLucAsFsTrace)
    add_compile_definitions(CONFIG_LucAs_FS_TRACE=1)
    message(STATUS "sotOs VFS-FS-TRACE: CONFIG_LucAs_FS_TRACE enabled")
endif()

# sotOs OBSD-eta · propagate KernelLucAsMPK (see settings.cmake) into the
# kernel compile.  Default-OFF keeps default builds byte-identical to
# before (the boot CR4.PKE probe compiles to nothing).  When ON the
# kernel enables CR4.PKE at boot if the CPU advertises PKU support.
if(KernelLucAsMPK)
    add_compile_definitions(CONFIG_LucAs_MPK=1)
    message(STATUS "sotOs OBSD-eta: CONFIG_LucAs_MPK enabled (forking verified seL4)")
endif()

# T5 A/B measurement toggles for the getpid trivial fast-path.  DEFAULT OFF = correct
# shipping behavior; only set ON for a single measurement build to isolate component cost.
# When a toggle is ON the bench output is GARBAGE (the gate is the cycle delta, not the
# syscall result).  Both toggles are mutually exclusive; combine them for a combined-elide
# build if you need the residual fault-round-trip directly.
#
#   cmake -DT5ElideWriteRegs=ON ..   → T5_ELIDE_WRITEREGS: skip WriteRegisters; use
#                                        the seL4 fault-reply IPC path instead.
#                                        Delta (baseline − this) ≈ WriteRegisters cost.
#   cmake -DT5ElideDispatch=ON ..    → T5_ELIDE_DISPATCH: skip lucas_dispatch_call;
#                                        stub fp_ret=1.
#                                        Delta (baseline − this) ≈ dispatch cost.
if(T5ElideWriteRegs)
    add_compile_definitions(T5_ELIDE_WRITEREGS=1)
    message(STATUS "T5 measurement: T5_ELIDE_WRITEREGS ON (WriteRegisters elided · bench is garbage)")
endif()
if(T5ElideDispatch)
    add_compile_definitions(T5_ELIDE_DISPATCH=1)
    message(STATUS "T5 measurement: T5_ELIDE_DISPATCH ON (dispatch elided · bench is garbage)")
endif()

# Canonical seL4 build composition. all.cmake:
#   - sets CMAKE_MODULE_PATH (helpers/, projects/musllibc)
#   - find_file(KERNEL_PATH kernel ...) and add_subdirectory(kernel)
#   - add_subdirectory(elfloader-tool)
#   - find_package(musllibc REQUIRED) + musllibc_set_environment_flags()
#   - add_subdirectory(libsotapi)
#   - file(GLOB projects/*/CMakeLists.txt) and add_subdirectory each
#
# Our user code lives in src/, exposed to projects.cmake as projects/sotOs/
# via symlink. Sort order: musllibc, sot_libs, sotOs, util_libs.
# CMake resolves target_link_libraries at link time, so projects/util_libs
# coming after projects/sotOs in the GLOB is fine.
# SOTK is the DEFAULT: sotOs is built for sotKernel.  -DSOTK=OFF is the legacy seL4 build (kept only while the migration is verified;
# `just build-sotapi`).
option(SOTK "build sotOs for sotKernel (OFF = legacy seL4 kernel)" ON)
# SOTK: build the user space for sotKernel (cmake -DSOTK=ON, CFLAGS carrying the compat include dirs first: see
# sotkernel/compat/README.md).  Every program links the compat layer (libsotapi's stubs call into it).
if(SOTK)
    # -DSOTK makes libsotapi's syscall header include the sotKernel shim (patches/kernel/0004) and allocman use its arena allocator
    add_compile_definitions(SOTK=1)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -I${CMAKE_SOURCE_DIR}/sotkernel/compat/include -I${CMAKE_SOURCE_DIR}/sotkernel/include")
    # (link_libraries() would make the libraries the compat layer itself needs depend on it: a cycle)
    function(add_executable name)
        _add_executable(${name} ${ARGN})
        if(NOT "${ARGN}" MATCHES "IMPORTED|ALIAS" AND CMAKE_CURRENT_SOURCE_DIR MATCHES "/projects/")
            target_link_libraries(${name} sotk_compat)
        endif()
    endfunction()
endif()

include(tools/cmake-tool/all.cmake)

# Compose the boot image AFTER projects/* have been processed and all
# executables are defined. DeclareRootserver bundles them into the image.
include(tools/cmake-tool/helpers/rootserver.cmake)
if(SOTK)
    # no seL4 kernel image: the root task is an ELF module for sotKernel, entered at _sotk_start (which builds the seL4-style
    # bootinfo and continues at _sot_start)
    set_property(TARGET sotOs-root APPEND_STRING PROPERTY LINK_FLAGS
                 " -Wl,-T ${TLS_ROOTSERVER} -Wl,-u_sot_start -Wl,-u_sotk_start -Wl,-e_sotk_start ")
    add_custom_target(sotk_root_image ALL
        COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/images
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:sotOs-root> ${CMAKE_BINARY_DIR}/images/sotk-root.elf
        COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:sotOs-root> ${CMAKE_BINARY_DIR}/images/sotOs-root-image-x86_64-pc99
        DEPENDS sotOs-root)
    # ...and the kernel itself, under the name every gate boots (production table sizes: see sotkernel/tools/sotk_image.sh)
    add_custom_target(sotk_kernel_image ALL
        COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/images
        COMMAND ${CMAKE_COMMAND} -E env SOTK_MEM_PAGES=524288 SOTK_MAX_CAPS=262144 SOTK_ARENA_MAX=1024 SOTK_ROOT_SLOTS=131072 SOTK_EXTRA=-DROOT_WAIT_FOREVER
                bash ${CMAKE_SOURCE_DIR}/sotkernel/tools/build_kernel.sh ${CMAKE_BINARY_DIR}/images/kernel-x86_64-pc99
        VERBATIM)
else()
    DeclareRootserver(sotOs-root)
endif()

# Final image lives at build/images/sotOs-image-x86_64-pc99
