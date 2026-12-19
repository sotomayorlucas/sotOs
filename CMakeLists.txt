cmake_minimum_required(VERSION 3.16.0)
project(sotOs C ASM)

# Options sotOs's own code takes (the justfile sets them with -D).
set(KernelLucAsTrace   OFF CACHE BOOL "Enable verbose LucAs kernel-side tracing for the Python text range")
set(KernelLucAsFsTrace OFF CACHE BOOL "Enable verbose LucAs fs syscall tracing")
set(KernelLucAsMPK     OFF CACHE BOOL "Enable Intel MPK (OBSD-eta)")
set(LibLwip            ON  CACHE BOOL "")
set(LWIP_PATH "${CMAKE_CURRENT_LIST_DIR}/external/lwip" CACHE STRING "")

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
#                                        the sotKernel fault-reply IPC path instead.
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

# The compile and link environment, the C library, and the runtime.
include(cmake/environment.cmake)
include(cmake/musl.cmake)
include(cmake/cpio.cmake)
add_subdirectory(sotkernel/rt projects/sotrt)

# sotOs's own programs and libraries (the binary directory keeps the name the scripts know)
add_subdirectory(src projects/sotOs)

# The images: the root task is an ELF module for sotKernel, entered at _sot_start (src/root/start.S) ...
set_property(TARGET sotOs-root APPEND_STRING PROPERTY LINK_FLAGS
             " -Wl,-T ${CMAKE_SOURCE_DIR}/sotkernel/rt/root.lds -Wl,-e_sot_start ")
add_custom_target(sotk_root_image ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/images
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:sotOs-root> ${CMAKE_BINARY_DIR}/images/sotk-root.elf
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:sotOs-root> ${CMAKE_BINARY_DIR}/images/sotOs-root-image-x86_64-pc99
    DEPENDS sotOs-root)
# ...and the kernel itself, under the name every gate boots (production table sizes: see sotkernel/tools/sotk_image.sh;
# SOTK_PRODUCTION=1: no ring-3 self-tests in ring 0, K3 in docs/hardening.md;
# SOTK_VMX=1: the VM module is in the image and off until a monitor asks for a VM, V1 of sotkernel/docs/vm-integration-design.md)
add_custom_target(sotk_kernel_image ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/images
    COMMAND ${CMAKE_COMMAND} -E env SOTK_MEM_PAGES=524288 SOTK_MAX_CAPS=262144 SOTK_ARENA_MAX=1024 SOTK_ROOT_SLOTS=131072 SOTK_EXTRA=-DROOT_WAIT_FOREVER SOTK_PRODUCTION=1 SOTK_VMX=1
            bash ${CMAKE_SOURCE_DIR}/sotkernel/tools/build_kernel.sh ${CMAKE_BINARY_DIR}/images/kernel-x86_64-pc99
    VERBATIM)

# Final image lives at build/images/sotOs-image-x86_64-pc99
