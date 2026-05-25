cmake_minimum_required(VERSION 3.16.0)
project(sotOs NONE)

# Loaded via -C settings.cmake by init-build.sh; reload here so direct cmake
# invocations also see the kernel/platform selection.
include(settings.cmake)

# sotOs PY7 · propagate KernelLucasTrace (see settings.cmake) into the kernel
# compile.  Must run before all.cmake adds the kernel subdirectory, otherwise
# add_compile_definitions won't reach kernel.elf.  Default-OFF keeps default
# builds byte-identical to before.
if(KernelLucasTrace)
    add_compile_definitions(CONFIG_LUCAS_KERNEL_TRACE=1)
    message(STATUS "sotOs PY7: CONFIG_LUCAS_KERNEL_TRACE enabled")
endif()

# sotOs VFS-FS-TRACE · propagate KernelLucasFsTrace (see settings.cmake)
# into the user-side compile.  Default-OFF keeps default builds
# byte-identical to before (LUCAS_FS_TRACE expands to a no-op).
if(KernelLucasFsTrace)
    add_compile_definitions(CONFIG_LUCAS_FS_TRACE=1)
    message(STATUS "sotOs VFS-FS-TRACE: CONFIG_LUCAS_FS_TRACE enabled")
endif()

# sotOs OBSD-eta · propagate KernelLucasMPK (see settings.cmake) into the
# kernel compile.  Default-OFF keeps default builds byte-identical to
# before (the boot CR4.PKE probe compiles to nothing).  When ON the
# kernel enables CR4.PKE at boot if the CPU advertises PKU support.
if(KernelLucasMPK)
    add_compile_definitions(CONFIG_LUCAS_MPK=1)
    message(STATUS "sotOs OBSD-eta: CONFIG_LUCAS_MPK enabled (forking verified seL4)")
endif()

# Canonical seL4 build composition. all.cmake:
#   - sets CMAKE_MODULE_PATH (helpers/, projects/musllibc)
#   - find_file(KERNEL_PATH kernel ...) and add_subdirectory(kernel)
#   - add_subdirectory(elfloader-tool)
#   - find_package(musllibc REQUIRED) + musllibc_set_environment_flags()
#   - add_subdirectory(libsel4)
#   - file(GLOB projects/*/CMakeLists.txt) and add_subdirectory each
#
# Our user code lives in src/, exposed to projects.cmake as projects/sotOs/
# via symlink. Sort order: musllibc, seL4_libs, sotOs, util_libs.
# CMake resolves target_link_libraries at link time, so projects/util_libs
# coming after projects/sotOs in the GLOB is fine.
include(tools/cmake-tool/all.cmake)

# Compose the boot image AFTER projects/* have been processed and all
# executables are defined. DeclareRootserver bundles them into the image.
include(tools/cmake-tool/helpers/rootserver.cmake)
DeclareRootserver(sotOs-root)

# Final image lives at build/images/sotOs-image-x86_64-pc99
