cmake_minimum_required(VERSION 3.16.0)
project(sotOs NONE)

# Loaded via -C settings.cmake by init-build.sh; reload here so direct cmake
# invocations also see the kernel/platform selection.
include(settings.cmake)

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
