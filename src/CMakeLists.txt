cmake_minimum_required(VERSION 3.16.0)

# Project-level CMakeLists exposed to the seL4 build via the symlink
# projects/sotOs -> ../src. The seL4 cmake-tool's projects.cmake GLOBs
# projects/*/CMakeLists.txt and add_subdirectory()s each.
#
# Order matters: root/ bundles sto and test ELFs into a CPIO archive via
# generator expressions ($<TARGET_FILE:...>), so those targets must be
# declared first.

add_subdirectory(sotos)
add_subdirectory(sotfs)
add_subdirectory(sto)
add_subdirectory(test)
add_subdirectory(bench)
add_subdirectory(lucas)
add_subdirectory(orch)
add_subdirectory(sotshell)
add_subdirectory(root)
