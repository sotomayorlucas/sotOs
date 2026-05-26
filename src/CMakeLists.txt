cmake_minimum_required(VERSION 3.16.0)

# Project-level CMakeLists exposed to the seL4 build via the symlink
# projects/sotOs -> ../src. The seL4 cmake-tool's projects.cmake GLOBs
# projects/*/CMakeLists.txt and add_subdirectory()s each.
#
# Order matters: root/ bundles sto and test ELFs into a CPIO archive via
# generator expressions ($<TARGET_FILE:...>), so those targets must be
# declared first.

# PR 5 · CROSSING-OF-RUBICON gate · when ON, orch announces every new
# sotbox to procd via OP_SPAWN so procd owns the proc_t table.  Default
# OFF · the PR 5 build path lands the wiring without changing behavior;
# the gate flips on as the final step once the OFF path is verified.
# Defined BEFORE add_subdirectory(orch) so the propagated compile
# definition reaches orch's main.c (where the announce is gated).
option(PROCD_TAKEOVER_SPAWN "Route sotbox spawn through procd OP_SPAWN" OFF)
if(PROCD_TAKEOVER_SPAWN)
    add_compile_definitions(PROCD_TAKEOVER_SPAWN=1)
endif()

add_subdirectory(sotos)
add_subdirectory(sotguard)
add_subdirectory(sotfs)
add_subdirectory(sto)
add_subdirectory(test)
add_subdirectory(bench)
add_subdirectory(lucas)
add_subdirectory(orch)
add_subdirectory(sotshell)
add_subdirectory(sentinel)
add_subdirectory(net-phantom)
add_subdirectory(procd)
add_subdirectory(root)

# sotFS-γ Phase 2a · backing image for virtio-blk.  4 MiB zero-filled raw file
# created at build time.  Phase 2b+ wires the driver to read/write this.
# Phase 2d swaps the WAL RAM backend to virtio-blk so the log persists.
set(SOTFS_IMG_PATH "${CMAKE_BINARY_DIR}/images/sotfs.img")
set(SOTFS_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-python-stdlib-zip.sh")
add_custom_command(
    OUTPUT "${SOTFS_IMG_PATH}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/images"
    COMMAND truncate -s 32M "${SOTFS_IMG_PATH}"
    COMMAND bash "${SOTFS_PACKER}" "${SOTFS_IMG_PATH}"
    # ENCODINGS-2: depend on the packer script + layout header so any change
    # to packing logic or layout constants triggers a clean regeneration of
    # the image (otherwise CMake assumes sotfs.img is fresh as long as it
    # exists, which previously allowed stale header zip_size to persist
    # across edits to the packer's exclude list).
    DEPENDS "${SOTFS_PACKER}" "${CMAKE_SOURCE_DIR}/include/sotfs/layout.h"
    COMMENT "Generating sotfs.img · 32 MiB layout · [0..28M)=stdlib region, [28M..32M)=WAL"
    VERBATIM
)
add_custom_target(sotfs-img ALL DEPENDS "${SOTFS_IMG_PATH}")
