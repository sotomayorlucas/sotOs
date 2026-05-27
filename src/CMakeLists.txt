cmake_minimum_required(VERSION 3.16.0)

# Project-level CMakeLists exposed to the seL4 build via the symlink
# projects/sotOs -> ../src. The seL4 cmake-tool's projects.cmake GLOBs
# projects/*/CMakeLists.txt and add_subdirectory()s each.
#
# Order matters: root/ bundles sto and test ELFs into a CPIO archive via
# generator expressions ($<TARGET_FILE:...>), so those targets must be
# declared first.

# PR 7 · the PROCD_TAKEOVER_SPAWN gate has been removed.  The
# announce path (orch → procd OP_SPAWN/OP_FORK/OP_EXIT/OP_WAIT/OP_EXEC)
# is unconditional from this point forward.  The legacy "procd-off"
# fallback branches in orch + lucas have been deleted with the gate.
# Cross-process untyped delegation (procd owning TCB/CSpace/VSpace
# creation) remains a future PR · for now procd still owns only
# the proc_t accounting · see src/procd/handlers_lifecycle.c for the
# scope-reduction rationale carried forward from PR 5/6.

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
add_subdirectory(sotinit)
add_subdirectory(sotcron)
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
