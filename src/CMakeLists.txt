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

add_subdirectory(bearssl)
add_subdirectory(sotos)
add_subdirectory(sotguard)
add_subdirectory(sottrace)
add_subdirectory(sotfs)
add_subdirectory(sto)
add_subdirectory(test)
add_subdirectory(bench)
add_subdirectory(lucas)
add_subdirectory(vdso)    # host-gcc PIC vdso.so stub · Task 3 · MUST precede orch (orch embeds the blob · Task 4)
add_subdirectory(orch)
add_subdirectory(sotshell)
add_subdirectory(anomaly)
add_subdirectory(net-synth)
add_subdirectory(procd)
add_subdirectory(sotinit)
add_subdirectory(sotcron)
add_subdirectory(wayland-compositor)
add_subdirectory(wayland-canary)
add_subdirectory(root)

# sotFS-γ Phase 2a · backing image for virtio-blk.  4 MiB zero-filled raw file
# created at build time.  Phase 2b+ wires the driver to read/write this.
# Phase 2d swaps the WAL RAM backend to virtio-blk so the log persists.
set(SOTFS_IMG_PATH "${CMAKE_BINARY_DIR}/images/sotfs.img")
set(SOTFS_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-python-stdlib-zip.sh")
set(SOTFS_BINSTORE_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-binstore.sh")
# N3/D1 · dynamic-linker fixtures baked into the binstore.
set(LUCAS_LD_MUSL "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1")
set(LUCAS_HELLO_DYN "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn/hello_dyn.bin")
# N3/D2 · multi-lib dynamic fixtures.
set(LUCAS_LIBONEFN "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn2/libonefn.so")
set(LUCAS_HELLO_DYN2 "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn2/hello_dyn2.bin")
# N3/D3 · OpenSSL bait · real libcrypto.so.3 (4.48 MB · lazy-mmap'd) + the binary.
set(LUCAS_LIBCRYPTO "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-ssl/libcrypto.so.3")
set(LUCAS_HELLO_SSL "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-ssl/hello_ssl.bin")
# v2-real-vfs · Gate E · dynamic PIE whose DT_NEEDED (libvfsprobe.so) is a
# symlink to libvfsprobe.so.1 in the committed sysroot tree (exercises the
# recursive sysroot symlink-follow path end-to-end).
set(LUCAS_VFSPROBE_BIN "${CMAKE_SOURCE_DIR}/src/test/sotOs-real-vfs/vfsprobe.bin")
# v2.3 · SDL2-over-real-Wayland fixtures (committed, repo-reproducible — no /tmp).
# An unmodified Alpine SDL2 2.30.9 (patches/sdl2/0001 dynapi-off + 0002 wl_shm
# software framebuffer) + its dlopen closure, baked into the sysroot /usr/lib;
# the sdlspike smoke binary into the binstore.  The interpreter is the in-tree
# ld-musl (byte-identical to Alpine's 1.2.5 — verified sha256), so NO separate
# ld is needed.  /usr/share/X11/xkb must merely EXIST for xkb_context_new.
set(SOTFS_SDL_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-wayland-sdl")
set(SOTFS_SDL_SPIKE_BIN   "${SOTFS_SDL_FIXTURE_DIR}/sdlspike.bin")
# v2.4 · GTK3-over-real-Wayland spike fixture.  An unmodified Alpine GTK3 3.24
# (cairo software / wl_shm, no EGL) + its 57-lib dlopen closure + runtime data
# (gschemas, a font + fontconfig, gdk-pixbuf loaders) → sysroot /usr/lib + /usr/
# share; the gtkspike smoke binary → binstore.  Same in-tree ld-musl.
set(SOTFS_GTK_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-wayland-gtk")
set(SOTFS_GTK_SPIKE_BIN   "${SOTFS_GTK_FIXTURE_DIR}/gtkspike.bin")
# Merged /usr/share staging (the sysroot packer takes ONE share dir): SDL's
# X11/xkb + GTK's glib-2.0/schemas + fonts + fontconfig.
set(SOTFS_SYSROOT_SHARE "${CMAKE_BINARY_DIR}/sysroot-share")
# tcc-libc · musl sysroot packer.  Sources a SEPARATE STANDARD x86_64 musl
# (raw `syscall` · vendored under src/test/musl-x86_64/lib) — NOT the OS's
# x86_64_sel4 musl, whose syscalls route through a sel4 `__sysinfo` shim that a
# LUCAS Linux guest has no AT_SYSINFO for (→ SIGSEGV in __init_tp).  The OS
# musllibc build is left untouched (no OS relink).  libc.a + crt1/crti/crtn.o +
# the vendored libtcc1.a are assembled into a build-staging lib dir, packed
# with the committed external musl headers.
set(SOTFS_SYSROOT_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-sysroot.sh")
set(SOTFS_SYSROOT_INCLUDE "${CMAKE_SOURCE_DIR}/src/test/musl-x86_64/include")
set(SOTFS_MUSL_LIB "${CMAKE_SOURCE_DIR}/src/test/musl-x86_64/lib")
set(SOTFS_LIBTCC1 "${CMAKE_SOURCE_DIR}/src/test/tcc-bin/libtcc1.a")
set(SOTFS_SYSROOT_LIB "${CMAKE_BINARY_DIR}/sysroot-lib")
# v2-real-vfs · committed recursive lib tree (subdirs + the libvfsprobe.so ->
# libvfsprobe.so.1 symlink) staged with `cp -a` so symlinks survive as LNK.
set(SOTFS_SYSROOT_TREE "${CMAKE_SOURCE_DIR}/src/test/sysroot-lib")
# ENCODINGS-3: always run the packer.  An OUTPUT-driven custom_command only
# fires when the output is missing or DEPENDS are newer · it cannot detect
# when sotfs.img exists but is corrupt (e.g. zeroed first 32 bytes, which
# we hit after a partial write or accidental truncation).  The packer is
# fully idempotent: it sha1-checks the existing header + embedded zip bytes
# and is a no-op when in sync (≈50 ms).  Running it on every build adds
# negligible overhead and prevents stale/zero'd images from silently
# breaking Python at runtime.
add_custom_target(sotfs-img ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/images"
    COMMAND truncate -s 144M "${SOTFS_IMG_PATH}"
    COMMAND bash "${SOTFS_PACKER}" "${SOTFS_IMG_PATH}"
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>" "$<TARGET_FILE:sotOs-shell>" "${LUCAS_LD_MUSL}" "${LUCAS_HELLO_DYN}" "${LUCAS_HELLO_DYN2}" "${LUCAS_HELLO_SSL}" "${DOOM_BIN}" "${DOOM_WAD}" "${DOOMSDL_BIN}" "${CHOCODOOM_BIN}" "${LUCAS_VFSPROBE_BIN}" "${SOTFS_SDL_SPIKE_BIN}" "${DOOMWL_BIN}" "${SOTFS_GTK_SPIKE_BIN}"
    # tcc-libc · assemble the standard x86_64 musl (libc.a + crt1/crti/crtn.o)
    # + the vendored libtcc1.a into a build-staging lib dir, then bake the
    # sysroot tree (/usr/include + /usr/lib) into [64,112 MiB).  v2-real-vfs:
    # stage the committed recursive tree first (cp -a preserves the
    # libvfsprobe.so symlink → LNK), then the build-generated archives flat.
    COMMAND ${CMAKE_COMMAND} -E rm -rf "${SOTFS_SYSROOT_LIB}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_LIB}"
    COMMAND bash -c "cp -a '${SOTFS_SYSROOT_TREE}/.' '${SOTFS_SYSROOT_LIB}/'"
    COMMAND ${CMAKE_COMMAND} -E copy
            "${SOTFS_MUSL_LIB}/libc.a" "${SOTFS_MUSL_LIB}/crt1.o"
            "${SOTFS_MUSL_LIB}/crti.o" "${SOTFS_MUSL_LIB}/crtn.o"
            "${SOTFS_LIBTCC1}" "${LUCAS_LIBONEFN}" "${LUCAS_LIBCRYPTO}" "${SOTFS_SYSROOT_LIB}/"
    # v2.3 · stage the committed SDL2 closure into /usr/lib (ld-musl + SDL2's
    # dlopen find them by soname).  v2.4 · the GTK3 closure (incl. its
    # gdk-pixbuf-2.0/ loaders subtree) likewise into /usr/lib.
    COMMAND bash -c "cp -a '${SOTFS_SDL_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/'"
    COMMAND bash -c "cp -a '${SOTFS_GTK_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/'"
    # Merge both fixtures' /usr/share trees (SDL X11/xkb + GTK glib schemas/fonts/
    # fontconfig) into one staging dir — the packer bakes a single share dir.
    COMMAND ${CMAKE_COMMAND} -E rm -rf "${SOTFS_SYSROOT_SHARE}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_SHARE}"
    COMMAND bash -c "cp -a '${SOTFS_SDL_FIXTURE_DIR}/share/.' '${SOTFS_SYSROOT_SHARE}/'"
    COMMAND bash -c "cp -a '${SOTFS_GTK_FIXTURE_DIR}/share/.' '${SOTFS_SYSROOT_SHARE}/'"
    COMMAND bash "${SOTFS_SYSROOT_PACKER}" "${SOTFS_IMG_PATH}"
            "${SOTFS_SYSROOT_INCLUDE}"
            "${SOTFS_SYSROOT_LIB}"
            "${SOTFS_SYSROOT_SHARE}"
    BYPRODUCTS "${SOTFS_IMG_PATH}"
    COMMENT "Verifying sotfs.img · 128 MiB layout · [0..28M)=stdlib, [28..64M)=binstore, [64..112M)=sysroot, [112..124M)=rwbinstore, [124..128M)=WAL"
    VERBATIM
)
# The sysroot's musl is the vendored standard x86_64 build (src/test/musl-x86_64),
# NOT the OS musllibc output — so the sysroot no longer depends on muslc_gen.
# muslc_gen still builds the OS libc that the OS binaries link; keeping the
# (harmless) ordering edge avoids racing the shared images/ dir at build time.
add_dependencies(sotfs-img muslc_gen)
