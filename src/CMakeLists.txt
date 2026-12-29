cmake_minimum_required(VERSION 3.16.0)

# Project-level CMakeLists exposed to the sotKernel build via the symlink
# projects/sotOs -> ../src. The sotKernel cmake-tool's projects.cmake GLOBs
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

# Los HECHOS · va primero porque no depende de nadie y todos los que proyectan
# dependen de el.  Vive fuera de src/ a proposito: no es una capa del sistema,
# es lo que las capas leen.
add_subdirectory(${CMAKE_SOURCE_DIR}/persona ${CMAKE_BINARY_DIR}/persona)

# ---------------------------------------------------------------------------
# Warning + hardening flags for sotOs's OWN code.
#
# add_compile_options() here scopes to this directory and every
# add_subdirectory() below it — i.e. exactly src/*, and never the sotKernel kernel
# or sot_libs (those are added by all.cmake from the top-level CMakeLists).
# Target-level options are emitted AFTER directory-level ones, so bearssl's
# existing -Wno-unused-function/-Wno-sign-compare/-Wno-unused-parameter still
# win for the vendored tree — its CMakeLists already says it silences those
# "under the project flags", and these are the project flags it meant.
#
add_compile_options(-Wall -Wextra)

# The warning backlog is now zero in sotOs's own sources: a full rebuild that
# reported 104 warnings across 35 files reports none from src/. The classes
# that can hide an actual defect are fatal so they cannot creep back in:
#
#   sign-compare          a signed/unsigned comparison on attacker-supplied
#                         framing is a bounds check that may not hold
#   address               `if (array)` — an always-true guard
#   discarded-qualifiers  a const that the callee does not honour
#   unused-function       dead code, or a helper wired to nothing
#   unused-variable       ditto
#   return-type           missing return in a non-void function
#   uninitialized         self-explanatory
#
# The three cosmetic classes that used to be excluded are gone too:
#   -Wcomment (34) · -Wmisleading-indentation (23) · -Wunused-parameter (27).
# The unused-parameter count was structural — the syscall dispatch table forces
# a fixed 7-argument signature on all 194 handlers — but only 17 sites actually
# warned, so they took (void) casts (the idiom already used across handlers_*)
# rather than a scoped -Wno- or 194 rewrites.
#
# sot_libs reached sotOs translation units through plain -I, so the 9
# warnings upstream's headers emit under -Wall -Wextra — 2 sign-compare and 4
# unused-parameter in libsotutils/include/sotutils/vspace_internal.h, 3
# unused-parameter in libsotallocman/include/allocman/utspace/twinkle.h —
# were attributed to whichever sotOs file included them. They are not sotOs's
# to fix, and while they counted as sotOs warnings neither -Werror=sign-compare
# nor SotOsWerror could be turned on at all.
#
# Promoting those targets' INTERFACE include dirs to SYSTEM gives consumers
# -isystem, which is what upstream would have used. It does not modify the
# sot_libs tree and does not change how sot_libs compiles ITSELF — only how
# its headers are seen from here. Verified: the 9 warnings go to zero and the
# build is unchanged otherwise.
# (Deferred to the end of the top-level directory: the order in which projects/* are added is alphabetical, and the libraries' directory
# name no longer sorts before sotOs.)
function(sot_promote_system_includes)
    foreach(_sotlib sotutils sotallocman sotvka  sotsimple
                     sotsimple-default sotsys sotrt  )
        if(TARGET ${_sotlib})
            get_target_property(_sotinc ${_sotlib} INTERFACE_INCLUDE_DIRECTORIES)
            if(_sotinc)
                set_target_properties(${_sotlib} PROPERTIES
                    INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_sotinc}")
            endif()
        endif()
    endforeach()
endfunction()
cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL sot_promote_system_includes)

add_compile_options(
    -Werror=sign-compare
    -Werror=address
    -Werror=discarded-qualifiers
    -Werror=unused-function
    -Werror=unused-variable
    -Werror=return-type
    -Werror=uninitialized)

# Both opt-in, default OFF, for different reasons.
#
#  * SotOsWerror is now VERIFIED to build clean — `just build-werror` was run
#    against this tree and ninja returned 0 with 0 errors. It stays OFF by
#    default anyway: a different gcc can always invent a new cosmetic warning,
#    and breaking someone's build over one is worse than the warning. The
#    classes that CAN hide a real defect are already fatal unconditionally (the
#    -Werror= list above), which is the protection that actually matters.
#  * SotOsStackProtector is unverified: -fstack-protector-strong needs
#    __stack_chk_fail/__stack_chk_guard at link time. muslc supplies them, but
#    sotlibc/ is freestanding with NO muslc symbols and vdso/ already builds
#    -fno-stack-protector, so this needs a real build to confirm before it
#    becomes the default.
#  * -D_FORTIFY_SOURCE is NOT offered at all: musl has no __*_chk symbols and
#    this tree already hit that exact wall ("Error relocating /lib/libz.so.1:
#    __snprintf_chk: symbol not found" — see the sysroot staging comment below).
option(SotOsWerror         "Treat sotOs warnings as errors (after triage)" OFF)

# DETERMINISM MODE · replaces the entropy pool key with a fixed derivation of
# this string, making a whole boot reproducible: the fd allocator's picks, mmap
# ASLR jitter, and the guest's own getrandom/AT_RANDOM all descend from it.
# That is what a fault-injection harness needs -- replaying the run you found
# something in, including the randomness the program under test consumed.
#
# It ends every entropy guarantee the box has.  Empty by default, announced on
# the serial console when set, and it must never ship in a deployed honeypot.
#   cmake -DSotOsDeterminismSeed=run-42 ..
# TEST INSTRUMENT · drop the Nth inbound TCP ACK so the retransmit path has to
# run.  A loopback QEMU link never loses a packet, so that path can sit broken
# for a long time while every run passes -- which is how a retransmit that sent
# the wrong bytes at the wrong sequence survived until someone read the wire log.
#   cmake -DSotOsTcpDropAckNth=5 ..
set(SotOsTcpDropAckNth "" CACHE STRING
    "Drop the Nth inbound TCP ACK · forces a retransmit · TEST ONLY")
if(SotOsTcpDropAckNth)
    add_compile_definitions(SOTOS_TCP_DROP_ACK_NTH=${SotOsTcpDropAckNth})
    message(WARNING "sotOs: TCP ACK-DROP test instrument active (N=${SotOsTcpDropAckNth}) · not deployable")
endif()

# TEST INSTRUMENT · tear the Nth WAL frame: write the payload, then HALT before
# the header (or, with the old order, write the header and halt before the
# payload).  Same reasoning as the ACK-drop above, and the same evidence that it
# is needed: killing QEMU at a random instant cannot hit this window.
#
# The window between a WAL frame's two writes is one virtio round-trip -- microseconds.
# Measured: three kill -9 cuts across ~180 files each hit it zero times, so the
# gate passed identically against BOTH frame orders and demonstrated nothing.
# The vulnerable fraction is ~0.1% per cut; finding it by luck needs thousands.
#   cmake -DSotOsWalTearNth=20 ..
set(SotOsWalTearNth "" CACHE STRING
    "Halt between a WAL frame's two writes at append N · TEST ONLY")
if(SotOsWalTearNth)
    add_compile_definitions(SOTOS_WAL_TEAR_NTH=${SotOsWalTearNth})
    message(WARNING "sotOs: WAL TEAR test instrument active (N=${SotOsWalTearNth}) · not deployable")
endif()

# CAPABILITY INJECTORS · §5 of docs/known-gaps.md.
#
# Why these have to exist. A gate that boots the box and sees sotboxes running
# proves the system works; it does NOT prove the security property is the reason.
# The only way to know a gate actually traverses fault delivery is to build a
# MUTANT that should die, and watch it die. Same argument the tree already wrote
# for SotOsTcpDropAckNth and SotOsWalTearNth.
#
#   cmake -DSotOsFaultEpRights=write ..
# Mints the sotbox's fault endpoint Write-only. This build is non-MCS, so
# faulthandler.c's #else branch demands CanSend && (CanGrant || CanGrantReply)
# and otherwise reaches handleDoubleFault -- so every sotbox must die on its
# first syscall. If a gate stays green against THIS, it is not looking at the
# fault path at all.
set(SotOsFaultEpRights "" CACHE STRING
    "Fault-EP rights mutant: 'write' = Write-only (must brick every sotbox) · TEST ONLY")
if(SotOsFaultEpRights)
    if(SotOsFaultEpRights STREQUAL "write")
        add_compile_definitions(SOTOS_FAULT_EP_WRITE_ONLY=1)
    else()
        message(FATAL_ERROR "SotOsFaultEpRights: only write is defined")
    endif()
    message(WARNING "sotOs: FAULT-EP RIGHTS mutant active (${SotOsFaultEpRights}) · not deployable")
endif()

#   cmake -DSotOsSetFlagsFailNth=1 ..
# Makes the Nth sot_TCB_SetFlags(linuxABI) report failure without touching the
# kernel. The three call sites used to print and continue to the Resume, i.e.
# start a thread the kernel would NOT route through handleUnknownSyscall. They
# now fail closed, and this is what proves it: without an injector the branch is
# unreachable, because SetFlags does not fail on a healthy kernel.
set(SotOsSetFlagsFailNth "" CACHE STRING
    "Force the Nth SetFlags(linuxABI) to fail · exercises the fail-closed paths · TEST ONLY")
if(SotOsSetFlagsFailNth)
    add_compile_definitions(SOTOS_SETFLAGS_FAIL_NTH=${SotOsSetFlagsFailNth})
    message(WARNING "sotOs: SETFLAGS-FAIL instrument active (N=${SotOsSetFlagsFailNth}) · not deployable")
endif()

#   cmake -DSotOsBootstrapNoTail=ON ..
# Suppresses the BOOTSTRAP tail message, restoring the truncation exactly: orch
# gets 120 of 123 words and the last three delegated caps arrive as zero. This
# failed silently for months -- the boot stays healthy, the demo completes, and
# the only honest witness is one kernel line naming a cslot. A gate that stays
# green against THIS build is reading presence, not the word count.
set(SotOsBootstrapNoTail OFF CACHE BOOL
    "Drop the BOOTSTRAP tail message · reinstates the 123-vs-120 truncation · TEST ONLY")
if(SotOsBootstrapNoTail)
    add_compile_definitions(SOTOS_BOOTSTRAP_NO_TAIL=1)
    message(WARNING "sotOs: BOOTSTRAP-NO-TAIL mutant active · not deployable")
endif()

set(SotOsDeterminismSeed "" CACHE STRING
    "Fixed entropy seed · reproducible boots for fault injection · NEVER deploy")
if(SotOsDeterminismSeed)
    add_compile_definitions(SOTOS_DETERMINISM_SEED="${SotOsDeterminismSeed}")
    message(WARNING "sotOs: DETERMINISM MODE · seed='${SotOsDeterminismSeed}' · this build has NO entropy guarantee and must not be deployed")
endif()
set(SotOsProcdTierNack "" CACHE STRING
    "procd refuses every promotion this many times before recording it · for coherence-gate.sh acuse · NEVER deploy")
if(SotOsProcdTierNack)
    add_compile_definitions(SOTOS_PROCD_TIER_NACK=${SotOsProcdTierNack}u)
    message(WARNING "sotOs: PROCD-TIER-NACK=${SotOsProcdTierNack} · promoted boxes are held on purpose · must not be deployed")
endif()
option(SotOsStackProtector "Build sotOs code with -fstack-protector-strong" OFF)
if(SotOsWerror)
    add_compile_options(-Werror)
    message(STATUS "sotOs hardening: -Werror ON")
endif()
if(SotOsStackProtector)
    add_compile_options(-fstack-protector-strong)
    message(STATUS "sotOs hardening: -fstack-protector-strong ON")
endif()
# ---------------------------------------------------------------------------

add_subdirectory(bearssl)
add_subdirectory(sotos)
add_subdirectory(sotguard)
add_subdirectory(sottrace)
add_subdirectory(sotfs)
add_subdirectory(sto)
add_subdirectory(lwip)     # lwIP for orch's outbound connections
add_subdirectory(sotlibc)  # world-#3 native C runtime (freestanding · NO muslc symbols)
add_subdirectory(sotcrt)   # world-#3 C-runtime bridge (over sotrt)
add_subdirectory(sotctl)   # native operator CLI (sotabi · M4/M5)
add_subdirectory(mgmtd)    # el agente del plano de gestion (solo lectura · COM4)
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

# sotFS- Phase 2a · backing image for virtio-blk.  4 MiB zero-filled raw file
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
# egress P2 · the REAL Alpine OpenSSL 3.3.7 CLI (musl-dynamic) + its libssl.so.3 —
# busybox `wget https://…` spawns `openssl s_client` as the TLS helper.  libcrypto
# (3.3.7) + ld-musl + libz are already staged; only libssl + the binary are new.
set(SOTFS_OPENSSL_BIN  "${CMAKE_SOURCE_DIR}/src/test/sotOs-openssl/bin/openssl")
set(SOTFS_OPENSSL_LIBSSL "${CMAKE_SOURCE_DIR}/src/test/sotOs-openssl/lib/libssl.so.3")
# egress · the real Alpine ca-certificates bundle → binstore "ca-certificates.crt",
# served read-only at /etc/ssl/cert.pem (backends_cacert.c) so the TLS client VERIFIES.
set(SOTFS_RECON "${CMAKE_SOURCE_DIR}/probes/recon-linux")   # el probe adversarial · ver probes/recon.c
set(SOTFS_CACERT "${CMAKE_SOURCE_DIR}/src/test/sotOs-cacerts/ca-certificates.crt")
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
# v2.x · unmodified off-the-shelf GTK3 app (Alpine gtk+3.0-demo) → binstore · the
# "real Linux app, no per-app code" proof (NOT our gtkspike fixture).
set(SOTFS_GTK3DEMO_BIN    "${CMAKE_SOURCE_DIR}/src/test/sotOs-linux-gtk/gtk3-demo.bin")
# GTK fidelity (#2 · broader-apps) · the UNMODIFIED Alpine gtk3-widget-factory (the
# canonical GTK widget showcase) → binstore.  Same gtk+3.0-demo package + GTK env as
# gtk3-demo; its lib closure is a subset of gtk3-demo's (no new sysroot libs).
set(SOTFS_WIDGETFACTORY_BIN "${CMAKE_SOURCE_DIR}/src/test/sotOs-linux-gtk/widget-factory.bin")
# Wine-prep · MAP_FIXED-low gate fixture (static musl · the wine-preloader mmap
# PATTERN: reserve large PROT_NONE Windows ranges + commit via MAP_FIXED/mprotect).
set(SOTFS_MAPFIXED_BIN    "${CMAKE_SOURCE_DIR}/src/test/sotOs-linux-mmap/mapfixed.bin")
# PROT_NONE symmetry fixture · asks for PROT_NONE by BOTH routes (mmap and
# mprotect) and reads the page each time from a forked child, so the parent
# survives to report both wait statuses.
#
# BUILT HERE rather than checked in like its neighbours: it is freestanding
# (-nostdlib, raw syscalls), so the host cc compiles it and no musl-cross
# toolchain is needed.  That matters — mapfixed.bin cannot be rebuilt in this
# environment at all, and a fixture that cannot be rebuilt silently stops
# tracking the code it exists to measure.
set(SOTFS_PROTNONE_SRC    "${CMAKE_SOURCE_DIR}/src/test/sotOs-protnone/protnone.c")
set(SOTFS_PROTNONE_BIN    "${CMAKE_CURRENT_BINARY_DIR}/protnone.bin")
add_custom_command(
    OUTPUT  "${SOTFS_PROTNONE_BIN}"
    COMMAND cc -O2 -static -no-pie -nostdlib -fno-stack-protector
                -fno-asynchronous-unwind-tables -ffreestanding
                -Wall -Wextra -o "${SOTFS_PROTNONE_BIN}" "${SOTFS_PROTNONE_SRC}"
    DEPENDS "${SOTFS_PROTNONE_SRC}"
    COMMENT "Building PROT_NONE symmetry fixture (freestanding · host cc)")
add_custom_target(protnone-fixture DEPENDS "${SOTFS_PROTNONE_BIN}")
# Internet-egress Phase 1 · DNS forwarder gate fixture (static musl · resolves a
# name via UDP:53 + prints the first A record).  Spawned Tier-0e (real forward)
# AND non-egress (hermetic canary synth) by the egress-dns orch demo.
set(SOTFS_DNSPROBE_BIN    "${CMAKE_SOURCE_DIR}/src/test/sotOs-dnsprobe/dnsprobe.bin")
# Wine M1 SPIKE scaffolding · the minimal Wine subset staged by tools/wine-stage.sh
# into build/wine-sysroot (gitignored · regenerate on demand).  The `wine` loader
# (dynamic · ld-musl + Alpine libc) goes to the binstore; the /usr/lib/wine .so +
# PE-dll closure ships into the sysroot.  NOTE: spike-only build coupling — made
# reproducible (wine-stage as a build dep) in the production-hardening step.
# Compat-host · real Alpine git (musl-dynamic PIE) · committed fixture (NOT a
# build-time stage like wine — it ships in the tree so the demo is reproducible).
# git -> binstore (orch spawn + execve basename resolution); libz/libpcre2 ->
# sysroot /usr/lib (ld-musl resolves them by soname, like the SDL2/GTK3 closures).
set(SOTFS_GIT_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-alpine-git")
set(SOTFS_GIT_BIN         "${SOTFS_GIT_FIXTURE_DIR}/bin/git")
# Attacker tool · REAL Alpine curl (musl-dynamic) → binstore; its 12-lib closure
# (libcurl/libssl/libcrypto/libcares/libnghttp2/libidn2/libpsl/libunistring/
# libzstd/libbrotli·common+dec/libz) → sysroot /usr/lib (ld-musl resolves by soname).
set(SOTFS_CURL_DIR        "${CMAKE_SOURCE_DIR}/src/test/sotOs-curl")
set(SOTFS_CURL_BIN        "${SOTFS_CURL_DIR}/bin/curl")
# apk-local-install · the real Alpine 3.20 apk.static (static-musl single binary).
set(SOTFS_APK_DIR  "${CMAKE_SOURCE_DIR}/src/test/sotOs-apk")
set(SOTFS_APK_BIN  "${SOTFS_APK_DIR}/bin/apk.static")
# persona-coherence · the real Alpine 3.20 musl bash (dynamically linked,
# interp /lib/ld-musl-x86_64.so.1) is the Tier-2 SSH honey login shell instead of
# the glibc debian-bash — a real Alpine box has NO /lib/x86_64-linux-gnu glibc
# multiarch dir.  Its .so closure (libreadline.so.8 → .8.2 + libncursesw.so.6) is
# cp -a'd into the sysroot /usr/lib so ld-musl resolves them by soname.
set(SOTFS_BASH_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-bash")
set(SOTFS_BASH_BIN "${SOTFS_BASH_DIR}/bin/alpine-bash")
# Compat-host · a glibc-static binary (real GNU/glibc libc, NOT musl) → binstore.
# Proves sotOs runs glibc binaries; the entire ABI is already supported (static
# avoids the ld-linux loader · that's the glibc-dynamic arc).
set(SOTFS_GLIBC_PROBE     "${CMAKE_SOURCE_DIR}/src/test/sotOs-glibc/glibc-probe")
# Compat-host · real GNU tools (musl-dynamic, from Alpine): GNU coreutils 9.5
# (multi-call ls/cat/wc/…), grep, sed, gawk → binstore; their lib closure
# (libacl/libattr/libcrypto/libgmp/libskarnet/libutmps · libpcre2 already staged
# for git) → sysroot /usr/lib.
set(SOTFS_GNU_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-gnu")
set(SOTFS_GNU_COREUTILS   "${SOTFS_GNU_FIXTURE_DIR}/bin/coreutils")
set(SOTFS_GNU_GREP        "${SOTFS_GNU_FIXTURE_DIR}/bin/grep")
set(SOTFS_GNU_SED         "${SOTFS_GNU_FIXTURE_DIR}/bin/sed")
set(SOTFS_GNU_GAWK        "${SOTFS_GNU_FIXTURE_DIR}/bin/gawk")
# Compat-host · glibc-DYNAMIC: an off-the-shelf PIE linked against glibc, loaded
# by the REAL ld-linux-x86-64.so.2 (not ld-musl).  The interp + the PIE → binstore
# (sotOs fetches the interp by basename); libc.so.6 → sysroot at the Debian
# multiarch path /usr/lib/x86_64-linux-gnu (ld-linux probes /lib/x86_64-linux-gnu,
# routed there via the /lib→/usr/lib alias).
set(SOTFS_GLIBCDYN_DIR    "${CMAKE_SOURCE_DIR}/src/test/sotOs-glibc-dyn")
set(SOTFS_GLIBCDYN_HELLO  "${SOTFS_GLIBCDYN_DIR}/bin/hello-glibc-dyn")
set(SOTFS_GLIBCDYN_LD     "${SOTFS_GLIBCDYN_DIR}/loader/ld-linux-x86-64.so.2")
# A REAL off-the-shelf Debian binary: /bin/ls (glibc PIE).  Its full DT_NEEDED
# closure (libselinux/libcap/libpcre2-8 · libc.so.6 shared with the hello) ships
# in the same fixture lib/x86_64-linux-gnu and stages with the cp -a below.
set(SOTFS_GLIBCDYN_LS     "${SOTFS_GLIBCDYN_DIR}/bin/debian-ls")
# 2nd-persona (Debian 13) · the EXTENDED GNU coreutils set — real Debian 13 glibc
# binaries (coreutils 9.7 · glibc 2.41), so a Debian session's id/wc/tail/stat/…
# are GNU, not busybox.  Globbed (dedupe-safe · the explicit debian-cat/head/uname/
# sort/env/date + debian-ls/bash below are REMOVED from this list so each ships
# once).  Their lib closure (libacl/libattr added · libc/libselinux/libpcre2/libcap
# already present) ships in the glibc-dyn fixture lib → sysroot.
# ADR 0008 · gVisor's syscall suite as a compatibility ORACLE, baked in as ONE
# static guest ELF.  OPT-IN: it is ~5 MiB of binstore (which has ~11 MiB spare)
# and its build fetches gtest/abseil from the network, so a normal `just build`
# must not depend on it.  Produce it with
#     bash src/test/gvisor-syscalls/build.sh
# and it is picked up automatically on the next configure.  Empty when absent,
# so the unquoted expansion below simply contributes no argument.
set(SOTFS_GVISOR_ORACLE "")
if(EXISTS "${CMAKE_BINARY_DIR}/gvisor-syscalls.bin")
    set(SOTFS_GVISOR_ORACLE "${CMAKE_BINARY_DIR}/gvisor-syscalls.bin")
    message(STATUS "sotOs · gVisor syscall oracle present · baking into binstore")
endif()

# daVE · el PE32+ minimo del Hito 1a.  Se regenera con `just dave-pe`; esta
# committeado porque es una entrada del binstore y el build no debe depender de
# que alguien se acuerde de generarlo.
set(SOTFS_DAVE_HELLO "${CMAKE_SOURCE_DIR}/src/test/dave-pe/hello_syscall.exe")
# daVE · Hito 5 · la muestra evasiva: se esconde del depurador, pregunta por el
# puerto de depuracion, cuenta nucleos, y elige rama.  Lo que cambia entre
# corridas no es el binario: es lo que daVE le contesta.
set(SOTFS_DAVE_ANTIVM "${CMAKE_SOURCE_DIR}/src/test/dave-pe/antivm.exe")
# daVE · el criterio global · la muestra que cifra.  Hace el ciclo de un
# cifrador de mercado por `syscall` crudo sobre los documentos que daVE siembra.
set(SOTFS_DAVE_RANSOM "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ransom.exe")
# daVE · EL ORACULO sobre sotKernel · sync.c de la suite ntdll de Wine, compilado
# freestanding (la CRT y kernel32 van DENTRO del binario, apoyados en Nt*), asi
# que el .exe importa SOLO ntdll.dll — la superficie que daVE presenta.
set(SOTFS_DAVE_NTDLL_SYNC "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_sync.exe")
# virtual.c · 1780 aserciones sobre exactamente lo que daVE implemento:
# MEM_RESERVE vs MEM_COMMIT, granularidad de 64 KiB, y las transiciones W->X.
set(SOTFS_DAVE_NTDLL_VIRT "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_virtual.exe")
# info.c · 2770 aserciones sobre la familia Query*Information · o sea, sobre la
# superficie EXACTA que la cadena de deception transforma.
# inject.exe · la forma canonica de la inyeccion: RWX + escribir + hilo que
# arranca en memoria que nadie cargo.  Es lo que hace medible la señal.
# seh.exe · falla a proposito (int3) y SOBREVIVE.  Sin excepciones, daVE es
# indistinguible de un depurador para la muestra que lo prueba.
# gui.exe · el ciclo de ventana entero por syscall crudo de win32k.
set(SOTFS_DAVE_GUI "${CMAKE_SOURCE_DIR}/src/test/dave-pe/gui.exe")
set(SOTFS_DAVE_SEH "${CMAKE_SOURCE_DIR}/src/test/dave-pe/seh.exe")
set(SOTFS_DAVE_INJECT "${CMAKE_SOURCE_DIR}/src/test/dave-pe/inject.exe")
set(SOTFS_DAVE_NTDLL_INFO "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_info.exe")
# reg.c · 2000 aserciones sobre el registro, que es donde vive la persistencia
# y media deteccion de entorno.
set(SOTFS_DAVE_NTDLL_REG "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_reg.exe")
# error.c · RtlNtStatusToDosError contra la tabla real.  large_int.c · las
# conversiones de enteros grandes.  Las dos esperaban al ntdll compilado.
# om.c · el Object Manager · nombres, directorios, enlaces simbolicos.
set(SOTFS_DAVE_NTDLL_OM  "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_om.exe")
# file.c · la superficie de archivos sobre el almacen STO.
set(SOTFS_DAVE_NTDLL_FILE "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_file.exe")
set(SOTFS_DAVE_NTDLL_ERR "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_error.exe")
set(SOTFS_DAVE_NTDLL_LI  "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_large_int.exe")
# ── SEIS ARCHIVOS DEL ORACULO QUE SE COMPILABAN Y NO SE MEDIAN ───────────────
#
# Estaban en la lista de la build NATIVA y fuera de la freestanding, o sea que
# existian como .exe y nunca corrian.  Una superficie que no se mide es peor
# que una que se mide en rojo: la roja tiene un numero.
#
# Las seis son casi enteramente `Rtl*` de USUARIO —cadenas, rutas, tiempo,
# entorno, enumeracion de directorios— que es justo la mitad de ntdll que no
# pasa por ninguna syscall y que daVE COMPILA en su blob nativo.
set(SOTFS_DAVE_NTDLL_STR "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_string.exe")
set(SOTFS_DAVE_NTDLL_RTLSTR "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_rtlstr.exe")
set(SOTFS_DAVE_NTDLL_PATH "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_path.exe")
set(SOTFS_DAVE_NTDLL_ENV "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_env.exe")
set(SOTFS_DAVE_NTDLL_TIME "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_time.exe")
set(SOTFS_DAVE_NTDLL_DIR "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_directory.exe")
# SEH de x64 · unwind.c (RtlVirtualUnwind y las tablas de funciones) y rtlbitmap.c (los bitmaps de K1).
set(SOTFS_DAVE_NTDLL_UNWIND "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_unwind.exe")
set(SOTFS_DAVE_NTDLL_BITMAP "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_rtlbitmap.exe")
# rtl.c (accesos, aleatorios, conversiones, ACL, colas de trabajo) y atom.c (tablas de atomos y NtAddAtom) · los que miden la
# superficie de ntdll que kernelbase importa y daVE no tenia.
set(SOTFS_DAVE_NTDLL_RTL "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_rtl.exe")
set(SOTFS_DAVE_NTDLL_ATOM "${CMAKE_SOURCE_DIR}/src/test/dave-pe/ntdll_atom.exe")
# daVE · HITO 7 · un PE32 DE 32 BITS de verdad · Machine=i386, Magic=0x10B,
# base por debajo de 4 GiB, y `int 0x2E` como puerta de syscall — que es LA
# puerta de la NT de 32 bits, no una inventada para la ocasion.
set(SOTFS_DAVE_WOW32 "${CMAKE_SOURCE_DIR}/src/test/dave-pe/wow32.exe")
# maCH · HITO 9 · un Mach-O de VERDAD (el recorte de un dylib de macOS que
# Visual Studio trae en este disco).  No se carga; se RECONOCE, y el motivo
# del rechazo es telemetria — el mismo criterio que el Hito 8 aplico al .NET.
set(SOTFS_DAVE_MACHO "${CMAKE_SOURCE_DIR}/src/test/dave-mach/hello.macho")
# daVE · HITO 7 · un PE32 que IMPORTA de ntdll en vez de entrar por la puerta
# cruda · ejercita la mitad del cargador que `int 0x2E` a mano saltea: el
# directorio de importaciones, la IAT y la busqueda por nombre en el ntdll32.
set(SOTFS_DAVE_WOW32I "${CMAKE_SOURCE_DIR}/src/test/dave-pe/wow32i.exe")
# daVE · un .exe CONOCIDO y REAL · whoami.exe de Windows 11, sin tocar.  No se
# espera que termine: importa de once DLLs y daVE solo presenta ntdll, asi que
# lo que mide es HASTA DONDE LLEGA y POR QUE PARA — con su procedencia.
set(SOTFS_DAVE_WHOAMI "${CMAKE_BINARY_DIR}/dave-winbins/whoami.exe")   # fuera del repo · tools/dave-stage-winbins.sh
set(SOTFS_DAVE_WHOAMI_MUI "${CMAKE_BINARY_DIR}/dave-winbins/whoami.exe.mui")   # su .mui en es-ES · idem
# daVE · K1 · las DLL PE de Wine (kernelbase, kernel32, msvcrt…) y los NLS
# que necesitan, escenificadas por tools/dave-stage-windlls.sh en
# build/dave-windlls/ (gitignorado).  Opcionales: sin Wine en el host el packer
# las salta («skip (absent)») y el gate correspondiente da SKIP.  Ver el
# comentario del script.
set(SOTFS_DAVE_WIN_KERNELBASE_DLL "${CMAKE_BINARY_DIR}/dave-windlls/kernelbase.dll")
set(SOTFS_DAVE_WIN_KERNEL32_DLL "${CMAKE_BINARY_DIR}/dave-windlls/kernel32.dll")
set(SOTFS_DAVE_WIN_MSVCRT_DLL "${CMAKE_BINARY_DIR}/dave-windlls/msvcrt.dll")
set(SOTFS_DAVE_WIN_UCRTBASE_DLL "${CMAKE_BINARY_DIR}/dave-windlls/ucrtbase.dll")
set(SOTFS_DAVE_WIN_ADVAPI32_DLL "${CMAKE_BINARY_DIR}/dave-windlls/advapi32.dll")
set(SOTFS_DAVE_WIN_SECHOST_DLL "${CMAKE_BINARY_DIR}/dave-windlls/sechost.dll")
set(SOTFS_DAVE_WIN_VERSION_DLL "${CMAKE_BINARY_DIR}/dave-windlls/version.dll")
set(SOTFS_DAVE_WIN_SSPICLI_DLL "${CMAKE_BINARY_DIR}/dave-windlls/sspicli.dll")
set(SOTFS_DAVE_WIN_NETUTILS_DLL "${CMAKE_BINARY_DIR}/dave-windlls/netutils.dll")
set(SOTFS_DAVE_WIN_USER32_DLL "${CMAKE_BINARY_DIR}/dave-windlls/user32.dll")   # propia · dave/dlls/user32/
set(SOTFS_DAVE_WIN_LOCALE_NLS "${CMAKE_BINARY_DIR}/dave-windlls/locale.nls")
set(SOTFS_DAVE_WIN_SORTDEFAULT_NLS "${CMAKE_BINARY_DIR}/dave-windlls/sortdefault.nls")
set(SOTFS_DAVE_WIN_L_INTL_NLS "${CMAKE_BINARY_DIR}/dave-windlls/l_intl.nls")
set(SOTFS_DAVE_WIN_C_1252_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_1252.nls")
set(SOTFS_DAVE_WIN_C_437_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_437.nls")
set(SOTFS_DAVE_WIN_NORMNFC_NLS "${CMAKE_BINARY_DIR}/dave-windlls/normnfc.nls")
set(SOTFS_DAVE_WIN_C_1251_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_1251.nls")
set(SOTFS_DAVE_WIN_C_1250_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_1250.nls")
set(SOTFS_DAVE_WIN_C_850_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_850.nls")
set(SOTFS_DAVE_WIN_C_28591_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_28591.nls")
set(SOTFS_DAVE_WIN_C_20127_NLS "${CMAKE_BINARY_DIR}/dave-windlls/c_20127.nls")
# daVE · banner.exe · un PE32+ compilado con mingw-w64 de verdad (no a mano,
# byte a byte, como el resto de este bloque), importando NtWriteFile y
# NtTerminateProcess de ntdll.dll por TABLA DE IMPORTACIONES.  Escribe un
# banner ANSI a color.  La idea: probar que un binario de un toolchain real
# —no fabricado a proposito para daVE— corre sin tocarlo, mientras se quede
# en la superficie de ntdll.  Fuente en src/test/dave-pe/banner-src/.
set(SOTFS_DAVE_BANNER "${CMAKE_SOURCE_DIR}/src/test/dave-pe/banner.exe")
# daVE · cpuevade.exe · lo que una muestra evasiva le pregunta a la CPU (CPUID, RDTSC): mingw-w64, sin CRT.  Fuente en src/test/dave-pe/cpuevade-src/.
set(SOTFS_DAVE_CPUEVADE "${CMAKE_SOURCE_DIR}/src/test/dave-pe/cpuevade.exe")
# daVE · hwident.exe · los valores de registro con los que una muestra averigua en que firmware corre (SystemBiosVersion, Identifier).  Fuente en src/test/dave-pe/hwident-src/.
set(SOTFS_DAVE_HWIDENT "${CMAKE_SOURCE_DIR}/src/test/dave-pe/hwident.exe")
# daVE · K1/K3 · k1hello.exe · un programa de consola NORMAL (mingw-w64 con su CRT, kernel32 y msvcrt) · src/test/dave-pe/k1hello-src/.
set(SOTFS_DAVE_K1HELLO "${CMAKE_SOURCE_DIR}/src/test/dave-pe/k1hello.exe")
# rtlprobe.exe · la superficie de ntdll que kernelbase usa, por la API publica (mingw-w64, kernel32 + msvcrt) · src/test/dave-pe/rtlprobe-src/.
set(SOTFS_DAVE_RTLPROBE "${CMAKE_SOURCE_DIR}/src/test/dave-pe/rtlprobe.exe")
# daVE · evadeprobe.exe · lo que una muestra evasiva pregunta antes de correr (pafish/al-khaser sin GUI) · src/test/dave-pe/evadeprobe-src/.
set(SOTFS_DAVE_EVADEPROBE "${CMAKE_SOURCE_DIR}/src/test/dave-pe/evadeprobe.exe")
# daVE · K2 · winedetect.exe · las detecciones de Wine de una muestra · src/test/dave-pe/winedetect-src/.
set(SOTFS_DAVE_WINEDETECT "${CMAKE_SOURCE_DIR}/src/test/dave-pe/winedetect.exe")
# daVE · SEH de x64 · sehtest.exe · __try/__except/__finally como los arma el compilador · src/test/dave-pe/sehtest-src/.
set(SOTFS_DAVE_SEHTEST "${CMAKE_SOURCE_DIR}/src/test/dave-pe/sehtest.exe")
# daVE · mgmtprobe.exe · lo que una muestra de Windows averigua de los puertos serie y de los procesos: la sonda de invisibilidad del canal de control (COM4 + mgmtd).  Fuente en src/test/dave-pe/mgmtprobe-src/.
set(SOTFS_DAVE_MGMTPROBE "${CMAKE_SOURCE_DIR}/src/test/dave-pe/mgmtprobe.exe")
# daVE · recon, la mitad Windows · probes/recon_dave_nt.c + recon_dave_rt.c,
# contra Nt/Zw directo y sin CRT (el recon.exe de siempre pide kernel32/CRT,
# que daVE no tiene · ver el comentario de cabecera de probes/recon.c).  Se
# regenera con `bash probes/build.sh`; la copia versionada es esta.
set(SOTFS_DAVE_RECON "${CMAKE_SOURCE_DIR}/src/test/dave-pe/recon_dave.exe")
# daVE · HITO 8 · un ENSAMBLADO .NET real: `InstallUtil.exe` del .NET Framework
# 4.0.30319 de este disco, entero.  Tampoco se espera que corra — su punto de
# entrada es un token de IL, y el IL lo ejecuta un CoreCLR que no existe.  Lo
# que se mide es que daVE lo CARACTERICE entero (COR20, version del runtime,
# banderas, token, flujos de metadatos) antes de decir que le falta, que es la
# diferencia entre «no soportado» y saber exactamente que hay que escribir.
set(SOTFS_DAVE_DOTNET "${CMAKE_BINARY_DIR}/dave-winbins/dotnet64.exe")   # fuera del repo · tools/dave-stage-winbins.sh
# OCI · el busybox DEL CONTENEDOR (alpine:3.20), byte por byte.  No es el
# busybox de sotOs: es el que venia dentro de la imagen OCI.
set(SOTFS_OCI_BUSYBOX "${CMAKE_SOURCE_DIR}/src/test/sotOs-oci/bin/oci-busybox")

# EL GLOB ES DE TODAS LAS PERSONAS, NO SOLO DE DEBIAN.
#
# Decia `bin/debian-*`, con `fedora-uname` y `fedora-cat` agregados a mano mas
# abajo.  Asi que los binarios de Fedora y de openSUSE importados despues NO SE
# EMPAQUETABAN, y la resolucion `<os_id>-<nombre>` caia al de Debian sin decir
# nada: las tres personas servian `coreutils 9.7`, el de Debian, cuando Fedora
# trae 9.6 y Leap 15.6 trae 8.32.  Un SUSE con coreutils de 2025 en vez del de
# 2020 lo nota cualquiera que administre SUSE.
#
# Un glob que enumera UNA distro es el mismo defecto que este arco lleva
# sacando: una lista escrita a mano que decide sobre un hecho de N.
# CONFIGURE_DEPENDS · que ninja re-evalue el glob en cada build.  Sin esto, un
# binario nuevo importado con tools/persona-import.sh NO entra al binstore hasta
# que alguien reconfigure cmake a mano — el sintoma es «lo baje y no aparece».
file(GLOB SOTFS_PERSONA_BINS CONFIGURE_DEPENDS "${SOTFS_GLIBCDYN_DIR}/bin/*")
list(REMOVE_ITEM SOTFS_PERSONA_BINS
    "${SOTFS_GLIBCDYN_DIR}/bin/hello-glibc-dyn")   # no es de ninguna persona
set(SOTFS_DEBIAN_COREUTILS ${SOTFS_PERSONA_BINS})
# los que ademas se pasan por nombre mas abajo · se quitan para no empaquetar
# el mismo archivo dos veces
list(REMOVE_ITEM SOTFS_DEBIAN_COREUTILS
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-bash"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-ls"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-cat"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-head"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-uname"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-sort"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-env"
    "${SOTFS_GLIBCDYN_DIR}/bin/debian-date"
    "${SOTFS_GLIBCDYN_DIR}/bin/fedora-uname"
    "${SOTFS_GLIBCDYN_DIR}/bin/fedora-cat")
# TUI · xterm terminfo + ncurses closure for nano/less/vim.  ncurses/tinfo loads
# the xterm terminfo entry from /usr/share/terminfo/x/xterm (guests get TERM=xterm);
# libtinfo/libncursesw are the runtime shared libs.  Real Debian files (compiled
# terminfo is binary), staged like the glibc-dyn lib closure + the SDL/GTK share
# trees: lib closure → sysroot /usr/lib/x86_64-linux-gnu (ld-linux resolves them
# by soname · libc.so.6 already ships via the glibc-dyn fixture), terminfo data →
# sysroot /usr/share/terminfo/x.  A5 · the editor BINARIES (off-the-shelf Debian
# glibc-dynamic PIEs · vim-tiny chosen for the smaller ncurses surface) → binstore
# basename-keyed for orch spawn + execve resolution; their REMAINING lib closure
# (libm/libselinux/libacl/libpcre2-8 for vim-tiny) ships in the same
# sysroot/usr/lib/x86_64-linux-gnu and stages with the A4 cp -a below.
set(SOTFS_TUI_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-tui/sysroot")
set(SOTFS_TUI_BIN_DIR     "${CMAKE_SOURCE_DIR}/src/test/sotOs-tui/bin")
set(SOTFS_TUI_LESS        "${SOTFS_TUI_BIN_DIR}/less")
set(SOTFS_TUI_NANO        "${SOTFS_TUI_BIN_DIR}/nano")
set(SOTFS_TUI_VIM         "${SOTFS_TUI_BIN_DIR}/vim")
# Install-arc P0.1 · the real Debian dpkg toolchain (glibc-dynamic, off-the-shelf
# debian:13-slim).  The 7 BINARIES (dpkg/dpkg-deb/dpkg-split/tar/xz/gzip/zstd) →
# binstore basename-keyed (orch spawn + execve resolution); their lib closure's
# NEW .so's (libmd/libz/liblzma/libzstd/libbz2/liblz4/libxxhash · libc/ld-linux/
# libselinux/libacl/libpcre2 already ship via glibc-dyn+tui) → sysroot
# /usr/lib/x86_64-linux-gnu (ld-linux resolves by soname).  The hello.deb is DATA
# → embedded as a blob installed to /tmp/hello.deb (src/lucas, NOT the binstore).
set(SOTFS_DPKG_BIN_DIR    "${CMAKE_SOURCE_DIR}/src/test/sotOs-dpkg/bin")
set(SOTFS_DPKG_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/src/test/sotOs-dpkg/sysroot")
set(SOTFS_DPKG_DPKG       "${SOTFS_DPKG_BIN_DIR}/dpkg")
set(SOTFS_DPKG_DPKGDEB    "${SOTFS_DPKG_BIN_DIR}/dpkg-deb")
set(SOTFS_DPKG_DPKGSPLIT  "${SOTFS_DPKG_BIN_DIR}/dpkg-split")
set(SOTFS_DPKG_TAR        "${SOTFS_DPKG_BIN_DIR}/tar")
set(SOTFS_DPKG_XZ         "${SOTFS_DPKG_BIN_DIR}/xz")
set(SOTFS_DPKG_GZIP       "${SOTFS_DPKG_BIN_DIR}/gzip")
set(SOTFS_DPKG_ZSTD       "${SOTFS_DPKG_BIN_DIR}/zstd")
# apt arc · Phase 0 · the real Debian trixie apt toolchain (glibc-dynamic, C++).
# Frontends -> binstore; libapt + C++ closure -> sysroot /usr/lib; the transport
# methods -> sysroot /usr/lib/apt/methods; gpgv + archive keyring -> sysroot.
# Sourced once by scripts/source-apt-fixtures.sh (committed under src/test/sotOs-apt).
set(SOTFS_APT_DIR      "${CMAKE_SOURCE_DIR}/src/test/sotOs-apt")
set(SOTFS_APT_APT      "${SOTFS_APT_DIR}/bin/apt")
set(SOTFS_APT_APTGET   "${SOTFS_APT_DIR}/bin/apt-get")
set(SOTFS_APT_APTCACHE "${SOTFS_APT_DIR}/bin/apt-cache")
set(SOTFS_WINE_STAGE      "${CMAKE_BINARY_DIR}/wine-sysroot")
set(SOTFS_WINE_LOADER     "${SOTFS_WINE_STAGE}/bin/wine")
set(SOTFS_WINE_PRELOADER  "${SOTFS_WINE_STAGE}/bin/wine-preloader")
set(SOTFS_WINE_SERVER     "${SOTFS_WINE_STAGE}/bin/wineserver")
set(SOTFS_WINE_HELLO      "${CMAKE_SOURCE_DIR}/src/test/sotOs-wine/hello.exe")
# Wine M2 · the real-CRT (msvcrt printf/malloc) test PE · built next to hello.exe
# by tools/wine-stage.sh (regenerate on demand; a no-op copy if absent).
set(SOTFS_WINE_HELLO_CRT  "${CMAKE_SOURCE_DIR}/src/test/sotOs-wine/hello_crt.exe")
# Wine GUI · a real Win32 GUI PE (user32/gdi32 → winewayland) · staged like the others.
set(SOTFS_WINE_HELLO_GUI  "${CMAKE_SOURCE_DIR}/src/test/sotOs-wine/hello_gui.exe")
# Wine M1 · /usr/bin sysroot tree.  Real apps + glibc/musl realpath() require
# /usr/bin to EXIST as a directory: wine derives its dll dir as
# <bindir>/../lib/wine and realpath()s it, stat-ing every component — so the
# loader MUST live at a real /usr/bin/wine (not just an alias).
set(SOTFS_SYSROOT_BIN     "${CMAKE_BINARY_DIR}/sysroot-bin")
# Merged /usr/share staging (the sysroot packer takes ONE share dir): SDL's
# X11/xkb + GTK's glib-2.0/schemas + fonts + fontconfig.
set(SOTFS_SYSROOT_SHARE "${CMAKE_BINARY_DIR}/sysroot-share")
# tcc-libc · musl sysroot packer.  Sources a SEPARATE STANDARD x86_64 musl
# (raw `syscall` · vendored under src/test/musl-x86_64/lib) — NOT the OS's
# x86_64_sot musl, whose syscalls route through a  `__sysinfo` shim that a
# LUCAS Linux guest has no AT_SYSINFO for (→ SIGSEGV in __init_tp).  The OS
# musllibc build is left untouched (no OS relink).  libc.a + crt1/crti/crtn.o +
# the vendored libtcc1.a are assembled into a build-staging lib dir, packed
# with the committed external musl headers.
set(SOTFS_SYSROOT_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-sysroot.sh")
set(SOTFS_SYSROOT_INCLUDE "${CMAKE_SOURCE_DIR}/src/test/musl-x86_64/include")
set(SOTFS_MUSL_LIB "${CMAKE_SOURCE_DIR}/src/test/musl-x86_64/lib")
set(SOTFS_LIBTCC1 "${CMAKE_SOURCE_DIR}/src/test/tcc-bin/libtcc1.a")
set(SOTFS_SYSROOT_LIB "${CMAKE_BINARY_DIR}/sysroot-lib")
# El tccdir que tcc.bin trae compilado adentro (/usr/local/lib/tcc).  runmain.o
# y libtcc1.a son lo que `tcc -run` linkea SIEMPRE; sin ellos ahi el compilador
# corre y no compila.  Ver scripts/build-sysroot.sh.
set(SOTFS_RUNMAIN_O "${CMAKE_SOURCE_DIR}/src/test/tcc-bin/runmain.o")
set(SOTFS_SYSROOT_TCC "${CMAKE_BINARY_DIR}/sysroot-tcc")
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
    # ── EL TAMAÑO SALE DE layout.h, NO DE ACA ───────────────────────────
    #
    # Era un `592M` escrito a mano, y `SOTFS_IMG_TOTAL_BYTES` ya iba por 628:
    # el mismo numero en dos lugares, separados.  El archivo quedaba 36 MiB mas
    # corto que el layout que el kernel cree tener, asi que la cola del monton
    # de datos apuntaba mas alla del final del archivo.  No exploto porque nada
    # llego a escribir tan al fondo todavia — un fallo esperando su turno.
    #
    # Ahora se lee del encabezado, que es donde vive la verdad, y si no se
    # puede leer el build FALLA en vez de inventar un numero.
    COMMAND bash -c "set -e; MiB=$(sed -n 's/^#define SOTFS_IMG_TOTAL_BYTES .*((\\([0-9]*\\)u *+ *\\([0-9]*\\)u).*/\\1 \\2/p' '${CMAKE_SOURCE_DIR}/include/sotfs/layout.h' | awk '{print $1+$2}'); \
        test -n \"$MiB\" || { echo '[sotfs-img] no pude leer SOTFS_IMG_TOTAL_BYTES de layout.h'; exit 1; }; \
        truncate -s \"$MiB\"M '${SOTFS_IMG_PATH}'; \
        echo \"[sotfs-img] tamaño segun layout.h: $MiB MiB\""
    COMMAND bash "${SOTFS_PACKER}" "${SOTFS_IMG_PATH}"
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>" "$<TARGET_FILE:sotctl>" "$<TARGET_FILE:sotOs-shell>" "$<TARGET_FILE:sotOs-mgmtd>" "${LUCAS_LD_MUSL}" "${LUCAS_HELLO_DYN}" "${LUCAS_HELLO_DYN2}" "${LUCAS_HELLO_SSL}" "${DOOM_BIN}" "${DOOM_WAD}" "${DOOMSDL_BIN}" "${CHOCODOOM_BIN}" "${LUCAS_VFSPROBE_BIN}" "${SOTFS_SDL_SPIKE_BIN}" "${DOOMWL_BIN}" "${SOTFS_GTK_SPIKE_BIN}" "${SOTFS_GTK3DEMO_BIN}" "${SOTFS_WIDGETFACTORY_BIN}" "${SOTFS_MAPFIXED_BIN}" "${SOTFS_PROTNONE_BIN}" "${SOTFS_DNSPROBE_BIN}" "${SOTFS_WINE_LOADER}" "${SOTFS_WINE_PRELOADER}" "${SOTFS_WINE_SERVER}" "${SOTFS_GIT_BIN}" "${SOTFS_GLIBC_PROBE}" "${SOTFS_GNU_COREUTILS}" "${SOTFS_GNU_GREP}" "${SOTFS_GNU_SED}" "${SOTFS_GNU_GAWK}" "${SOTFS_GLIBCDYN_HELLO}" "${SOTFS_GLIBCDYN_LD}" "${SOTFS_GLIBCDYN_LS}" "${SOTFS_GLIBCDYN_DIR}/bin/debian-cat" "${SOTFS_GLIBCDYN_DIR}/bin/debian-head" "${SOTFS_GLIBCDYN_DIR}/bin/debian-uname" "${SOTFS_GLIBCDYN_DIR}/bin/debian-sort" "${SOTFS_GLIBCDYN_DIR}/bin/debian-env" "${SOTFS_GLIBCDYN_DIR}/bin/debian-date" "${SOTFS_GLIBCDYN_DIR}/bin/fedora-uname" "${SOTFS_GLIBCDYN_DIR}/bin/fedora-cat" "${SOTFS_GLIBCDYN_DIR}/bin/debian-bash" ${SOTFS_DEBIAN_COREUTILS} "${SOTFS_TUI_LESS}" "${SOTFS_TUI_NANO}" "${SOTFS_TUI_VIM}" "${SOTFS_DPKG_DPKG}" "${SOTFS_DPKG_DPKGDEB}" "${SOTFS_DPKG_DPKGSPLIT}" "${SOTFS_DPKG_TAR}" "${SOTFS_DPKG_XZ}" "${SOTFS_DPKG_GZIP}" "${SOTFS_DPKG_ZSTD}" "${SOTFS_OPENSSL_BIN}" "${SOTFS_CACERT}" "${SOTFS_CURL_BIN}" "${SOTFS_APK_BIN}" "${SOTFS_BASH_BIN}" "${SOTFS_APT_APT}" "${SOTFS_APT_APTGET}" "${SOTFS_APT_APTCACHE}" "${SOTFS_DAVE_HELLO}" "${SOTFS_DAVE_ANTIVM}" "${SOTFS_DAVE_RANSOM}" "${SOTFS_DAVE_INJECT}" "${SOTFS_DAVE_SEH}" "${SOTFS_DAVE_GUI}" "${SOTFS_DAVE_NTDLL_SYNC}" "${SOTFS_DAVE_NTDLL_VIRT}" "${SOTFS_DAVE_NTDLL_INFO}" "${SOTFS_DAVE_NTDLL_REG}" "${SOTFS_DAVE_NTDLL_OM}" "${SOTFS_DAVE_NTDLL_FILE}" "${SOTFS_DAVE_NTDLL_ERR}" "${SOTFS_DAVE_NTDLL_LI}" "${SOTFS_DAVE_NTDLL_STR}" "${SOTFS_DAVE_NTDLL_RTLSTR}" "${SOTFS_DAVE_NTDLL_PATH}" "${SOTFS_DAVE_NTDLL_ENV}" "${SOTFS_DAVE_NTDLL_TIME}" "${SOTFS_DAVE_NTDLL_DIR}" "${SOTFS_DAVE_NTDLL_UNWIND}" "${SOTFS_DAVE_NTDLL_BITMAP}" "${SOTFS_DAVE_NTDLL_RTL}" "${SOTFS_DAVE_NTDLL_ATOM}" "${SOTFS_DAVE_WOW32}" "${SOTFS_DAVE_MACHO}" "${SOTFS_DAVE_WOW32I}" "${SOTFS_DAVE_WHOAMI}" "${SOTFS_DAVE_WHOAMI_MUI}" "${SOTFS_DAVE_WIN_KERNELBASE_DLL}" "${SOTFS_DAVE_WIN_KERNEL32_DLL}" "${SOTFS_DAVE_WIN_MSVCRT_DLL}" "${SOTFS_DAVE_WIN_UCRTBASE_DLL}" "${SOTFS_DAVE_WIN_ADVAPI32_DLL}" "${SOTFS_DAVE_WIN_SECHOST_DLL}" "${SOTFS_DAVE_WIN_VERSION_DLL}" "${SOTFS_DAVE_WIN_SSPICLI_DLL}" "${SOTFS_DAVE_WIN_NETUTILS_DLL}" "${SOTFS_DAVE_WIN_USER32_DLL}" "${SOTFS_DAVE_WIN_LOCALE_NLS}" "${SOTFS_DAVE_WIN_SORTDEFAULT_NLS}" "${SOTFS_DAVE_WIN_L_INTL_NLS}" "${SOTFS_DAVE_WIN_C_1252_NLS}" "${SOTFS_DAVE_WIN_C_437_NLS}" "${SOTFS_DAVE_WIN_NORMNFC_NLS}" "${SOTFS_DAVE_WIN_C_20127_NLS}" "${SOTFS_DAVE_WIN_C_28591_NLS}" "${SOTFS_DAVE_WIN_C_850_NLS}" "${SOTFS_DAVE_WIN_C_1250_NLS}" "${SOTFS_DAVE_WIN_C_1251_NLS}" "${SOTFS_DAVE_BANNER}" "${SOTFS_DAVE_CPUEVADE}" "${SOTFS_DAVE_HWIDENT}" "${SOTFS_DAVE_K1HELLO}" "${SOTFS_DAVE_RTLPROBE}" "${SOTFS_DAVE_EVADEPROBE}" "${SOTFS_DAVE_WINEDETECT}" "${SOTFS_DAVE_SEHTEST}" "${SOTFS_DAVE_MGMTPROBE}" "${SOTFS_DAVE_RECON}" "${SOTFS_DAVE_DOTNET}" "${SOTFS_OCI_BUSYBOX}" "${SOTFS_RECON}" ${SOTFS_GVISOR_ORACLE}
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
            "${SOTFS_LIBTCC1}" "${LUCAS_LIBONEFN}" "${LUCAS_LIBCRYPTO}" "${SOTFS_OPENSSL_LIBSSL}" "${SOTFS_SYSROOT_LIB}/"
    # Wine M1 · the dynamic loader ld-musl must ALSO be guest-openable at
    # /lib/ld-musl-x86_64.so.1 (→ /usr/lib via the alias): wine-preloader maps the
    # wine loader's PT_INTERP itself (LUCAS only loads the interp for the INITIAL
    # spawn; the preloader's userspace re-exec opens it as a file).
    COMMAND ${CMAKE_COMMAND} -E copy "${LUCAS_LD_MUSL}" "${SOTFS_SYSROOT_LIB}/"
    # v2.3 · stage the committed SDL2 closure into /usr/lib (ld-musl + SDL2's
    # dlopen find them by soname).  v2.4 · the GTK3 closure (incl. its
    # gdk-pixbuf-2.0/ loaders subtree) likewise into /usr/lib.
    COMMAND bash -c "cp -a '${SOTFS_SDL_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/'"
    COMMAND bash -c "cp -a '${SOTFS_GTK_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/'"
    # Compat-host · git's extra DT_NEEDED libs (libz.so.1, libpcre2-8.so.0) into
    # /usr/lib · ld-musl resolves them by soname (ld-musl + libc itself already here).
    COMMAND bash -c "cp -a '${SOTFS_GIT_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/'"
    # Attacker tool · real curl's 12-lib closure → sysroot /usr/lib.
    COMMAND bash -c "test -d '${SOTFS_CURL_DIR}/lib' && cp -a '${SOTFS_CURL_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[curl] lib fixture absent'"
    # persona-coherence · the musl bash .so closure (libreadline.so.8 → .8.2 +
    # libncursesw.so.6) → sysroot /usr/lib · ld-musl (the Alpine loader) resolves
    # them by soname.  These live under /usr/lib (musl) — coherent with a real
    # Alpine box, NOT under the glibc /lib/x86_64-linux-gnu multiarch dir.
    COMMAND bash -c "test -d '${SOTFS_BASH_DIR}/lib' && cp -a '${SOTFS_BASH_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[bash] lib fixture absent'"
    # Compat-host · GNU tools' lib closure (libacl/libattr/libcrypto/libgmp/
    # libskarnet/libutmps) into /usr/lib.  Guarded · no-op if the fixture is absent.
    COMMAND bash -c "test -d '${SOTFS_GNU_FIXTURE_DIR}/lib' && cp -a '${SOTFS_GNU_FIXTURE_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[gnu] lib fixture absent'"
    # Compat-host · glibc-dynamic's libc.so.6 into the Debian multiarch dir
    # /usr/lib/x86_64-linux-gnu (the cp -a brings the x86_64-linux-gnu/ subdir).
    # ld-linux probes /lib/x86_64-linux-gnu/libc.so.6 → /usr/lib via the alias.
    # EL CARGADOR TIENE QUE SER UN ARCHIVO, no solo una entrada del binstore.
    # `ld-linux-x86-64.so.2` se inyectaba desde el binstore al cargar un ELF
    # dinamico, asi que funcionaba — pero NO EXISTIA en el arbol: un
    # `ls /lib64/ld-linux-x86-64.so.2` en una sesion Debian o Fedora no
    # contestaba nada, y ese es el path que TODO binario dinamico lleva escrito
    # en su PT_INTERP.  Un box cuyo cargador no esta donde sus propios binarios
    # dicen que esta se cae con un `ls`.  (`/lib64` se reescribe al multiarch
    # para las personas glibc · ver lucas_persona_rewrite.)
    COMMAND bash -c "test -f '${SOTFS_GLIBCDYN_LD}' && mkdir -p '${SOTFS_SYSROOT_LIB}/x86_64-linux-gnu' && cp -a '${SOTFS_GLIBCDYN_LD}' '${SOTFS_SYSROOT_LIB}/x86_64-linux-gnu/' || echo '[glibcdyn] loader fixture absent'"
    # TUI · ncurses closure (libtinfo.so.6, libncursesw.so.6) into the Debian
    # multiarch dir /usr/lib/x86_64-linux-gnu (the cp -a brings the
    # x86_64-linux-gnu/ subdir).  ld-linux resolves them by soname for nano/less;
    # libc.so.6 already staged by the glibcdyn fixture above.
    COMMAND bash -c "test -d '${SOTFS_TUI_FIXTURE_DIR}/usr/lib' && cp -a '${SOTFS_TUI_FIXTURE_DIR}/usr/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[tui] lib fixture absent'"
    # Install-arc P0.1 · the dpkg toolchain's NEW lib closure (libmd/libz/liblzma/
    # libzstd/libbz2/liblz4/libxxhash) into the Debian multiarch dir
    # /usr/lib/x86_64-linux-gnu (the cp -a brings the x86_64-linux-gnu/ subdir).
    # ld-linux resolves them by soname for dpkg/dpkg-deb/tar/xz/zstd; libc.so.6 +
    # libselinux/libacl/libpcre2 already staged by the glibcdyn/tui fixtures above.
    COMMAND bash -c "test -d '${SOTFS_DPKG_FIXTURE_DIR}/usr/lib' && cp -a '${SOTFS_DPKG_FIXTURE_DIR}/usr/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[dpkg] lib fixture absent'"
    # ── LAS BIBLIOTECAS DE LAS PERSONAS VAN ULTIMAS ─────────────────────────
    #
    # Hay SIETE `libcrypto.so.3` en el arbol (curl, apt, gnu, hello-ssl, …) y
    # todas se copian al mismo sysroot: la ultima gana.  Esta copia estaba
    # ANTES que las otras, asi que el libcrypto que el importador trajo de
    # Fedora —con manifiesto, version y sha256— quedaba pisado por uno viejo
    # sin procedencia.  El sintoma fue concreto:
    #
    #   rpm: symbol lookup error: librpm_sequoia.so.1:
    #        undefined symbol: EVP_idea_cfb64, version OPENSSL_3.0.0
    #
    # (Debian compila OpenSSL sin IDEA; Fedora con.)  Lo que el importador
    # puso, con procedencia, tiene que ganarle a un fixture anonimo — si no, la
    # trazabilidad dice una cosa y la caja corre otra.
    COMMAND bash -c "test -d '${SOTFS_GLIBCDYN_DIR}/lib' && cp -a '${SOTFS_GLIBCDYN_DIR}/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[glibcdyn] lib fixture absent'"
    # LOS DIRECTORIOS POR PERSONA · `lib/<os_id>/` lleva las bibliotecas que
    # CHOCAN entre distros (dos OpenSSL con simbolos distintos, p.ej.).  El
    # `cp -a` de arriba ya los arrastra porque son subdirectorios de lib/; esta
    # linea existe para dejar dicho que son parte del contrato, y para que
    # `lucas_persona_rewrite` tenga donde mirar: /usr/lib/<os_id>/…
    # apt arc P0 · the apt toolchain's glibc lib closure into the GLIBC MULTIARCH
    # subdir /usr/lib/x86_64-linux-gnu — NOT the flat /usr/lib root.  This is the key
    # coexistence seam: glibc ld-linux's default search includes .../x86_64-linux-gnu
    # (where the dpkg fixture already stages glibc libz/liblzma/libzstd/libbz2/…),
    # while MUSL guests (curl/gnu/git) resolve the SAME sonames from the FLAT /lib
    # (their musl copies, NEEDing libc.musl-x86_64.so.1).  Two dirs, one soname each →
    # no collision.  Staging apt's copies FLAT broke the musl demos ("Error relocating
    # /lib/libz.so.1: __snprintf_chk: symbol not found" — glibc _FORTIFY symbols absent
    # in musl).  So: apt's own .so's (libapt-pkg/libapt-private/libstdc++/libgcrypt/
    # libgpg-error/libseccomp/libsystemd/libudev) AND the three glibc closure libs the
    # dpkg fixture does NOT stage (libcrypto/libssl/libgcc_s) all land in the multiarch
    # subdir.  The rest (libz/libbz2/liblzma/liblz4/libzstd/libxxhash/libm/libc) are
    # already there as glibc via the dpkg fixture, so we don't re-copy them.
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_LIB}/x86_64-linux-gnu"
    # `libcrypto`, `libssl`, `libsystemd` y `libgcc_s` SALEN de esta lista · los
    # pone el importador de personas, con procedencia, y esta copia corre
    # DESPUES y los pisaba.  El libcrypto de apt es una build de Debian sin
    # IDEA; el `librpm_sequoia` de Fedora pide `EVP_idea_cfb64` y moria con
    # «undefined symbol».  Siete copias de libcrypto.so.3 conviven en el arbol
    # y la ultima en copiarse gana: la que tiene manifiesto tiene que ser esa.
    COMMAND bash -c "for so in libapt-pkg.so.7.0 libapt-private.so.0.0 libstdc++.so.6 libgcrypt.so.20 libgpg-error.so.0 libseccomp.so.2 libudev.so.1; do test -f '${SOTFS_APT_DIR}/lib/'\$so && cp -a '${SOTFS_APT_DIR}/lib/'\$so '${SOTFS_SYSROOT_LIB}/x86_64-linux-gnu/'\$so; done || echo '[apt] lib fixture absent'"
    # apt arc P0 · the transport methods → /usr/lib/apt/methods/{http,gpgv,store,copy}
    # (apt-get execs them as <libexec>/apt/methods/<scheme>).
    COMMAND bash -c "test -d '${SOTFS_APT_DIR}/methods' && mkdir -p '${SOTFS_SYSROOT_LIB}/apt/methods' && cp -a '${SOTFS_APT_DIR}/methods/.' '${SOTFS_SYSROOT_LIB}/apt/methods/' || echo '[apt] methods fixture absent'"
    # Wine M1 SPIKE · the /usr/lib/wine .so + PE-dll closure (winewayland/ntdll.so/
    # the x86_64-unix set + the x86_64-windows PE dlls) + the test PE at
    # /usr/lib/wine/hello.exe.  Guarded: a no-op if build/wine-sysroot is absent.
    COMMAND bash -c "test -d '${SOTFS_WINE_STAGE}/lib' && cp -a '${SOTFS_WINE_STAGE}/lib/.' '${SOTFS_SYSROOT_LIB}/' || echo '[wine] subset absent · run tools/wine-stage.sh'"
    # Stage the test PE in the x86_64-windows ARCH dir (next to the builtin PE dlls).
    # The launcher loads hello.exe as the main exe, so its app-dir becomes the FIRST
    # entry of wine's default DLL search path; placing it beside kernel32.dll lets the
    # launcher resolve builtin imports (kernel32/kernelbase/…) by that first probe —
    # without WINEBOOTSTRAPMODE (the arch-subdir append is bootstrap-gated in wine).
    COMMAND bash -c "test -f '${SOTFS_WINE_HELLO}' && test -d '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows' && cp '${SOTFS_WINE_HELLO}' '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows/hello.exe' || true"
    # Wine M2 · the real-CRT printf/malloc PE beside hello.exe (no-op if not staged).
    COMMAND bash -c "test -f '${SOTFS_WINE_HELLO_CRT}' && test -d '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows' && cp '${SOTFS_WINE_HELLO_CRT}' '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows/hello_crt.exe' || true"
    # Wine GUI · the Win32 GUI PE beside hello.exe (no-op if not staged).
    COMMAND bash -c "test -f '${SOTFS_WINE_HELLO_GUI}' && test -d '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows' && cp '${SOTFS_WINE_HELLO_GUI}' '${SOTFS_SYSROOT_LIB}/wine/x86_64-windows/hello_gui.exe' || true"
    # Wine M1 · stage /usr/bin with the wine loader + preloader.  realpath() needs
    # /usr/bin to be a REAL directory: the loader at /usr/bin/wine → its dll dir
    # /usr/bin/../lib/wine = /usr/lib/wine resolves; the preloader open()s the
    # loader at /usr/bin/wine.  (The binstore copies are for orch's initial spawn.)
    COMMAND ${CMAKE_COMMAND} -E rm -rf "${SOTFS_SYSROOT_BIN}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_BIN}"
    COMMAND bash -c "test -f '${SOTFS_WINE_LOADER}' && cp '${SOTFS_WINE_LOADER}' '${SOTFS_SYSROOT_BIN}/wine' || true"
    COMMAND bash -c "test -f '${SOTFS_WINE_PRELOADER}' && cp '${SOTFS_WINE_PRELOADER}' '${SOTFS_SYSROOT_BIN}/wine-preloader' || true"
    # Compat-host · git also at a real /usr/bin/git (execve resolution + realpath);
    # the binstore copy above is for orch's initial spawn.
    COMMAND bash -c "test -f '${SOTFS_GIT_BIN}' && cp '${SOTFS_GIT_BIN}' '${SOTFS_SYSROOT_BIN}/git' || true"
    # Install-arc P0.1 · the dpkg toolchain ALSO at real /usr/bin/<name> (dpkg
    # realpath()s + PATH-resolves its helpers dpkg-deb/dpkg-split/tar/xz/zstd
    # internally; the binstore copies are for orch's initial spawn + basename execve).
    COMMAND bash -c "for b in dpkg dpkg-deb dpkg-split tar xz gzip zstd; do test -f '${SOTFS_DPKG_BIN_DIR}/'\$b && cp '${SOTFS_DPKG_BIN_DIR}/'\$b '${SOTFS_SYSROOT_BIN}/'\$b; done || true"
    # apt arc P0 · the real GnuPG gpgv at /usr/bin/gpgv (the gpgv method execs it to
    # verify Release signatures).  The apt frontends also land in the binstore above
    # for orch spawn; gpgv is sysroot-only (apt-get PATH-resolves it internally).
    COMMAND bash -c "test -f '${SOTFS_APT_DIR}/bin/gpgv' && cp '${SOTFS_APT_DIR}/bin/gpgv' '${SOTFS_SYSROOT_BIN}/gpgv' || true"
    # Merge both fixtures' /usr/share trees (SDL X11/xkb + GTK glib schemas/fonts/
    # fontconfig) into one staging dir — the packer bakes a single share dir.
    COMMAND ${CMAKE_COMMAND} -E rm -rf "${SOTFS_SYSROOT_SHARE}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_SHARE}"
    COMMAND bash -c "cp -a '${SOTFS_SDL_FIXTURE_DIR}/share/.' '${SOTFS_SYSROOT_SHARE}/'"
    COMMAND bash -c "cp -a '${SOTFS_GTK_FIXTURE_DIR}/share/.' '${SOTFS_SYSROOT_SHARE}/'"
    # TUI · the xterm terminfo entries → /usr/share/terminfo/x (ncurses/tinfo
    # reads /usr/share/terminfo/x/xterm at startup; guests get TERM=xterm).
    # Guarded: a no-op if the fixture is absent.
    COMMAND bash -c "test -d '${SOTFS_TUI_FIXTURE_DIR}/usr/share' && cp -a '${SOTFS_TUI_FIXTURE_DIR}/usr/share/.' '${SOTFS_SYSROOT_SHARE}/' || echo '[tui] share fixture absent'"
    # apt arc P0 · the Debian archive keyring → /usr/share/keyrings/debian-archive-keyring.pgp
    # (gpgv verifies Release sigs against it).  NOTE the .pgp suffix (trixie renamed
    # it from .gpg).  Guarded: a no-op if the fixture is absent.
    COMMAND bash -c "test -f '${SOTFS_APT_DIR}/keyrings/debian-archive-keyring.pgp' && mkdir -p '${SOTFS_SYSROOT_SHARE}/keyrings' && cp '${SOTFS_APT_DIR}/keyrings/debian-archive-keyring.pgp' '${SOTFS_SYSROOT_SHARE}/keyrings/debian-archive-keyring.pgp' || echo '[apt] keyring fixture absent'"
    # apt arc P0 · the dpkg arch tables → /usr/share/dpkg/{cputable,tupletable}.
    # libapt-pkg's APT::Configuration::getArchitectures() reads these to derive the
    # multiarch set; without them apt-get -h dies "E: Error reading the CPU table".
    # Guarded: a no-op if the fixture is absent.
    COMMAND bash -c "test -d '${SOTFS_APT_DIR}/share/dpkg' && mkdir -p '${SOTFS_SYSROOT_SHARE}/dpkg' && cp -a '${SOTFS_APT_DIR}/share/dpkg/.' '${SOTFS_SYSROOT_SHARE}/dpkg/' || echo '[apt] dpkg arch-table fixture absent'"
    # Wine M1 · /usr/share/wine/nls (locale.nls, l_intl.nls, codepage tables) —
    # ntdll reads these at init.  Guarded: a no-op if build/wine-sysroot/share is
    # absent (tools/wine-stage.sh not run).
    COMMAND bash -c "test -d '${SOTFS_WINE_STAGE}/share' && cp -a '${SOTFS_WINE_STAGE}/share/.' '${SOTFS_SYSROOT_SHARE}/' || echo '[wine] share subset absent'"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${SOTFS_SYSROOT_TCC}"
    COMMAND ${CMAKE_COMMAND} -E copy "${SOTFS_RUNMAIN_O}" "${SOTFS_LIBTCC1}" "${SOTFS_SYSROOT_TCC}/"
    COMMAND bash "${SOTFS_SYSROOT_PACKER}" "${SOTFS_IMG_PATH}"
            "${SOTFS_SYSROOT_INCLUDE}"
            "${SOTFS_SYSROOT_LIB}"
            "${SOTFS_SYSROOT_SHARE}"
            "${SOTFS_SYSROOT_BIN}"
            "${SOTFS_SYSROOT_TCC}"
    # Record the scenario packaged into this disk; later builds may select another.
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE_DIR:sotOs-shell>/demo-config.json"
            "${CMAKE_BINARY_DIR}/images/DEMO.json"
    BYPRODUCTS "${SOTFS_IMG_PATH}" "${CMAKE_BINARY_DIR}/images/DEMO.json"
    # Sin numeros · los tenia escritos a mano y quedaron en 592/320/332 cuando
    # el layout ya iba por 628/356/368.  Un mensaje de VERIFICACION que informa
    # el tamaño equivocado es peor que no informarlo: se lee como confirmacion.
    # Los numeros de verdad los imprime el propio empaquetador, que los saca de
    # include/sotfs/layout.h.
    COMMENT "Verifying sotfs.img · layout segun include/sotfs/layout.h"
    VERBATIM
)
# The sysroot's musl is the vendored standard x86_64 build (src/test/musl-x86_64),
# NOT the OS musllibc output — so the sysroot no longer depends on muslc_gen.
# muslc_gen still builds the OS libc that the OS binaries link; keeping the
# (harmless) ordering edge avoids racing the shared images/ dir at build time.
add_dependencies(sotfs-img muslc_gen)
# The PROT_NONE fixture is BUILT (freestanding · host cc), not checked in, so the
# image target must wait for it: the binstore packer reads the .bin by path and
# would otherwise pack whatever happened to be there — or nothing at all on a
# clean tree, which the fixture's own "not found in binstore" abort would report
# honestly but only after a full boot.
add_dependencies(sotfs-img protnone-fixture)
