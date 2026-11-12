# The C library: musl, built from external/musllibc with sotOs's system-call hook (sotkernel/rt/musl/syscall_arch.h routes every system
# call through __sysinfo, which sotrt points at its own layer) and without the assembly __set_thread_area (the generic C one goes through
# that same hook). Produces the `muslc` target: musl's headers and libc.a.
set(MUSL_SRC "${CMAKE_SOURCE_DIR}/external/musllibc")
set(MUSL_BUILD "${CMAKE_BINARY_DIR}/projects/musllibc/build-temp")
set(MUSL_STAGE "${MUSL_BUILD}/stage")

include(ProcessorCount)
ProcessorCount(N)
math(EXPR MUSL_JOBS "${N} + 2")

# the flags musl is compiled with: the program flags
set(MUSL_CFLAGS "-nostdinc -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -ftls-model=local-exec -mtls-direct-seg-refs -I${CMAKE_SOURCE_DIR}/sotkernel/include -m64 -mtune=generic")
set(MUSL_VARS "CC=${CMAKE_C_COMPILER}" "CFLAGS=${MUSL_CFLAGS}" "CROSS_COMPILE=")

file(GLOB_RECURSE MUSL_DEPS CONFIGURE_DEPENDS ${MUSL_SRC}/src/*.c ${MUSL_SRC}/src/*.h ${MUSL_SRC}/include/*.h ${MUSL_SRC}/arch/*.h)
add_custom_command(
    OUTPUT ${MUSL_STAGE}/lib/libc.a
    COMMAND rm -rf ${MUSL_BUILD}
    COMMAND mkdir -p ${MUSL_BUILD}
    COMMAND cd ${MUSL_BUILD} && cp -a ${MUSL_SRC} src && rm -rf src/.git
    COMMAND cd ${MUSL_BUILD} && rm -f src/src/thread/i386/__set_thread_area.s src/src/thread/x86_64/__set_thread_area.s
    COMMAND cd ${MUSL_BUILD} && cp ${CMAKE_SOURCE_DIR}/sotkernel/rt/musl/syscall_arch.h src/arch/x86_64/syscall_arch.h
    COMMAND cd ${MUSL_BUILD} && src/configure --srcdir=src/ --prefix=${MUSL_STAGE}
            --syslibdir=${MUSL_STAGE}/lib --target=x86_64 --with-malloc=oldmalloc --disable-shared ${MUSL_VARS}
    COMMAND cd ${MUSL_BUILD} && make -s -j${MUSL_JOBS} ${MUSL_VARS}
    COMMAND cd ${MUSL_BUILD} && make -s -j${MUSL_JOBS} install-libs install-headers ${MUSL_VARS}
    COMMAND mkdir -p ${MUSL_STAGE}/include-internal
    COMMAND sh -c "cp ${MUSL_SRC}/arch/generic/*.h ${MUSL_STAGE}/include-internal 2>/dev/null; cp ${MUSL_SRC}/arch/x86_64/*.h ${MUSL_STAGE}/include-internal"
    DEPENDS ${MUSL_DEPS} ${CMAKE_SOURCE_DIR}/sotkernel/rt/musl/syscall_arch.h
    VERBATIM
    COMMENT "Building musl")
add_custom_target(muslc_gen DEPENDS ${MUSL_STAGE}/lib/libc.a)
add_library(muslc_imported STATIC IMPORTED GLOBAL)
add_dependencies(muslc_imported muslc_gen)
set_property(TARGET muslc_imported PROPERTY IMPORTED_LOCATION "${MUSL_STAGE}/lib/libc.a")
add_library(muslc INTERFACE)
add_dependencies(muslc muslc_imported)
set_property(TARGET muslc PROPERTY INTERFACE_LINK_LIBRARIES muslc_imported)
target_include_directories(muslc SYSTEM INTERFACE "${MUSL_STAGE}/include")
add_library(muslcinternal INTERFACE)
target_include_directories(muslcinternal INTERFACE "${MUSL_STAGE}/include-internal")
