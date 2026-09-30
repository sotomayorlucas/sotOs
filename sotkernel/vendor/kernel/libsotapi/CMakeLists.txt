#
# Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

cmake_minimum_required(VERSION 3.16.0)

project(libsotapi C)

set(configure_string "")

config_choice(
    LibSotFunctionAttributes
    LIB_SOT_FUNCTION_ATTRIBUTE
    "Function attributes \
    default->Verification friendly default configuration. syscalls will be inlined, \
        but generated functions will not. \
    inline->When set to true will mark generated functions as 'inline', allowing \
        them to be inlined by the callee user code. This may be undesirable \
        for verification, so setting to 'n' will forcibly prevent the function \
        from being inlined. \
    public->When set to true will make all user facing functions available as \
        public symbols, which can be convenient for some language bindings."
    "inline;LibSotFunctionAttributeInline;LIB_SOT_INLINE_INVOCATIONS"
    "default;LibSotFunctionAttributeDefault;LIB_SOT_DEFAULT_FUNCTION_ATTRIBUTES"
    "public;LibSotFunctionAttributePublic;LIB_SOT_PUBLIC_SYMBOLS"
)

config_option(
    LibSotStubsUseIPCBufferOnly
    LIB_SOT_STUBS_USE_IPC_BUFFER_ONLY
    "use only IPC buffer for syscalls. When generating syscall wrappers, only use the \
    IPC buffer for marshalling and unmarshalling arguments. Without this option set, \
    arguments will be passed in registers where possible for better performance."
    DEFAULT OFF
)

config_string(
    LibSotPrintInvocationErrors LIB_SOT_PRINT_INVOCATION_ERRORS
    "Generated stubs on error will print the message contained in the IPC buffer"
    DEFAULT 1
    DEPENDS "KernelInvocationReportErrorIPC" DEFAULT_DISABLED 0
    UNQUOTE
)

config_option(
    LibSotUseThreadLocals
    LIB_SOT_USE_THREAD_LOCALS
    "mark the __sot_ipc_buffer variable as thread local using '__thread'. \
     This requires thread local storage support and is useful if multiple \
     threads share the same virtual address space."
    DEFAULT ON
)

if(LibSotStubsUseIPCBufferOnly)
    set(buffer "--buffer")
endif()

RequireFile(SYSCALL_STUB_GEN_PATH syscall_stub_gen.py PATHS tools)

add_config_library(sotapi "${configure_string}")

# Currently we use autoconf.h, so generate one of those
generate_autoconf(sot_autoconf "kernel;sotapi")

gen_invocation_header(
    OUTPUT include/sotapi/invocation.h
    XML include/interfaces/object-api.xml
    LIBSOT
)

gen_invocation_header(
    OUTPUT sot_arch_include/${KernelSotArch}/sotapi/sot_arch/invocation.h
    XML "${CMAKE_CURRENT_SOURCE_DIR}/sot_arch_include/${KernelSotArch}/interfaces/object-api-sotapi-arch.xml"
    LIBSOT SOTARCH
)

gen_invocation_header(
    OUTPUT arch_include/${KernelArch}/sotapi/arch/invocation.h
    XML "${CMAKE_CURRENT_SOURCE_DIR}/arch_include/${KernelArch}/interfaces/object-api-arch.xml"
    LIBSOT ARCH
)

set(source_header_dirs
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/arch_include/${KernelArch}"
    "${CMAKE_CURRENT_SOURCE_DIR}/sot_arch_include/${KernelSotArch}"
    "${CMAKE_CURRENT_SOURCE_DIR}/sot_plat_include/${KernelPlatform}"
    "${CMAKE_CURRENT_SOURCE_DIR}/mode_include/${KernelWordSize}"
)
include_directories("${source_header_dirs}")

# Add the include directory of autoconf.h to the cflags for the bitfield generation
include_directories("$<TARGET_PROPERTY:sot_autoconf,INTERFACE_INCLUDE_DIRECTORIES>")

function(genbf target_prefix pbf_location bf_location header_output)
    get_generated_files(gen_list sot_autoconf_Gen)
    cppfile(
        "${pbf_location}" ${target_prefix}_pbf "${bf_location}"
        EXTRA_FLAGS -P
        EXTRA_DEPS sot_autoconf_Gen ${gen_list}
    )
    GenHBFTarget(
        "libsotapi"
        ${target_prefix}_h
        "${header_output}"
        "${pbf_location}"
        ${target_prefix}_pbf
        ""
        ""
        "${bf_location}"
    )
endfunction(genbf)

genbf("libsot_shared_types_gen" "${CMAKE_CURRENT_BINARY_DIR}/include/sotapi/shared_types.pbf"
      "${CMAKE_CURRENT_SOURCE_DIR}/mode_include/${KernelWordSize}/sotapi/shared_types.bf"
      "${CMAKE_CURRENT_BINARY_DIR}/include/sotapi/shared_types_gen.h"
)

genbf(
    "libsot_sot_arch_types_gen"
    "${CMAKE_CURRENT_BINARY_DIR}/sot_arch_include/${KernelSotArch}/sotapi/sot_arch/types.pbf"
    "${CMAKE_CURRENT_SOURCE_DIR}/sot_arch_include/${KernelSotArch}/sotapi/sot_arch/types.bf"
    "${CMAKE_CURRENT_BINARY_DIR}/sot_arch_include/${KernelSotArch}/sotapi/sot_arch/types_gen.h"
)

if(KernelIsMCS)
    set(mcs --mcs)
endif()
if(KernelX86_64VTX64BitGuests)
    set(64bitguests --x86-vtx-64-bit-guests)
endif()
add_custom_command(
    OUTPUT include/sotapi/syscall.h
    COMMAND rm -f include/sotapi/syscall.h
    COMMAND "${XMLLINT_PATH}" --noout --schema "${CMAKE_CURRENT_SOURCE_DIR}/include/api/syscall.xsd"
            "${CMAKE_CURRENT_SOURCE_DIR}/include/api/syscall.xml"
    COMMAND
        ${PYTHON3} "${SYSCALL_ID_GEN_PATH}" --xml
        "${CMAKE_CURRENT_SOURCE_DIR}/include/api/syscall.xml" --libsot_header
        include/sotapi/syscall.h ${mcs}
    DEPENDS "${SYSCALL_ID_GEN_PATH}" "${CMAKE_CURRENT_SOURCE_DIR}/include/api/syscall.xsd"
            "${CMAKE_CURRENT_SOURCE_DIR}/include/api/syscall.xml"
    COMMENT "Generate syscall.h"
    VERBATIM
)

set(interface_xmls
    "${CMAKE_CURRENT_SOURCE_DIR}/sot_arch_include/${KernelSotArch}/interfaces/object-api-sotapi-arch.xml"
    "${CMAKE_CURRENT_SOURCE_DIR}/arch_include/${KernelArch}/interfaces/object-api-arch.xml"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/interfaces/object-api.xml"
)

add_custom_command(
    OUTPUT include/interfaces/sot_client.h
    COMMAND rm -f include/interfaces/sot_client.h
    COMMAND "${PYTHON3}" "${SYSCALL_STUB_GEN_PATH}" ${buffer} ${64bitguests} ${mcs} -a
            "${KernelSotArch}" -o include/interfaces/sot_client.h ${interface_xmls}
    DEPENDS "${SYSCALL_STUB_GEN_PATH}" ${interface_xmls}
    COMMENT "Generate sot_client.h"
    VERBATIM
)

add_custom_target(
    sot_generated
    DEPENDS include/interfaces/sot_client.h
            include/sotapi/syscall.h
            include/sotapi/invocation.h
            arch_include/${KernelArch}/sotapi/arch/invocation.h
            include/sotapi/shared_types_gen.h
            sot_arch_include/${KernelSotArch}/sotapi/sot_arch/invocation.h
            sot_arch_include/${KernelSotArch}/sotapi/sot_arch/types_gen.h
)

add_library(sotapi src/sot_bootinfo.c)
target_link_libraries(sotapi PRIVATE kernel_Config sotapi_Config sot_autoconf)
target_include_directories(
    sotapi
    PUBLIC ${source_header_dirs} "${CMAKE_CURRENT_BINARY_DIR}/include"
           "${CMAKE_CURRENT_BINARY_DIR}/arch_include/${KernelArch}"
           "${CMAKE_CURRENT_BINARY_DIR}/sot_arch_include/${KernelSotArch}"
)
add_dependencies(sotapi sot_generated)
