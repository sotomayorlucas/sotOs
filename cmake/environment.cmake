# The compile and link environment of every sotOs program: freestanding (musl's headers, no host ones), static, no PIC, wrapped in the
# runtime's crt objects (sotkernel/rt).

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m64 -mtune=generic")
set(CMAKE_ASM_FLAGS "${CMAKE_ASM_FLAGS} -m64 -mtune=generic")

add_compile_options(
    $<$<COMPILE_LANGUAGE:C>:-nostdinc>
    $<$<COMPILE_LANGUAGE:ASM>:-nostdinc>
    -fno-pic
    -fno-pie
    -fno-stack-protector
    -fno-asynchronous-unwind-tables
    -ftls-model=local-exec
    -mtls-direct-seg-refs)
add_compile_definitions(SOTK=1)
include_directories(${CMAKE_SOURCE_DIR}/sotkernel/include)

set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-m,elf_x86_64 -static -nostdlib -z max-page-size=0x1000")

# libgcc and the compiler's own crt objects
function(sot_gcc_file var file)
    separate_arguments(c_arguments UNIX_COMMAND "${CMAKE_C_FLAGS}")
    execute_process(COMMAND ${CMAKE_C_COMPILER} ${c_arguments} -print-file-name=${file}
        OUTPUT_VARIABLE out ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    set(${var} "${out}" PARENT_SCOPE)
endfunction()
sot_gcc_file(SOT_CRTBEGIN crtbegin.o)
sot_gcc_file(SOT_CRTEND crtend.o)
sot_gcc_file(SOT_LIBGCC_EH libgcc_eh.a)
if("${SOT_CRTBEGIN}" STREQUAL "crtbegin.o" OR "${SOT_CRTEND}" STREQUAL "crtend.o")
    set(SOT_CRTBEGIN "")
    set(SOT_CRTEND "")
endif()
set(SOT_LIBGCC "-lgcc")
if(NOT "${SOT_LIBGCC_EH}" STREQUAL "libgcc_eh.a")
    set(SOT_LIBGCC "${SOT_LIBGCC} -lgcc_eh")
endif()

# a program: crt0 crti crtbegin <objects> (libs, libgcc) crtend crtn; the libraries are grouped because libgcc needs the C library and
# the C library needs libgcc
set(sot_link_string "<LINK_FLAGS> ${CMAKE_BINARY_DIR}/lib/crt0.o ${CMAKE_BINARY_DIR}/lib/crti.o ${SOT_CRTBEGIN} <OBJECTS> -Wl,--start-group ${SOT_LIBGCC} <LINK_LIBRARIES> -Wl,--end-group ${SOT_CRTEND} ${CMAKE_BINARY_DIR}/lib/crtn.o -o <TARGET>")
set(CMAKE_C_LINK_EXECUTABLE "<CMAKE_C_COMPILER> <FLAGS> <CMAKE_C_LINK_FLAGS> ${sot_link_string}")
set(CMAKE_ASM_LINK_EXECUTABLE "<CMAKE_ASM_COMPILER> <FLAGS> <CMAKE_ASM_LINK_FLAGS> ${sot_link_string}")
