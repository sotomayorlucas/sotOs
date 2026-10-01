# sotrt · the runtime every sotOs program starts on: crt objects, process start, thread-local storage, the C library's system-call layer.
cmake_minimum_required(VERSION 3.16.0)
project(sotrt C ASM)

set(SotRtStaticTLS 16384 CACHE STRING "Size of the static TLS area of a program's first thread")
set(SotRtMorecoreBytes 1048576 CACHE STRING "Size of a program's static heap (brk and anonymous mmap come from it)")
mark_as_advanced(SotRtStaticTLS SotRtMorecoreBytes)

# crt0.o / crti.o / crtn.o: the link rule (musllibc_set_environment_flags) wraps every program in them
add_library(sotrt_crt_obj OBJECT src/crt0.S src/crti.S src/crtn.S)
add_custom_command(
    OUTPUT "${CMAKE_BINARY_DIR}/lib/crt0.o" "${CMAKE_BINARY_DIR}/lib/crti.o" "${CMAKE_BINARY_DIR}/lib/crtn.o"
    DEPENDS sotrt_crt_obj
    COMMAND ${CMAKE_COMMAND} -E env cp "$<TARGET_OBJECTS:sotrt_crt_obj>" ${CMAKE_BINARY_DIR}/lib/
    COMMAND ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crt0.S${CMAKE_C_OUTPUT_EXTENSION} ${CMAKE_BINARY_DIR}/lib/crt0.o
    COMMAND ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crti.S${CMAKE_C_OUTPUT_EXTENSION} ${CMAKE_BINARY_DIR}/lib/crti.o
    COMMAND ${CMAKE_COMMAND} -E env mv ${CMAKE_BINARY_DIR}/lib/crtn.S${CMAKE_C_OUTPUT_EXTENSION} ${CMAKE_BINARY_DIR}/lib/crtn.o
    COMMAND_EXPAND_LISTS
)
add_custom_target(sotrt_crt DEPENDS "${CMAKE_BINARY_DIR}/lib/crt0.o" "${CMAKE_BINARY_DIR}/lib/crti.o" "${CMAKE_BINARY_DIR}/lib/crtn.o")

# the process start and thread-local storage
add_library(sotrt STATIC src/start.c)
add_dependencies(sotrt sotrt_crt)
target_include_directories(sotrt PUBLIC include ${CMAKE_SOURCE_DIR}/sotkernel/include)
target_compile_definitions(sotrt PRIVATE SOTRT_STATIC_TLS=${SotRtStaticTLS} _XOPEN_SOURCE=700)
target_link_libraries(sotrt PUBLIC muslc sotapi sot_autoconf)

# the C library's system-call layer (a program that does not use the C library does not link it)
add_library(sotsys STATIC src/sys.c)
target_include_directories(sotsys PUBLIC include ${CMAKE_SOURCE_DIR}/sotkernel/include)
target_compile_definitions(sotsys PRIVATE SOTRT_MORECORE_BYTES=${SotRtMorecoreBytes} _XOPEN_SOURCE=700)
# its constructors only run if its object is linked: nothing else names it
target_link_options(sotsys BEFORE INTERFACE "-Wl,-usot_vsyscall")
target_link_libraries(sotsys PUBLIC muslc sotrt)
