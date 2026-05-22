add_library(sotos-sotfs STATIC graph.c rewrite.c io.c selftest.c)
target_include_directories(sotos-sotfs PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(sotos-sotfs sel4 muslc sotos-string)
# Use -Os ONLY on these NEW files · keeps the .a small if/when Phase 2
# links us into LUCAS or a test binary.  Does NOT affect any existing code.
set_source_files_properties(graph.c rewrite.c io.c selftest.c
    PROPERTIES COMPILE_FLAGS "-Os")
