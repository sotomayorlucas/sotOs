add_library(sotos-string STATIC string.c)
target_include_directories(sotos-string PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(sotos-string sel4 muslc)   # muslc brings in musl stddef.h under -nostdinc
