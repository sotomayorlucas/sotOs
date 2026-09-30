# El modulo de hechos · sin dependencias de ninguna capa que los proyecte.
add_library(sotos-persona STATIC persona.c invariants.c catalog.c sentinel.c)
target_include_directories(sotos-persona PUBLIC ${CMAKE_SOURCE_DIR})
target_link_libraries(sotos-persona sotapi muslc)
set_source_files_properties(persona.c invariants.c catalog.c sentinel.c
    PROPERTIES COMPILE_FLAGS "-Os")
