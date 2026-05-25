add_library(sotos-sotguard STATIC
    event_bus.c
)
target_include_directories(sotos-sotguard PUBLIC
    ${CMAKE_SOURCE_DIR}/include
)
# Under -nostdinc the muslc target supplies <stdint.h>/<stddef.h>; sel4
# carries the platform autoconf headers musllibc transitively pulls in.
# sotos-sotguard is not yet linked into orch/lucas in this batch · only
# building the .a, so no consumers depend on these libs yet.
target_link_libraries(sotos-sotguard sel4 muslc)
