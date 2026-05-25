# sotOs * sotGuard * policy engine + (forthcoming) event bus.
#
# G2 ships the policy engine only; event_bus.c is provided by sibling
# unit G1 and is referenced as a placeholder source so that the
# combined static library presents a single, stable target name to
# downstream consumers.  Until G1 merges, the event_bus.c stub below
# resolves to a sentinel placeholder source so the .a builds cleanly.
#
# Per the G2 spec:
#   - This library is intentionally NOT linked into any executable yet.
#   - sotos-sotguard exposes the public headers under include/sotguard/.
#   - No malloc, no kernel calls, snake_case throughout.
set(SOTGUARD_SOURCES policy_engine.c)

# If G1 has landed event_bus.c, include it.  Otherwise the engine
# compiles standalone; the extern decls in <sotguard/event.h> resolve
# at link-time only when an executable links this library.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/event_bus.c")
    list(APPEND SOTGUARD_SOURCES event_bus.c)
endif()

add_library(sotos-sotguard STATIC ${SOTGUARD_SOURCES})

target_include_directories(sotos-sotguard PUBLIC
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotos-sotguard
    sel4
    muslc)

# Mirror the size discipline used by sotos-sotfs: keep this .a small
# so future links into orch do not bloat the CPIO image.
set_source_files_properties(${SOTGUARD_SOURCES}
    PROPERTIES COMPILE_FLAGS "-Os")
