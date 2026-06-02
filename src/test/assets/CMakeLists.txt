# L14a · baked Honey Screenshot asset (GNOME+Files, BGRA 256x192).
# Pre-built raw RGBA (see gen-honey.py; not compiled by CMake).
set(HONEY_GNOME_RGBA "${CMAKE_CURRENT_SOURCE_DIR}/honey-gnome.rgba"
    CACHE FILEPATH "Pre-built L14a honey-screenshot asset" FORCE)
if(NOT EXISTS "${HONEY_GNOME_RGBA}")
    message(WARNING "L14a: ${HONEY_GNOME_RGBA} missing; run 'python3 gen-honey.py'")
endif()
