# sotOs-wl-evil guest fixture (L14a-D1).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(WL_EVIL_BIN "${CMAKE_CURRENT_SOURCE_DIR}/wl_evil.bin"
    CACHE FILEPATH "Pre-built sotOs-wl-evil guest binary" FORCE)
if(NOT EXISTS "${WL_EVIL_BIN}")
    message(WARNING "sotOs-wl-evil: ${WL_EVIL_BIN} missing; run 'make -f Makefile.fixture'")
endif()
