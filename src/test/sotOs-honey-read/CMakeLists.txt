# sotOs-honey-read guest fixture (sottrace-v1 · T11).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(HONEY_READ_BIN "${CMAKE_CURRENT_SOURCE_DIR}/honey_read.bin"
    CACHE FILEPATH "Pre-built sotOs-honey-read guest binary" FORCE)
if(NOT EXISTS "${HONEY_READ_BIN}")
    message(WARNING "sotOs-honey-read: ${HONEY_READ_BIN} missing; run 'make -f Makefile.fixture'")
endif()
