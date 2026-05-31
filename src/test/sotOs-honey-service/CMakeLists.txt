# sotOs-honey-service guest fixture (sottrace-v1 · T10).
# Pre-built .bin (see Makefile.fixture; not compiled by CMake).
set(HONEY_SERVICE_BIN "${CMAKE_CURRENT_SOURCE_DIR}/honey_service.bin"
    CACHE FILEPATH "Pre-built sotOs-honey-service guest binary" FORCE)
if(NOT EXISTS "${HONEY_SERVICE_BIN}")
    message(WARNING "sotOs-honey-service: ${HONEY_SERVICE_BIN} missing; run 'make -f Makefile.fixture'")
endif()
