# Detector de huellas de sandbox · el binario esta precompilado y commiteado,
# igual que antidbg_probe: CMake no lo compila, solo expone su ruta para el
# bundling CPIO de orch (src/orch/CMakeLists.txt).
#
# Se reconstruye con `make -f Makefile.fixture` en este directorio.  Antes de
# commitear un cambio, CORRERLO CONTRA EL HOST LINUX: tiene que dar cero tells.
# Un host que da tells significa que la comprobacion esta mal, no el host —
# asi se encontraron los tres bugs de la primera version.
set(LUCAS_SANDBOX_TELLS_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/sandbox_tells.bin"
    CACHE FILEPATH "Path to the pre-built sandbox-tells detector fixture"
    FORCE)

if(NOT EXISTS "${LUCAS_SANDBOX_TELLS_BIN}")
    message(WARNING "sandbox_tells: ${LUCAS_SANDBOX_TELLS_BIN} not found · run make -f Makefile.fixture")
endif()
