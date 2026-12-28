# Sonda del experimento 2 del ADR 0013 · el binario viene construido (Makefile.fixture);
# aca solo se publica su ruta para el CPIO de orch, como privop_probe.
set(LUCAS_TIER_REREAD_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/tier_reread.bin"
    CACHE FILEPATH "Path to the pre-built tier_reread coherence fixture"
    FORCE)
