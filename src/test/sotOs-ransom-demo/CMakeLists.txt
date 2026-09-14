# sotFS-θ · fixture de ransomware destructivo · el binario viene pre-armado y
# commiteado (mismo patron que anomaly_test / syscall_test / stage7_demo).
# Exponemos su ruta como variable para el paso de empaquetado CPIO de orch.
#
# Basename distinto del resto ("ransom_demo.bin") para que convivan todos en
# el mismo archivo CPIO.

set(RANSOM_DEMO_BIN
    "${CMAKE_CURRENT_SOURCE_DIR}/ransom_demo.bin"
    CACHE FILEPATH "Ruta al fixture pre-armado de ransomware destructivo"
    FORCE)

if(NOT EXISTS "${RANSOM_DEMO_BIN}")
    message(WARNING
        "sotOs-ransom-demo: ${RANSOM_DEMO_BIN} no encontrado · "
        "rearmar segun Makefile.fixture")
endif()
