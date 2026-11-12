# sotOs-mgmtd · el agente del plano de gestion dentro del guest.  Va al binstore (no al CPIO) y lo lanza orch si hay una UART de
# control en 0x2E8 (src/orch/mgmt_ro.c).  El protocolo (mgmt_core.c) es C puro y se prueba y se fuzzea en el host.
add_executable(sotOs-mgmtd
    main.c
    mgmt_core.c
    cfg_parse.c
)

target_include_directories(sotOs-mgmtd PRIVATE
    ${CMAKE_SOURCE_DIR}/include
)

target_link_libraries(sotOs-mgmtd
    muslc
    sotsys sotrt
)
