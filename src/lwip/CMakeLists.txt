# lwIP, the TCP/IP stack orch drives for outbound connections (src/orch/lwip_egress.c): the upstream sources (external/lwip) with the
# configuration in include/lwipopts.h.
file(GLOB sotlwip_sources
    ${CMAKE_SOURCE_DIR}/external/lwip/src/core/*.c
    ${CMAKE_SOURCE_DIR}/external/lwip/src/core/ipv4/*.c
    ${CMAKE_SOURCE_DIR}/external/lwip/src/api/*.c
    ${CMAKE_SOURCE_DIR}/external/lwip/src/netif/*.c)
add_library(sotlwip STATIC EXCLUDE_FROM_ALL ${sotlwip_sources})
target_include_directories(sotlwip PUBLIC
    ${CMAKE_SOURCE_DIR}/external/lwip/src/include
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_LIST_DIR}/include/lwip)
target_link_libraries(sotlwip muslc)
