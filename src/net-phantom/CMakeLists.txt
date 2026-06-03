add_executable(sotOs-net-phantom main.c personae.c tls_rng.c tls_selftest.c inbound_http.c ssh_wire.c ssh_transport.c)

target_include_directories(sotOs-net-phantom PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-net-phantom
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils
    bearssl)
