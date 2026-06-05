add_executable(sotOs-net-phantom main.c personae.c tls_rng.c tls_selftest.c inbound_http.c ssh_wire.c ssh_transport.c tls13_wire.c tls13_keysched.c tls13_aead.c tls13.c tls13_sign.c)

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
