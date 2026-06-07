add_executable(sotOs-net-synth main.c response_profiles.c tls_rng.c tls_selftest.c inbound_http.c ssh_wire.c ssh_transport.c tls13_wire.c tls13_keysched.c tls13_aead.c tls13.c tls13_sign.c)

target_include_directories(sotOs-net-synth PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-net-synth
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils
    bearssl)
