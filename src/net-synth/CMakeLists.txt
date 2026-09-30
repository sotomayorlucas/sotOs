add_executable(sotOs-net-synth main.c response_profiles.c tls_rng.c tls_selftest.c inbound_http.c ssh_wire.c ssh_transport.c tls13_wire.c tls13_keysched.c tls13_aead.c tls13.c tls13_sign.c
    sntrup761/sntrup761.c sntrup761_glue.c   # SSH HASSH arc · sntrup761x25519-sha512 hybrid KEX
    poly1305/poly1305.c                      # SSH HASSH arc · chacha20-poly1305@openssh.com
    ${CMAKE_SOURCE_DIR}/src/lucas/tty_session.c)  # Task B2 · pure winsize decoders (no orch deps)

# the vendored sntrup761.c is gated by USE_SNTRUP761X25519 (OpenSSH's #ifdef)
set_source_files_properties(sntrup761/sntrup761.c PROPERTIES COMPILE_DEFINITIONS USE_SNTRUP761X25519)

# Per-installation TLS identity (scripts/gen-tls-identity.sh).  When present it
# takes precedence over the committed fixture in include/net-synth/tls_cert.h.
if(EXISTS "${CMAKE_SOURCE_DIR}/external/tls_identity.h")
    target_compile_definitions(sotOs-net-synth PRIVATE SOTOS_TLS_IDENTITY_GENERATED)
    message(STATUS "net-synth: using per-installation TLS identity")
else()
    message(WARNING "net-synth: no external/tls_identity.h · falling back to the COMMITTED TLS fixture (shared key). Run scripts/gen-tls-identity.sh")
endif()

target_include_directories(sotOs-net-synth PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/external/bearssl/inc
    ${CMAKE_SOURCE_DIR}/external)   # per-installation tls_identity.h lives here

target_link_libraries(sotOs-net-synth
    sotos-string
    sotapi
    muslc
    sotmuslcsys
    sotdebug
    utils
    bearssl)

# Per-installation SSH credentials (scripts/gen-ssh-creds.sh).  CONFIGURE_DEPENDS
# for the same reason the persona identity has it: without a mention in the
# dependency graph the file can be created and ninja will skip the reconfigure,
# so the operator believes the new credentials took while net-synth keeps
# compiling the committed fallback.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             "${CMAKE_SOURCE_DIR}/external/sotos_creds.h")
if(EXISTS "${CMAKE_SOURCE_DIR}/external/sotos_creds.h")
    target_compile_definitions(sotOs-net-synth PRIVATE SOTOS_SSH_CREDS_GENERATED)
    message(STATUS "net-synth: using per-installation SSH credentials")
else()
    message(WARNING "net-synth: no external/sotos_creds.h · falling back to the COMMITTED weak-credential list, which opens every other installation too. Run scripts/gen-ssh-creds.sh user:pass [...]")
endif()
