add_executable(sotOs-shell
    main.c
    dispatch.c
    command_catalog.c
    execute.c
    commands_services.c
    commands_files.c
    commands_process.c
    commands_fixtures.c
    spawn.c
    commands_system.c
    commands_observe.c
    commands_network.c
    console.c
    sotnano_session.c
    demo.c
    commands_deception.c
    # EL CATALOGO DE PERSONAS, DENTRO DEL SOTSHELL · para que `persona <nombre>`
    # resuelva contra la MISMA tabla que sirve el box, y no contra una lista
    # copiada aqui adentro que se queda vieja.  El modulo es freestanding a
    # proposito (sin malloc, sin seL4, sin vfs) justamente para poder enlazarlo
    # en los dos mundos.
    ${CMAKE_SOURCE_DIR}/src/lucas/persona_session.c
    # La consola de armado de sesion (`deception`) y su credencial.  Todo lo que
    # entra aca es FREESTANDING a proposito: la metadata de features, la maquina
    # de estados de la TUI y el verificador de la puerta.  El MOTOR de deception
    # (dave/deception/policy.c) NO entra: corre en el dave box, no en el shell.
    ${CMAKE_SOURCE_DIR}/dave/deception/features.c
    ${CMAKE_SOURCE_DIR}/dave/deception/console.c
    ${CMAKE_SOURCE_DIR}/dave/deception/opcred.c
    ${CMAKE_SOURCE_DIR}/src/sotos/sha256.c
    readline.c
    history.c
    completion.c
    parser.c
    glob.c
    sotnano.c
    sotnano_buffer.c
    sotnano_terminal.c)

target_include_directories(sotOs-shell PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

# Headless demo profile.  Default LEAN: the scripted catalog in demo.c runs only
# the cheap core (deception narrative + observability markers + bbsh-auto), so
# every gate that does NOT need a completed-arc demo boots fast.  The heavy
# completed-arc proofs (GUI/wayland/Doom, compat-host probes, subsystem
# self-tests, TCC/churn/persistence) are wrapped in FULL(...) and only run when
# SOTOS_DEMO_FULL=ON — the arc-specific gates that grep those markers
# reconfigure with -DSOTOS_DEMO_FULL=ON (mirrors the SOTOS_FS_GATE pattern).
option(SOTOS_DEMO_FULL "Run the full completed-arc demo battery at headless boot" OFF)
if(SOTOS_DEMO_FULL)
    target_compile_definitions(sotOs-shell PRIVATE SOTOS_DEMO_FULL=1)
endif()

include(demo-config.cmake)

target_link_libraries(sotOs-shell
    sotos-string
    sotapi
    muslc
    sotmuslcsys
    sotdebug
    utils)
