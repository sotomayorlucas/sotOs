add_executable(sotOs-shell
    main.c
    readline.c
    history.c
    completion.c
    parser.c
    glob.c
    sotnano.c)

target_include_directories(sotOs-shell PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-shell
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils)
