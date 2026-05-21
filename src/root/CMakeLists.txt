add_executable(sotOs-root
    main.c
    bootstrap.c
)

target_include_directories(sotOs-root PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    .
)

target_link_libraries(sotOs-root
    sel4
    muslc
    sel4muslcsys
    sel4platsupport
    sel4simple
    sel4simple-default
    sel4allocman
    sel4vka
    sel4utils
    sel4debug
    utils
)
