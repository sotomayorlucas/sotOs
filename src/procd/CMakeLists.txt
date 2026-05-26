add_executable(sotOs-procd main.c)

target_include_directories(sotOs-procd PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-procd
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils)
