add_executable(sotOs-wl-shadow main.c)

target_include_directories(sotOs-wl-shadow PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-wl-shadow
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils)
