add_executable(sotOs-sentinel main.c)

target_include_directories(sotOs-sentinel PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-sentinel
    sotos-string
    sel4
    muslc
    sel4muslcsys
    sel4debug
    utils)
