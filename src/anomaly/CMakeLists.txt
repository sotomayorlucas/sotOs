add_executable(sotOs-anomaly main.c score.c)

target_include_directories(sotOs-anomaly PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(sotOs-anomaly
    sotos-string
    
    muslc
    sotsys sotrt

    )
