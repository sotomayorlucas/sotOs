add_executable(sotOs-sto_attacker main.c)
target_include_directories(sotOs-sto_attacker PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(sotOs-sto_attacker
    sel4 muslc sel4muslcsys sel4debug utils)
