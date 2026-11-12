# MakeCPIO(<object> "<files>" [CPIO_SYMBOL <symbol>] [DEPENDS <deps>...]): pack the files into a "newc" cpio archive and assemble it into
# an object that exports <symbol> (default _cpio_archive) and <symbol>_end.
function(MakeCPIO output_name input_files)
    cmake_parse_arguments(PARSE_ARGV 2 MAKE_CPIO "" "CPIO_SYMBOL" "DEPENDS")
    if(NOT "${MAKE_CPIO_UNPARSED_ARGUMENTS}" STREQUAL "")
        message(FATAL_ERROR "Unknown arguments to MakeCPIO")
    endif()
    set(archive_symbol "_cpio_archive")
    if(NOT "${MAKE_CPIO_CPIO_SYMBOL}" STREQUAL "")
        set(archive_symbol ${MAKE_CPIO_CPIO_SYMBOL})
    endif()
    if(NOT DEFINED cpio_reproducible_flag)
        file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/cpio-testfile "Testfile contents")
        execute_process(COMMAND bash -c "echo cpio-testfile | cpio --reproducible -o"
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR} OUTPUT_QUIET ERROR_QUIET RESULT_VARIABLE result)
        file(REMOVE ${CMAKE_CURRENT_BINARY_DIR}/cpio-testfile)
        if(result)
            set(cpio_reproducible_flag "" CACHE INTERNAL "")
        else()
            set(cpio_reproducible_flag "--reproducible" CACHE INTERNAL "")
        endif()
    endif()
    set(commands "bash;-c;cpio ${cpio_reproducible_flag} --quiet --create -H newc --file=${CMAKE_CURRENT_BINARY_DIR}/archive.${output_name}.cpio;&&")
    foreach(file IN LISTS input_files)
        list(APPEND commands
            "bash;-c; mkdir -p temp_${output_name} && cd temp_${output_name} && cp -a ${file} . && touch -d 1970-01-01T00:00:00Z `basename ${file}` && echo `basename ${file}` | cpio --append ${cpio_reproducible_flag} --owner=+0:+0 --quiet -o -H newc --file=${CMAKE_CURRENT_BINARY_DIR}/archive.${output_name}.cpio && rm `basename ${file}` && cd ../ && rmdir temp_${output_name};&&")
    endforeach()
    list(APPEND commands "true")
    separate_arguments(cmake_c_flags_sep NATIVE_COMMAND "${CMAKE_C_FLAGS}")
    add_custom_command(
        OUTPUT ${output_name}
        COMMAND rm -f archive.${output_name}.cpio
        COMMAND ${commands}
        COMMAND sh -c "echo 'X.section ._archive_cpio,\"aw\"X.globl ${archive_symbol}, ${archive_symbol}_endX${archive_symbol}:X.incbin \"archive.${output_name}.cpio\"X${archive_symbol}_end:X' | tr X '\\n'" > ${output_name}.S
        COMMAND ${CMAKE_C_COMPILER} ${cmake_c_flags_sep} -c -o ${output_name} ${output_name}.S
        DEPENDS ${input_files} ${MAKE_CPIO_DEPENDS}
        VERBATIM
        BYPRODUCTS archive.${output_name}.cpio ${output_name}.S
        COMMENT "Generate CPIO archive ${output_name}")
endfunction()
