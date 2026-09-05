# Build-local configuration shared by sotShell and its host integration test.
# This target runs every time: a command-local environment selection must not
# survive the next ordinary build. The generator only rewrites changed bytes.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
get_filename_component(SOTOS_DEMO_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}" REALPATH)
get_filename_component(SOTOS_DEMO_GENERATOR
  "${SOTOS_DEMO_SOURCE_DIR}/../../tools/build/demo_scenario.py" ABSOLUTE)

add_custom_target(sotshell-demo-config
  COMMAND "${Python3_EXECUTABLE}" "${SOTOS_DEMO_GENERATOR}" generate
    --profile "$<IF:$<BOOL:${SOTOS_DEMO_FULL}>,FULL,LEAN>"
    --header "${CMAKE_CURRENT_BINARY_DIR}/demo-prefix.inc"
    --metadata "${CMAKE_CURRENT_BINARY_DIR}/demo-config.json"
  BYPRODUCTS
    "${CMAKE_CURRENT_BINARY_DIR}/demo-prefix.inc"
    "${CMAKE_CURRENT_BINARY_DIR}/demo-config.json"
  DEPENDS "${SOTOS_DEMO_GENERATOR}" "${SOTOS_DEMO_SOURCE_DIR}/demo-scenarios.json"
  VERBATIM)

add_dependencies(sotOs-shell sotshell-demo-config)
target_include_directories(sotOs-shell PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
