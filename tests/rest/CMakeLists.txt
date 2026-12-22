# Checks the OpenAPI document that tstools_nic_monitor serves at /openapi.json.
#
# nic_monitor_rest.c needs most of nic_monitor to link, so only
# rest_api_openapi_json() is copied out of it, and compiled into the test.

set(_rest_src ${PROJECT_SOURCE_DIR}/src/nic_monitor_rest.c)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_rest_src})

file(READ ${_rest_src} _text)
string(FIND "${_text}" "const char *rest_api_openapi_json(void)" _start)
if(_start EQUAL -1)
  message(FATAL_ERROR "rest_api_openapi_json() not found in ${_rest_src}")
endif()
string(SUBSTRING "${_text}" ${_start} -1 _text)
string(FIND "${_text}" "\n}\n" _end)
if(_end EQUAL -1)
  message(FATAL_ERROR "End of rest_api_openapi_json() not found in ${_rest_src}")
endif()
math(EXPR _end "${_end} + 3")
string(SUBSTRING "${_text}" 0 ${_end} _text)
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/openapi_json.c "${_text}")

find_library(TEST_JSONC_LIBRARY json-c
  PATHS ${LTNTSTOOLS_DEPS_PREFIX}/lib NO_DEFAULT_PATH)
if(NOT TEST_JSONC_LIBRARY)
  message(FATAL_ERROR "json-c not found in ${LTNTSTOOLS_DEPS_PREFIX}/lib")
endif()

add_executable(test_openapi_json
  test_openapi_json.c
  ${CMAKE_CURRENT_BINARY_DIR}/openapi_json.c)
target_compile_options(test_openapi_json PRIVATE -Wall -Wextra)
target_include_directories(test_openapi_json PRIVATE ${LTNTSTOOLS_DEPS_PREFIX}/include)
target_link_libraries(test_openapi_json PRIVATE ${TEST_JSONC_LIBRARY})
add_test(NAME test_openapi_json COMMAND test_openapi_json)
