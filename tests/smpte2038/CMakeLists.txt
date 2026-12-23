# Checks how smpte2038_inspector.c handles its input. The test includes that
# file directly, and replaces the source-avio and source-pcap functions.

set(_smpte2038_libs "")
foreach(_lib ltntstools klvanc)
  find_library(TEST_SMPTE2038_${_lib} ${_lib}
    PATHS ${LTNTSTOOLS_DEPS_PREFIX}/lib NO_DEFAULT_PATH)
  if(NOT TEST_SMPTE2038_${_lib})
    message(FATAL_ERROR "${_lib} not found in ${LTNTSTOOLS_DEPS_PREFIX}/lib")
  endif()
  list(APPEND _smpte2038_libs ${TEST_SMPTE2038_${_lib}})
endforeach()
find_path(PCAP_INCLUDE_DIR pcap.h)

add_executable(test_smpte2038_input test_smpte2038_input.c)
target_compile_definitions(test_smpte2038_input PRIVATE _DEFAULT_SOURCE)
target_compile_options(test_smpte2038_input PRIVATE -Wall)
target_include_directories(test_smpte2038_input PRIVATE
  ${PROJECT_SOURCE_DIR}/src ${LTNTSTOOLS_DEPS_PREFIX}/include ${PCAP_INCLUDE_DIR})
target_link_libraries(test_smpte2038_input PRIVATE ${_smpte2038_libs})
add_test(NAME test_smpte2038_input COMMAND test_smpte2038_input)
set_tests_properties(test_smpte2038_input PROPERTIES TIMEOUT 30)
