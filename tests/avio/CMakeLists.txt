# Checks that source-avio.c passes on exactly the packets in its input.

set(_avio_libs "")
foreach(_lib avformat avcodec avutil ltntstools)
  find_library(TEST_AVIO_${_lib} ${_lib}
    PATHS ${LTNTSTOOLS_DEPS_PREFIX}/lib NO_DEFAULT_PATH)
  if(NOT TEST_AVIO_${_lib})
    message(FATAL_ERROR "${_lib} not found in ${LTNTSTOOLS_DEPS_PREFIX}/lib")
  endif()
  list(APPEND _avio_libs ${TEST_AVIO_${_lib}})
endforeach()
find_package(Threads REQUIRED)
find_path(PCAP_INCLUDE_DIR pcap.h)

add_executable(test_source_avio
  test_source_avio.c ${PROJECT_SOURCE_DIR}/src/source-avio.c)
target_compile_definitions(test_source_avio PRIVATE _DEFAULT_SOURCE)
target_compile_options(test_source_avio PRIVATE -Wall)
target_include_directories(test_source_avio PRIVATE
  ${PROJECT_SOURCE_DIR}/src ${LTNTSTOOLS_DEPS_PREFIX}/include ${PCAP_INCLUDE_DIR})
target_link_libraries(test_source_avio PRIVATE ${_avio_libs} Threads::Threads)
add_test(NAME test_source_avio COMMAND test_source_avio)
set_tests_properties(test_source_avio PROPERTIES TIMEOUT 60)
