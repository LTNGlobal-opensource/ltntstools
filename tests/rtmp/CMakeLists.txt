# Checks the decoding in rtmp_analyzer.c. The test includes that file directly,
# to reach its static functions.

set(_rtmp_libs "")
foreach(_lib avformat avcodec avutil ltntstools)
  find_library(TEST_RTMP_${_lib} ${_lib}
    PATHS ${LTNTSTOOLS_DEPS_PREFIX}/lib NO_DEFAULT_PATH)
  if(NOT TEST_RTMP_${_lib})
    message(FATAL_ERROR "${_lib} not found in ${LTNTSTOOLS_DEPS_PREFIX}/lib")
  endif()
  list(APPEND _rtmp_libs ${TEST_RTMP_${_lib}})
endforeach()

add_executable(test_rtmp_decode test_rtmp_decode.c)
target_compile_options(test_rtmp_decode PRIVATE -Wall)
target_include_directories(test_rtmp_decode PRIVATE
  ${PROJECT_SOURCE_DIR}/src ${LTNTSTOOLS_DEPS_PREFIX}/include)
target_link_libraries(test_rtmp_decode PRIVATE ${_rtmp_libs})
add_test(NAME test_rtmp_decode COMMAND test_rtmp_decode)
