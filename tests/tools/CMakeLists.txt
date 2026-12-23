# Checks how the inspector tools handle their input: inputs that can't be opened, and
# truncated or malformed packets in capture mode. See tool_test.h.

find_package(Threads REQUIRED)
find_path(PCAP_INCLUDE_DIR pcap.h)

# ltntstools_tool_test(<name> [NO_TEST] [LIBS <deps library>...] [SOURCES <file>...])
function(ltntstools_tool_test name)
  cmake_parse_arguments(ARG "NO_TEST" "" "LIBS;SOURCES" ${ARGN})

  add_executable(${name} ${name}.c ${ARG_SOURCES})
  target_compile_definitions(${name} PRIVATE _GNU_SOURCE)
  target_compile_options(${name} PRIVATE -Wall)
  target_include_directories(${name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src
    ${LTNTSTOOLS_DEPS_PREFIX}/include ${PCAP_INCLUDE_DIR})

  foreach(_lib ltntstools ${ARG_LIBS})
    find_library(TEST_TOOLS_${_lib} ${_lib}
      PATHS ${LTNTSTOOLS_DEPS_PREFIX}/lib NO_DEFAULT_PATH)
    if(NOT TEST_TOOLS_${_lib})
      message(FATAL_ERROR "${_lib} not found in ${LTNTSTOOLS_DEPS_PREFIX}/lib")
    endif()
    target_link_libraries(${name} PRIVATE ${TEST_TOOLS_${_lib}})
  endforeach()
  target_link_libraries(${name} PRIVATE Threads::Threads m)

  if(NOT ARG_NO_TEST) # Otherwise, the caller adds them
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
  endif()
endfunction()

ltntstools_tool_test(test_pcap_udp)
ltntstools_tool_test(test_source_pcap SOURCES ${PROJECT_SOURCE_DIR}/src/source-pcap.c)
ltntstools_tool_test(test_smpte2038_input LIBS klvanc)
ltntstools_tool_test(test_scte35_input LIBS klscte35)
ltntstools_tool_test(test_caption_input LIBS zvbi SOURCES ${PROJECT_SOURCE_DIR}/src/langdict.c)
ltntstools_tool_test(test_demux_input)
ltntstools_tool_test(test_tr101290_input)
ltntstools_tool_test(test_sei_latency_input)
ltntstools_tool_test(test_ntt_input LIBS klvanc avformat avcodec avutil)
target_include_directories(test_ntt_input BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/fake)
ltntstools_tool_test(test_pat_input LIBS dvbpsi SOURCES ${PROJECT_SOURCE_DIR}/src/dump.c)
ltntstools_tool_test(test_pmt_input LIBS dvbpsi SOURCES ${PROJECT_SOURCE_DIR}/src/dump.c)
ltntstools_tool_test(test_si_streammodel_input)
ltntstools_tool_test(test_sei_unregistered_input)
ltntstools_tool_test(test_pes_input SOURCES ${PROJECT_SOURCE_DIR}/src/timecode.c)
ltntstools_tool_test(test_splicer_input LIBS avformat avcodec avutil SOURCES
  ${PROJECT_SOURCE_DIR}/src/splicer-input.c
  ${PROJECT_SOURCE_DIR}/src/splicer-input-pid.c
  ${PROJECT_SOURCE_DIR}/src/splicer-output.c
  ${PROJECT_SOURCE_DIR}/src/splicer-codecs.c)
ltntstools_tool_test(test_nic_monitor_capture LIBS avformat avcodec avutil)

# The complete tool, to reach its argument parser.
find_package(CURL REQUIRED)
find_package(Curses REQUIRED)
find_library(PCAP_LIBRARY pcap)
file(GLOB _nic_monitor ${PROJECT_SOURCE_DIR}/src/nic_monitor_*.c)
ltntstools_tool_test(test_nic_monitor_args LIBS json-c klscte35 dvbpsi avformat avcodec avutil SOURCES
  ${_nic_monitor}
  ${PROJECT_SOURCE_DIR}/src/base64.c
  ${PROJECT_SOURCE_DIR}/src/hash_index.c
  ${PROJECT_SOURCE_DIR}/src/parsers.c
  ${PROJECT_SOURCE_DIR}/src/source-rcts.c
  ${PROJECT_SOURCE_DIR}/src/utils.c)
target_include_directories(test_nic_monitor_args PRIVATE ${CURSES_INCLUDE_DIRS})
target_link_libraries(test_nic_monitor_args PRIVATE CURL::libcurl ${CURSES_LIBRARIES} ${PCAP_LIBRARY})

ltntstools_tool_test(test_clock_inspector_pes LIBS avformat avcodec avutil SOURCES
  ${PROJECT_SOURCE_DIR}/src/kl-lineartrend.c)

# Runs both clock inspectors on the same streams. Everything that reads the time or the input is
# compiled with a simulated version of it, including those parts of libltntstools.
set(_lib ${PROJECT_SOURCE_DIR}/deps/libltntstools/src)
ltntstools_tool_test(test_clock_inspector2 NO_TEST LIBS avformat avcodec avutil SOURCES
  ${PROJECT_SOURCE_DIR}/src/clock_inspector.c
  ${PROJECT_SOURCE_DIR}/src/clock_inspector_input.c
  ${PROJECT_SOURCE_DIR}/src/clock_inspector_pcr.c
  ${PROJECT_SOURCE_DIR}/src/clock_inspector_pes.c
  ${PROJECT_SOURCE_DIR}/src/clock_inspector_ts.c
  ${PROJECT_SOURCE_DIR}/src/clock_inspector2.c
  ${PROJECT_SOURCE_DIR}/src/kl-lineartrend.c
  ${_lib}/clock-analyzer.c ${_lib}/clocks.c ${_lib}/lineartrend.c ${_lib}/stats.c
  ${_lib}/history-metric.c)
target_compile_definitions(test_clock_inspector2 PRIVATE
  gettimeofday=fake_gettimeofday time=fake_time
  avio_open2=fake_avio_open2 avio_read=fake_avio_read avio_close=fake_avio_close)
# One test for each stream, so that they can run in parallel (ctest -j).
foreach(_stream clean clean-shared wrap wrap-shared errors errors-shared garbage garbage-shared violations sync)
  add_test(NAME test_clock_inspector2_${_stream} COMMAND test_clock_inspector2 ${_stream})
  set_tests_properties(test_clock_inspector2_${_stream} PROPERTIES TIMEOUT 60)
endforeach()
