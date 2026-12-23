Name:		ltntstools
Version:	1.0.0
Release:	1
Summary:	ISO13818 MPEG-TS Packet Monitor

License:	GPLv2+
URL:		www.ltnglobal.com

%global __provides_exclude_from ^/usr/local/lib-ltntstools/.*$
%global __requires_exclude ^(libavcodec\.so\.58|libavformat\.so\.58|libavutil\.so\.56|libdvbpsi\.so\.10|libklscte35\.so\.0|libklvanc\.so\.0|libltntstools\.so\.0|libjson-c\.so\.4|libzvbi\.so\.0|libsrt\.so\.1\.4|libswresample\.so\.3|libswscale\.so\.5|libssl\.so\.3|libcrypto\.so\.3|libntt\.so\.0).*

#BuildRequires:	
BuildRequires:	zlib-devel
BuildRequires:	libpcap-devel
BuildRequires:	ncurses-devel

Requires:	zlib
Requires:	libpcap
Requires:	ncurses

%description
A tool to capture, inspect or monitor MPEG-TS files and streams.

%files
/usr/local/bin/tstools_util
/usr/local/bin/tstools_clock_inspector
/usr/local/bin/tstools_clock_inspector2
/usr/local/bin/tstools_nic_monitor
/usr/local/bin/tstools_pat_inspector
/usr/local/bin/tstools_pcap2ts
/usr/local/bin/tstools_pid_drop
/usr/local/bin/tstools_pmt_inspector
/usr/local/bin/tstools_si_inspector
/usr/local/bin/tstools_rtmp_analyzer
/usr/local/bin/tstools_si_streammodel
/usr/local/bin/tstools_tr101290_analyzer
/usr/local/bin/tstools_ffmpeg_metadata
/usr/local/bin/tstools_scte35_inspector
/usr/local/bin/tstools_igmp_join
/usr/local/bin/tstools_slicer
/usr/local/bin/tstools_sei_unregistered
/usr/local/bin/tstools_stream_verifier
/usr/local/bin/tstools_pes_inspector
/usr/local/bin/tstools_iat_tester
/usr/local/bin/tstools_bitrate_smoother
/usr/local/bin/tstools_nielsen_inspector
%if 0%{?with_dtapi}
/usr/local/bin/tstools_asi2ip
%endif
/usr/local/bin/tstools_smpte2038_inspector
/usr/local/bin/tstools_srt_transmit
%if 0%{?with_ntt}
/usr/local/bin/tstools_ntt_inspector
/usr/local/lib-ltntstools/libntt.so.0
%endif
/usr/local/bin/tstools_sei_latency_inspector
/usr/local/bin/tstools_caption_analyzer
/usr/local/bin/tstools_demux_inspector
/usr/local/bin/tstools_splicer
/usr/local/share/man/man8/tstools_pcapts.8
/usr/local/share/man/man8/tstools_ffmpeg_metadata.8
/usr/local/lib-ltntstools/libdvbpsi.so.10
/usr/local/lib-ltntstools/libklscte35.so.0
/usr/local/lib-ltntstools/libltntstools.so.0
/usr/local/lib-ltntstools/libsrt.so.1.4
/usr/local/lib-ltntstools/libjson-c.so.4
/usr/local/lib-ltntstools/libzvbi.so.0
/usr/local/lib-ltntstools/libklvanc.so.0
/usr/local/lib-ltntstools/libavformat.so.58
/usr/local/lib-ltntstools/libavutil.so.56
/usr/local/lib-ltntstools/libavcodec.so.58
/usr/local/lib-ltntstools/libswresample.so.3
/usr/local/lib-ltntstools/libswscale.so.5
/usr/local/lib-ltntstools/libssl.so.3
/usr/local/lib-ltntstools/libcrypto.so.3

%changelog
* Tue Dec 22 2026 Steven Toth <steven.toth@ltnglobal.com>
- v1.53.0 - DEVELOPMENT
  tstools_nic_monitor: fix invalid JSON served at /openapi.json
  tstools_nic_monitor: MCP find_streams_with_errors no longer returns healthy streams
  tstools_rtmp_analyzer: Now builds and runs on MacOS, and no longer uses deprecated FFmpeg calls. Removed -refcount.
  tstools_rtmp_analyzer: Fix the audio to video offset when audio is ahead, and out of bounds reads on audio-only or video-only streams.
  tstools_smpte2038_inspector: Exit with an error when the input can't be opened, instead of hanging.
  tstools_smpte2038_inspector: Fix out of bounds reads on truncated or malformed packets in capture mode.
  tstools_smpte2038_inspector: Auto-detect the SMPTE2038 pid in services that have no video.
  tstools_smpte2038_inspector: Support capture from ethernet interfaces on MacOS, not just loopback.
  all: Tools reading files or urls no longer see duplicate packets, or false packet loss, when the last read is short.
  tstools_scte35_inspector: Exit with an error when the input can't be opened, instead of hanging.
  tstools_scte35_inspector: Fix out of bounds reads on truncated packets in capture mode, and misaligned reads of rtp:// urls.
  tstools_scte35_inspector: Support capture from ethernet interfaces on MacOS, and report SCTE35 pids in services with no video.
  tstools_scte35_inspector: Keep reporting after a message with a bad CRC, or one over 1024 bytes. Report every message when several arrive together.
  tstools_scte35_inspector: Keep the last video PTS when a video frame doesn't have one. Exit with an error when a capture fails.
  tstools_scte35_inspector: Report video timing when -P and -V are used together. -V now also replaces the auto-detected video pid.
  tstools_scte35_inspector: Say when there's no SCTE35 pid, and keep looking for one. Say why there's no video timing.
  all: Tools capturing from a network interface report when the capture fails, instead of using 100% of a CPU in silence.
  tstools_caption_analyzer: Exit with an error when the input can't be opened, instead of hanging.
  tstools_caption_analyzer: Fix out of bounds reads on truncated packets in capture mode, and misaligned reads of rtp:// urls.
  tstools_caption_analyzer: Support capture from ethernet interfaces on MacOS.
  tstools_demux_inspector: Exit with an error when the input can't be opened, instead of hanging.
  tstools_demux_inspector: Fix out of bounds reads on truncated packets in capture mode, and misaligned reads of rtp:// urls.
  tstools_demux_inspector: Support capture from ethernet interfaces on MacOS.
  tstools_tr101290_analyzer: Exit with an error when the input can't be opened, instead of hanging.
  tstools_tr101290_analyzer: Fix out of bounds reads on truncated or malformed packets in capture mode.
  tstools_tr101290_analyzer: Support capture from ethernet interfaces on MacOS.
  tstools_sei_latency_inspector: Exit with an error when an input can't be opened, instead of hanging.
  tstools_sei_latency_inspector: Fix out of bounds reads on truncated or malformed packets in capture mode, and a possible crash at exit.
  tstools_sei_latency_inspector: Support capture from ethernet interfaces on MacOS.
  tstools_ntt_inspector: Fix the build with -DENABLE_NTT=ON.
  tstools_ntt_inspector: Fix out of bounds reads on truncated or malformed packets in capture mode, and exit with an error when the input can't be opened.
  tstools_ntt_inspector: Auto-detect the SMPTE2038 pid in services that have no video, and support capture from ethernet interfaces on MacOS.
  tstools_pat_inspector: Exit with an error when the input can't be opened, instead of hanging. Fix a possible crash at startup.
  tstools_pmt_inspector: Exit with an error when the input can't be opened, and exit at the end of a file, instead of hanging.
  tstools_si_streammodel: Exit with an error when the input can't be opened, and exit at the end of a file, instead of hanging.
  tstools_sei_unregistered: Exit with an error when the input can't be opened, and exit at the end of a file, instead of hanging. The -P report is now displayed.
  tstools_pes_inspector: Exit with an error when the input can't be opened, instead of hanging.
  tstools_splicer: Exit with an error when an input can't be opened, instead of continuing without it. Fix crashes with -P before -i, or too many -i or -P.
  tstools_nic_monitor: With -t 0, run until stopped, instead of exiting immediately. Report an error for an invalid -t.
  tstools_nic_monitor: Support capture from ethernet interfaces on MacOS, not just loopback. Files and SRT urls now work on MacOS too.
  tstools_smpte2038_inspector: Exit with an error when a network interface can't be opened.
  tstools_clock_inspector2: New tool. The same as tstools_clock_inspector, but using the clock analyzer in libltntstools, to compare them.
  tstools_clock_inspector2: Check the PCR interval and jumps, decode order, PTS before DTS, PTS interval, and video that arrives after its decode time. Lines start with SPEC, disable with -Z.
  tstools_clock_inspector, tstools_clock_inspector2: Find the transport packets when the input doesn't start with one, or has bytes missing. Exit with an error if there aren't any.
  tstools_clock_inspector, tstools_clock_inspector2: Don't report that the PTS is behind the PCR, or the wrong difference, when only one of the clocks has wrapped.
  tstools_tr101290_analyzer: Print the full usage when -i is missing.
  tstools_tr101290_analyzer: -v prints the summary of every event, and -v -v the packet details. Previously these needed one more -v each.
  libltntstools: Pad the microseconds of TR 101 290 event timestamps with zeros, not spaces.
  libltntstools: Fix a crash when a TR 101 290 analyzer is freed right after it was allocated, eg. when the input can't be opened, and data races in it.
  libltntstools: Fix out of bounds reads in the TR 101 290 analyzer, which could crash tstools_tr101290_analyzer and tstools_nic_monitor.
  libltntstools: Add a clock analyzer and a linear trend framework, from tstools_clock_inspector.
  tstools_clock_inspector: Report the DTS gap, not the PTS gap, in DTS errors. No longer report a false gap error for the first PTS and DTS on each pid.
  libltntstools: Fix a heap overflow and an out of bounds read on malformed sections, and lost SCTE35 sections larger than 366 bytes.
  libltntstools: Don't lose the SCTE35 messages that follow one whose last packets were lost.
  libltntstools: Improve robustness of clock wrap handling, and fix the SEI payload type read from HEVC streams.
  build: Rebuild libltntstools automatically when its submodule changes.

* Tue Dec 22 2026 Steven Toth <steven.toth@ltnglobal.com>
- v1.52.0
  tstools_nic_monitor: Added a Node MCP server for Codex/agent access to live monitor data through the REST API.
  tstools_nic_monitor: Added REST endpoints for the interactive M stream model, L stream log, I IAT histogram, and C clock reports.
  tstools_nic_monitor: Added REST and MCP access to SCTE-35 messages decoded with libklscte35 and retained for the last three hours.
  tstools_nic_monitor: Added a curses SCTE-35 report on selected streams, toggled with the 3 key.
  tstools_nic_monitor: Added repeatable -a/--join IGMP joins so multicast groups can be requested directly by the monitor.
  tstools_nic_monitor: Expanded OpenAPI and README documentation for REST, MCP setup, and Codex MCP registration.
  tstools_sei_latency_inspector: add -R for raw arrival delay
  tstools_sei_latency_inspector: other fixes and stability improvements
  all: migrated away from autotools and converted entire repo to cmake and git submodules

* Tue Sep 29 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.51.0
  tstools_clock_inspector: Added a web UI for easier / faster visualization

* Fri Sep 18 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.50.1
  tstools_bitrate_smoother: Add support for file input/output rate-controlled playout.
  tstools_bitrate_smoother: Drain the smoother before shutdown for file input.
  tstools_bitrate_smoother: Add -M PID remapping with PAT/PMT updates, including PMT carrier PID relocation.
  tstools_bitrate_smoother: Add -N program_number remapping in PAT/PMT.
  tstools_bitrate_smoother: Add -A/-D support for adding, replacing, or removing ISO639 audio language descriptors.
  tstools_bitrate_smoother: Add custom SDT synthesis and insertion on null packets after PAT packets.
  tstools_bitrate_smoother: Accept decimal PIDs for PMT/PID manipulation options.
  tstools_bitrate_smoother: Harden smoother allocation, thread startup, shutdown, and error handling.
  tstools_nic_monitor: Add optional REST API with JSON transport stream and PID statistics.
  tstools_nic_monitor: Add REST reset endpoint matching the interactive statistics reset.
  tstools_nic_monitor: Add OpenAPI schema and README documentation for REST endpoints.
  tstools_nic_monitor: Fix help option parsing, MacOS loopback stream detection, and in-flight stream shutdown grace handling.
  tstools_nic_monitor: Fix null-pointer, memory-safety, mutex, and data-race issues.
  tstools_pes_inspector: Fix memory leaks, short NAL/PIC_TIMING parsing, AC3 header bounds checks, VBV setup failure handling, and ES/PES save error handling.
  tstools_clock_inspector: Fix -X switch fallthrough, uninitialized buffer reads, allocation failure handling, stale-data bugs, leaks, and thread races.
  tstools_si_inspector: Fix memory-safety and correctness issues.
  tstools_scte35_inspector: Fix memory-safety and correctness issues and MacOS loopback operation.
  tstools_stream_verifier: Fix null-pointer, leak, undefined behavior, and stale-buffer issues.
  tstools_srt_transmit: Enable build on MacOS.
  parsers: Fix overflow risks in IP/PID parsing.
  timecode: Fix crash, logic, and race bugs.
  h265: Fix off-by-one access for NAL type 63.
  libltntstools: Remove PCAP capture code from the library; tools now carry local PCAP handling.
  libltntstools: Add PUSI/adaptation-field validity tracking and expose helper counters.
  libltntstools: Add custom SDT packet builder, PMT stream lookup helpers, and descriptor removal helpers.
  libltntstools: Add descriptor name lookup, AV1 descriptor detection, and VVC/AV1 video payload classification helpers.
  libltntstools: Add H.264 PIC_TIMING parsing helper and additional NAL bitreader/H.264/H.265 helpers.
  libltntstools: Add PES duplication, PES save, PTS/DTS presence, and improved PES-to-TS packing helpers.
  libltntstools: Improve PES extractor ordering, wrap handling, flush behavior, return codes, and memory safety.
  libltntstools: Overhaul stats storage, add fast discovered-PID enumeration, historical CC metrics, stream packet count, and TEI getters.
  libltntstools: Add clock wrap/reset/jump accounting, monotonic clock helpers, clock comparisons, and delta helpers.
  libltntstools: Add history-metric support and periodic IAT high-water-mark callbacks.
  libltntstools: Improve VBV clock wrap/loop handling, fullness reporting, stop-drain behavior, and thread shutdown.
  libltntstools: Fix TR101290 PMT false alerts, add UDP-drop alerting, and correct boolean return behavior.
  libltntstools: Fix TS packetizer stuffing, PCR/adaptation packetization, batched CRC validity, SCR/queryPCR error handling, and section parsing bounds.
  libltntstools: Improve thread initialization and shutdown safety in smoothers, probes, segmentwriter, and UDP receiver.
  libltntstools: Harden klringbuffer, klbitstream_readwriter, PAT/PMT, PES, TS, histogram, throughput, proc-net-udp, and xorg-list APIs.
  libltntstools: Add broad unit test coverage for AC3, clocks, demux, descriptors, history metrics, NALs, PAT/PMT, PES, stats, TR101290, TS packetizer, VBV, and utility modules.
  all: Replace unsafe sprintf/strcpy usage with bounded snprintf patterns across tools.
  all: Fix compiler warnings for printf formats, unused variables, and incorrect abs() usage.

* Tue Aug 18 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.15
  tstools_nic_monitor: Much smaller memory usages
  tstools_nic_monitor: Less CPU, performance improvements
  tstools_nic_monitor: Updates and optimizations based on upgraded libltntstools
  tstools_nic_monitor: Don't access deprecated struct vars, use getters instead
  tstools_bitrate_smoother: Updates and optimizations based on upgraded libltntstools
  tstools_bitrate_smoother: Don't access deprecated struct vars, use getters instead
  rpm: Ensure all libraries in this packages are excluded from RPMS 'provides' solution.

* Fri May 22 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.12
  tstools_nielsen_inspector: don't segfault if we can't convert a media sample
  tstools_nielsen_inspector: deail with odd MP2 stream that reports fltp foramt but decodes as s16p

* Fri May 22 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.11
  tstools_neilsen_inspector: Failed to report correct codecs when decoding MP2/AAC or mixed channels.

* Fri May 22 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.9
  tstools_pes_inspector: add feature to serialize PES objects to disk
  tstools_neilsen_inspector: Failed to report correct codecs when decoding AC3.
  tstools_srt_transmit: broken console help page

* Mon Apr  6 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.8
  tstools_pes_inspector: dump h264 / h265 nal report on program termination
  tstools_pes_inspector: don't dump entire pes payload to console when running nal reports.
  tstools_demux_inspector: ongoing development improvements. Do not use.
  tstools_switcher: New tool to switch between TS streams. Do not use.
  library: added helper function to allocate and dup entire pes objects
  library: added AC3 type detection to ltn_pes_packet_is_audio()
  library: Add h264 helper functions for slice types

* Fri Apr  3 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.7
  tstools_neilsen_inspector: Use decoded channel number, don't feed more than 2 channels to the nielsen SDK.

* Fri Apr  3 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.6
  tstools_neilsen_inspector: Use decoded channel number, don't assume 2 channels.

* Fri Apr  3 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.5
  tstools_neilsen_inspector: performance improvements

* Wed Mar 18 2026 Steven Toth <steven.toth@ltnglobal.com> 
- v1.39.4
  tstools_clock_inspector: Detect illegal state when PUSI=1 and AdaptionControl is "adaption only"
  tstools_pes_inspector: Check for actual time discontinuites in PIC TIMING payload, report to console.
  tstools_pes_inspector: Improve the timecode checking, two different types of detection now.
  tstools_pes_inspector: Many improvements related to BBC pic timing analysis
  tstools_nic_monitor: bugfix. assert and subsequent termination if ES pid was 0.
  tstools_nic_monitor: Callout in red (warning) in the stream model UI if a ES pid is less than 0x10
  tstools_nic_monitor: Generalize and add histogram code to the --measure-scheduling-stalls feature
  tstools_nielsen_inspector: Not working reliably when reading input from files.
  libltntstools: moved pcap code into ltntsools repo
  libltntstools: PCR packing improvements
  libltntstools: TR101290 improvements related to PMT alerts always being raised.
  all: any tools using pcap were updated to use local code instead of libltntstools

* Mon Sep  8 2025 Steven Toth <steven.toth@ltnglobal.com> 
- v1.38.5
  libltntstools: moved code that referenced ffmpeg
  ltntstools: added code pulled from libltntstools related to ffmpeg
  tstools_nic_monitor: adjusted to use relocated ffmpeg related code
  tstools_nic_monitor: Added curl as a dep. Fully enable the --http-json-reporting feature.
  tstools_nic_monitor: Limited support for SRT monitoring in PCAP mode only.
  tstools_clock_inspector: Set the current time and report it, if we're not getting the time from the PCR
  tstools_clock_inspector: Output stream name when reporting a CC error.
  tstools_clock_inspector: Improve console message if input stream is torn down or aborted (srt).
  tstools_clock_inspector: moved packetlength != 1316 into base library
  tstools_clock_inspector: Report the bitrate to the console using PCRs as a computation
  tstools_clock_inspector: Remove a spurious avio_read() call that goes to console.
  tstools_clock_inspector: add verbose mode. Add synthesized STC measuremented based on rebasing PCR
  tstools_sei_unregistered: fixed compiler symbol warning
  tstools_bitrate_smoother: Added -S option to expose smoother runetime statistics to console.
  tstools_pes_inspector: Add VBV functionality.
  tstools_pes_inspector: New -s SEI report that finds all types of H.264 SEI and reports it with usage count
  tstools_pes_inspector: adjusted to use relocated ffmpeg related code, and simplified NALBitReader code.
  tstools_pes_inspector: relocated common strip RBSP function into core library, then leverage.
  caption_analyzer: adjusted to use relocated ffmpeg related code
  caption_analyzer: caption_analyzer: in verbose mode dump tuples to console
  caption_inspector: leverage common RBSP stripping func.
  nielsen_inspector: adjusted to use relocated ffmpeg related code
  nielsen_inspector: fix a spelling error in console help
  nielsen_inspector: TERMINATE if the application has no internal nielsen decoder linked into the project
  nielsen_inspector: disable silent mode, renable message output
  nielsen_inspector: enable AVIOD stream end messages
  nielsen_inspector: Wasn't decoding MP2/AAC/AC3 audio. Fixed/tested with 2.0 on all 3 codecs and 5.1 on AC3.
  all: signed compare checks enabled. Squash lots of subsequent compiler warnings
  libltntstools: moved source-rcts from the core library into the ltntstools repo
  libltntstools: added packetlength != 1316 detection into base library
  libltntstools: klringbuffer: fix cpp warnings about assignments
  libltntstools: stats layer. Added automatic calculation of 5 second IAT high water mark.
  libltntstools: Added front-half of a demux layer framework, for future use.

* Wed May 21 2025 Steven Toth <steven.toth@ltnglobal.com> 
- v1.36.4
  all tools: bugfix with tools stalling when reading RTP from file.
  tstools_clock_inspector: Add SDT, NIT, EIT etc to pid dump report
  tstools_pat_inspector: tool stalls if PAT has no programs defined
  tstools_si_inspector: tool stalls if PAT has no programs defined
  tstools_si_inspector: stop processing PAT/PMTS tables after the first set is received. (use -a to receive all)
  tstools_si_inspector: Added H.265 to the detect stream types 
  tstools_pes_inspector: enable passing decimals for -P option
  tstools_pes_inspector: Change the -A ac3 formatting to fix readability issues.
  tstools_pid_drop: fixed a confusing console output message
  tstools_stream_verifier: Minor performance improvement via new libltntstools api.
  tstools_nic_monitor: -d -n memory leak fixed, regression since v1.34.2
  general: bump all the copyright dates to 2025
  libltntstools: pes extraction updates fixing weird ac3 decoding issues
  MacOS: Fixups for various tools to adjust how PCAP headers are interpreted (were broken).

* Thu Apr  3 2025 Steven Toth <steven.toth@ltnglobal.com> 
- v1.34.2
  tstools_nic_monitor: Slight console improvement when accidently tool ran without sudo privs
  tstools_nic_monitor: Small performace inprovement when we generate a json timestamp
  tstools_nic_monitor: HTTP posting JSON improvements
  tstools_nic_monitor: Speedup the UI refresh and processing of keyboard commands
  tstools_nic_monitor: When terminating the application, don't linger in any pcap callbacks.
  tstools_nic_monitor: Move slightly expensive streammodel_write calls into the deferred worker.
  tstools_nic_monitor: (Experimental) Support for reporting 'Out of Order UDP frames' in PID report. (disabled)
  tstools_nic_monitor: added debug code (disabled) to measure pcap callback performance
  tstools_nic_monitor: microburst measurements are now DISABLED by default. Use --measure-microbursts to enable
  tstools_nic_monitor: segfault when attempting to forward to option 8 or option 9.
  tstools_clock_inspector: Overhaul the -L linear trend code
  tstools_clock_inspector: Add option -B to specific reporting interval in seconds
  tstools_clock_inspector: cleanup report thread termination, add rsquared calculation, cleanup test vectors, bit of a patch bomb, various valgrind fixes
  tstools_pat_inspector: Remove unwanted 'aborting' messages
  tstools_pes_inspector: Add option to dump some of the AC3 audio frame headers (See -A)
  tstools_pes_inspector: Moved AC3 core functionality into libltntstools
  tstools_slicer: Change how we search for PCRs from reverse to forward.
  tstools_scte35_inspector: Added support for MPTS streams, multiple SCTE35 pids and video streams.
  tstools_scte35_inspector: Added support for -J json trigger output in either pretty or compressed formats.
  tstools_bitrate_smoother: bitrate_smoother: segfault after recent patchset fixed
  tstools_caption_analyzer: first versioon of a tool to query teletext/cea608 captions, detect language and count word usage
  tstools_si_streammodel: Significant CPU performance improvements
  tstools_si_streammodel: Add a signal handler so valgrind sees a clean termination during leak checks
  tstools_stream_verifier: segfault fix on startup
  tstools_stream_verifier: improvements with how we feed the bitrate smoother, helps with higher bitrates (up to 500mbps)
  tstools_stream_verifier: debug feature to record any received stream to disk. Disabled in all builds
  core: Massive set of performance improvements to most tools and underlying libary (chris.kennedy@ltnglobal.com)
  core: Updated version of libklscte35 as a depedency, most impacts scte35_inspector.
  core: Streammodel improvements for lowering cpu load.
  core: Experimental - support for Statics and packet out of order detection.

* Tue Dec  3 2024 Steven Toth <steven.toth@ltnglobal.com> 
- v1.33.1
  tstools_clock_inspector: When reporting slope, print the number of entries in the trend and the PID (easier scripting).
  tstools_clock_inspector: Assign a wingle walltime to a packet so all walltime reports don't including processing drift.
  tstools_clock_inspector: convert some var storage from int to uint - be consistent
  tstools_clock_inspector: Put every pts-to-scr diff sample into the trend, not just once a second.
  tstools_clock_inspector: Print and linear trends to console on exit, if enabled.
  tstools_clock_inspector: DTS, output the difference when measured to SCR to the console.
  tstools_clock_inspector: DTS, add a linear thrend to print it, as needed.
  tstools_clock_inspector: When printing a linear trend, show date and time for easier scripting.
  tstools_clock_inspector: Don't initialize a DTS trend unless a DTS is detected
  tstools_clock_inspector: Hide all of the trend supporting data printing, behind multiple -L invocations.
  tstools_clock_inspector: Use multiple -L optoins to save content to disk (autogenerated filename)
  tstools_clock_inspector: Compute and report on how many SCR ticks and walltime uS it takes to receive an entire PES.
  tstools_clock_inspector: bugfix when computing PCR interval per pes.
  tstools_clock_inspector: Hide new feature 'PES took X ms' behind the -Y command line option, default disabled.
  tstools_pes_inspector: Added option -G to save ES payload to seperate files.
  tstools_bitrate_smoother: Added option -Z to re-write PMT to reflect removed pids.
  libltntstools: bitrate smoother library adjustment help with smoother the ltn mux (regression)

* Mon Sep  9 2024 Steven Toth <steven.toth@ltnglobal.com> 
- v1.32.1
  tstools_nic_monitor: bugfix. Log report page down segfault.
  tstools_pes_inspector: Further enhancements to the pic timing extraction experimental tooling.
  tstools_clock_inspector: Adjustment to calculations to compensate for clock wrap when computing long-running overall drift
  library: ltn_packet_pes_parse() more robustness checks against reading past the end of the bitstream
  tstools_clock_inspector: bitstream reader abort with BBC-NA feeds, randomly.
  tstools_tr101290_analyzer: only print the event report in verbose mode
  tstools_tr101290_analyzer: change event report printing to stdout.
  tstools_(all_tools): switched dprintf() calls from stdin to stdout
  tstools_clock_inspector: adjust SCR report to show walltime as a string, not STREAM TIME as a string
  tstools_clock_inspector: Added -Z to supress NEW timing violation messages
  tstools_clock_inspector: Added -L to optional product PTS to SCR linear trending report.

* Tue Aug 20 2024 Steven Toth <steven.toth@ltnglobal.com> 
- v1.31.1
  tstools_nic_monitor: bugfix. Curl http post mechanism would leak sockets
  tstools_tr101290_analyzer: Added PCAP support
  tstools_bitrate_smoother: Print Tool version and command line args every 24hrs.
  tstools_bitrate_smoother: Fixed unwanted additional latency of (typically) 30ms.
  tstools_pes_inspector: Optional arg whjich finds PIC TIMING structs and does a basic parse.
  tstools_pes_inspector: Order PES callbacks for PIC_TIMING in proper temporal order.
  libltntstools: various fixes to libltntstools, code safety, small cleanups
  libltntstools: PES_EXTARCTOR: Add API top reorder callbacks by PTS ascending order
  tstools_clock_inspector: Add support for DTS vs walltime drift measurement
  tstools_pmt_inspector: Dump PMT packet in hex in verbose level 2 or higher.
  tstools_nic_monitor: Added support for -i udp://address:port multicast inputs

* Wed Feb  7 2024 Steven Toth <steven.toth@ltnglobal.com> 
- v1.30.0
  tstools_si_inspector: Support for decoding and showing Teletext/WST PMT stream descriptors
  tstools_si_inspector: Print correct stream type for JPEG-XS
  libltntstools: stats improvements for how we measure pcr walltime, new API to retieive last drift measurement.
  libltntstools: stats improvements - PCR jitter histogram now makes it clear the value is absolute
  tstools_clock_inspector: Added support to calculate (for live streams) SCR vs walltime drift (ms)
  tstools_clock_inspector: Added support to calculate (for live streams) PTS vs walltime drift (ms)
  tstools_clock_inspector: Adjusted SCR column headers for easier reading.
  tstools_nic_monitor: Added measure-scheduling-stalls feature to check scheduler performance on questionable servers.
  codebase: compiler redefined UDP header source, lots of tools needed structure field name references adjusted.

* Tue Feb  6 2024 Steven Toth <steven.toth@ltnglobal.com> 
- v1.29.0
  tstools_clock_inspector: Output console help when no args are specified
  tstools_clock_inspector: Output console examples of commands
  tstools_clock_inspector: Output seconds and ms of walltime on each SCR report to console.
  tstools_clock_inspector: Output to console kernel socket buffer sizes on startup.
  tstools_clock_inspector: Memory usage continually grows when when -R (time ordered lists) isn't required.
  tstools_clock_inspector: Change error warning on commandline when -i is used, to be more helpful.
  tstools_clock_inspector: Adjust SCR report header to tidy up whitespace.
  tstools_clock_inspector: Adjust SCR report line for file hexposition to support 9 digits
  tstools_sei_latency_inspector: Added support for PCAP inputs.
  tstools_pes_inspector: Changed typo in command line help from H.266 to H.265
  tstools_pes_inspector: Added -F option to write H.265 NALS to disk
  tstools_nic_monitor: Segfault on shutdown, use after free relating to the object hash/cache.
  tstools_nic_monitor: Bugfix with -i option when using ts file input. non 7*188 frames were discarded and created errors.
  tstools_nic_monitor: Histogram (right side) percentages after reset were inaccurate
  tstools_bitrate_smoother: Disabled RTP processing short term - to work around an Ops performance issue.
  tstools_bitrate_smoother: Segfault when terminating tool if no input packets were received.
  tstools_bitrate_smoother: Added option to drop one or more pids via -R

* Mon Oct 16 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.28.0
  tstools_clock_inspector: Show SCR/PCR time in friendly ascii format on SCR lines.
  tstools_clock_inspector: Add -t arg to stop tool after N seconds.
  tstools_sei_unregistered: Add support to -c option to find HEVC SEI caption sequences.
  tstools_sei_unregistered: buffer search adjustment
  tstools_nielsen_decoder: Failed to startup, error "unable to add audio stream"
  tstools_nic_monitor: Automatically reset all stats after startup.
  tstools_sei_latency_inspector: Experimental tool to calculate video processing latency between sampling points.
  tstools_nic_monitor: segfault with extreme low bitrate non video streams, when using 'multicast' filter.

* Mon Apr 24 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.27.0
  tstools_bitrate_smoother: Add support for RTP stream smoothing.
  tstools_nic_monitor: Ensure the pcap callback is not batched every 200ms. (Only occurs on later libpcap/Ubuntu releases)
  tstools_ntt_inspector: Leverages/inherits adjusted pcap immediate mode latency.
  tstools_scte35_inspector: Leverages/inherits adjusted pcap immediate mode latency.
  tstools_smpte2038_inspector: Leverages/inherits adjusted pcap immediate mode latency.
  libltntstools library: Ensure the pcap callback is not batched every 200ms. (Only occurs on later libpcap/Ubuntu releases)
  libltntstools library: Added experimeental smoother-rtp framework.

* Wed Apr 19 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.26.1
  tstools_nic_monitor: Attempt to detect significant sub second bitrate bursting. Calculate bitrates at 100 and 10ms intervals.
  tstools_nic_monitor: In UI IAT report mode, show the highest bitrate measured for 100ms and 10ms bins (projected into a 1second value)
  tstools_nic_monitor: In stats file logging mode, log the highest bitrate measured for 100ms and 10ms bins (projected into a 1second value)
  tstools_nic_monitor: In stats file logging mode, change the label iat= to iat1000=
  tstools_nic_monitor: In UI help menu, change help text related to stream selection controls.
  tstools_nic_monitor: In Model report, add decimal pids to UI view.
  tstools_nic_monitor: In UI mode with audio lang descriptors, avoid iso639 buffer overflow.
  tstools_pid_drop: Removed counter options. Added 0x2000 Add/Remove options. Overall simplifications.
  tstools_pid_drop: Added examples to console usage/help.
  tstools_scte35_inspector: Assert/abort during parsing of specific NBA streams.
  tstools_scte35_inspector: Free up on exit a one-time small memory allocation (valgrind)
  libltntstools library: throughput_hires: Taking more CPU time than necessary when calculating precise timing measurements.
  libltntstools library: pes-extractor: Avoid Assert/segfault, don't parse pes frames less than 8 bytes.

* Mon Mar  6 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.25.0
  tstools_si_inspector: In -v mode, output the per-audio stream language descriptors.
  tstools_nic_monitor: In Model report, show the detected audio language and type if present.

* Thu Feb 23 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.24.0
  tstools_bitrate_smoother: When report CC errors, be clear if its input or output related
  tstools_bitrate_smoother: LOS terminate didn't happen in all cases, found during testing.
  libltntstools library: smoother_pcr: Poor IATs occured after 26.5hrs of runtime.
  libltntstools library: smoother_pcr: Slow underrun and exhaustion of latency buffer
  libltntstools library: smoother_pcr: Exhausted the latency buffer due to poor time scheduling in extended runtimes.

* Thu Feb  2 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.23.0
  tstools_bitrate_smoother: Fixed segfault on exit, use after free.
  libltntstools library: smoother_pcr: Leaking pcr objects slowly over time.
  libltntstools library: smoother_pcr: Bug during PCR significant changes, leaking to output stalls, high CPU and memory growth.
  libltntstools library: smoother_pcr: Gracefully hand the case where the PCR shifts by more than 15 seconds in either direction.

* Fri Jan  6 2023 Steven Toth <steven.toth@ltnglobal.com> 
- v1.22.0
  tstools_nic_monitor: Changed all use of library pid stats use from a static to dynamic allocations.
  tstools_nic_monitor: Opt in new feature (measure-sei-latency-always), measure latency through a websockets/Arc relay.
  tstools_nic_monitor: Adjust developer option to show a new struct size
  tstools_nic_monitor: Additional ptr safety checks around mallocs (we were having random segfaults)
  tstools_nic_monitor: Move rtp analyzer initialization into RTP specific processing, reduces overall memory usage by 2.5MB
  tstools_nic_monitor: Reduce per stream memory usage by 7MB with better stats caching.
  tstools_nic_monitor: Adjust on-screen help options. 
  tstools_nic_monitor: Implement Clock reporting. Measures PCR intervals and jitter.
  tstools_nic_monitor: Added report-memory-usage option, disabled by default
  tstools_nic_monitor: Show Rx and Tx bitrate totals in the interactive UI
  tstools_nic_monitor: rtp-analyzer: formatting issue related to massive timestamps fixed
  tstools_bitrate_smoother: Changed all use of library pid stats use from a static to dynamic allocations.
  tstools_nielsen_inspector: Bugfix: Compile time issue preventing ALL audio code detection.
  tstools_nielsen_inspector: Raise a sensible error and exit, if the SDK isn't found during runtime.
  tstools_scte35_inspector: During trigger reporting, show the last video pts time in a human readable time format.
  tstools_scte35_inspector: Don't hang after analyzing a file, recognize end of file and terminate cleanly.
  tstools_smpte2038_inspector: Don't hang after analyzing a file, recognize end of file and terminate cleanly.
  tstools_pes_inspector: Don't hang after analyzing a file, recognize end of file and terminate cleanly.
  tstools_clock_inspector: Only report 'processing' percentage if the input is a file.
  general: Slight adjustment to the tool launch process, tstools_bitrate_smoother1..X are valid binaries.
  libltntstools library: rtpanalyzer: avoid freeing a histogram if it wasn't previously allocated
  libltntstools library: stats: add pcr interval and jitter measurements for any detected PCRs
  libltntstools library: adjusting stats framework to issue alloc/free/clone methods (making space for new functionality)

* Tue Nov 22 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.21.0
  tstools_nic_monitor: Bugfix. Segfault on exit, if you didn't specify -F for a custom filter. Safe, but annoying.
  tstools_nic_monitor: Added some basic RTP header analysis with console reporting.
  tstools_nic_monitor: Added option --report-rtp-headers to report RTP headers to console.
  tstools_nic_monitor: Removed HTTP Push from --http-json-reporting option, removed need for curl and shared dep libs complexity.

* Mon Nov 14 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.20.0
  tstools_nic_monitor: Don't show a bogus PCR measurement in Model View for program number zero.
  tstools_nic_monitor: Avoid SRT buffer warnings with high jitter and bursty streams
  tstools_nic_monitor: Display SDT Service name / provider if available in the model view.
  tstools_nic_monitor: Fix a one-time 46byte leak on shutdown.
  tstools_nic_monitor: Fix a memory caching issue introduced in v1.17. Extended use would exhaust system ram.
  tstools_igmp_join: Overhaul tool, reduced cpu usage and support up to 64 joins on a single nic.

* Thu Nov  2 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.19.0
  tstools_bitrate_smoother: Adjust console help example command, remove -b and replace with -l.
  tstools_bitrate_smoother: Feature. Add option -L to terminate process after N seconds of input LOS.
  tstools_bitrate_smoother: Report system socket buffer sizes on the console.
  tstools_bitrate_smoother: Feature. Discover PCR pid automatically.
  tstools_bitrate_smoother: Show dates/times in log messages for important events.

* Thu Oct 13 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.18.0
  tstools_si_inspector: When dumping descriptors, add decoding for AVC_Video_Descritor type.
  tstools_si_inspector: Reflect the fact we support RTP in the online help.
  tstools_smpte2038_inspector: Bigfux. Fixup CTRL-C termination issue.
  tstools_smpte2038_inspector: Added support for RTP/ source-avio input.
  tstools_scte35_inspector: Reflect the fact we support RTP in the online help.
  tstools_si_streammodel: Reflect the fact we support RTP in the online help.
  tstools_pes_inspector: Reflect the fact we support RTP in the online help.
  tstools_pat_inspector: Add RTP support. General code tidy up. Updated online help.
  tstools_pmt_inspector: Add RTP and stream support. Overhaul / tidy up and better online help.
  tstools_sei_unregistered: Add RTP support, migrate to the source-avio framework.
  tstools_nielsen_inpector: Add RTP support, migrate to the source-avio framework.
  tstools_ntt_inspector: Fixes for printing status line in pcap mode and flushing stdout
  
* Thu Oct 13 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.17.0
  tstools_nic_monitor: Update console help to show correct recording locations.
  tstools_nic_monitor: Feature. Add --show-h264-metadata open to show more advanced H264 codec statistics (experimental - opt in).
  tstools_nic_monitor: Man page removed
  tstools_nic_monitor: UI Log. Remove leading space before : seperator in log messages, and allow log lines greater than 80 chars
  tstools_nic_monitor: Initialize internal log document before we initialize TR101290 (future feature)
  tstools_nic_monitor: When TR101290 is enabled (future), place all messages into the UI log (L key) for user view
  tstools_nic_monitor: Feature: Added --http-json-reporting feature to http post json stats to a remote server (Experimental)
  tstools_nic_monitor: Adding libcurl / libjsonc as deps. All are present on centos7 and almalinux 8.4
  tstools_nic_monitor: Improvements in --show-h264-metadata mode when showing H264 codec information for main profile codecs.
  tstools_slicer: Update the console help, the description for -l -s -e were missing.
  tstools_smpte2038_inspector: bugfix in libklvanc dependency, 2038 parsing crash with test case MEM_ATL.
  tstools_smpte2038_inspector: In auto-detect pid mode, if we don't detect a pid, terminate with a NO PID found hekpful message.
  tstools_smpte2038_inspector: Support proper terminate if the user initiates CTRL-C
  tstools_smpte2038_inspector: minor console help verbage cleanup
  tstools_pes_inspector: Add support -E to record H.264 nals to individual files for offline analysis.
  tstools_pes_inspector: Add support -T to produce fullsize h264 thumbnail jpegs every 5 seconds. (disabled in production builds)
  tstools_pes_inspector: Improve -T support to also produce 160x90 thumbnails (disabled in production builds)
  tstools_pes_inspector: Switch to source-avio frame for better RTP handling.
  tstools_si_streammodel: Switch to source-avio frame for better RTP handling.
  tstools_scte35_inspector: Bugfix. Segfault on exit when no SCTE35 detected in stream.
  tstools_scte35_inspector: Bugfix. Misdetected RTP inputs.
  tstools_si_inspector: Bugfix. Misdetected RTP inputs.
  tstools_ntt_inspector: New tool added, to help monitor NBA tissot data in SMPTE2038 streams.
  tstools_ntt_inspector: minor console help verbage cleanup
  tstools_nielsen_inpector: Fix new compiler warning comparison between signed and unsigned integer expressions
  tstools_asi2ip: Fix compiler new compiler warnings re set but unused vars
  tstools_ffmpeg_metadata: Fix new compiler warning re signed vs unused usage. Removed unused signal handler

* Thu Sep  1 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.16.0
  tstools_nic_monitor: Feature. Added support for an SRT input urls, monitor an SRT feed. -i srt://1.2.3.4:5678
  tstools_nic_monitor: Add LTN Encoder latency measurement (in ms) to -d -w log files, or 'n/a' when not detected.
  tstools_nic_monitor: Adjust -d -w logfiles to report maxIAT for the last -n seconds, instead of the max IAT since the stats were reset.
  tstools_nic_monitor: Moved 6-7 developer console messages (settings) into -v verbose mode, if people still need them.
  tstools_nic_monitor: Bug. Attempting to record from FILE or SRT input would not create a recording.
  tstools_nic_monitor: Missing enclat "n/a" value in stats files, when non-ltn encoder detected.
  tstools_pes_inspector: Add support -4 for measuring H.264/AVC per-NAL bitrate throughput for live streams.
  tstools_pes_inspector: Add support -5 for measuring H.265/HEVC per-NAL bitrate throughput for live streams.
  tstools_pes_inspector: In H265 NAL bitrate measure mode, change a Padding NAL console description to be more helpful.
  tstools_scte35_inspector: If a trigger fails to parse, report the issue instead of ignoring it.
  tstools_pid_drop: Add support for multiple concurrent pids to be dropped.
  tstools_clock_inspector: Removed a spurious break during command processing, no impact to users.
  tstools_stream_verifier: Switch from custom reframer to common library code
  tstools_bitrate_smoother: Switch from custom reframer to common library code
  tstools_bitrate_smoother: Known issue. Upstream packet loss disrupts processing, process has to be restarted.

* Mon Aug  8 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.15.1
  tstools_udp_capture: Tool removed. Deprecated in v1.9.0. See tstools_igmp_join if you need IGMP tooling. 
  tstools_nic_monitor: The default location for all tr101290 logs is /storage/ltn/log, or /tmp if it doesn't exist, or a user override.
  tstools_nic_monitor: Feature. Adjust -i option to analyze in realtime transport files from disk.
  tstools_nic_monitor: Refactored the way we processing command line args to make room for future needs.
  tstools_nic_monitor: Make the UDP port forwarding addresses configurable, see --udp-forwarder in help.
  tstools_nic_monitor: Changed -O option to explicit --danger-skip-freespace-check option.
  tstools_nic_monitor: Fixed broken -1 option. Replaced with new syntax, see --measure-scheduling-quanta.
  tstools_nic_monitor: Removed an unhelpful 'Stream PMT didn't arrive X vs Y messages, mostly seen in freeze UI mode.
  tstools_nic_monitor: Show the D.HH:MM:SS.ms PCR in the model report. (Takes a few seconds to appear).
  tstools_nic_monitor: Bugfix, -D prefix not working and allowing arbitrary file prefixes.
  tstools_nic_monitor: Feature. Add SMPTE2038 registration description Yes / No when detected in Model UI.
  tstools_srt_transmit: Feature. Playout SPTS/MPTS MPEG-TS files from disk in realtime to a SRT receiver.
  tstools_smpte2038_inspector: Output helpful message and stream service information if the smpte2038 pid isn't found.
  tstools_smpte2038_inspector: Improvements related to EVERTZ XPS SMPTE2038 detection.
  tstools_igmp_join: Removed some unused context vars (code tidy up).
  tstools_bitrate_smoother: Removed hard output bitrate arg requirement, using jitter protection latency (ms) instead.
  tstools_bitrate_smoother: Adjust help description for latency, show default value (in ms).
  tstools_bitrate_smoother: Adjust verbose features. Add mode to show current stream PCR times in human readible formats.
  tstools_bitrate_smoother: Ensure output UDP frames are always 1316 in length.
  tstools_sei_unregistered: Add support -c for searching for H.264 SEI Caption headers
  tstools_sei_unregistered: Add support -f for searching for H.264 SEI Filler Padding headers
  tstools_sei_unregistered: Add support -P for dumping all NAL types (including padding)
  tstools_pes_inspector: Add support -4 for measuring H.264 per-NAL throughput for live streams.
  tstools_si_inspector: Add optional debug when verbose levels raised.

* Wed May 25 2022 Steven Toth <steven.toth@ltnglobal.com> 
- v1.14.0
  tstools_scte35_inspector: Feature. Add support for live streams via pcap/nic interfaces.
  tstools_scte35_inspector: Feature. Autodetect audio and video pids (SPTS only).
  tstools_scte35_inspector: Feature. Show the future ad break time measured in milliseconds.
  tstools_si_streammodel: Feature. Add support for url live srteams as input.
  tstools_nic_monitor: Feature. -O Don't stop recording when disk has less tha 10pct free. (Danger).
  tstools_pes_inspector: When operator doesn't ask for payload parsing, indicate this when dumping packets. Better clarity.
  tstools_pes_inspector: Behaviour change. Show PES headers by default, add an opt out argument. Helps with SMPTE2038 debug.
  general: Fixed various OSX compile time issues, disabled certain tools on OSX (asi2ip).
  tstools_smpte2038_inspector: Feature. New tool to auto-detect SMPTE2038 messages and dump them for inspection. NIC/PCAP, file or live stream.
  tstools_nic_monitor: change IAT row reporting to MAX iat measure in ms, removed current and low watermark value.
  tstools_nic_monitor: When MAX IAT exceeds 45ms, draw the UI row in red for warning, with a configurable options -I for adjustment.
  tstools_nic_monitor: Write recordings to /storage/packet_captures by default, if the dir exists. Else, /tmp
  tstools_nic_monitor: Feature. Add max iat metric to summary and detailed stats log files, and ! indicator if the max IAT was exceeded.
  tstools_nic_monitor: show indicator flags for IAT and frame not eq 1316 packing issues
  tstools_nic_monitor: show indicator flags for duplicate streams
  tstools_nic_monitor: In summary stats files, don't continiously output data for old and stale streams.
  tstools_nic_monitor: In detailed stats files, don't continiously output data for old and stale streams.
  tstools_nic_monitor: In summary stats files, add the warning indicator flags 'flags=---' summary
  tstools_nic_monitor: In detailed stats files, add the warning indicator flags 'flags=---' summary
  tstools_nic_monitor: In the (debug) json probe-output, add the warning indicator flags 'flags=---' summary
  tstools_nic_monitor: Feature. Added Log View 'L' to track CC stream errors over time (use page up/dn to scroll log)

* Wed Apr 20 2022 Steven Toth <stoth@ltnglobal.com> 
- v1.13.2
  tstools_nic_monitor: Bugfix. Linear memory over-allocation / leak with large number of streams.

* Thu Apr 14 2022 Steven Toth <stoth@ltnglobal.com> 
- v1.13.1
  tstools_stream_verifier: Feature. Modify -o option to support and output URL for live streaming.
  tstools_stream_verifier: Improvements for bitrates above 20mbps. Rated now for 800mbps.
  tstools_nic_monitor: Feature. On the console report, display the start/end time for the stats period.
  tstools_nic_monitor: Known issue. Multiple LTN encoders in MPTS mode, UI reports identical latencies.
  tstools_nic_monitor: Output to console file write interval (and json) interval settings on startup.
  tstools_nic_monitor: Bugfix. nic_monitor: one-time memory leak per stream in the hashing index.
  tstools_nic_monitor: Bugfix. nic_monitor: JSON related cumulative memory leak.
  tstools_nic_monitor: Feature. Significant TR101290 improvements. (Disabled for now)
  tstools_nic_monitor: Add additional fields to the json realtime stats. Load averages and nic name being inspected.
  tstools_asi2ip: New tool. Receive MPEGTS via ASI from Dektec 2172 input port, transmit to IP.
  tstools_scte35_inspector: Feature. Track the related video stream, extract and display PTS.
  tstools_scte35_inspector: Don't parse corrupted sections. (potential crash)
  tstools_scte35_inspector: Slow down calls to avio for better citizen performance.
  tstools_scte35_inspector: Verbose mode 2 now hexdumps TS packet being extracted.

* Mon Jan 10 2022 Steven Toth <stoth@ltnglobal.com> 
- v1.12.0
  tstools_nic_monitor: Bug. Intermittent segfault when resizing window (mostly seen in IAT report mode).
  tstools_nic_monitor: Bug. -w -d console help confusing, correct the description.
  tstools_nic_monitor: Bug. From 1.11, causes file reports to grow rapidly and uncontrolled. Fixed.
  tstools_nic_monitor: Bug. Improvements to -w -d reports so they're fully seperate reports now.
  tstools_nic_monitor: Bug. Fix black rows in the UI if UDP streams are low bitrate or difficult to detect.
  tstools_nic_monitor: Feature. Add a '@Report Begins at <timestamp>' on summary and detailed stats reports, on startup.
  tstools_nic_monitor: Feature. Socket process drop stats now reset to zero, along with other stats, during 'r'
  tstools_nic_monitor: Feature. Add ! indicator in detailed reports per pid, if the value has changed.
  tstools_iat_tester: Add option to randomize packet intervals between 0us and an upper boundary.
  tstools_bitrate_smoother: Add command line example to the console help. (Not production ready)

* Wed Dec  1 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.11.0
  tstools_nic_monitor: Fix unwanted behavior. Prevent -w . or -d . from creating hidden stats files
  tstools_nic_monitor: Bug. socket/report view didn't show bindings to 0.0.0.0:port processes
  tstools_nic_monitor: Feature (disabled). Report PSIP/stats via http/JSON to remote push servers, or UDP, internal dev usage.
  tstools_nielsen_inspector: Feature. Detect Nielsen codes in UDP / Compressed audio stream. (Stereo only MP1/L2- for now).

* Wed Nov 17 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.10.0
  tstools_nic_monitor: Bug: debug bytes appeared on screen during probe phase in UI mode.
  tstools_nic_monitor: Feature - Limited ability to forward an incoming stream to one of three multicast destinations.
  tstools_nic_monitor: Feature - Display processes associated with a UDP stream, and show their socket buffer stats (IPv4 only)
  tstools_nic_monitor: New tool. CBR Bitrate smoother added (NOT CERTIFIED YET, NOT FOR GENERAL USE).
  tstools_nic_monitor: Improvements to support multiple PMTs on a single PID, in model report mode.
  tstools_scte35_inspector: Segfault when processing multipacket SCTE35 table sections.
  
* Tue Aug 31 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.9.0
  tstools_nic_monitor: Add UI support for showing a service information report
  tstools_nic_monitor: In the UI, Show SCTE35 status of the upstream encoder (enabled or not).
  tstools_nic_monitor: In the UI, Show the LTN Encoder version in the UI if it's detected in the stream.
  tstools_nic_monitor: Overhaul the UI menu and add a help page.
  tstools_nic_monitor: Add support for 'lo' loopback interfaces, and any interface even if BROADCAST is not enabled.
  tstools_nic_monitor: Avoid segfault when enumerating network interfaces that don't have an IP address configured.
  tstools_nic_monitor: Add keyboard UI support for switching recordings between PCAP and TS
  tstools_nic_monitor: Add keyboard UI support for switching recordings between segments and single files.
  tstools_nic_monitor: Add LTN Encoder latency reporting to the UI, when it's detected in the stream.
  tstools_nic_monitor: Add stream discovery, bitrate reporting and recording for ATSC3.0 A/324 CTP streams.
  tstools_nic_monitor: Don't attempt to parse random data streams as transport and create lots of console noise.
  tstools_nic_monitor: Add a new stream type "UNK" for streams that don't contain recognizable payload.
  tstools_nic_monitor: Add tool argument to request .TS recordings where possible (vs default being PCAP).
  tstools_nic_monitor: Bug: with MPTS muxes containing program 0, SCTE Registration is being shown.
  tstools_nic_monitor: adjust pcap buffers size upwards to better support 2Gb/ps monitoring.
  tstools_nic_monitor: Indicate the number of input streams in the UI.
  tstools_nic_monitor: Optimize performance for 100x20Mbps (2Gb/ps), increase thread performance significantly.
  tstools_nic_monitor: bugfix related to disappearing cursor at the bottom of the UI list.
  tstools_nic_monitor: Detect and support limited monitoring of SMPTE2110 video, audio and anc streams.
  tstools_scte35_inspector: New tool added to display SCTE35 messages from file or network.
  tstools_ffmpeg_metadata: New tool to extract/view human meaningful metadata from recordings
  tstools_udp_capture: Arg -E added to return a non-zero result code if any CC errors are detected. (harvester)
  tstools_pcap2ts: Add raw mode extraction so that RTP and A/324 streams can also be extracted from pcap files.
  tstools_clock_inspector: Massive performance optimization, 17GB stream analyzed in 3 minutes instead of 2hrs.
  tstools_igmp_join: New tool that issues IGMP joins for specific multicast streams on specific NICS.
  tstools_slicer: New tool that index transport files, can extract MPTS/SPTS segments based on PCR time.
  tstools_slicer: Added support for MPTS and multiple PCR pids, with auto-detection.
  tstools_sei_unregistered: New tool added, search for SEI UNREGISTERED arrays in video files.
  tstools_udp_capture: deprecated. Please switch to using nic_monitor and igmp_join tools.
  tstools_stream_verifier: New tool. Used to generate playout streams with counters, and verify them.
  tstools_pes_inspector: New tool to extract PES objects from transport streams.
  tstools_clock_inspector: Added support for live UDP streams.

* Thu Jun 10 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.8.3
  tstools_udp_capture: Slow down the UI refresh from 25ms to 250ms
  tstools_udp_capture: Bugfix related to high levels of CPU usage and excessive memory growth
  tstools_nic_monitor: UI command H to hide a row, U command unhides all hidden rows.
  tstools_nic_monitor: Ensure recorded files are owned by the calling user, not root.
  tstools_nic_monitor: Console UI option 'I' to show IAT histograms.
  tstools_nic_monitor: Show IAT histograms when the app terminates.
  tstools_nic_monitor: Write IAT histograms to the detailed log files.
  tstools_nic_monitor: Command line option -R to auto record all streams on startup as PCAPS.
  tstools_nic_monitor: Silently abort recordings if the target filesystem is 90% full.
  tstools_nic_monitor: bugfix: stats files were not being created unless operator in UI interactive mode.
  tstools_nic_monitor: Various small leaks and fixes as a result of running valgrind.
  tstools_nic_monitor: Reduced CPU usage when recording 210mb streams.
  tstools_nic_monitor: Improvements to the error reporting if the user passes and bad network interface name.
  tstools_nic_monitor: Append a ! character to the cc error count in stats files, if the stat changes since the last report.
  tstools_nic_monitor: Display a yellow warning in the UI if the recorder I/O backlog is unusually high (busy disk).
  tstools_nic_monitor: Minor man page adjustments
  tstools_pcapts: Tool updates to ease packet interval histogram inspection.
  tstools_pcapts: Bugfix, showing the wrong IP address in -v mode.
  tstools_pcapts: Bugfix, stop and start recordings in UI mode could sometimes lead to partial writes at the end of PCAP file.
  manpage: Added a man page for tstools_pcapts

* Thu Jun 10 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.8.2
  tstools_nic_monitor: In recorded filenames, replace : with .
  tstools_nic_monitor: Using update segmentwriter from libltntstools for file creation.
  tstools_nic_monitor: Render file and segment recording details in the interactive UI.
  tstools_nic_monitor: Add feature to count packets that are not 7 * 188 in length.

* Tue May 18 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.8.1
  tstools_nic_monitor: Memory leak while recording.
  tstools_nic_monitor: One time memory leak when segment_writer (recording) finishes.
  tstools_nic_monitor: Adjusted UI formatting in PID Report mode (wider Packet Count column).
  tstools_nic_monitor: PID Report new feature, count and show when UDP packets are not 7 * 188 long.

* Wed May 12 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.8.0
  tstools_nic_monitor: Record option now creates 1m pcap segment files (use mergecap to join recordings)
  tstools_nic_monitor: Cut/paste improvement. Add a 'freeze' UI command. (Stats continue to be counted silently)
  tstools_nic_monitor: Automatically sort the rows by destination ip:port, rather than random/discovery order.
  tstools_nic_monitor: Moved the current time to lower left.
  tstools_nic_monitor: Put the datetime the tool was started lower right, and update it when a reset occurs.
  tstools_nic_monitor: Change the format that 'PacketCount' is show to include three digit delimiters.
  tstools_nic_monitor: Grow the size of each line by a few characters to accomodate longer packet counters.
  tstools_nic_monitor: Detect duplicate sources sending to the same multicast ip:port and mark as error in UI.
  tstools_nic_monitor: When the tool exits, show the PCAP driver packet dropped stats in the output.
  tstools_nic_monitor: Overhaul pcap recording to better handle high I/O on the platform, reworking internal threads.
  tstools_nic_monitor: Adjusted PCAP buffering again for even higher workloads.
  tstools_nic_monitor: Convert to using the segment writer for recordings.
  tstools_nic_monitor: TR101290 development feature disabled in the menu.
  general: Strip the binary before we make the package.
  udp_capture: Experimental changes (disabled) for a less CPU intensive UDP receiver.
  libltntstools: update segment writer to write an arbitrary file header is segmented mode.

* Fri Jan 29 2021 Steven Toth <stoth@ltnglobal.com> 
- v1.7.0
  tstools_nic_monitor: Support significantly higher bitrates without packet loss in dropped or CC stats.
  tstools_nic_monitor: Support selected stream recording (pcap format) for one or more streams in the UI.
  tstools_nic_monitor: Support selected stream full pid reports in one or more streams in the UI.

* Thu Oct  8 2020 Steven Toth <stoth@ltnglobal.com> 
- v1.6.2
  tstools_nic_monitor: UI changes - show pcap buffer overruns and NIC dropped frames if errors occur.

* Mon Oct  5 2020 Steven Toth <stoth@ltnglobal.com> 
- v1.6.1
  tstools_rtmp_analyzer: Added - tool to detect drifts in stream vs walltime.
  tstools_nic_monitor: Changes to allow libpcap buffer sizes to be adjusted (packet loss in high b/w streams).
  tstools_nic_monitor: Change the bitrate calculator to use a truly high-resolution measurement.
  tstools_udp_capture: Fix an issue with -t where the tool didn't terminate after N seconds.

* Mon Jan  1 2020 Steven Toth <stoth@ltnglobal.com> 
- v1.5.0
  tstools_nic_monitor: Added - detect MPEG-TS packets on unicast addresses.

* Sat Nov  9 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.4.1
  tstools_nic_monitor: Add option -w to create detailed per-pid stats files.

* Mon Jun 17 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.3.1
  udp_capture: Bugfix - random segfault when using -t on shutdown.

* Thu May 30 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.3.0
  udp_capture: Add -t options to stop processing after N seconds.

* Tue May 28 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.2.0
  nic_monitor: Add Inter-Packet-Gap (IPG) measurement. Per TS stream, per-packet latency measurement in ms.
  nic_monitor: Add Inter-Frame-Gap (IFG) measurement. Per PCAP interface, frame latency measurement in ms.

* Tue May 28 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.1.0
  core: Fixes to not rely on libavformat private APIs
  clock_inspector: Improve accuracy of MS measurements. Measure ticks from SCR feature added.
  udp_capture: Add ability to segment the output files.
  udp_capture: Correct a command line usage arg

* Wed May  1 2019 Steven Toth <stoth@ltnglobal.com> 
- v1.0.2
  nic_monitor: man page stats files clarification
  nic_monitor: detect if we're running in sudo then chown stats files ownership accordingly back to the sudo'd uid and gid
  nic_monitor: on error condition, return a more useful error message.
  nic_monitor: Bug: -d should represent an absolue path prefix, not a directory.
  nic_monitor: Avoid compiling the core app many times. Compile onces then link each sub-binary
  build system: Various cleanups related to absolute paths etc.

* Tue Apr 30 2019 Steven Toth <stoth@ltnglobal.com> 
- Initial RPM release
  A handful of tools to record, inspect and analyze mpeg-ts files/streams.

