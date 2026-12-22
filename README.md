# Features / ISO13818-1 MPEG-TS Transport Tools
    * nic_monitor: Monitor 100's of streams concurrently for service abnormalities
    * asi2ip: A low jitter ASI to IP conversion tool, leveraging the DekTec ASI family of cards.
	* nielsen_inspector: Find and extract nielsen codes (requires proprietary SDK).
    * scte35_inspector: Extract, parse and display SCTE35 data from MPEG-TS transport streams.
    * bitrate_smoother: Take a burstly UDP stream in, output a smoother UDP stream.
    * caption_analyzer: Extract CEA608/708 captions and OP47/teletext subtitles, with dictionary checks, language detection and word counts.
    * clock_inspector: Analyze transport files, look for PTS/DTS/PCR abnormalities
    * demux_inspector: Test harness for demuxing a stream from a file, UDP socket or NIC.
    * ffmpeg_metadata: Report codecs, bitrates and stream metadata from TS or PCAP files.
	* iat_tester: TOol to test network / kernel schedule streaming jitter performance.
    * igmp_join: Issue IGMP multicast joins
    * pcap2ts: Extract transport streams from pcap recordings.
    * pat_inspector: Display one or every PAT in a transport stream. Useful for debugging version changes.
    * pes_inspector: Extract / parse PES headers from streams.
    * pid_drop: Remove or keep selected PIDs in a transport stream file.
    * pmt_inspector: Display one or every PMT in a transport stream. Useful for debugging version changes.
    * rtmp_analyzer: Decode a stream and report PTS/DTS intervals and audio/video clock drift (Linux only).
    * sei_latency_inspector: Measure overall latency from LTN SEI timing data in live streams.
	* sei_unregistered: Find unregistered SEI messages in a stransport stream.
    * si_inspector: Extract detailed service information from SPTS / MPTS streams.
    * si_streammodel: Tool that demonstrates the libltntstools framework
    * slicer: For very large TS recordings, index the file by PCR then selectively extract
    * smpte2038_inspector: Display SMPTE2038 packets from a file, UDP stream or NIC.
    * splicer: Switch between two SPTS inputs with a clean output. Highly experimental, not for test or production use.
    * srt_transmit: Play a transport file to a remote SRT receiver, rate controlled by PCR.
    * stream_verifier: Detect any kind of bit mangling or loss problems through transport.
    * tr101290_analyzer: Demonstrates how to use the framework. See nic_monitor also.
    * udp_capture: Deprecated. Use nic_monitor tool instead.

# LICENSE

	LGPL-V2.1
	See the included lgpl-2.1.txt for the complete license agreement.

## Compilation

### 1. Fetch the dependency sources

The dependencies are git submodules under `deps/`. libdvbpsi is a submodule
nested inside libltntstools, so its version follows the libltntstools pin.

    git submodule update --init
    git -C deps/libltntstools submodule update --init

Avoid `git submodule update --init --recursive`: it also checks out OpenSSL's
test and fuzzing submodules (over 1GB), which the build does not use.

### 2. Build the dependencies (CMake)

    cmake -S deps -B build-deps
    cmake --build build-deps --parallel

This builds, in order: libdvbpsi, libltntstools, librdkafka, OpenSSL, json-c,
libzvbi, libwebsockets (static), FFmpeg, libklvanc, libklscte35 and srt, all
shared unless noted. Results are installed into `build-deps/target-root/usr`; use
`-DDEPS_PREFIX=<path>` to install elsewhere.

Each dependency is copied into the build tree before it is built, so the
submodule checkouts are never modified. Patches in `deps/patches/<name>/` are
applied to every build; patches in `deps/patches/<name>/darwin/` are applied
only on macOS.

Useful options:

    -DDEPS_STRICT_ORDER=OFF   Let dependencies build independently instead of
                              stopping at the first failure.
    -DDEPS_JOBS=<n>           Parallel jobs used inside each dependency build.

After moving a submodule to a new commit, delete
`build-deps/<name>/src/<name>-stamp/<name>-download` (or use a fresh build
directory) so the new sources are copied in.

### 3. Build ltntstools (CMake)

    cmake -S . -B build
    cmake --build build
    cd rpm
    ./make-rpm.sh

This links `tstools_util` against the shared libraries from step 2 and creates
the `tstools_*` symlinks next to it in `build/src/`. Configuration fails if any
of those libraries would come from somewhere other than the step 2 build.

    cmake --install build --prefix <dir>

installs `tstools_util` and the symlinks into `<dir>/bin`.

Useful options:

    -DLTNTSTOOLS_DEPS_DIR=<dir>   Step 2 build directory (default: ./build-deps).
    -DENABLE_DTAPI=ON|OFF         DekTec asi2ip tool. On by default on macOS (a
                                  stub) and on Linux when ../sdk-dektec exists.
    -DENABLE_NTT=ON               NBA Tissot timing inspector (needs libntt).
    -DNIELSEN_SDK_DIR=<dir>       Nielsen SDK; enabled automatically if found
                                  (default: ../sdk-nielsen/package).
    -DENABLE_DEBUG=ON             Define DEBUG=1.
    -DLTNTSTOOLS_INSTALL_RPATH=.. RPATH of the installed binary.
    -DLTNTSTOOLS_BUILD_TESTS=OFF  Don't build the unit tests (default: ON).
    -DLTNTSTOOLS_SANITIZE=<type>  address (ASan + UBSan) or thread (TSan).

If an earlier autotools build left `src/clock_inspector_ws_html.h` behind,
delete it; otherwise it is used instead of the header CMake generates.

The autotools build (`./autogen.sh --build && ./configure && make`) is still
present but expects the ltntstools-build-environment layout
(`../../target-root`, `../../ffmpeg`) rather than the step 2 output.

### Unit tests

The tests cover the `tstools_nic_monitor` UI modules and run without a terminal.
They are built by the CMake build only:

    cmake --build build
    cd build && ctest --output-on-failure

For sanitizer runs, use a separate build directory:

    cmake -S . -B build-asan -DLTNTSTOOLS_SANITIZE=address
    cmake -S . -B build-tsan -DLTNTSTOOLS_SANITIZE=thread

The `deps/` libraries are not instrumented, so ThreadSanitizer can miss races
inside them or report false positives through their callbacks.

### Build prerequisites

    cmake (3.16+), make, autoconf, automake, libtool, pkg-config, rsync, patch,
    and libpcap, zlib, libcurl and ncurses development headers.

On macOS:

    brew install cmake autoconf automake libtool pkg-config

## tstools_nic_monitor interactive console

Start the console with `-M`. It needs a terminal of at least 40 columns by 8 rows:

    tstools_nic_monitor -i eth0 -M

Streams are listed at the top and reports appear below them. Press `h` for help.

One stream is always under the cursor, and any number can be tagged (marked `*`).
Report, record, forward and hide commands act on the tagged streams, or on the
cursor stream when nothing is tagged.

Moving around:

    Up Down, j k        Move the cursor, or scroll the focused view
    PgUp PgDn           Page up / down
    Home End, g G       Top / bottom
    Left Right          Scroll sideways on narrow terminals
    Tab, Shift-Tab      Cycle focus between the list and the detail views
    Esc                 Back to the list, or clear tags when already there

Detail windows (one per stream, up to 8 shown at once):

    Enter               Open a window for the cursor stream, or focus it
    x                   Close the focused window
    + -                 Resize the focused window, or the list/detail split
    z                   Full screen on / off

With no windows open, the detail panel shows reports for the tagged streams, or
for the cursor stream when nothing is tagged.

Reports:

    P  PID traffic      C  Clock            M  PSIP model
    L  Stream log       I  IAT histogram    s  Socket/process
    T  TR101290         3  SCTE-35          J  JSON probe

Streams and recording:

    Space               Tag / untag the cursor stream
    S, D                Tag all streams / clear tags
    H, U                Hide streams / unhide all
    R                   Start / stop recording
    @                   Record in segments or a single file
    $                   Record as TS or PCAP
    F                   Forward to a --udp-forwarder destination

Other:

    r                   Reset statistics
    f                   Freeze / resume the display
    m                   Mouse on / off
    h, ?, F1            Help
    q, F10              Quit

The mouse is on by default. Click a stream to select it, double-click to open or
close its detail window, and use the wheel to scroll the view under the pointer.
To select text while the mouse is on, hold Shift (Option in some macOS
terminals). Start with `--no-mouse` to leave the mouse off.

## tstools_nic_monitor REST API

The REST API is disabled by default. Enable it with `--rest-api-port <port>` when starting `tstools_nic_monitor`.

Example startup:

    tstools_nic_monitor -i eth0 -M --rest-api-port 9601

To request delivery of one or more multicast groups while monitoring, add repeatable `-a` IGMP joins:

    tstools_nic_monitor -i eth0 -a udp://239.1.1.1:4099 -M --rest-api-port 9601
    tstools_nic_monitor -i eth0 -a udp://239.1.1.1:4099 -a udp://239.1.1.2:4099 -M --rest-api-port 9601

Available endpoints:

    GET /api/transport-streams
    GET /api/transport-pids
    GET /api/stream-models
    GET /api/stream-logs
    GET /api/iat-histograms
    GET /api/clock-reports
    GET /api/scte35
    POST /api/reset
    GET /openapi.json

Sample `curl` commands:

    curl -s http://127.0.0.1:9601/api/transport-streams
    curl -s http://127.0.0.1:9601/api/transport-pids
    curl -s http://127.0.0.1:9601/api/stream-models
    curl -s http://127.0.0.1:9601/api/stream-logs
    curl -s http://127.0.0.1:9601/api/iat-histograms
    curl -s http://127.0.0.1:9601/api/clock-reports
    curl -s http://127.0.0.1:9601/api/scte35
    curl -s -X POST http://127.0.0.1:9601/api/reset
    curl -s http://127.0.0.1:9601/openapi.json

Pretty-print responses with `jq`:

    curl -s http://127.0.0.1:9601/api/transport-streams | jq .
    curl -s http://127.0.0.1:9601/api/transport-pids | jq .
    curl -s http://127.0.0.1:9601/api/stream-models | jq .
    curl -s http://127.0.0.1:9601/api/stream-logs | jq .
    curl -s http://127.0.0.1:9601/api/iat-histograms | jq .
    curl -s http://127.0.0.1:9601/api/clock-reports | jq .
    curl -s http://127.0.0.1:9601/api/scte35 | jq .
    curl -s -X POST http://127.0.0.1:9601/api/reset | jq .

`/api/transport-streams` reports each detected stream's protocol type, source and destination addresses, bitrate, transport packet count, CC error count, IAT high water mark, and flags. Its top-level `iatThresholdMs` value reports the configured `-I` warning threshold, and `flagDefinitions` describes the per-stream `flags` string so applications can interpret the same warning indicators shown in the curses UI. Each stream also has three booleans describing the interactive console: `tagged`, `cursor` (always false without `-M`), and `selected`, which means the next console command would act on that stream. `/api/transport-pids` reports the per-PID statistics for each stream, matching the PID report exposed by the interactive `P` command. `/api/stream-models`, `/api/stream-logs`, `/api/iat-histograms`, and `/api/clock-reports` expose the same data families as the interactive `M`, `L`, `I`, and `C` reports. `/api/scte35` exposes SCTE-35 PIDs and decoded SCTE-35 sections retained during the last three hours. `POST /api/reset` resets the same statistics as the interactive `r` command.

## tstools_nic_monitor MCP Server

The MCP server lives in `mcp/nic-monitor/` and forwards MCP tool calls to a running `tstools_nic_monitor` REST API.

Start the monitor with REST enabled:

    ./build/src/tstools_nic_monitor -i eth0 -M --rest-api-port 9601

If the stream is multicast and the host needs to issue an IGMP join, include one or more `-a` options:

    ./build/src/tstools_nic_monitor -i eth0 -a udp://239.1.1.1:4099 -M --rest-api-port 9601

Run the MCP server directly:

    NIC_MONITOR_REST_URL=http://127.0.0.1:9601 node ./mcp/nic-monitor/bin/nic-monitor-mcp.js

Add the MCP server to Codex:

    codex mcp add nic-monitor --env NIC_MONITOR_REST_URL=http://127.0.0.1:9601 -- node /Users/stoth/GIT/ltntstools/mcp/nic-monitor/bin/nic-monitor-mcp.js

Confirm Codex knows about it:

    codex mcp list
    codex mcp get nic-monitor

Restart any already-running Codex session after adding the MCP definition. New Codex sessions will then expose the `nic-monitor` tools, including `get_transport_streams`, `get_stream_models`, `get_stream_logs`, `get_iat_histograms`, `get_clock_reports`, and `get_scte35_messages`.

## Dependencies
	Built from deps/ (see Compilation):
	* libltntstools
	* libdvbpsi
	* librdkafka
	* openssl
	* json-c
	* libzvbi
	* libwebsockets
	* ffmpeg
	* libklvanc
	* libklscte35
	* srt

	From the system:
	* libpcap
	* zlib
	* libcurl
	* ncurses
