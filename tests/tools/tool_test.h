/* Shared by the tests in this directory. Each test includes its tool's .c file, to reach
 * the static functions. This file replaces source-avio.c and source-pcap.c, so that opening
 * an input can be made to fail, and builds the packets that are fed to the tool.
 */
#ifndef TOOL_TEST_H
#define TOOL_TEST_H

#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <libltntstools/ltntstools.h>

#include "pcap-udp.h"
#include "source-avio.h"
#include "source-pcap.h"

#define UNUSED __attribute__((unused))

static int failures = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

/* ---- What reached the library. Each test points its tool's write call here. ---- */

static int packetsWritten = 0;
static uint8_t firstByte = 0;

static UNUSED void record(const uint8_t *pkts, int packetCount)
{
	packetsWritten += packetCount;
	if (packetCount > 0)
		firstByte = pkts[0];
}

/* ---- Replacements for source-avio.c and source-pcap.c ---- */

static int openCount, freeCount;
static int openFailOn;       /* Fail this open: 1 is the first. 0 is never. */
static int openFailResult;   /* source-avio returns 1 when a url can't be opened */
static int captureFails;     /* Open the capture, then have it fail. */
static int *toolRunning;     /* The tool's own running flag, cleared to stop a capture */
static int openHandles[32];

/* Optional: feeds packets to the tool while its url is being opened. */
static void (*openFeed)(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext);

int ltntstools_source_avio_alloc(void **hdl, void *userContext,
	struct ltntstools_source_avio_callbacks_s *callbacks, const char *url)
{
	if (++openCount == openFailOn)
		return openFailResult;

	*hdl = &openHandles[openCount];
	if (callbacks->status)
		callbacks->status(userContext, AVIO_STATUS_MEDIA_START);
	if (openFeed)
		openFeed(callbacks, userContext);
	if (callbacks->status)
		callbacks->status(userContext, AVIO_STATUS_MEDIA_END);
	return 0;
}

void ltntstools_source_avio_free(void *hdl)
{
	if (hdl)
		freeCount++;
}

int ltntstools_source_pcap_alloc(void **hdl, void *userContext,
	struct ltntstools_source_pcap_callbacks_s *callbacks,
	const char *ifname, const char *filter, int buffer_size_default)
{
	if (++openCount == openFailOn)
		return -1;

	*hdl = &openHandles[openCount];
	if (captureFails && callbacks->error)
		callbacks->error(userContext); /* The tool has to stop itself */
	else if (toolRunning)
		*toolRunning = 0;
	return 0;
}

void ltntstools_source_pcap_free(void *hdl)
{
	if (hdl)
		freeCount++;
}

/* Runs the whole tool and returns its exit status. Killed if it hangs. */
static UNUSED int run_tool(int (*tool)(int, char **), int *running, int failOn, int failResult, char **args)
{
	char *argv[64] = { "test" };
	int argc = 1;
	while (args[argc - 1] && argc < 63) {
		argv[argc] = args[argc - 1];
		argc++;
	}

	unsetenv("SUDO_UID"); /* The tools refuse to read files under sudo */
	optind = 1;
#ifdef __APPLE__
	optreset = 1;
#endif
	toolRunning = running;
	if (running)
		*running = 1;
	openCount = freeCount = 0;
	openFailOn = failOn;
	openFailResult = failResult;

	alarm(10);
	int ret = tool(argc, argv);
	alarm(0);
	return ret;
}

/* The same, in its own process: for tools that call exit(), or that keep state in globals.
 * Returns the exit status, or 128 + the signal that killed it. 142 is a hang.
 */
static UNUSED int run_tool_forked(int (*tool)(int, char **), int *running, int failOn, int failResult, char **args)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		failures = 0; /* Only count this run's */
		int ret = run_tool(tool, running, failOn, failResult, args);
		fflush(NULL);
		_exit(failures ? 99 : ret);
	}

	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid)
		return -1;
	return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
}

/* ---- Captured packets ---- */

typedef void (*capture_feed)(const struct pcap_pkthdr *hdr, const u_char *pkt);

/* Feeds one captured packet to the tool. udpLength is what the UDP header claims, captured is
 * how much of the packet we really have. The packet ends right before an unreadable page, so
 * any read past it crashes the test. Returns the number of transport packets written.
 */
static UNUSED int capture(capture_feed feed, int linkBytes, int udpLength, int captured, int rtp)
{
	static uint8_t full[PCAP_UDP_ETHERNET_HEADER_BYTES + 28 + 65536];
	memset(full, 0, sizeof(full));

	if (linkBytes == PCAP_UDP_LOOPBACK_HEADER_BYTES)
		full[0] = 0x02;
	else
		full[12] = 0x08; /* ETHERTYPE_IP */

	uint8_t *ip = full + linkBytes;
	ip[0] = 0x45;
	ip[9] = IPPROTO_UDP;
	ip[24] = udpLength >> 8;
	ip[25] = udpLength & 0xff;

	uint8_t *payload = ip + 28;
	if (rtp) {
		payload[0] = 0x80;
		payload += 12;
	}
	for (uint8_t *p = payload; p + 188 <= full + sizeof(full); p += 188) {
		p[0] = 0x47;
		p[1] = 0x1f; /* Null packets */
		p[2] = 0xff;
		p[3] = 0x10;
	}

	size_t page = sysconf(_SC_PAGESIZE);
	size_t len = ((captured + page - 1) / page + 1) * page;
	uint8_t *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (map == MAP_FAILED || mprotect(map + len - page, page, PROT_NONE) != 0) {
		fprintf(stderr, "FAIL: can't set up the guard page\n");
		exit(1);
	}
	uint8_t *pkt = map + len - page - captured;
	memcpy(pkt, full, captured);

	struct pcap_pkthdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = captured;
	hdr.len = linkBytes + 20 + (udpLength > 8 ? udpLength : 8);

	packetsWritten = 0;
	firstByte = 0;
	feed(&hdr, pkt);

	munmap(map, len);
	return packetsWritten;
}

/* Every kind of good, truncated and malformed packet, with both link headers. */
static UNUSED void test_captures(capture_feed feed)
{
	const int links[] = { PCAP_UDP_ETHERNET_HEADER_BYTES, PCAP_UDP_LOOPBACK_HEADER_BYTES };

	for (int l = 0; l < 2; l++) {
		const int link = links[l], headers = link + 28;

		/* Complete packets, UDP then RTP */
		CHECK(capture(feed, link, 8 + 7 * 188, headers + 7 * 188, 0) == 7 && firstByte == 0x47);
		CHECK(capture(feed, link, 8 + 12 + 7 * 188, headers + 12 + 7 * 188, 1) == 7 && firstByte == 0x47);

		/* The header claims more than was captured: use only the complete packets. */
		CHECK(capture(feed, link, 8 + 7 * 188, headers + 188, 0) == 1);
		CHECK(capture(feed, link, 8 + 7 * 188, headers + 3 * 188 + 100, 0) == 3);
		CHECK(capture(feed, link, 8 + 12 + 7 * 188, headers + 12 + 2 * 188 + 50, 1) == 2 && firstByte == 0x47);
		CHECK(capture(feed, link, 65535, headers + 188, 0) == 1);
		CHECK(capture(feed, link, 8 + 12 + 7 * 188, headers + 5, 1) == 0);

		/* Not a whole number of transport packets */
		CHECK(capture(feed, link, 8 + 2 * 188 + 10, headers + 2 * 188 + 10, 0) == 2);

		/* Padding after the payload isn't payload. */
		CHECK(capture(feed, link, 8 + 188, headers + 3 * 188, 0) == 1);

		/* Empty payload, and impossible UDP lengths */
		CHECK(capture(feed, link, 8, headers, 0) == 0);
		CHECK(capture(feed, link, 4, headers + 188, 0) == 0);
		CHECK(capture(feed, link, 0, headers + 188, 0) == 0);

		/* Cut off anywhere inside the headers */
		for (int i = 1; i < headers; i++)
			CHECK(capture(feed, link, 8 + 188, i, 0) == 0);
	}
}

/* ---- PAT and PMT ---- */

static UNUSED uint32_t crc32_mpeg(const uint8_t *b, int len)
{
	uint32_t crc = 0xffffffff;
	for (int i = 0; i < len; i++) {
		crc ^= (uint32_t)b[i] << 24;
		for (int j = 0; j < 8; j++)
			crc = (crc & 0x80000000) ? (crc << 1) ^ 0x04c11db7 : crc << 1;
	}
	return crc;
}

/* Wraps a PSI section, len bytes without its CRC, in one transport packet. */
static UNUSED void psi_packet(uint8_t *pkt, uint16_t pid, int cc, uint8_t *section, int len)
{
	section[1] = 0xb0;
	section[2] = len + 4 - 3;
	uint32_t crc = crc32_mpeg(section, len);

	memset(pkt, 0xff, 188);
	pkt[0] = 0x47;
	pkt[1] = 0x40 | (pid >> 8);
	pkt[2] = pid & 0xff;
	pkt[3] = 0x10 | (cc & 0x0f);
	pkt[4] = 0;
	memcpy(pkt + 5, section, len);
	for (int i = 0; i < 4; i++)
		pkt[5 + len + i] = crc >> (24 - i * 8);
}

/* Builds a PAT and a PMT, 2 transport packets, for a service with these elementary streams.
 * desc is the raw program descriptors, and es the raw stream loop, from the PMT.
 */
static UNUSED void psi_service(uint8_t *pkts, int cc, const uint8_t *desc, int descBytes,
	const uint8_t *es, int esBytes)
{
	uint8_t pat[] = { 0x00, 0, 0, 0, 1, 0xc1, 0, 0, 0, 1, 0xe0, 0x30 };
	uint8_t pmt[128] = { 0x02, 0, 0, 0, 1, 0xc1, 0, 0, 0xff, 0xff, 0xf0, descBytes };
	if (descBytes)
		memcpy(pmt + 12, desc, descBytes);
	memcpy(pmt + 12 + descBytes, es, esBytes);

	psi_packet(pkts, 0, cc, pat, sizeof(pat));
	psi_packet(pkts + 188, 0x30, cc, pmt, 12 + descBytes + esBytes);
}

#endif /* TOOL_TEST_H */
