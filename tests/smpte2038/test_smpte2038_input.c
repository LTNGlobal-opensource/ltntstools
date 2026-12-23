/* smpte2038_inspector must exit with an error when its input can't be opened,
 * instead of waiting forever for data. In capture mode, it must never read past
 * the bytes that were captured, whatever lengths the packet's headers claim, and
 * must accept both ethernet and MacOS loopback headers. The SMPTE2038 pid must be
 * found whether or not the service has video.
 */
#include <sys/mman.h>
#include <libltntstools/ltntstools.h>

/* Record what reaches the PES extractor, instead of parsing it. */
static int packetsWritten = 0;
static uint8_t firstByte = 0;
static ssize_t record_write(void *hdl, const uint8_t *pkts, int packetCount)
{
	packetsWritten += packetCount;
	firstByte = pkts[0];
	return packetCount;
}
#define ltntstools_pes_extractor_write record_write

#include "smpte2038_inspector.c"

static int failures = 0;
static int allocResult = 0;
static int freeCount = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

/* Replacements for source-avio.c and source-pcap.c */
int ltntstools_source_avio_alloc(void **hdl, void *userContext,
	struct ltntstools_source_avio_callbacks_s *callbacks, const char *url)
{
	static int handle;

	if (allocResult != 0)
		return allocResult;

	*hdl = &handle;
	callbacks->status(userContext, AVIO_STATUS_MEDIA_START);
	callbacks->status(userContext, AVIO_STATUS_MEDIA_END);
	return 0;
}

void ltntstools_source_avio_free(void *hdl)
{
	freeCount++;
}

int ltntstools_source_pcap_alloc(void **hdl, void *userContext,
	struct ltntstools_source_pcap_callbacks_s *callbacks,
	const char *ifname, const char *filter, int buffer_size_default)
{
	return -1;
}

void ltntstools_source_pcap_free(void *hdl)
{
}

static int run(int result)
{
	struct tool_ctx_s ctx = { 0 };
	ctx.iname = "test.ts";

	gRunning = 1;
	freeCount = 0;
	allocResult = result;

	alarm(5); /* Kills the test if process_avio_input() hangs. */
	int ret = process_avio_input(&ctx);
	alarm(0);
	return ret;
}

/* Gives a packet to the pcap callback. udpLength is what the UDP header claims,
 * captured is how much of the packet we really have. The packet ends right
 * before an unreadable page, so any read past it crashes the test.
 * Returns the number of transport packets extracted.
 */
static int linkHeaderBytes;
static int capture(int udpLength, int captured, int rtp)
{
	static uint8_t full[ETHERNET_HEADER_BYTES + 28 + 65536];
	memset(full, 0, sizeof(full));

	if (linkHeaderBytes == LOOPBACK_HEADER_BYTES)
		full[0] = 0x02;
	else
		full[12] = 0x08; /* ETHERTYPE_IP */
	uint8_t *ip = full + linkHeaderBytes;
	ip[0] = 0x45;
	ip[9] = IPPROTO_UDP;
	ip[24] = udpLength >> 8;
	ip[25] = udpLength & 0xff;
	uint8_t *payload = ip + 28;
	if (rtp) {
		payload[0] = 0x80;
		payload += 12;
	}
	for (uint8_t *p = payload; p + 188 <= full + sizeof(full); p += 188)
		p[0] = 0x47;

	size_t page = sysconf(_SC_PAGESIZE);
	size_t len = ((captured + page - 1) / page + 1) * page;
	uint8_t *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (map == MAP_FAILED || mprotect(map + len - page, page, PROT_NONE) != 0) {
		fprintf(stderr, "FAIL: can't set up the guard page\n");
		exit(1);
	}
	uint8_t *pkt = map + len - page - captured;
	memcpy(pkt, full, captured);

	struct tool_ctx_s ctx = { 0 };
	ctx.verbose = 3; /* Includes the hex dumps */
	ctx.smpte2038PID = 0x34;
	struct pcap_pkthdr hdr = { 0 };
	hdr.caplen = captured;
	hdr.len = linkHeaderBytes + 20 + (udpLength > 8 ? udpLength : 8);

	packetsWritten = 0;
	firstByte = 0;
	source_pcap_raw_cb(&ctx, &hdr, pkt);

	if (ctx.pe)
		ltntstools_pes_extractor_free(ctx.pe);
	munmap(map, len);
	return packetsWritten;
}

static void test_capture(int linkBytes)
{
	linkHeaderBytes = linkBytes;
	const int headers = linkHeaderBytes + 28;

	/* Complete packets, UDP then RTP */
	CHECK(capture(8 + 7 * 188, headers + 7 * 188, 0) == 7 && firstByte == 0x47);
	CHECK(capture(8 + 12 + 7 * 188, headers + 12 + 7 * 188, 1) == 7 && firstByte == 0x47);

	/* The header claims more than was captured: use only the complete packets. */
	CHECK(capture(8 + 7 * 188, headers + 188, 0) == 1);
	CHECK(capture(8 + 7 * 188, headers + 3 * 188 + 100, 0) == 3);
	CHECK(capture(8 + 12 + 7 * 188, headers + 12 + 2 * 188 + 50, 1) == 2 && firstByte == 0x47);
	CHECK(capture(65535, headers + 188, 0) == 1);
	CHECK(capture(8 + 12 + 7 * 188, headers + 5, 1) == 0);

	/* Not a whole number of transport packets */
	CHECK(capture(8 + 2 * 188 + 10, headers + 2 * 188 + 10, 0) == 2);

	/* Ethernet padding after the payload isn't payload. */
	CHECK(capture(8 + 188, headers + 3 * 188, 0) == 1);

	/* Empty payload, and impossible UDP lengths */
	CHECK(capture(8, headers, 0) == 0);
	CHECK(capture(4, headers + 188, 0) == 0);
	CHECK(capture(0, headers + 188, 0) == 0);

	/* Cut off anywhere inside the headers */
	for (int i = 1; i < headers; i++)
		CHECK(capture(8 + 188, i, 0) == 0);
}

static void test_find_ip_header(void)
{
	uint8_t p[64] = { 0 };

	/* Ethernet, to a MAC address that starts like a loopback header */
	p[0] = 0x02; p[4] = 0x45;
	p[12] = 0x08; p[14] = 0x45; p[14 + 9] = IPPROTO_UDP;
	CHECK(find_ip_header(p, sizeof(p)) == ETHERNET_HEADER_BYTES);

	p[14 + 9] = IPPROTO_TCP;
	CHECK(find_ip_header(p, sizeof(p)) == -1);
	p[14 + 9] = IPPROTO_UDP;
	p[14] = 0x46; /* IP options */
	CHECK(find_ip_header(p, sizeof(p)) == -1);

	/* Loopback */
	memset(p, 0, sizeof(p));
	p[0] = 0x02; p[4] = 0x45; p[4 + 9] = IPPROTO_UDP;
	CHECK(find_ip_header(p, sizeof(p)) == LOOPBACK_HEADER_BYTES);
	p[4 + 8] = 0x08; /* TTL, lands where the ethernet type would be */
	CHECK(find_ip_header(p, sizeof(p)) == LOOPBACK_HEADER_BYTES);

	memset(p, 0, sizeof(p)); /* Neither */
	CHECK(find_ip_header(p, sizeof(p)) == -1);
}

static uint32_t crc32_mpeg(const uint8_t *b, int len)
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
static void psi_packet(uint8_t *pkt, uint16_t pid, int cc, uint8_t *section, int len)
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

/* Feeds the tool a PAT and a PMT. Returns the SMPTE2038 pid it detects, 0 for none. */
static int detect_pid(int hasVideo, int has2038)
{
	uint8_t pat[] = { 0x00, 0, 0, 0, 1, 0xc1, 0, 0, 0, 1, 0xe0, 0x30 };
	uint8_t pmt[64] = { 0x02, 0, 0, 0, 1, 0xc1, 0, 0, 0xff, 0xff, 0xf0, 0 };
	int len = 12;
	if (hasVideo) {
		const uint8_t es[] = { 0x1b, 0xe0, 0x31, 0xf0, 0 };
		memcpy(pmt + len, es, sizeof(es));
		len += sizeof(es);
	}
	if (has2038) {
		const uint8_t es[] = { 0x06, 0xe0, 0x34, 0xf0, 6, 0x05, 4, 'V', 'A', 'N', 'C' };
		memcpy(pmt + len, es, sizeof(es));
		len += sizeof(es);
	}

	struct tool_ctx_s ctx = { 0 };
	ctx.verbose = 1;
	gRunning = 1;
	for (int i = 0; i < 10 && gRunning && ctx.smpte2038PID == 0; i++) {
		uint8_t pkts[2 * 188];
		psi_packet(pkts, 0, i, pat, sizeof(pat));
		psi_packet(pkts + 188, 0x30, i, pmt, len);
		process_transport_buffer(&ctx, pkts, sizeof(pkts));
	}

	if (ctx.pe)
		ltntstools_pes_extractor_free(ctx.pe);
	if (ctx.sm)
		ltntstools_streammodel_free(ctx.sm);
	return ctx.smpte2038PID;
}

static void test_detect_pid(void)
{
	CHECK(detect_pid(1, 1) == 0x34);
	CHECK(gRunning == 1);

	CHECK(detect_pid(0, 1) == 0x34); /* No video */
	CHECK(gRunning == 1);

	CHECK(detect_pid(1, 0) == 0);
	CHECK(gRunning == 0); /* Says so and terminates */
}

int main(void)
{
	/* source-avio returns 1 when the url can't be opened, -1 for other errors. */
	CHECK(run(1) == -1);
	CHECK(freeCount == 0);
	CHECK(run(-1) == -1);
	CHECK(freeCount == 0);

	/* Opens, then reaches the end of the media. */
	CHECK(run(0) == 0);
	CHECK(freeCount == 1);

	/* The tool's exit status */
	char *argv[] = { "tstools_smpte2038_inspector", "-i", "test.ts", NULL };
	gRunning = 1;
	allocResult = 1;
	alarm(5);
	CHECK(smpte2038_inspector(3, argv) == 1);
	alarm(0);

	test_find_ip_header();
	test_capture(ETHERNET_HEADER_BYTES);
	test_capture(LOOPBACK_HEADER_BYTES);
	test_detect_pid();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
