#include "tool_test.h"

/* Count what reaches the stream model, then let it do its job. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count, int *complete, struct timeval *ts)
{
	record(pkts, count);
	return ltntstools_streammodel_write(hdl, pkts, count, complete, ts);
}
#define ltntstools_streammodel_write record_write

#include "scte35_inspector.c"

static struct tool_ctx_s *new_ctx(void)
{
	struct tool_ctx_s *ctx = calloc(1, sizeof(*ctx));
	ctx->verbose = 3; /* Includes the hex dumps */
	return ctx;
}

static void free_ctx(struct tool_ctx_s *ctx)
{
	for (int i = 0; i < MAX_PIDS; i++) {
		if (ctx->pids[i].pe)
			ltntstools_pes_extractor_free(ctx->pids[i].pe);
		if (ctx->pids[i].se)
			ltntstools_sectionextractor_free(ctx->pids[i].se);
	}
	if (ctx->sm)
		ltntstools_streammodel_free(ctx->sm);
	free(ctx);
}

static void feed(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	struct tool_ctx_s *ctx = new_ctx();
	source_pcap_raw_cb(ctx, hdr, pkt);
	free_ctx(ctx);
}

/* source-avio already removed the RTP header, so the tool mustn't skip it again. */
static void test_rtp_url(void)
{
	uint8_t pkts[2 * 188] = { 0x47 };
	pkts[188] = 0x47;

	struct tool_ctx_s *ctx = new_ctx();
	ctx->isRTP = 1;
	packetsWritten = 0;
	_avio_raw_callback(ctx, pkts, 2);
	CHECK(packetsWritten == 2 && firstByte == 0x47);
	free_ctx(ctx);
}

static void test_detect(int hasVideo)
{
	/* SCTE35, stream type 0x86, on pid 0x34. H.264 on pid 0x31. */
	const uint8_t desc[] = { 0x05, 4, 'C', 'U', 'E', 'I' };
	const uint8_t es[] = { 0x86, 0xe0, 0x34, 0xf0, 0, 0x1b, 0xe0, 0x31, 0xf0, 0 };

	struct tool_ctx_s *ctx = new_ctx();
	for (int i = 0; i < 10 && !ctx->smcomplete; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, desc, sizeof(desc), es, hasVideo ? 10 : 5);
		process_transport_buffer(ctx, pkts, sizeof(pkts));
	}
	CHECK(ctx->pids[0x34].payloadType == PT_SCTE35);
	CHECK(ctx->pids[0x34].se != NULL);
	CHECK(ctx->pids[0x34].videoPid == (hasVideo ? 0x31 : 0));
	free_ctx(ctx);
}

#define SCTE_PID 0x33

/* Packetises an SCTE35 section of exactly len bytes: a splice_null, with
 * private descriptors to fill it. Returns the number of packets. */
static int scte35_packets(uint8_t *pkts, int len, int goodCRC)
{
	uint8_t section[MAX_SECTION_BYTES] = { 0xfc, 0x30 | ((len - 3) >> 8), (len - 3) & 0xff };
	section[10] = 0xff; /* Tier, then a splice_command_length of 0, and splice_null */
	section[11] = 0xf0;

	int loop = len - 20; /* 14 bytes, the loop length, then the CRC */
	section[14] = loop >> 8;
	section[15] = loop & 0xff;
	for (int i = 16; loop > 0; ) {
		int n = loop > 257 ? 200 : loop;
		section[i] = 0xf0; /* Private descriptor */
		section[i + 1] = n - 2;
		memcpy(&section[i + 2], "TEST", 4);
		i += n;
		loop -= n;
	}

	uint32_t crc = crc32_mpeg(section, len - 4) ^ (goodCRC ? 0 : 1);
	for (int i = 0; i < 4; i++)
		section[len - 4 + i] = crc >> (24 - i * 8);

	int count = 0;
	for (int sent = 0; sent < len; count++) {
		uint8_t *pkt = pkts + count * 188;
		memset(pkt, 0xff, 188);
		pkt[0] = 0x47;
		pkt[1] = (sent == 0 ? 0x40 : 0) | (SCTE_PID >> 8);
		pkt[2] = SCTE_PID & 0xff;
		pkt[3] = 0x10 | (count & 0x0f);
		int offset = 4;
		if (sent == 0)
			pkt[offset++] = 0; /* pointer_field */
		int n = 188 - offset;
		if (n > len - sent)
			n = len - sent;
		memcpy(pkt + offset, section + sent, n);
		sent += n;
	}
	return count;
}

static struct tool_ctx_s *new_scte35_ctx(void)
{
	struct tool_ctx_s *ctx = new_ctx();
	ctx->verbose = 0;
	setPidType(ctx, SCTE_PID, PT_SCTE35);
	return ctx;
}

static int messages(struct tool_ctx_s *ctx)
{
	return ctx->pids[SCTE_PID].SCTEMessageCount;
}

/* A message with a bad CRC is reported, and doesn't stop the ones after it. */
static void test_bad_crc(void)
{
	uint8_t pkts[188];
	struct tool_ctx_s *ctx = new_scte35_ctx();

	for (int i = 1; i <= 10; i++) {
		scte35_packets(pkts, 30, i % 3 != 2);
		process_transport_buffer(ctx, pkts, sizeof(pkts));
		CHECK(messages(ctx) == i);
	}
	free_ctx(ctx);
}

/* Every message is reported, however many arrive in one buffer. */
static void test_many_in_one_buffer(void)
{
	uint8_t pkts[7 * 188];
	struct tool_ctx_s *ctx = new_scte35_ctx();

	for (int i = 0; i < 7; i++)
		scte35_packets(pkts + i * 188, 30, i != 3);
	process_transport_buffer(ctx, pkts, sizeof(pkts));
	CHECK(messages(ctx) == 7);

	/* The end of a long message, then a short one, in the same buffer */
	uint8_t mixed[7 * 188];
	int n = scte35_packets(mixed, 1000, 1);
	CHECK(n == 6);
	scte35_packets(mixed + n * 188, 30, 1);
	process_transport_buffer(ctx, mixed, sizeof(mixed));
	CHECK(messages(ctx) == 9);
	free_ctx(ctx);
}

/* Messages of any size are reported, up to the largest, and don't stop the ones after. */
static void test_large_messages(void)
{
	const int sizes[] = { 183, 184, 366, 367, 1023, 1024, 1025, 2000, 4095, 4096 };
	uint8_t pkts[23 * 188];
	struct tool_ctx_s *ctx = new_scte35_ctx();

	for (int i = 0; i < (int)(sizeof(sizes) / sizeof(sizes[0])); i++) {
		int n = scte35_packets(pkts, sizes[i], 1);
		process_transport_buffer(ctx, pkts, n * 188);
		CHECK(messages(ctx) == i * 2 + 1);
		scte35_packets(pkts, 30, 1);
		process_transport_buffer(ctx, pkts, 188);
		CHECK(messages(ctx) == i * 2 + 2);
	}
	free_ctx(ctx);
}

/* Feeds the start of a video PES, 1 packet, which also completes the one before it. */
static void video_pes(struct tool_ctx_s *ctx, int cc, int64_t pts)
{
	uint8_t pkt[188] = { 0x47, 0x40, 0x31, 0x10 | (cc & 0x0f), 0, 0, 1, 0xe0, 0, 0, 0x80 };
	if (pts >= 0) {
		pkt[11] = 0x80; /* PTS only */
		pkt[12] = 5;
		pkt[13] = 0x21 | ((pts >> 29) & 0x0e);
		pkt[14] = pts >> 22;
		pkt[15] = 0x01 | ((pts >> 14) & 0xfe);
		pkt[16] = pts >> 7;
		pkt[17] = 0x01 | ((pts << 1) & 0xfe);
	}
	process_transport_buffer(ctx, pkt, sizeof(pkt));
}

/* A video PES without a PTS doesn't make us forget the last one. */
static void test_video_without_pts(void)
{
	struct tool_ctx_s *ctx = new_scte35_ctx();
	setPidType(ctx, 0x31, PT_VIDEO);

	video_pes(ctx, 0, 90000);
	video_pes(ctx, 1, 93000);
	CHECK(ctx->pids[0x31].lastVideoPTS == 90000);
	video_pes(ctx, 2, -1);
	CHECK(ctx->pids[0x31].lastVideoPTS == 93000);
	video_pes(ctx, 3, -1);
	video_pes(ctx, 4, 99000);
	CHECK(ctx->pids[0x31].lastVideoPTS == 93000);
	video_pes(ctx, 5, -1);
	CHECK(ctx->pids[0x31].lastVideoPTS == 99000);
	free_ctx(ctx);
}

int main(void)
{
	char *url[] = { "-i", "test.ts", NULL };
	char *nic[] = { "-i", "eth0", "-F", "udp", NULL };
	CHECK(run_tool(scte35_inspector, &gRunning, 0, 0, url) == 0 && freeCount == 1);
	CHECK(run_tool(scte35_inspector, &gRunning, 1, 1, url) == 1);
	CHECK(run_tool(scte35_inspector, &gRunning, 1, -1, url) == 1);
	CHECK(run_tool(scte35_inspector, &gRunning, 0, 0, nic) == 0 && freeCount == 1);
	CHECK(run_tool(scte35_inspector, &gRunning, 1, -1, nic) == 1);
	captureFails = 1;
	CHECK(run_tool(scte35_inspector, &gRunning, 0, 0, nic) == 1 && freeCount == 1);
	captureFails = 0;

	test_captures(feed);
	test_rtp_url();
	test_detect(1);
	test_detect(0);
	test_bad_crc();
	test_many_in_one_buffer();
	test_large_messages();
	test_video_without_pts();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
