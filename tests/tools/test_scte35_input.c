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

/* Builds the start of a video PES, 1 packet, which also completes the one before it. */
static void video_packet(uint8_t *pkt, uint16_t pid, int cc, int64_t pts)
{
	const uint8_t start[] = { 0x47, 0x40 | (pid >> 8), pid & 0xff, 0x10 | (cc & 0x0f), 0, 0, 1, 0xe0, 0, 0, 0x80 };
	memset(pkt, 0, 188);
	memcpy(pkt, start, sizeof(start));
	if (pts >= 0) {
		pkt[11] = 0x80; /* PTS only */
		pkt[12] = 5;
		pkt[13] = 0x21 | ((pts >> 29) & 0x0e);
		pkt[14] = pts >> 22;
		pkt[15] = 0x01 | ((pts >> 14) & 0xfe);
		pkt[16] = pts >> 7;
		pkt[17] = 0x01 | ((pts << 1) & 0xfe);
	}
}

static void video_pes(struct tool_ctx_s *ctx, int cc, int64_t pts)
{
	uint8_t pkt[188];
	video_packet(pkt, 0x31, cc, pts);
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

/* ---- Whole runs of the tool, looking at what it prints ---- */

static const uint8_t cuei[] = { 0x05, 4, 'C', 'U', 'E', 'I' };

/* Stream type 0x86 on pid 0x33, H.264 on 0x31. Then the same, without the first. */
static const uint8_t esBoth[] = { 0x86, 0xe0, SCTE_PID, 0xf0, 0, 0x1b, 0xe0, 0x31, 0xf0, 0 };
static const uint8_t *esVideo = esBoth + 5;

static struct ltntstools_source_avio_callbacks_s *feedCallbacks;
static void *feedContext;

static void feed_packets(const uint8_t *pkts, int count)
{
	feedCallbacks->raw(feedContext, pkts, count, NULL);
}

static void feed_service(int withDescriptor, const uint8_t *es, int esBytes)
{
	for (int i = 0; i < 20; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, cuei, withDescriptor ? sizeof(cuei) : 0, es, esBytes);
		feed_packets(pkts, 2);
	}
}

/* 3 video frames on this pid, so the last known PTS is that of the second, then a trigger. */
static void feed_video_and_trigger(uint16_t videoPid, int64_t pts)
{
	uint8_t pkt[188];
	for (int i = 0; i < 3; i++) {
		video_packet(pkt, videoPid, i, pts + i * 3000);
		feed_packets(pkt, 1);
	}
	scte35_packets(pkt, 30, 1);
	feed_packets(pkt, 1);
}

static void feed_no_psi(void) { feed_video_and_trigger(0x31, 90000); }
static void feed_no_video(void)
{
	uint8_t pkt[188];
	scte35_packets(pkt, 30, 1);
	feed_packets(pkt, 1);
}
static void feed_no_scte35(void) { feed_service(1, esVideo, 5); }
static void feed_no_descriptor(void) { feed_service(0, esBoth, 10); }
static void feed_scte35_later(void)
{
	feed_service(1, esVideo, 5);
	feed_service(1, esBoth, 10);
	feed_video_and_trigger(0x31, 90000);
}
static void feed_two_videos(void)
{
	feed_service(1, esBoth, 10);
	feed_video_and_trigger(0x31, 90000);
	feed_video_and_trigger(0x41, 900000);
}

static void (*feedFunction)(void);
static void open_feed(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	feedCallbacks = callbacks;
	feedContext = userContext;
	feedFunction();
}

/* Runs the tool, and returns everything it printed. */
static const char *output_of(void (*function)(void), char **args)
{
	static char output[1024 * 1024];
	FILE *fh = tmpfile();
	if (!fh) {
		fprintf(stderr, "FAIL: can't create a temporary file\n");
		exit(1);
	}
	fflush(stdout);
	int saved = dup(STDOUT_FILENO);
	dup2(fileno(fh), STDOUT_FILENO);

	feedFunction = function;
	openFeed = open_feed;
	int ret = run_tool(scte35_inspector, &gRunning, 0, 0, args);
	openFeed = NULL;

	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	CHECK(ret == 0);

	rewind(fh);
	output[fread(output, 1, sizeof(output) - 1, fh)] = 0;
	fclose(fh);
	return output;
}

static int count_of(const char *output, const char *text)
{
	int n = 0;
	while ((output = strstr(output, text)) != NULL) {
		output += strlen(text);
		n++;
	}
	return n;
}

static void test_video_pid_option(void)
{
	char *pv[] = { "-i", "test.ts", "-P", "0x33", "-V", "0x31", NULL };
	char *vp[] = { "-i", "test.ts", "-V", "0x31", "-P", "0x33", NULL };
	char *p[] = { "-i", "test.ts", "-P", "0x33", NULL };
	char *v[] = { "-i", "test.ts", "-V", "0x41", NULL };
	char *detect[] = { "-i", "test.ts", NULL };

	/* With -P, in either order */
	CHECK(count_of(output_of(feed_no_psi, pv), "Video pid 0x0031 (49) last pts 93000") == 1);
	CHECK(count_of(output_of(feed_no_psi, vp), "Video pid 0x0031 (49) last pts 93000") == 1);

	/* On its own, it replaces the detected video pid. */
	const char *out = output_of(feed_two_videos, v);
	CHECK(count_of(out, "scte35 pid 0x0033 (51), video pid 0x0041 (65)") == 1);
	CHECK(count_of(out, "Video pid 0x0041 (65) last pts 903000") == 1);
	CHECK(count_of(out, "Video pid 0x0031") == 0);
	out = output_of(feed_two_videos, detect);
	CHECK(count_of(out, "Video pid 0x0031 (49) last pts 93000") == 2);

	/* No timing, for either reason. Neither is an internal error. */
	out = output_of(feed_no_video, p);
	CHECK(count_of(out, "Trigger 1 ") == 1);
	CHECK(count_of(out, "the video pid isn't known") == 1);
	CHECK(count_of(out, "No PE found") == 0 && count_of(out, "pid[0x") == 0);
	out = output_of(feed_no_video, pv);
	CHECK(count_of(out, "no pts seen yet on video pid 0x0031 (49)") == 1);
}

static void test_no_scte35_pid(void)
{
	char *detect[] = { "-i", "test.ts", NULL };
	char *p[] = { "-i", "test.ts", "-P", "0x33", NULL };

	const char *out = output_of(feed_no_scte35, detect);
	CHECK(count_of(out, "No SCTE35 pid found, still looking") == 1);
	CHECK(count_of(out, "No SCTE35 pid was found") == 1);
	CHECK(count_of(out, "could be SCTE35") == 0);

	out = output_of(feed_no_descriptor, detect);
	CHECK(count_of(out, "No SCTE35 pid found, still looking") == 1);
	CHECK(count_of(out, "pid 0x0033 (51) could be SCTE35") == 1);
	CHECK(count_of(out, "Try -P 0x33") == 1);

	/* No PAT or PMT at all */
	CHECK(count_of(output_of(feed_no_psi, detect), "No SCTE35 pid was found") == 1);
	CHECK(count_of(output_of(feed_no_psi, p), "No SCTE35 pid") == 0);

	/* It shows up later. */
	out = output_of(feed_scte35_later, detect);
	CHECK(count_of(out, "No SCTE35 pid found, still looking") == 1);
	CHECK(count_of(out, "Found SPTS program") == 1);
	CHECK(count_of(out, "Video pid 0x0031 (49) last pts 93000") == 1);
	CHECK(count_of(out, "No SCTE35 pid was found") == 0);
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
	test_video_pid_option();
	test_no_scte35_pid();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
