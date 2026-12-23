#include "tool_test.h"

/* Count what reaches the PES extractor, instead of parsing it. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count)
{
	record(pkts, count);
	return count;
}
#define ltntstools_pes_extractor_write record_write

#include "smpte2038_inspector.c"

static void free_ctx(struct tool_ctx_s *ctx)
{
	if (ctx->pe)
		ltntstools_pes_extractor_free(ctx->pe);
	if (ctx->sm)
		ltntstools_streammodel_free(ctx->sm);
}

static void feed(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	struct tool_ctx_s ctx = { 0 };
	ctx.verbose = 3; /* Includes the hex dumps */
	ctx.smpte2038PID = 0x1fff; /* The packets we send */
	source_pcap_raw_cb(&ctx, hdr, pkt);
	free_ctx(&ctx);
}

/* source-avio already removed the RTP header, so the tool mustn't skip it again. */
static void test_rtp_url(void)
{
	uint8_t pkts[2 * 188] = { 0x47 };
	pkts[188] = 0x47;

	struct tool_ctx_s ctx = { 0 };
	ctx.isRTP = 1;
	ctx.smpte2038PID = 0x34;
	packetsWritten = 0;
	_avio_raw_callback(&ctx, pkts, 2);
	CHECK(packetsWritten == 2 && firstByte == 0x47);
	free_ctx(&ctx);
}

/* SMPTE2038 on pid 0x34, H.264 on pid 0x31. Returns the pid the tool detects, 0 for none. */
static int detect(int hasVideo, int has2038)
{
	const uint8_t video[] = { 0x1b, 0xe0, 0x31, 0xf0, 0 };
	const uint8_t anc[] = { 0x06, 0xe0, 0x34, 0xf0, 6, 0x05, 4, 'V', 'A', 'N', 'C' };
	uint8_t es[32];
	int len = 0;
	if (hasVideo) {
		memcpy(es, video, sizeof(video));
		len += sizeof(video);
	}
	if (has2038) {
		memcpy(es + len, anc, sizeof(anc));
		len += sizeof(anc);
	}

	struct tool_ctx_s ctx = { 0 };
	gRunning = 1;
	for (int i = 0; i < 10 && gRunning && ctx.smpte2038PID == 0; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, len);
		process_transport_buffer(&ctx, pkts, sizeof(pkts));
	}
	free_ctx(&ctx);
	return ctx.smpte2038PID;
}

int main(void)
{
	char *url[] = { "-i", "test.ts", NULL };
	char *nic[] = { "-i", "eth0", "-F", "udp", NULL };
	CHECK(run_tool(smpte2038_inspector, &gRunning, 0, 0, url) == 0 && freeCount == 1);
	CHECK(run_tool(smpte2038_inspector, &gRunning, 1, 1, url) == 1);
	CHECK(run_tool(smpte2038_inspector, &gRunning, 1, -1, url) == 1);
	CHECK(run_tool(smpte2038_inspector, &gRunning, 0, 0, nic) == 0 && freeCount == 1);
	CHECK(run_tool(smpte2038_inspector, &gRunning, 1, -1, nic) == 1);

	test_captures(feed);
	test_rtp_url();

	CHECK(detect(1, 1) == 0x34 && gRunning == 1);
	CHECK(detect(0, 1) == 0x34 && gRunning == 1); /* No video */
	CHECK(detect(1, 0) == 0 && gRunning == 0); /* Says so and terminates */

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
