#include "tool_test.h"

/* Count what reaches the stream model, then let it do its job. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count, int *complete, struct timeval *ts)
{
	record(pkts, count);
	return ltntstools_streammodel_write(hdl, pkts, count, complete, ts);
}
#define ltntstools_streammodel_write record_write

#include "caption_analyzer.c"

/* Replacements for caption_analyzer_metrics.c, there's no http server here. */
int caption_analyzer_metrics_alloc(struct prometheus_exporter_s *prom_ctx) { return 0; }
void caption_analyzer_metrics_free(struct prometheus_exporter_s *prom_ctx) { }
void caption_analyzer_metrics_service(struct prometheus_exporter_s *prom_ctx) { }

static struct tool_ctx_s *new_ctx(void)
{
	struct tool_ctx_s *ctx = calloc(1, sizeof(*ctx));
	ctx->verbose = 3; /* Includes the hex dumps */
	return ctx;
}

static void free_ctx(struct tool_ctx_s *ctx)
{
	for (int i = 0; i < MAX_PIDS; i++) {
		struct input_pid_s *p = &ctx->pids[i];
		if (p->pe)
			ltntstools_pes_extractor_free(p->pe);
		if (p->langdict_ctx)
			langdict_free(p->langdict_ctx);
		free(p->display);
	}
	if (ctx->sm)
		ltntstools_streammodel_free(ctx->sm);
	free(ctx);
}

static void feed(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	struct tool_ctx_s *ctx = new_ctx();
	ctx->pids[0x1fff].payloadType = PT_VIDEO; /* Hex dump the packets we send */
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

/* Teletext, stream type 0x06, on pid 0x34. H.264 on pid 0x31. */
static void test_detect(int hasVideo)
{
	const uint8_t es[] = { 0x06, 0xe0, 0x34, 0xf0, 7, 0x56, 5, 'e', 'n', 'g', 0x10, 0x88,
		0x1b, 0xe0, 0x31, 0xf0, 0 };

	struct tool_ctx_s *ctx = new_ctx();
	for (int i = 0; i < 10 && !ctx->smcomplete; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, hasVideo ? 17 : 12);
		process_transport_buffer(ctx, pkts, sizeof(pkts));
	}
	CHECK(ctx->pids[0x34].payloadType == PT_OP47);
	CHECK(ctx->pids[0x34].pe != NULL);
	CHECK(ctx->pids[0x31].payloadType == (hasVideo ? PT_VIDEO : PT_UNKNOWN));
	free_ctx(ctx);
}

int main(void)
{
	char *url[] = { "-i", "test.ts", NULL };
	char *nic[] = { "-i", "eth0", "-F", "udp", NULL };
	CHECK(run_tool(caption_analyzer, &gRunning, 0, 0, url) == 0 && freeCount == 1);
	CHECK(run_tool(caption_analyzer, &gRunning, 1, 1, url) == 1);
	CHECK(run_tool(caption_analyzer, &gRunning, 1, -1, url) == 1);
	CHECK(run_tool(caption_analyzer, &gRunning, 0, 0, nic) == 0 && freeCount == 1);
	CHECK(run_tool(caption_analyzer, &gRunning, 1, -1, nic) == 1);

	test_captures(feed);
	test_rtp_url();
	test_detect(1);
	test_detect(0);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
