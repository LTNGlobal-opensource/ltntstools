#include "tool_test.h"

/* Count what reaches the stream model, then let it do its job. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count, int *complete, struct timeval *ts)
{
	record(pkts, count);
	return ltntstools_streammodel_write(hdl, pkts, count, complete, ts);
}
#define ltntstools_streammodel_write record_write

#include "ntt_inspector.c"

/* A libntt that does nothing, see fake/libntt/ntt.h */
struct tissot_context *tissot_alloc(void) { return calloc(1, sizeof(struct tissot_context)); }
void tissot_free(struct tissot_context *ctx) { free(ctx); }
int tissot_parse_serial(struct tissot_context *ctx, const uint8_t *buf, int len) { return 0; }
char *tissot_stats_json(struct tissot_context *ctx) { return NULL; }
char *tissot_stats_recent_json(struct tissot_context *ctx) { return NULL; }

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
	ctx.verbose = 3; /* Includes the packet dumps */
	source_pcap_raw_cb(&ctx, hdr, pkt);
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
	for (int i = 0; i < 10 && ctx.smpte2038PID == 0; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, len);
		process_transport_buffer(&ctx, pkts, sizeof(pkts));
	}
	free_ctx(&ctx);
	return ctx.smpte2038PID;
}

int main(void)
{
	/* This tool opens urls with libavformat itself. */
	char *empty[] = { "-i", "/dev/null", NULL };
	char *missing[] = { "-i", "/no/such/file.ts", NULL };
	char *nic[] = { "-i", "eth0", "-F", "udp", NULL };
	CHECK(run_tool(ntt_inspector, NULL, 0, 0, empty) == 0);
	CHECK(run_tool(ntt_inspector, NULL, 0, 0, missing) == 1);
	CHECK(run_tool(ntt_inspector, NULL, 1, -1, nic) == 1);

	test_captures(feed);
	CHECK(detect(1, 1) == 0x34);
	CHECK(detect(0, 1) == 0x34);
	CHECK(detect(1, 0) == 0);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
