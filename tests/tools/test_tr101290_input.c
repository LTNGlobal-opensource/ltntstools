#include "tool_test.h"

/* Count what reaches the analyzer. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, size_t count, struct timeval *ts)
{
	record(pkts, count);
	return count;
}
#define ltntstools_tr101290_write record_write

#include "tr101290_analyzer.c"

static void feed(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	struct tool_ctx_s ctx = { 0 };
	ctx.verbose = 3; /* Includes the packet dumps */
	source_pcap_raw_cb(&ctx, hdr, pkt);
}

/* source-avio already removed the RTP header, so the tool mustn't skip it again. */
static void test_rtp_url(void)
{
	uint8_t pkts[2 * 188] = { 0x47 };
	pkts[188] = 0x47;

	struct tool_ctx_s ctx = { 0 };
	ctx.isRTP = 1;
	packetsWritten = 0;
	_avio_raw_callback(&ctx, pkts, 2);
	CHECK(packetsWritten == 2 && firstByte == 0x47);
}

int main(void)
{
	char *url[] = { "-i", "test.ts", NULL };
	char *nic[] = { "-i", "eth0", "-F", "udp", NULL };
	CHECK(run_tool(tr101290_analyzer, &gRunning, 0, 0, url) == 0 && freeCount == 1);
	CHECK(run_tool(tr101290_analyzer, &gRunning, 1, 1, url) == 1);
	CHECK(run_tool(tr101290_analyzer, &gRunning, 1, -1, url) == 1);
	CHECK(run_tool(tr101290_analyzer, &gRunning, 0, 0, nic) == 0 && freeCount == 1);
	CHECK(run_tool(tr101290_analyzer, &gRunning, 1, -1, nic) == 1);

	test_captures(feed);
	test_rtp_url();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
