#include "tool_test.h"

/* Count what reaches the PES extractor. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count)
{
	record(pkts, count);
	return count;
}
#define ltntstools_pes_extractor_write record_write

#include "sei_latency_inspector.c"

/* Replacement for utils.c, only used when a frame is measured. */
int ISO8601_UTC_CreateTimestamp(struct timeval *tv, char **dst)
{
	*dst = strdup("");
	return 0;
}

static struct tool_ctx_s ctx;

static void feed(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	source_pcap_raw_cb(&ctx.src[0], hdr, pkt);
}

/* source-avio already removed the RTP header, so the tool mustn't skip it again. */
static void test_rtp_url(void)
{
	uint8_t pkts[2 * 188] = { 0x47 };
	pkts[188] = 0x47;

	ctx.src[0].isRTP = 1;
	packetsWritten = 0;
	_avio_raw_callback(&ctx.src[0], pkts, 2);
	CHECK(packetsWritten == 2 && firstByte == 0x47);
}

int main(void)
{
	/* One stream. Whenever it was opened, it must be freed again, because that's
	 * what stops its reader thread.
	 */
	char *url[] = { "-i", "test.ts", NULL };
	char *nic[] = { "-i", "eth0", "-f", "udp", NULL };
	CHECK(run_tool(sei_latency_inspector, &g_running, 0, 0, url) == 0 && freeCount == 1);
	CHECK(run_tool(sei_latency_inspector, &g_running, 1, 1, url) == 1 && freeCount == 0);
	CHECK(run_tool(sei_latency_inspector, &g_running, 1, -1, url) == 1 && freeCount == 0);
	CHECK(run_tool(sei_latency_inspector, &g_running, 0, 0, nic) == 0 && freeCount == 1);
	CHECK(run_tool(sei_latency_inspector, &g_running, 1, -1, nic) == 1 && freeCount == 0);

	/* Comparing two streams. When the second fails, the first must be stopped. */
	char *urls[] = { "-i", "test1.ts", "-I", "test2.ts", NULL };
	char *nics[] = { "-i", "eth0", "-f", "udp", "-I", "eth1", "-F", "udp", NULL };
	CHECK(run_tool(sei_latency_inspector, &g_running, 0, 0, urls) == 0 && freeCount == 2);
	CHECK(run_tool(sei_latency_inspector, &g_running, 1, 1, urls) == 1 && openCount == 1 && freeCount == 0);
	CHECK(run_tool(sei_latency_inspector, &g_running, 2, 1, urls) == 1 && openCount == 2 && freeCount == 1);
	CHECK(run_tool(sei_latency_inspector, &g_running, 0, 0, nics) == 0 && freeCount == 2);
	CHECK(run_tool(sei_latency_inspector, &g_running, 2, -1, nics) == 1 && openCount == 2 && freeCount == 1);

	ctx.verbose = 3; /* Includes the packet dumps */
	ctx.src[0].ctx = &ctx;
	test_captures(feed);
	test_rtp_url();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
