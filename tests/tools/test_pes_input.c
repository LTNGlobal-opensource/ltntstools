#include "tool_test.h"

/* Count what reaches the PES extractor. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, int count)
{
	record(pkts, count);
	return count;
}
#define ltntstools_pes_extractor_write record_write

#include "pes_inspector.c"

static void feed_packets(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	uint8_t pkts[2 * 188] = { 0x47 };
	pkts[188] = 0x47;

	packetsWritten = 0;
	callbacks->raw(userContext, pkts, 2, NULL);
	CHECK(packetsWritten == 2 && firstByte == 0x47);
}

int main(void)
{
	char *args[] = { "-i", "test.ts", NULL };
	char *vbv[] = { "-i", "test.ts", "-V", NULL };

	openFeed = feed_packets;
	CHECK(run_tool_forked(pes_inspector, &g_running, 0, 0, args) == 0);

	CHECK(run_tool_forked(pes_inspector, &g_running, 1, 1, args) == 1);
	CHECK(run_tool_forked(pes_inspector, &g_running, 1, 1, vbv) == 1);
	CHECK(run_tool_forked(pes_inspector, &g_running, 1, -1, args) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
