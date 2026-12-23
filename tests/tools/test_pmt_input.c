#include "tool_test.h"
#include "pmt_inspector.c"

static void feed_pmt(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	const uint8_t es[] = { 0x1b, 0xe0, 0x31, 0xf0, 0 };

	for (int i = 0; i < 3; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, sizeof(es));
		callbacks->raw(userContext, pkts, 2, NULL);
	}
	CHECK(gPMTCount == 1);
}

int main(void)
{
	char *args[] = { "-i", "test.ts", NULL };
	char *all[] = { "-i", "test.ts", "-a", NULL };

	openFeed = feed_pmt;
	CHECK(run_tool_forked(pmt_inspector, &gRunning, 0, 0, args) == 0);
	CHECK(run_tool_forked(pmt_inspector, &gRunning, 0, 0, all) == 0);

	openFeed = NULL; /* A file with no PMT on this pid */
	CHECK(run_tool_forked(pmt_inspector, &gRunning, 0, 0, args) == 0);

	CHECK(run_tool_forked(pmt_inspector, &gRunning, 1, 1, args) == 1);
	CHECK(run_tool_forked(pmt_inspector, &gRunning, 1, -1, args) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
