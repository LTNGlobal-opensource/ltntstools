#include "tool_test.h"
#include "pat_inspector.c"

/* The input's thread can deliver packets before opening it has even returned. */
static void feed_pat(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	const uint8_t es[] = { 0x1b, 0xe0, 0x31, 0xf0, 0 };

	CHECK(gp_dvbpsi != NULL);
	for (int i = 0; i < 3; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, sizeof(es));
		callbacks->raw(userContext, pkts, 2, NULL);
	}
	CHECK(gPATCount == 1);
}

int main(void)
{
	char *args[] = { "-i", "test.ts", NULL };

	openFeed = feed_pat;
	CHECK(run_tool_forked(pat_inspector, &gRunning, 0, 0, args) == 0);

	openFeed = NULL; /* A file with no PAT */
	CHECK(run_tool_forked(pat_inspector, &gRunning, 0, 0, args) == 0);

	CHECK(run_tool_forked(pat_inspector, &gRunning, 1, 1, args) == 1);
	CHECK(run_tool_forked(pat_inspector, &gRunning, 1, -1, args) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
