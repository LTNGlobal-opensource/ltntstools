#include "tool_test.h"
#include "si_streammodel.c"

static void feed_service(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	const uint8_t es[] = { 0x1b, 0xe0, 0x31, 0xf0, 0 };

	for (int i = 0; i < 5; i++) {
		uint8_t pkts[2 * 188];
		psi_service(pkts, i, NULL, 0, es, sizeof(es));
		callbacks->raw(userContext, pkts, 2, NULL);
	}

	struct ltntstools_pat_s *pat = NULL;
	CHECK(ltntstools_streammodel_query_model(g_sm, &pat) == 0 && pat);
	if (pat)
		ltntstools_pat_free(pat);
}

int main(void)
{
	char *args[] = { "-i", "test.ts", NULL };
	char *all[] = { "-i", "test.ts", "-a", NULL };

	openFeed = feed_service;
	CHECK(run_tool_forked(si_streammodel, &g_running, 0, 0, args) == 0);
	CHECK(run_tool_forked(si_streammodel, &g_running, 0, 0, all) == 0);

	openFeed = NULL; /* A file with no PAT or PMT */
	CHECK(run_tool_forked(si_streammodel, &g_running, 0, 0, args) == 0);

	CHECK(run_tool_forked(si_streammodel, &g_running, 1, 1, args) == 1);
	CHECK(run_tool_forked(si_streammodel, &g_running, 1, -1, args) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
