#include "tool_test.h"
#include "splicer.c"

/* Stops the tool before it starts splicing, its inputs never end by themselves. */
static void stop(struct ltntstools_source_avio_callbacks_s *callbacks, void *userContext)
{
	g_running = 0;
}

static int run(int failOn, int failResult, char **args)
{
	openFeed = stop;
	return run_tool_forked(splicer_main, &g_running, failOn, failResult, args);
}

int main(void)
{
	char *args[] = { "-i", "test1.ts", "-P", "0x31:0xe0", "-P", "0x32:0xc0",
		"-i", "test2.ts", "-P", "0x31:0xe0", "-P", "0x32:0xc0", "-o", "/dev/null", NULL };
	CHECK(run(0, 0, args) == 0);

	/* Either input can fail. The -P after it must not touch the missing input. */
	CHECK(run(1, 1, args) == 1);
	CHECK(run(2, 1, args) == 1);
	CHECK(run(1, -1, args) == 1);

	char *pidFirst[] = { "-P", "0x31:0xe0", "-i", "test1.ts", "-o", "/dev/null", NULL };
	CHECK(run(0, 0, pidFirst) == 1);

	char *manyPids[] = { "-i", "test1.ts", "-P", "0x31:0xe0", "-P", "0x32:0xc0", "-P", "0x33:0xc0",
		"-o", "/dev/null", NULL };
	CHECK(run(0, 0, manyPids) == 1);

	char *manyInputs[2 * (MAX_INPUT_STREAMS + 1) + 3];
	int n = 0;
	for (int i = 0; i <= MAX_INPUT_STREAMS; i++) {
		manyInputs[n++] = "-i";
		manyInputs[n++] = "test.ts";
	}
	manyInputs[n++] = "-o";
	manyInputs[n++] = "/dev/null";
	manyInputs[n] = NULL;
	CHECK(run(0, 0, manyInputs) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
