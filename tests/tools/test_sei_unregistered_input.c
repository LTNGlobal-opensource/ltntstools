#include "tool_test.h"

/* The -P report comes after the main loop, which never used to end. */
static int reports = 0;
static void record_report(void *ctx, int fd, int printZeroCounts)
{
	reports++;
}
#define h264_slice_counter_dprintf record_report

#include "sei_unregistered.c"

int main(void)
{
	char *args[] = { "-i", "test.ts", NULL };
	char *slices[] = { "-i", "test.ts", "-P", "0x31", NULL };

	/* Reaches the end of the file */
	CHECK(run_tool_forked(sei_unregistered, &gRunning, 0, 0, args) == 0);
	CHECK(run_tool(sei_unregistered, &gRunning, 0, 0, slices) == 0 && freeCount == 1);
	CHECK(reports == 1);
	nalfinder = NULL;

	CHECK(run_tool_forked(sei_unregistered, &gRunning, 1, 1, args) == 1);
	CHECK(run_tool_forked(sei_unregistered, &gRunning, 1, 1, slices) == 1);
	CHECK(run_tool_forked(sei_unregistered, &gRunning, 1, -1, args) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
