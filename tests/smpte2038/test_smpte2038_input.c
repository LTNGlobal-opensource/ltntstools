/* smpte2038_inspector must exit with an error when its input can't be opened,
 * instead of waiting forever for data.
 */
#include "smpte2038_inspector.c"

static int failures = 0;
static int allocResult = 0;
static int freeCount = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

/* Replacements for source-avio.c and source-pcap.c */
int ltntstools_source_avio_alloc(void **hdl, void *userContext,
	struct ltntstools_source_avio_callbacks_s *callbacks, const char *url)
{
	static int handle;

	if (allocResult != 0)
		return allocResult;

	*hdl = &handle;
	callbacks->status(userContext, AVIO_STATUS_MEDIA_START);
	callbacks->status(userContext, AVIO_STATUS_MEDIA_END);
	return 0;
}

void ltntstools_source_avio_free(void *hdl)
{
	freeCount++;
}

int ltntstools_source_pcap_alloc(void **hdl, void *userContext,
	struct ltntstools_source_pcap_callbacks_s *callbacks,
	const char *ifname, const char *filter, int buffer_size_default)
{
	return -1;
}

void ltntstools_source_pcap_free(void *hdl)
{
}

static int run(int result)
{
	struct tool_ctx_s ctx = { 0 };
	ctx.iname = "test.ts";

	gRunning = 1;
	freeCount = 0;
	allocResult = result;

	alarm(5); /* Kills the test if process_avio_input() hangs. */
	int ret = process_avio_input(&ctx);
	alarm(0);
	return ret;
}

int main(void)
{
	/* source-avio returns 1 when the url can't be opened, -1 for other errors. */
	CHECK(run(1) == -1);
	CHECK(freeCount == 0);
	CHECK(run(-1) == -1);
	CHECK(freeCount == 0);

	/* Opens, then reaches the end of the media. */
	CHECK(run(0) == 0);
	CHECK(freeCount == 1);

	/* The tool's exit status */
	char *argv[] = { "tstools_smpte2038_inspector", "-i", "test.ts", NULL };
	gRunning = 1;
	allocResult = 1;
	alarm(5);
	CHECK(smpte2038_inspector(3, argv) == 1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
