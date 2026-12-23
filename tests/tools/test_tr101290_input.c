#include "tool_test.h"

/* Count what reaches the analyzer. */
static ssize_t record_write(void *hdl, const uint8_t *pkts, size_t count, struct timeval *ts)
{
	record(pkts, count);
	return count;
}
#define ltntstools_tr101290_write record_write

static int summaries;
static int record_summary(void *hdl, int fd)
{
	summaries++;
	return 0;
}
#define ltntstools_tr101290_summary_report_dprintf record_summary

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

/* Runs f with stdout and stderr in a file. Returns its exit status, and the text. */
static int capture_output(void (*f)(void), char *text, int size)
{
	FILE *out = tmpfile();
	if (!out) {
		fprintf(stderr, "FAIL: can't create a temporary file\n");
		exit(1);
	}
	fflush(NULL);
	pid_t pid = fork(); /* Errors call exit() */
	if (pid == 0) {
		dup2(fileno(out), STDOUT_FILENO);
		dup2(fileno(out), STDERR_FILENO);
		f();
		exit(0);
	}
	int status = 0;
	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	rewind(out);
	int bytes = fread(text, 1, size - 1, out);
	text[bytes] = 0;
	fclose(out);
	return WEXITSTATUS(status);
}

static void no_arguments(void)
{
	char *argv[] = { "tstools_tr101290_analyzer", NULL };
	optind = 1;
	tr101290_analyzer(1, argv);
}

static void test_usage(void)
{
	char text[4096];
	CHECK(capture_output(no_arguments, text, sizeof(text)) == 1);
	CHECK(strstr(text, "Usage:") != NULL);
	CHECK(strstr(text, "-i is mandatory") != NULL);
	CHECK(strstr(text, "-v -v") != NULL);
}

static int verbose;
static void send_packet(void)
{
	uint8_t pkt[188] = { 0x47 };
	struct tool_ctx_s ctx = { .verbose = verbose };
	_avio_raw_callback(&ctx, pkt, 1);
}

/* None: only the events. -v: and the summary. -v -v: and the packets. */
static void test_verbosity(void)
{
	for (verbose = 0; verbose <= 3; verbose++) {
		struct tool_ctx_s ctx = { .verbose = verbose };
		summaries = 0;
		cb_notify(&ctx, NULL, 0);
		CHECK(summaries == (verbose >= 1));

		char text[4096];
		CHECK(capture_output(send_packet, text, sizeof(text)) == 0);
		CHECK((strstr(text, "AVIO packet 188 bytes") != NULL) == (verbose >= 2));
		CHECK((strstr(text, "tr101290 sending 188 bytes") != NULL) == (verbose >= 2));
	}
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
	test_usage();
	test_verbosity();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
