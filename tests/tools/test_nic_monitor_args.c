/* nic_monitor -t: 0 has to mean unlimited, as its help says, and not "stop now". This runs the
 * real argument parser. The capture loop stops when endTime is reached, and never if it's 0.
 */
#include "tool_test.h"
#include "nic_monitor.c"

/* The real ones need FFmpeg's private headers. Never reached from here. */
int ltntstools_h264_codec_metadata_alloc(void **hdl, uint16_t pid, uint8_t streamId) { return -1; }
ssize_t ltntstools_h264_codec_metadata_write(void *hdl, const uint8_t *pkt, size_t packetCount, int *complete) { return 0; }
int ltntstools_h264_codec_metadata_query(void *hdl, struct h264_codec_metadata_results_s *result) { return -1; }
ssize_t ltntstools_h265_codec_metadata_write(void *hdl, const uint8_t *pkt, size_t packetCount, int *complete) { return 0; }
int ltntstools_h265_codec_metadata_query(void *hdl, struct h265_codec_metadata_results_s *result) { return -1; }

#define UNLIMITED -1

/* Parses the arguments in another process, because errors call exit(). Returns its exit status,
 * or 0 when they're valid. remaining is set to endTime relative to now, or UNLIMITED.
 */
static int parse(long *remaining, char *option, char *value)
{
	long *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
	if (shared == MAP_FAILED) {
		fprintf(stderr, "FAIL: can't share memory\n");
		exit(1);
	}

	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		if (!freopen("/dev/null", "w", stdout) || !freopen("/dev/null", "w", stderr))
			_exit(98);

		char *argv[] = { "nic_monitor", "-i", "udp://127.0.0.1:4001", option, value, NULL };
		time_t before = time(NULL);
		if (processArguments(ctx, option ? 5 : 3, argv) < 0)
			_exit(97);
		*shared = ctx->endTime ? (long)(ctx->endTime - before) : UNLIMITED;
		_exit(0);
	}

	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		status = 96 << 8;
	*remaining = *shared;
	munmap(shared, sizeof(*shared));
	return WEXITSTATUS(status);
}

int main(void)
{
	long remaining;

	/* Unlimited */
	CHECK(parse(&remaining, NULL, NULL) == 0 && remaining == UNLIMITED);
	CHECK(parse(&remaining, "-t", "0") == 0 && remaining == UNLIMITED);
	CHECK(parse(&remaining, "--terminate-after", "0") == 0 && remaining == UNLIMITED);

	/* Limited. The clock can tick while it's parsing. */
	CHECK(parse(&remaining, "-t", "1") == 0 && remaining >= 1 && remaining <= 3);
	CHECK(parse(&remaining, "-t", "3600") == 0 && remaining >= 3600 && remaining <= 3602);
	CHECK(parse(&remaining, "--terminate-after", "3600") == 0 && remaining >= 3600 && remaining <= 3602);

	/* Mistakes are errors, and don't run forever or stop immediately. */
	char *invalid[] = { "-1", "", "abc", "10s", "1.5", "99999999999999999999" };
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		if (parse(&remaining, "-t", invalid[i]) != 1) {
			fprintf(stderr, "FAIL: -t '%s' was accepted\n", invalid[i]);
			failures++;
		}
	}

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
